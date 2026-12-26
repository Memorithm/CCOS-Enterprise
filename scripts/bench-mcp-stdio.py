#!/usr/bin/env python3
"""Measure a pre-provisioned JSON-RPC stdio server without shell re-parsing.

This harness includes process launch, stdio framing and response parsing. It does
not provision CCOS state, create credentials, encode text, or run a generator.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import selectors
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

MAX_FILE = 64 * 1024 * 1024
MAX_REQUESTS = 100_000
MAX_REPETITIONS = 100
MAX_RESPONSE = 64 * 1024 * 1024
MAX_ATTEMPTS = 100_000


class BenchError(RuntimeError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise BenchError(message)


def sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def bounded(path: Path) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(MAX_FILE + 1)
    require(len(data) <= MAX_FILE, "input file exceeds 64 MiB")
    return data


def load_command(path: Path) -> tuple[list[str], str]:
    raw = bounded(path)
    value = json.loads(raw)
    require(
        isinstance(value, list)
        and 1 <= len(value) <= 256
        and all(isinstance(part, str) and part and "\x00" not in part for part in value),
        "command JSON must be a non-empty array of strings",
    )
    return value, sha256(raw)


def load_requests(path: Path) -> tuple[list[tuple[object, bytes]], str]:
    raw = bounded(path)
    requests = []
    ids = set()
    for line_no, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            continue
        value = json.loads(line)
        require(isinstance(value, dict) and "id" in value, f"line {line_no}: JSON-RPC object with id required")
        request_id = value["id"]
        key = json.dumps(request_id, sort_keys=True)
        require(key not in ids, f"line {line_no}: duplicate request id")
        ids.add(key)
        encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode() + b"\n"
        requests.append((request_id, encoded))
        require(len(requests) <= MAX_REQUESTS, "request count ceiling exceeded")
    require(requests, "request file is empty")
    return requests, sha256(raw)


def percentile(values: list[int], percent: int) -> int | None:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, math.ceil(len(ordered) * percent / 100) - 1)]


def rss_kib(pid: int) -> tuple[int | None, int | None]:
    path = Path(f"/proc/{pid}/status")
    try:
        fields = {}
        for line in path.read_text().splitlines():
            if line.startswith(("VmRSS:", "VmHWM:")):
                name, value, unit = line.split()
                if unit == "kB":
                    fields[name.rstrip(":")] = int(value)
        return fields.get("VmRSS"), fields.get("VmHWM")
    except (OSError, ValueError):
        return None, None


def exchange(process: subprocess.Popen, encoded: bytes, timeout: float) -> bytes:
    """One read/write transaction, with a deadline for the entire frame.

    Waiting for a readable FD once does not bound readline: a child can
    produce one byte and then stop. Likewise a pipe write can block before
    reading begins. No protocol notifications or pipelining are supported.
    """
    assert process.stdin is not None and process.stdout is not None
    deadline = time.monotonic() + timeout
    request_fd, response_fd = process.stdin.fileno(), process.stdout.fileno()
    os.set_blocking(request_fd, False)
    os.set_blocking(response_fd, False)
    with selectors.DefaultSelector() as selector:
        selector.register(request_fd, selectors.EVENT_WRITE)
        sent = 0
        while sent < len(encoded):
            remaining = deadline - time.monotonic()
            require(remaining > 0 and selector.select(remaining), "request write timeout")
            try:
                n = os.write(request_fd, memoryview(encoded)[sent:])
            except BlockingIOError:
                continue
            require(n > 0, "server closed stdin before complete request")
            sent += n
        selector.unregister(request_fd)
        selector.register(response_fd, selectors.EVENT_READ)
        response = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            require(remaining > 0 and selector.select(remaining), "server response timeout")
            try:
                chunk = os.read(response_fd, min(65536, MAX_RESPONSE + 1 - len(response)))
            except BlockingIOError:
                continue
            require(chunk, "server closed stdout before complete response")
            response.extend(chunk)
            require(len(response) <= MAX_RESPONSE, "server response exceeds 64 MiB")
            end = chunk.find(b"\n")
            if end >= 0:
                require(end == len(chunk) - 1, "unexpected extra stdout after response frame")
                return bytes(response)


def response_result(line: bytes, request_id: object) -> tuple[str, object]:
    def reject_constant(value):
        raise BenchError(f"non-finite JSON constant {value}")

    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON object key")
            result[key] = value
        return result

    response = json.loads(line, parse_constant=reject_constant, object_pairs_hook=unique_keys)
    require(isinstance(response, dict), "server response must be JSON object")
    require(response.get("jsonrpc") == "2.0", "invalid JSON-RPC version")
    require("id" in response and type(response["id"]) is type(request_id)
            and response["id"] == request_id, "JSON-RPC response id mismatch")
    require(("error" in response) != ("result" in response), "JSON-RPC response lacks unique result/error")
    if "error" in response:
        return "jsonrpc_error", response["error"]
    result = response["result"]
    if isinstance(result, dict) and "isError" in result:
        require(type(result["isError"]) is bool, "invalid MCP isError flag")
        if result["isError"]:
            return "mcp_error", result
    return "ok", result


def stop_process(process: subprocess.Popen) -> int:
    if process.stdin:
        try:
            process.stdin.close()
        except OSError:
            pass
    try:
        return process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            return process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            return process.wait(timeout=2)


def check_deepseek(command: list[str]) -> None:
    """Probe the adapter on a separate server before starting any timers."""
    probe = Path(__file__).resolve().parents[1] / "adapters/deepseek-harness/check.js"
    with subprocess.Popen(
        ["node", str(probe), "--stdio"],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True,
    ) as process:
        try:
            process.communicate(json.dumps(command).encode(), timeout=12)
        except subprocess.TimeoutExpired as exc:
            # The client also owns a server. Bound both, even if the server ignores EOF.
            os.killpg(process.pid, signal.SIGKILL)
            raise BenchError("DeepSeek stdio preflight timed out") from exc
        require(process.returncode == 0, "DeepSeek stdio preflight failed")


def run_benchmark(command: list[str], requests, repetitions: int, timeout: float,
                  *, deepseek_preflight: bool = False) -> dict:
    require(1 <= repetitions <= MAX_REPETITIONS, "invalid repetitions")
    require(0 < timeout <= 300, "invalid response timeout")
    require(0 < len(requests) * repetitions <= MAX_ATTEMPTS, "total request attempt ceiling exceeded")
    if deepseek_preflight:
        check_deepseek(command)
    samples = []
    attempt_samples = []
    first_request_samples = []
    later_request_samples = []
    repetition_rows = []
    failures = []
    max_rss = 0
    max_hwm = 0
    total_start = time.perf_counter_ns()

    for repetition in range(repetitions):
        with tempfile.TemporaryFile() as stderr_file:
            spawn_start = time.perf_counter_ns()
            process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=stderr_file,
                shell=False,
                bufsize=0,
            )
            first_response_ms = None
            completed = 0
            attempted = 0
            output_receipts = []
            try:
                assert process.stdin is not None
                for request_id, encoded in requests:
                    started = time.perf_counter_ns()
                    attempted += 1
                    successful = False
                    try:
                        line = exchange(process, encoded, timeout)
                        status, result = response_result(line, request_id)
                        if status != "ok":
                            failures.append({
                                "repetition": repetition,
                                "request_id": request_id,
                                "kind": status,
                            })
                        # Store digests and byte lengths rather than private
                        # result bodies, source text or evidence identifiers.
                        canonical = json.dumps(result, ensure_ascii=False,
                                               sort_keys=True, separators=(",", ":"),
                                               allow_nan=False).encode()
                        output_receipts.append({"request_id": request_id, "status": status,
                                                "result_canonical_sha256": sha256(canonical),
                                                "result_canonical_bytes": len(canonical),
                                                "response_frame_bytes": len(line)})
                        if status == "ok":
                            successful = True
                            completed += 1
                    except (BenchError, ValueError, UnicodeError, OSError) as exc:
                        failures.append({
                            "repetition": repetition,
                            "request_id": request_id,
                            "kind": str(exc),
                        })
                        break
                    finally:
                        elapsed = time.perf_counter_ns() - started
                        attempt_samples.append(elapsed)
                        if successful:
                            samples.append(elapsed)
                            (first_request_samples if attempted == 1 else later_request_samples).append(elapsed)
                        if successful and first_response_ms is None:
                            first_response_ms = (time.perf_counter_ns() - spawn_start) / 1_000_000
                        rss, hwm = rss_kib(process.pid)
                        if rss is not None:
                            max_rss = max(max_rss, rss)
                        if hwm is not None:
                            max_hwm = max(max_hwm, hwm)
            finally:
                exit_code = stop_process(process)
                stderr_file.seek(0)
                stderr_hash = hashlib.sha256()
                for block in iter(lambda: stderr_file.read(65536), b""):
                    stderr_hash.update(block)
                stderr_digest = "sha256:" + stderr_hash.hexdigest()
            if exit_code != 0:
                failures.append({"repetition": repetition, "kind": "child_exit", "exit_code": exit_code})
            repetition_rows.append({
                "repetition": repetition,
                "completed": completed,
                "attempted": attempted,
                "output_receipts": output_receipts,
                "process_start_to_first_response_ms": first_response_ms,
                "exit_code": exit_code,
                "stderr_sha256": stderr_digest,
            })

    wall_ns = time.perf_counter_ns() - total_start
    return {
        "schema_version": 2,
        "scope": "stdio_process_and_jsonrpc_framing_only_success_separated",
        "samples": len(samples),
        "latency_ns": samples,
        "attempt_samples": len(attempt_samples),
        "attempt_latency_ns": attempt_samples,
        "p50_ns": percentile(samples, 50),
        "p95_ns": percentile(samples, 95),
        "p99_ns": percentile(samples, 99),
        "first_request_latency_ns": first_request_samples,
        "later_request_latency_ns": later_request_samples,
        "first_request_p95_ns": percentile(first_request_samples, 95),
        "later_request_p95_ns": percentile(later_request_samples, 95),
        "wall_seconds": wall_ns / 1_000_000_000,
        "throughput_requests_per_second": (sum(r["completed"] for r in repetition_rows) / (wall_ns / 1_000_000_000)) if wall_ns else None,
        "max_vm_rss_kib": max_rss or None,
        "max_vm_hwm_kib": max_hwm or None,
        "repetitions": repetition_rows,
        "failures": failures,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--command-json", required=True, type=Path)
    parser.add_argument("--requests", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--timeout-seconds", type=float, default=30.0)
    parser.add_argument("--deepseek-preflight", action="store_true",
                        help="check the DeepSeek MCP handshake and recall catalogue before timing")
    args = parser.parse_args()
    try:
        command, command_hash = load_command(args.command_json)
        requests, request_hash = load_requests(args.requests)
        report = run_benchmark(command, requests, args.repetitions, args.timeout_seconds,
                               deepseek_preflight=args.deepseek_preflight)
        if args.deepseek_preflight:
            report["deepseek_preflight"] = "passed"
        report["command_json_sha256"] = command_hash
        report["requests_sha256"] = request_hash
        args.output.write_text(json.dumps(report, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")
    except (OSError, json.JSONDecodeError, BenchError, ValueError) as exc:
        print(f"stdio benchmark error: {exc}", file=sys.stderr)
        return 2
    return 1 if report["failures"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
