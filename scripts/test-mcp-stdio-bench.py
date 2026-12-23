#!/usr/bin/env python3
import importlib.util
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "bench-mcp-stdio.py"
spec = importlib.util.spec_from_file_location("bench", SCRIPT)
module = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(module)

ECHO = r"""
import json, sys
for line in sys.stdin:
    request=json.loads(line)
    print(json.dumps({"jsonrpc":"2.0","id":request["id"],"result":{"ok":True}}, separators=(",",":")), flush=True)
"""

WRONG = r"""
import json, sys
for line in sys.stdin:
    request=json.loads(line)
    print(json.dumps({"jsonrpc":"2.0","id":"wrong","result":{}}, separators=(",",":")), flush=True)
"""

PARTIAL = r"""
import sys, time
sys.stdin.readline()
sys.stdout.write('{"jsonrpc":"2.0",')
sys.stdout.flush()
time.sleep(0.4)
"""

ERROR = r"""
import json, sys
for line in sys.stdin:
    request=json.loads(line)
    print(json.dumps({"jsonrpc":"2.0","id":request["id"],"result":{"isError":True,"content":[]}}, separators=(",",":")), flush=True)
"""


def requests():
    return [
        (1, b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n'),
        (2, b'{"jsonrpc":"2.0","id":2,"method":"ping"}\n'),
    ]


def test_success_records_every_request_and_restart_probe():
    report = module.run_benchmark([sys.executable, "-u", "-c", ECHO], requests(), 2, 5)
    assert report["failures"] == []
    assert report["samples"] == 4
    assert len(report["latency_ns"]) == 4
    assert report["p50_ns"] > 0
    assert report["p95_ns"] >= report["p50_ns"]
    assert all(row["completed"] == 2 for row in report["repetitions"])
    assert all(row["process_start_to_first_response_ms"] is not None for row in report["repetitions"])
    assert len(report["first_request_latency_ns"]) == 2
    assert len(report["later_request_latency_ns"]) == 2


def test_response_id_mismatch_is_preserved_as_failure():
    report = module.run_benchmark([sys.executable, "-u", "-c", WRONG], requests(), 1, 5)
    assert report["failures"]
    assert report["repetitions"][0]["completed"] == 0


def test_request_loader_refuses_duplicate_ids():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "requests.jsonl"
        path.write_text('{"id":1}\n{"id":1}\n')
        try:
            module.load_requests(path)
            raise AssertionError("duplicate request id accepted")
        except module.BenchError:
            pass


def test_command_loader_requires_array_without_shell_parsing():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "command.json"
        path.write_text(json.dumps([sys.executable, "-u", "-c", ECHO]))
        command, digest = module.load_command(path)
        assert command[0] == sys.executable
        assert digest.startswith("sha256:")
        path.write_text(json.dumps("python -c evil"))
        try:
            module.load_command(path)
            raise AssertionError("shell command string accepted")
        except module.BenchError:
            pass


def test_partial_line_cannot_block_past_response_deadline():
    report = module.run_benchmark([sys.executable, "-u", "-c", PARTIAL], requests(), 1, 0.1)
    assert report["failures"][0]["kind"] == "server response timeout"
    assert report["samples"] == 0 and report["attempt_samples"] == 1
    assert report["attempt_latency_ns"][0] < 350_000_000
    assert report["p50_ns"] is None


def test_blocked_pipe_write_is_bounded():
    report = module.run_benchmark([sys.executable, "-u", "-c", "import time; time.sleep(0.4)"],
                                  [(1, b'x' * (2 * 1024 * 1024))], 1, 0.1)
    assert report["failures"][0]["kind"] == "request write timeout"
    assert report["attempt_latency_ns"][0] < 350_000_000
    assert report["samples"] == 0


def test_mcp_error_is_not_counted_as_success():
    report = module.run_benchmark([sys.executable, "-u", "-c", ERROR], requests(), 1, 5)
    assert [row["kind"] for row in report["failures"]] == ["mcp_error", "mcp_error"]
    assert report["samples"] == 0 and report["attempt_samples"] == 2
    assert report["repetitions"][0]["completed"] == 0
    assert report["p95_ns"] is None and report["throughput_requests_per_second"] == 0


def test_malformed_response_rejected():
    invalid = [b'{"jsonrpc":"2.0","id":true,"result":{}}',
               b'{"jsonrpc":"2.0","id":1,"id":1,"result":{}}',
               b'{"jsonrpc":"2.0","id":1,"result":{},"error":{}}',
               b'{"jsonrpc":"2.0","id":1,"result":NaN}',
               b'{"jsonrpc":"2.0","id":1,"result":{"isError":"false"}}',
               b'{"id":1,"result":{}}']
    for line in invalid:
        try:
            module.response_result(line, 1)
            raise AssertionError("invalid response accepted")
        except module.BenchError:
            pass


def test_digests_are_stable_across_restarts_without_result_text():
    report = module.run_benchmark([sys.executable, "-u", "-c", ECHO], requests(), 2, 5)
    a, b = [row["output_receipts"] for row in report["repetitions"]]
    assert a == b
    assert a[0]["result_canonical_sha256"] == module.sha256(b'{"ok":true}')
    assert a[0]["result_canonical_bytes"] == len(b'{"ok":true}')
    assert a[0]["status"] == "ok"


def test_nonzero_child_exit_is_failure():
    report = module.run_benchmark([sys.executable, "-u", "-c", ECHO + '\nsys.exit(4)'], requests(), 1, 5)
    assert report["samples"] == 2
    assert report["failures"] == [{"repetition": 0, "kind": "child_exit", "exit_code": 4}]


def test_total_attempt_limit_checked_before_spawning():
    try:
        module.run_benchmark(["never-spawn-this"], requests() * 1000, 100, 1)
        raise AssertionError("aggregate attempt ceiling not enforced")
    except module.BenchError:
        pass


if __name__ == "__main__":
    tests = [
        test_success_records_every_request_and_restart_probe,
        test_response_id_mismatch_is_preserved_as_failure,
        test_request_loader_refuses_duplicate_ids,
        test_command_loader_requires_array_without_shell_parsing,
        test_partial_line_cannot_block_past_response_deadline,
        test_blocked_pipe_write_is_bounded,
        test_mcp_error_is_not_counted_as_success,
        test_malformed_response_rejected,
        test_digests_are_stable_across_restarts_without_result_text,
        test_nonzero_child_exit_is_failure,
        test_total_attempt_limit_checked_before_spawning,
    ]
    for test in tests:
        test()
    print(f"{len(tests)} stdio-benchmark tests passed")
