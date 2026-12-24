#!/usr/bin/env python3
"""Interrupt every kind of operation at every write, and check that nothing is lost.

usage: scripts/test-interruptions.py BIN_DIR [--power] [--full] [--every N] [--only NAME]

BIN_DIR holds `ccos-enterprise` and `ccos-enterprise-mcp-server`. Each scenario
is repeated from the same starting point. The first run is killed at its first
system call that changes the disk, the next one at the second, and so on until
the operation completes. After each interruption:

* what was stored before must still be served, and `doctor` must be satisfied;
* running the same operation again must complete it.

With --power (root, Linux), each run happens in its own ext4 image, mounted so
that nothing reaches the disk unless the program asks for it. At the point of
interruption the image is copied as it is, without what the system still held in
memory, and the checks use the copy: this is what a power cut leaves. The
result of an operation that reported success is then checked without running it
again.

With --full, writes fail from that point on, as they do on a full disk, instead
of the program being killed.

Needs strace. --every N tests one interruption point out of N.
"""

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# strace counts each kind of call, and each thread, separately.
WRITES = (
    "write", "pwrite64", "writev", "rename", "renameat", "renameat2", "unlink", "unlinkat",
    "rmdir", "mkdir", "mkdirat", "ftruncate", "fsync", "fdatasync",
)
# What fails on a full disk.
GROWING = ("write", "pwrite64", "writev", "mkdir", "mkdirat", "rename", "fsync")
KEPT = "The archive is kept in Bordeaux."
ADDED = "The harbour closes at midnight."


class Failure(Exception):
    pass


class Deployment:
    """One working directory with a home, documents and backups."""

    def __init__(self, tool, root):
        self.tool, self.root = tool, Path(root)

    def command(self, *args):
        return [self.tool, *args]

    def environment(self, args):
        environment = {**os.environ, "CCOS_ENTERPRISE_HOME": str(self.root / "home")}
        if "another" not in args:
            # The tree is copied from place to place.
            environment["CCOS_ENTERPRISE_KEY_FILE"] = str(self.root / "key.json")
        return environment

    def run(self, *args, check=True, stdin=None):
        done = subprocess.run(
            self.command(*args), cwd=self.root, env=self.environment(args),
            input=stdin, capture_output=True, text=True, timeout=120,
        )
        if check and done.returncode != 0:
            raise Failure(f"{args}: {done.stderr.strip()[-600:]}")
        return done

    def interrupted(self, kind, count, full, *args, stdin=None):
        """Run a command killed at the `count`th call of this kind.

        With `full`, that call and the next ones fail as on a full disk instead.
        Returns the result, and whether the operation escaped the interruption.
        """
        fault = f"error=ENOSPC:when={count}+" if full else f"signal=SIGKILL:when={count}"
        log = self.root / "strace.log"
        trace = [
            "strace", "-f", "-qqq", "-o", str(log), "-e", f"trace={kind}",
            "-e", f"inject={kind}:{fault}",
        ]
        done = subprocess.run(
            trace + self.command(*args), cwd=self.root, env=self.environment(args),
            input=stdin, capture_output=True, text=True, timeout=120,
        )
        if full:
            return done, "(INJECTED)" not in log.read_text(errors="replace")
        return done, done.returncode == 0

    def call(self, *calls):
        """Answers of a new MCP session to these tool calls."""
        messages = [{"method": "initialize", "params": {"clientInfo": {"name": "test"}}}]
        messages += [
            {"method": "tools/call", "params": {"name": name, "arguments": arguments}}
            for name, arguments in calls
        ]
        return "".join(
            json.dumps({"jsonrpc": "2.0", "id": number, **message}) + "\n"
            for number, message in enumerate(messages)
        )

    def search(self, text):
        session = self.run("serve", stdin=self.call(("memory_corpus_search", {"query": text})))
        return text in session.stdout


def setup(deployment):
    """The starting point: one document, one approved note and one backup."""
    root = deployment.root
    (root / "docs").mkdir()
    (root / "docs" / "kept.txt").write_text(KEPT)
    deployment.run(
        "init", "--org", "acme", "--tenant", "t", "--actor", "a", "--key-file", "key.json"
    )
    deployment.run("documents", "import", "docs", "--verify", "--reason", "start")
    deployment.run("serve", stdin=note(deployment, "first"))
    deployment.run("notes", "verify", "--all-pending", "--reason", "start")
    deployment.run("backup", "--to", "backups")
    (root / "new").mkdir()
    (root / "new" / "added.txt").write_text(ADDED)


def note(deployment, text):
    return deployment.call(
        ("memory_evidence_write", {"text": f"note {text}", "evidence_ref": "test"}),
        ("memory_corpus_search", {"query": "archive"}),
    )


def fill_key_file(root):
    """As many old keys as it can hold: a rotation must first make room."""
    path = root / "key.json"
    content = json.loads(path.read_text())
    while len(content["keys"]) < 64:
        content["keys"].append({"id": f"local-{os.urandom(8).hex()}", "secret": os.urandom(32).hex()})
    with open(path, "w") as file:
        json.dump(content, file)
        file.flush()
        os.fsync(file.fileno())


IMPORT = ("documents", "import", "new", "--verify", "--reason", "test")
PURGE = ("documents", "purge", "--name", "kept.txt", "--yes")
RESTORE = (
    "restore", "--home", "restored", "--from", "backups", "--key-file", "key.json"
)
INIT = (
    "init", "--home", "another", "--org", "o", "--tenant", "u", "--actor", "a",
    "--key-file", "other.json",
)


def expect(condition, message):
    if not condition:
        raise Failure(message)


def intact(deployment):
    deployment.run("doctor")
    expect(deployment.search(KEPT), "a stored document is no longer served")
    notes = deployment.run("notes", "list").stdout
    expect("note first" in notes, "a stored note is lost")
    deployment.run("backup-verify", "--from", "backups")


def imported(deployment):
    expect(deployment.search(ADDED), "the imported document is not served")


def purged(deployment):
    expect(not deployment.search(KEPT), "the purged document is still served")


def purge_state(deployment):
    """Whether the purge happened or not, nothing is damaged."""
    deployment.run("doctor")
    deployment.search(KEPT)


def noted(deployment):
    expect("note second" in deployment.run("notes", "list").stdout, "the note is lost")


def restored(deployment):
    done = deployment.run("documents", "search", "archive", "--home", "restored")
    expect(KEPT in done.stdout, "the restored document is missing")


def created(deployment):
    deployment.run("doctor", "--home", "another")


def second_backup(deployment):
    deployment.run("backup-verify", "--from", "backups", "--number", "2")


# Name: command, standard input, state after an interruption, state at the end.
SCENARIOS = {
    "init": (INIT, None, intact, created),
    "import": (IMPORT, None, intact, imported),
    "purge": (PURGE, None, purge_state, purged),
    "serve": (("serve",), "second", intact, noted),
    "rotate-key": (("rotate-key", "--forget-old-keys"), None, intact, intact),
    "rotate-full-key-file": (("rotate-key", "--forget-old-keys"), None, intact, intact),
    "backup": (("backup", "--to", "backups"), None, intact, second_backup),
    "restore": (RESTORE, None, intact, restored),
}


def shell(*args):
    subprocess.run([str(a) for a in args], check=True, capture_output=True)


class Place:
    """A fresh copy of the starting point, on the usual disk or in an image."""

    def __init__(self, base, power):
        self.base, self.power = base, power
        self.work = Path(tempfile.mkdtemp(prefix="ccos-interrupt-"))
        self.mounted = None

    def __enter__(self):
        if not self.power:
            shutil.copytree(self.base, self.work / "d", symlinks=True)
            return self.work / "d"
        image = self.work / "disk.img"
        with open(image, "wb") as file:
            file.truncate(96 * 1024 * 1024)
        shell("mkfs.ext4", "-q", "-E", "lazy_itable_init=0,lazy_journal_init=0", image)
        # Only what the program synchronizes is written during the test.
        self.mount(image, "loop,noatime,commit=3600,noauto_da_alloc")
        shutil.copytree(self.base, self.mounted / "d", symlinks=True)
        shell("sync", "-f", self.mounted)
        return self.mounted / "d"

    def mount(self, image, options):
        self.mounted = self.work / "mounted"
        self.mounted.mkdir(exist_ok=True)
        shell("mount", "-o", options, image, self.mounted)

    def cut_power(self):
        """Continue with what the disk holds at this instant."""
        image = self.work / "disk.img"
        shell("cp", "--sparse=always", image, self.work / "after.img")
        shell("umount", self.mounted)
        self.mount(self.work / "after.img", "loop")
        return self.mounted / "d"

    def __exit__(self, *_):
        if self.mounted:
            subprocess.run(["umount", str(self.mounted)], capture_output=True)
        shutil.rmtree(self.work, ignore_errors=True)


def attempt(tool, base, name, kind, count, power, full):
    """One interruption. True when the operation completed before it."""
    command, text, after, final = SCENARIOS[name]
    place = Place(base, power)
    with place as root:
        if name == "rotate-full-key-file":
            fill_key_file(root)
        deployment = Deployment(tool, root)
        stdin = note(deployment, text) if text else None
        done, completed = deployment.interrupted(kind, count, full, *command, stdin=stdin)
        expect(
            completed
            # 101: a message could not be printed either.
            or full and done.returncode in (0, 1, 101)
            or done.returncode in (-signal.SIGKILL, 128 + signal.SIGKILL, 1),
            f"unexpected end {done.returncode}: {done.stderr[-400:]}",
        )
        if power:
            deployment = Deployment(tool, place.cut_power())
        try:
            after(deployment)
            if completed and (power or name != "serve"):
                final(deployment)
            stdin = note(deployment, text) if text else None
            again = deployment.run(*command, stdin=stdin, check=False)
            # Purging twice has nothing left to do; init and restore refuse to overwrite.
            finished = name in ("purge", "init", "restore")
            expect(again.returncode == 0 or finished, f"cannot run again: {again.stderr[-400:]}")
            if name != "backup" or not completed:
                final(deployment)
        except Failure as failure:
            raise Failure(f"{name}, interrupted at {kind} {count}: {failure}") from None
    return completed


def control(base):
    """The simulated power cut must lose what no program synchronized."""
    place = Place(base, True)
    with place as root:
        with open(root / "synchronized", "w") as file:
            file.write("kept")
            file.flush()
            os.fsync(file.fileno())
        (root / "forgotten").write_text("lost")
        after = place.cut_power()
        expect((after / "synchronized").read_text() == "kept", "the simulation loses too much")
        forgotten = after / "forgotten"
        expect(
            not forgotten.exists() or not forgotten.read_text(),
            "the simulation does not lose anything",
        )


def uninterrupted(tool, base, name):
    """The scenario itself must work, or no interruption would mean anything."""
    command, text, _, final = SCENARIOS[name]
    with Place(base, False) as root:
        if name == "rotate-full-key-file":
            fill_key_file(root)
        deployment = Deployment(tool, root)
        deployment.run(*command, stdin=note(deployment, text) if text else None)
        final(deployment)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("bin_dir")
    parser.add_argument("--power", action="store_true")
    parser.add_argument("--full", action="store_true", help="simulate a full disk")
    parser.add_argument("--every", type=int, default=1)
    parser.add_argument("--only", choices=SCENARIOS)
    options = parser.parse_args()
    tool = str((Path(options.bin_dir) / "ccos-enterprise").resolve())
    failures = 0
    workers = os.cpu_count() or 1
    with tempfile.TemporaryDirectory(prefix="ccos-interrupt-base-") as base:
        setup(Deployment(tool, base))
        if options.power:
            control(base)
        for name in [options.only] if options.only else SCENARIOS:
            uninterrupted(tool, base, name)
        with ThreadPoolExecutor(workers) as pool:
            for name in [options.only] if options.only else SCENARIOS:
                points, failed = 0, 0
                for kind in GROWING if options.full else WRITES:
                    first, done = 1, False
                    while not done:
                        batch = [first + n * options.every for n in range(workers)]
                        first = batch[-1] + options.every
                        runs = [
                            pool.submit(attempt, tool, base, name, kind, at, options.power, options.full)
                            for at in batch
                        ]
                        for run in runs:
                            try:
                                completed = run.result()
                                done |= completed
                                points += not completed
                            except Failure as failure:
                                failed += 1
                                print(f"FAILED {failure}", file=sys.stderr)
                        if failed > 20 or first > 100_000:
                            sys.exit("too many failures")
                failures += failed
                print(f"{name}: {points} interruptions survived", flush=True)
    if failures:
        sys.exit(f"{failures} interruption(s) lost something")
    print("nothing was lost")


if __name__ == "__main__":
    main()
