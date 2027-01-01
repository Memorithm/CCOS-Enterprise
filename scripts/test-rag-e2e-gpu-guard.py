"""Offline regression: the GPU reservation must not corrupt answer JSONL.

Run only a temporary fake guard and fake generator. No network, model, GPU
device or real reservation is accessed.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/rag-e2e-generate-thor.yml"


def guarded_command():
    source = WORKFLOW.read_text(encoding="utf-8")
    marker = '            python3 "$RUNNER_TEMP/thor_gpu_guard.py" --lock /dev/nvidia0 --'
    if source.count(marker) != 1:
        raise AssertionError("expected exactly one guarded generator command")
    start = source.index(marker)
    end = source.index('            echo "arm=', start)
    return textwrap.dedent(source[start:end])


class GpuGuardOutput(unittest.TestCase):
    def exercise(self, rc, extra):
        command = guarded_command()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            (root / "out").mkdir()
            (root / "thor_gpu_guard.py").write_text(
                'import os, sys\n'
                'assert sys.argv[1:4] == ["--lock", "/dev/nvidia0", "--"]\n'
                'if os.environ.get("TEST_REFUSE") == "1":\n'
                '    print("reservation refused", file=sys.stderr, flush=True)\n'
                '    sys.exit(75)\n'
                'print("gpu_reservation=acquired occupancy=idle_under_lock", flush=True)\n'
                'print("guard stderr", file=sys.stderr, flush=True)\n'
                'os.execvp(sys.argv[4], sys.argv[4:])\n',
                encoding="utf-8",
            )
            (root / "scripts/rag-e2e-generate.py").write_text(
                'import json, os, sys\n'
                'print(json.dumps({"id": "synthetic", "answer": "a"}))\n'
                'print("generator stderr", file=sys.stderr)\n'
                'sys.exit(int(os.environ.get("TEST_GEN_RC", "0")))\n',
                encoding="utf-8",
            )
            env = dict(os.environ, RUNNER_TEMP=tmp, O=str(root / "out"), arm="synthetic")
            env.pop("TEST_REFUSE", None)
            env.pop("TEST_GEN_RC", None)
            env.update(extra)
            result = subprocess.run(
                ["bash", "-c", command], cwd=root, env=env,
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode, rc, result.stderr)
            answers = root / "out/synthetic.answers.jsonl"
            errors = root / "out/synthetic.stderr.txt"
            if rc == 75:
                self.assertIn("reservation refused", result.stderr)
                self.assertFalse(answers.exists())
                self.assertFalse(errors.exists())
            else:
                self.assertIn("gpu_reservation=acquired", result.stdout)
                self.assertIn("guard stderr", result.stderr)
                self.assertEqual(
                    [json.loads(line) for line in answers.read_text().splitlines()],
                    [{"id": "synthetic", "answer": "a"}],
                )
                self.assertEqual(errors.read_text(), "generator stderr\n")

    def test_success(self):
        self.exercise(0, {})

    def test_generator_failure(self):
        self.exercise(7, {"TEST_GEN_RC": "7"})

    def test_reservation_refusal(self):
        self.exercise(75, {"TEST_REFUSE": "1"})


if __name__ == "__main__":
    unittest.main()
