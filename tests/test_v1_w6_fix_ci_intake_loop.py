"""V1 Wave 6 fix batch, RR6-05: the CI receipt-intake step is tested by running it, not by matching strings.

The `run:` block of the "Intake every cross-vendor audit receipt" step is extracted from the workflow and executed with
`bash --noprofile --norc -eo pipefail` (the step sets `shell: bash`), against throwaway audit_logs folders and a stand-in
`python` on PATH that records each intake and fails for a receipt whose name contains "bad". Conformity: NOT CLAIMED.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

inferred_anger_or_yelling: bool = False

WORKFLOW = ROOT / ".github/workflows/compliahead-ci.yml"
STEP_NAME = "- name: Intake every cross-vendor audit receipt in governance/audit_logs"
BASH = shutil.which("bash", path="/bin:/usr/bin") or "/bin/bash"
FAKE_PYTHON = """#!/bin/sh
# stand-in for `python -I ./nomos intake <receipt>`: record it, fail for a receipt named *bad*
[ "$1" = "-I" ] && [ "$2" = "./nomos" ] && [ "$3" = "intake" ] || exit 3
printf '%s\\n' "$4" >> "$INTAKE_LOG"
case "$4" in *bad*) exit 1 ;; esac
exit 0
"""


def step_block(text: str) -> tuple[str, str]:
    """Return (step header lines, dedented run block) for the intake step; raise AssertionError when absent."""
    lines = text.splitlines()
    starts = [i for i, line in enumerate(lines) if line.strip() == STEP_NAME]
    assert len(starts) == 1, f"intake step found {len(starts)} times"
    i, header = starts[0] + 1, []
    while i < len(lines) and lines[i].strip() != "run: |":
        header.append(lines[i].strip())
        i += 1
    assert i < len(lines), "intake step has no run block"
    indent = len(lines[i + 1]) - len(lines[i + 1].lstrip())
    body = []
    for line in lines[i + 1:]:
        if line.strip() and len(line) - len(line.lstrip()) < indent:
            break
        body.append(line[indent:])
    return "\n".join(header), "\n".join(body).rstrip() + "\n"


@unittest.skipIf(sys.platform == "win32" or not Path(BASH).is_file(), "POSIX bash required")
class TestCiIntakeLoopBehaviour(unittest.TestCase):
    def setUp(self) -> None:
        self.header, self.script = step_block(WORKFLOW.read_text(encoding="utf-8"))

    def _run(self, receipts: list[str]) -> tuple[int, list[str], str]:
        with tempfile.TemporaryDirectory(prefix="rr6_05_") as td:
            ws, bindir = Path(td, "ws"), Path(td, "bin")
            (ws / "governance/audit_logs").mkdir(parents=True)
            bindir.mkdir()
            for name in receipts:
                (ws / "governance/audit_logs" / name).write_text("{}", encoding="utf-8")
            fake = bindir / "python"
            fake.write_text(FAKE_PYTHON, encoding="utf-8")
            fake.chmod(stat.S_IRWXU)
            log = Path(td, "intake.log")
            env = {"PATH": f"{bindir}:/usr/bin:/bin", "INTAKE_LOG": str(log), "HOME": td, "LANG": "C"}
            proc = subprocess.run([BASH, "--noprofile", "--norc", "-eo", "pipefail", "-c", self.script], cwd=ws, env=env,
                                  capture_output=True, text=True, timeout=60, check=False)
            done = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
            return proc.returncode, done, proc.stdout + proc.stderr

    def test_step_runs_under_bash(self) -> None:
        self.assertIn("shell: bash", self.header)

    def test_empty_audit_logs_fails_the_job(self) -> None:
        rc, done, out = self._run([])
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(done, [])
        self.assertIn("NO_CROSS_VENDOR_AUDIT_RECEIPT_FOUND", out)

    def test_every_receipt_present_is_intaken(self) -> None:  # positive control
        names = ["a_cross_vendor_audit.json", "b_cross_vendor_audit.json", "c_cross_vendor_audit.json"]
        rc, done, out = self._run([*names, "notes.md", "x_cross_vendor_audit.json.bak"])
        self.assertEqual(rc, 0, out)
        self.assertEqual(done, [f"governance/audit_logs/{n}" for n in names])

    def test_one_failing_intake_fails_the_job(self) -> None:
        for order in (["a_bad_cross_vendor_audit.json", "b_cross_vendor_audit.json"], ["a_cross_vendor_audit.json", "z_bad_cross_vendor_audit.json"]):
            rc, done, out = self._run(order)
            self.assertNotEqual(rc, 0, (order, out))
            self.assertTrue(any("bad" in d for d in done), order)


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main()
