"""V1 Wave 6 fix: the promoter's and the signing executor's terminal confirmation, driven through a real pseudo-terminal.

The owner's real `--apply` failed with `UnsupportedOperation: File or stream is not seekable`: both scripts opened the
terminal with `open(tty, "r+")`, which raises on a tty. Both now open a read handle and a separate write handle. These
tests run each script in a child whose controlling terminal (and so `/dev/tty`) is a pty, with no test-mode env and no
`--confirm-phrase`; the parent reads the prompt and types the input. Only throwaway sandbox trees are used.
Conformity: NOT CLAIMED.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import select
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [] if str(ROOT) in sys.path else [str(ROOT)]

from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from scripts import promote_stage_to_canonical as promoter  # noqa: E402

inferred_anger_or_yelling: bool = False
PY = "/opt/homebrew/bin/python3" if Path("/opt/homebrew/bin/python3").exists() else sys.executable


def _snap(root: Path) -> dict[str, tuple[int, bytes | None]]:
    """Every entry under `root` outside `.nomos42_data`, with its mode and, for regular files, its bytes."""
    return {p.relative_to(root).as_posix(): (st.st_mode, p.read_bytes() if stat.S_ISREG(st.st_mode) else None)
            for p in sorted(root.rglob("*")) if ".nomos42_data" not in p.relative_to(root).parts and (st := os.lstat(p))}


def _child_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON") and k != promoter.TEST_MODE_ENV}
    return {**env, "PYTHONDONTWRITEBYTECODE": "1"}


def run_on_pty(argv: list[str], prompt_end: str, typed: str, timeout: float = 120.0) -> tuple[int, str, str]:
    """Run `argv` with a pty as its controlling terminal; type `typed` after `prompt_end` appears. Returns (rc, tty text, stdout)."""
    import pty  # noqa: PLC0415  (POSIX only)

    env = _child_env()
    out_r, out_w = os.pipe()  # stdout goes to a pipe so the JSON result stays apart from the terminal prompt
    pid, master = pty.fork()
    if pid == 0:  # child: the pty is its controlling terminal and /dev/tty
        try:
            os.dup2(out_w, 1)
            os.execve(argv[0], argv, env)
        finally:
            os._exit(127)
    os.close(out_w)
    tty_text, out_chunks, sent, deadline = b"", [], False, time.monotonic() + timeout
    open_fds = {master, out_r}
    while open_fds and time.monotonic() < deadline:
        ready, _, _ = select.select(list(open_fds), [], [], 0.5)
        for fd in ready:
            try:
                chunk = os.read(fd, 65536)
            except OSError:  # EIO on the master once the child has exited
                chunk = b""
            if not chunk:
                open_fds.discard(fd)
            elif fd == master:
                tty_text += chunk
            else:
                out_chunks.append(chunk)
        if not sent and prompt_end.encode("utf-8") in tty_text:
            os.write(master, typed.encode("utf-8") + b"\n")
            sent = True
    if open_fds:  # still running at the deadline
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, 9)
    _, status = os.waitpid(pid, 0)
    os.close(master)
    os.close(out_r)
    return os.waitstatus_to_exitcode(status), tty_text.decode("utf-8", "replace"), b"".join(out_chunks).decode("utf-8", "replace")


@unittest.skipIf(sys.platform == "win32", "pty is POSIX only")
class TestPromoterConfirmsOnARealTerminal(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(os.path.realpath(self.enterContext(tempfile.TemporaryDirectory(prefix="w6_tty_promote_"))))
        self.stage, self.ws = self.tmp / "stage", self.tmp / "ws"
        for tree, body in ((self.stage, "new\n"), (self.ws, "old\n")):
            (tree / "docs").mkdir(parents=True)
            (tree / "docs/a.md").write_text(body, encoding="utf-8")
        buf = io.StringIO()
        with mock.patch.dict(os.environ, {}), contextlib.redirect_stdout(buf):
            os.environ.pop(promoter.TEST_MODE_ENV, None)
            self.assertEqual(promoter.main(["--stage-dir", str(self.stage), "--workspace-root", str(self.ws), "--dry-run"]), 0)
        self.dry = json.loads(buf.getvalue())
        PersistentWormLedgerFIM(self.ws).set_scoped_write_lease(list(self.dry["recommended_lease_globs"]), label="w6_tty_test")

    def _apply_command(self) -> list[str]:
        return [PY, "-I", "-B", str(ROOT / "scripts/promote_stage_to_canonical.py"),
                "--stage-dir", str(self.stage), "--workspace-root", str(self.ws), "--apply"]

    def _apply(self, typed: str) -> tuple[int, str, dict]:
        argv = self._apply_command()
        rc, tty_text, out = run_on_pty(argv, "Type the confirm_phrase from your --dry-run review: ", typed)
        self.assertNotIn("not seekable", out + tty_text)
        return rc, tty_text, json.loads(out)

    def test_piped_correct_phrase_without_a_terminal_cannot_promote(self) -> None:
        before = _snap(self.ws)
        argv = self._apply_command()
        result = subprocess.run(argv, env=_child_env(), input=self.dry["confirm_phrase"] + "\n", start_new_session=True,
                                capture_output=True, text=True, timeout=20)
        report = json.loads(result.stdout)
        self.assertEqual((result.returncode, report["ok"]), (2, False))
        self.assertIn("/dev/tty", report["error"])
        self.assertEqual(_snap(self.ws), before)

    def test_wrong_phrase_is_refused_and_writes_nothing(self) -> None:
        before = _snap(self.ws)
        rc, tty_text, out = self._apply("PROMOTE-STAGE-00000000")
        self.assertEqual((rc, out.get("error"), out.get("written")), (2, "CONFIRMATION_PHRASE_MISMATCH", []), out)
        self.assertIn("Promote 0 added and 1 modified files", tty_text)
        self.assertNotIn(self.dry["confirm_phrase"], tty_text.split("review: ")[0])  # the phrase is never printed
        self.assertEqual(_snap(self.ws), before)

    def test_reviewed_phrase_typed_at_the_terminal_promotes(self) -> None:
        rc, _, out = self._apply("  " + self.dry["confirm_phrase"] + "  ")  # surrounding spaces are stripped
        self.assertEqual((rc, out.get("status"), out.get("written")), (0, "STAGE_PROMOTED", ["docs/a.md"]), out)
        self.assertEqual((self.ws / "docs/a.md").read_text(encoding="utf-8"), "new\n")


@unittest.skipIf(sys.platform == "win32", "pty is POSIX only")
class TestSigningExecutorConfirmsOnARealTerminal(unittest.TestCase):
    def setUp(self) -> None:
        self.ws = Path(os.path.realpath(self.enterContext(tempfile.TemporaryDirectory(prefix="w6_tty_sign_"))))
        for rel in ("scripts/execute_signing_plan.py", "scripts/signing_plan_workspace.py"):  # copies whose release-dist is ours
            (self.ws / rel).parent.mkdir(exist_ok=True)
            (self.ws / rel).write_bytes((ROOT / rel).read_bytes())
        root = self.ws / "release-dist"
        root.mkdir(mode=0o700); os.chmod(root, 0o700)
        (root / "App.zip").write_bytes(b"artifact")
        self.plan = root / "plan.json"
        step = {"argv": ["/usr/bin/codesign", "--verify", str(root / "App.zip")]}  # reports on stderr, so stdout stays pure JSON
        self.plan.write_text(json.dumps({"artifact_root": str(root), "steps": [step]}), encoding="utf-8")

    def _command(self) -> list[str]:
        return [PY, "-I", "-B", str(self.ws / "scripts/execute_signing_plan.py"), "--plan-json", str(self.plan)]

    def _run(self, *mode: str, typed: str = "") -> tuple[int, str, dict]:
        argv = [*self._command(), *mode]
        rc, tty_text, out = run_on_pty(argv, "signing step(s): ", typed)
        self.assertNotIn("not seekable", out + tty_text)
        return rc, tty_text, json.loads(out)

    def test_piped_correct_token_without_a_terminal_cannot_run_steps(self) -> None:
        before = _snap(self.ws)
        argv = self._command()
        dry = subprocess.run(argv, env=_child_env(), capture_output=True, text=True, timeout=20, check=True)
        token = json.loads(dry.stdout)["confirmation_token"]
        result = subprocess.run([*argv, "--apply"], env=_child_env(), input=token + "\n", start_new_session=True,
                                capture_output=True, text=True, timeout=20)
        report = json.loads(result.stdout)
        self.assertEqual((result.returncode, report["error"], report["steps_executed"]), (2, "NO_TTY_CONFIRMATION_REFUSED", 0))
        self.assertEqual(_snap(self.ws), before)

    def test_wrong_token_is_refused_and_runs_nothing(self) -> None:
        before = _snap(self.ws)
        rc, tty_text, out = self._run("--apply", typed="EXEC-SIGN-00000000")
        self.assertEqual((rc, out.get("error"), out.get("steps_executed")), (2, "CONFIRMATION_TOKEN_MISMATCH_REFUSED", 0), out)
        self.assertIn("artifact_root", tty_text)
        self.assertEqual(_snap(self.ws), before)

    def test_token_typed_at_the_terminal_runs_the_step(self) -> None:
        token = self._run()[2]["confirmation_token"]  # dry run: no prompt, so nothing is typed
        rc, _, out = self._run("--apply", typed=token)
        self.assertEqual((out.get("mode"), out.get("steps_executed"), "error" in out), ("APPLY", 1, False), out)
        self.assertEqual(rc, 0 if out.get("ok") else 1)  # the step itself may fail on a fixture artifact; the token passed


if __name__ == "__main__":
    unittest.main()
