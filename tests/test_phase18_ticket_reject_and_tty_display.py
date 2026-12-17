"""
Phase 18 Step-Up Ticket Reject & TTY-Safe Ticket Display (`engine/stepup_review.py`).
- `reject_stepup_ticket` closes a PENDING ticket as REJECTED under the same RF-APP-06 dwell + typed target as approve.
- A REJECTED ticket never satisfies `is_ticket_approved`, even if its status column is rewritten to APPROVED later.
- `nomos` and `compliahead` print every ticket field through `tty_visible_text` for both approve and reject,
  driven here through a real pseudo-terminal so the `/dev/tty` read path runs end to end.
Run in isolated Python mode:
    /opt/homebrew/bin/python3 -I -m unittest tests.test_phase18_ticket_reject_and_tty_display -v
"""

from __future__ import annotations

import hashlib
import hmac
import importlib
import os
try:
    import pty
except ImportError:
    pty = None
import re
import select
import shutil
import sqlite3
import sys
import tempfile
import time
import unicodedata
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from engine.ledger_verify import verify_auxiliary_worm_tables  # noqa: E402

PYTHON = sys.executable
DIFF_A = "a" * 64
DIFF_FAKE = "b" * 64
# Spooled text that, printed raw, erases its own line, fakes the binding lines, then conceals what follows.
DISGUISED_SUMMARY = (
    "docs typo\r\x1b[2K\nDiff SHA-256: " + DIFF_FAKE + "\nSemantic Target: docs-site\x1b[8m"
    " \u202egnp.exe\u2066x\u2069\u200e\u200f\u00a0\u00ad\ufeff\x7f\x9b\x07\x08"
)
RAW_FORBIDDEN = [b"\x1b", b"\x07", b"\x08", b"\x7f", "\u009b".encode(), "\u202e".encode(), "\u2066".encode(), "\u200f".encode(), "\ufeff".encode()]
LAUNCH_NOMOS = (
    "import runpy,sys; sys.dont_write_bytecode=True; sys.path.insert(0, sys.argv[1]); s=sys.argv[2];"
    " sys.argv=[s]+sys.argv[3:]; runpy.run_path(s, run_name='__main__')"
)
LAUNCH_CLI = (
    "import sys; sys.dont_write_bytecode=True; sys.path.insert(0, sys.argv[1]);"
    " from bootstrap.cli_main import main; raise SystemExit(main(sys.argv[2:]))"
)


def _status(ws: Path, ticket_id: str) -> tuple[str, str | None]:
    conn = sqlite3.connect(f"file:{ws / '.nomos42_data' / 'worm_ledger.sqlite3'}?mode=ro", uri=True)
    try:
        row = conn.execute("SELECT status, approval_sig_hex FROM stepup_approval_spool WHERE ticket_id = ?;", (ticket_id,)).fetchone()
    finally:
        conn.close()
    return (str(row[0]), row[1]) if row else ("MISSING", None)


def _drive_cli_in_pty(kind: str, ws: Path, sub: str, ticket_id: str, typed: str, timeout_s: float = 90.0) -> tuple[int, bytes]:
    """Run `nomos` or `compliahead` <sub> <ticket> on a fresh pty (its controlling `/dev/tty`); type after the prompt."""
    if kind == "nomos":
        shutil.copyfile(ROOT / "nomos", ws / "nomos")
        argv = [PYTHON, "-I", "-c", LAUNCH_NOMOS, str(ROOT), str(ws / "nomos"), sub, ticket_id]
    else:
        argv = [PYTHON, "-I", "-c", LAUNCH_CLI, str(ROOT), sub, ticket_id]
    env = {"PATH": "/usr/bin:/bin", "HOME": str(ws), "LC_ALL": "en_US.UTF-8", "COMPLIAHEAD_ROOT": str(ws)}
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.execve(PYTHON, argv, env)
        finally:
            os._exit(127)
    out, sent, deadline = b"", False, time.monotonic() + timeout_s
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([fd], [], [], 0.2)
            if fd in ready:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                out += chunk
            if not sent and re.search(rb"physical TTY to \w+: $", out):
                time.sleep(1.7)
                os.write(fd, typed.encode("utf-8") + b"\n")
                sent = True
    finally:
        os.close(fd)
        _, wait_status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(wait_status), out


class TestRejectStepupTicket(unittest.TestCase):
    def setUp(self) -> None:
        self.ws = Path(tempfile.mkdtemp(prefix="nomos_p18_reject_"))
        self.fim = PersistentWormLedgerFIM(self.ws)
        patcher = unittest.mock.patch("engine.stepup_review._now_ns", side_effect=lambda: time.time_ns() + 2_000_000_000)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self) -> None:
        shutil.rmtree(self.ws, ignore_errors=True)

    def _events(self, event_type: str) -> list[str]:
        with self.fim._locked_db() as conn:
            return [r[0] for r in conn.execute("SELECT payload_json FROM worm_audit_events WHERE event_type = ?;", (event_type,))]

    def test_reject_closes_pending_ticket_with_signed_audit_event_and_never_counts_as_approved(self) -> None:
        tkt = self.fim.spool_stepup_ticket("Deploy tag v1.0", DIFF_A, "release-v1")
        sig = self.fim.reject_stepup_ticket(tkt, "  RELEASE-V1 ", dwell_ms=1650.0)
        self.assertRegex(sig, r"^[0-9a-f]{64}$")
        self.assertEqual(_status(self.ws, tkt), ("REJECTED", sig))
        self.assertFalse(self.fim.is_ticket_approved(tkt, DIFF_A))
        self.assertNotIn(tkt, [t["ticket_id"] for t in self.fim.list_pending_tickets()])
        self.assertEqual([tkt in p for p in self._events("STEPUP_TICKET_REJECTED")], [True])
        self.assertEqual(self._events("STEPUP_TICKET_APPROVED"), [])
        with self.fim._locked_db() as conn:
            self.assertEqual(verify_auxiliary_worm_tables(conn, self.fim._hmac_key), [])
        expected = hmac.new(self.fim._hmac_key, f"REJECT|{tkt}|{DIFF_A}|release-v1".encode("utf-8"), hashlib.sha256).hexdigest()
        self.assertTrue(hmac.compare_digest(sig, expected))

    def test_reject_needs_the_same_dwell_and_typed_target_as_approve(self) -> None:
        tkt = self.fim.spool_stepup_ticket("Deploy tag v1.0", DIFF_A, "release-v1")
        for bad_dwell in (400.0, 1499.9, float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(PermissionError):
                self.fim.reject_stepup_ticket(tkt, "release-v1", dwell_ms=bad_dwell)
        with self.assertRaises(PermissionError):
            self.fim.reject_stepup_ticket(tkt, "release-v2", dwell_ms=1650.0)
        self.assertEqual(_status(self.ws, tkt), ("PENDING", None))
        self.assertEqual(self._events("STEPUP_TICKET_REJECTED"), [])

    def test_approve_after_reject_and_reject_after_approve_and_double_close_all_fail(self) -> None:
        t_rej = self.fim.spool_stepup_ticket("Downgrade profile", DIFF_A, "downgrade-shield")
        self.fim.reject_stepup_ticket(t_rej, "downgrade-shield", dwell_ms=1600.0)
        for close in (self.fim.approve_stepup_ticket, self.fim.reject_stepup_ticket):
            with self.assertRaises(ValueError):
                close(t_rej, "downgrade-shield", 1600.0)
        self.assertEqual(_status(self.ws, t_rej)[0], "REJECTED")
        self.assertFalse(self.fim.is_ticket_approved(t_rej, DIFF_A))
        t_app = self.fim.spool_stepup_ticket("Release", DIFF_A, "approve-prod")
        self.fim.approve_stepup_ticket(t_app, "APPROVE-PROD", 1600.0)
        with self.assertRaises(ValueError):
            self.fim.reject_stepup_ticket(t_app, "approve-prod", 1600.0)
        self.assertEqual(_status(self.ws, t_app)[0], "APPROVED")
        self.assertTrue(self.fim.is_ticket_approved(t_app, DIFF_A))

    def test_reject_of_unknown_ticket_fails_and_writes_nothing(self) -> None:
        with self.assertRaises(ValueError):
            self.fim.reject_stepup_ticket("TKT-000000000000", "anything", 1600.0)
        self.assertEqual(self._events("STEPUP_TICKET_REJECTED"), [])

    def test_rejected_row_rewritten_to_approved_still_fails_because_reject_sig_is_domain_separated(self) -> None:
        tkt = self.fim.spool_stepup_ticket("Deploy tag v1.0", DIFF_A, "release-v1")
        self.fim.reject_stepup_ticket(tkt, "release-v1", 1600.0)
        with self.fim._locked_db() as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE stepup_approval_spool SET status = 'APPROVED' WHERE ticket_id = ?;", (tkt,))
            conn.execute("DROP TRIGGER trg_stepup_valid_transition;")
            conn.execute("UPDATE stepup_approval_spool SET status = 'APPROVED' WHERE ticket_id = ?;", (tkt,))
        self.assertEqual(_status(self.ws, tkt)[0], "APPROVED")
        self.assertFalse(self.fim.is_ticket_approved(tkt, DIFF_A))

    def test_approve_signature_and_event_are_unchanged_by_the_shared_close_path(self) -> None:
        tkt = self.fim.spool_stepup_ticket("Deploy tag v1.0", DIFF_A, "Release-V1")
        sig = self.fim.approve_stepup_ticket(tkt, "release-v1", 1650.0)
        expected = hmac.new(self.fim._hmac_key, f"APPROVE|{tkt}|{DIFF_A}|release-v1".encode("utf-8"), hashlib.sha256).hexdigest()
        self.assertEqual(sig, expected)
        self.assertTrue(self.fim.is_ticket_approved(tkt, DIFF_A))
        self.assertFalse(self.fim.is_ticket_approved(tkt, DIFF_FAKE))
        self.assertEqual(len(self._events("STEPUP_TICKET_APPROVED")), 1)


class TestTtyVisibleText(unittest.TestCase):
    @staticmethod
    def _render(value: str) -> str:
        return importlib.import_module("engine.stepup_review").tty_visible_text(value)

    def test_required_control_format_and_bidi_code_points_render_as_visible_escapes(self) -> None:
        required = list(range(0x00, 0x20)) + [0x7F] + list(range(0x80, 0xA0)) + [0x200E, 0x200F, 0x061C, 0x00AD, 0xFEFF, 0xE0041]
        required += list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A))
        for cp in required:
            exp = f"\\x{cp:02x}" if cp <= 0xFF else (f"\\u{cp:04x}" if cp <= 0xFFFF else f"\\U{cp:08x}")
            self.assertEqual(self._render(f"a{chr(cp)}b"), f"a{exp}b", hex(cp))

    def test_every_cc_and_cf_code_point_is_escaped_to_plain_ascii(self) -> None:
        swept = 0
        for cp in range(0x110000):
            if unicodedata.category(chr(cp)) in ("Cc", "Cf"):
                out = self._render(chr(cp))
                self.assertTrue(out.isascii() and out.isprintable() and out.startswith("\\"), hex(cp))
                swept += 1
        self.assertGreater(swept, 200)

    def test_printable_text_is_unchanged_and_backslash_keeps_the_rendering_unambiguous(self) -> None:
        for text in ("engine/__init__.py", "TKT-698CFD0193DE", DIFF_A, "Résumé ü 日本語 release-v1", "a b"):
            self.assertEqual(self._render(text), text)
        self.assertEqual(self._render("C:\\tmp"), "C:\\\\tmp")
        self.assertNotEqual(self._render("\\x1b"), self._render("\x1b"))
        self.assertEqual(self._render("\x1b[2K\r\n\u202e"), "\\x1b[2K\\x0d\\x0a\\u202e")

    def test_disguised_summary_renders_on_one_line_and_the_ledger_keeps_the_original_bytes(self) -> None:
        out = self._render(DISGUISED_SUMMARY)
        self.assertTrue(all(unicodedata.category(ch) not in ("Cc", "Cf", "Zl", "Zp") for ch in out), out)
        ws = Path(tempfile.mkdtemp(prefix="nomos_p18_disp_"))
        try:
            fim = PersistentWormLedgerFIM(ws)
            tkt = fim.spool_stepup_ticket(DISGUISED_SUMMARY, DIFF_A, "docs-site")
            stored = [t for t in fim.list_pending_tickets() if t["ticket_id"] == tkt][0]
            self.assertEqual(stored["action_summary"], DISGUISED_SUMMARY)
        finally:
            shutil.rmtree(ws, ignore_errors=True)


@unittest.skipIf(pty is None, "POSIX pty required")
class TestCliTtyDisplayAndReject(unittest.TestCase):
    def setUp(self) -> None:
        self.ws = Path(tempfile.mkdtemp(prefix="nomos_p18_cli_"))
        self.fim = PersistentWormLedgerFIM(self.ws)

    def tearDown(self) -> None:
        shutil.rmtree(self.ws, ignore_errors=True)

    def _assert_escaped_display(self, out: bytes) -> None:
        for raw in RAW_FORBIDDEN:
            self.assertNotIn(raw, out, f"raw {raw!r} reached the terminal: {out!r}")
        self.assertIsNone(re.search(rb"\r(?!\n)", out), f"bare CR reached the terminal: {out!r}")
        self.assertIn(b"\\x1b[2K", out)
        self.assertIn(b"\\u202e", out)
        lines = out.decode("utf-8").split("\r\n")
        self.assertEqual([ln for ln in lines if ln.startswith("Diff SHA-256: ")], [f"Diff SHA-256: {DIFF_A}"])
        self.assertEqual([ln for ln in lines if ln.startswith("Semantic Target: ")], ["Semantic Target: docs-site"])

    def test_approve_prints_escaped_ticket_fields_for_both_clis(self) -> None:
        for kind in ("nomos", "compliahead"):
            with self.subTest(kind=kind):
                tkt = self.fim.spool_stepup_ticket(DISGUISED_SUMMARY, DIFF_A, "docs-site")
                code, out = _drive_cli_in_pty(kind, self.ws, "approve", tkt, "docs-site")
                self._assert_escaped_display(out)
                self.assertEqual(code, 0, out)
                self.assertIn(b'"status": "APPROVED"', out)
                self.assertTrue(self.fim.is_ticket_approved(tkt, DIFF_A))

    def test_reject_reads_the_tty_closes_the_ticket_and_prints_escaped_fields_for_both_clis(self) -> None:
        for kind in ("nomos", "compliahead"):
            with self.subTest(kind=kind):
                tkt = self.fim.spool_stepup_ticket(DISGUISED_SUMMARY, DIFF_A, "docs-site")
                code, out = _drive_cli_in_pty(kind, self.ws, "reject", tkt, "docs-site")
                self._assert_escaped_display(out)
                self.assertEqual(code, 0, out)
                self.assertIn(b"physical TTY to reject: ", out)
                self.assertIn(b'"status": "REJECTED"', out)
                self.assertEqual(_status(self.ws, tkt)[0], "REJECTED")
                self.assertFalse(self.fim.is_ticket_approved(tkt, DIFF_A))

    def test_reject_with_wrong_typed_target_leaves_the_ticket_pending(self) -> None:
        for kind in ("nomos", "compliahead"):
            with self.subTest(kind=kind):
                tkt = self.fim.spool_stepup_ticket("Release", DIFF_A, "approve-prod")
                code, out = _drive_cli_in_pty(kind, self.ws, "reject", tkt, "something-else")
                self.assertNotEqual(code, 0, out)
                self.assertIn(b"RF-APP-06_SEMANTIC_TOKEN_MISMATCH", out)
                self.assertEqual(_status(self.ws, tkt)[0], "PENDING")

    def test_unknown_ticket_id_is_echoed_escaped_and_nothing_is_read_from_the_tty(self) -> None:
        for kind in ("nomos", "compliahead"):
            with self.subTest(kind=kind):
                code, out = _drive_cli_in_pty(kind, self.ws, "reject", "TKT-\x1b[2Jx", "unused")
                self.assertEqual(code, 1, out)
                self.assertNotIn(b"\x1b", out)
                self.assertIn(b"Ticket not pending: TKT-\\x1b[2Jx", out)


if __name__ == "__main__":
    unittest.main()
