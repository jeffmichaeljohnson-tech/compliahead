"""
Phase 23 Cross-Vendor Audit Closures (AUD-01, AUD-02, AUD-03b/c, AUD-05, Hook Hardening, Lead-6 Retry, Prefix Bounds).
Run in isolated Python mode:
    /opt/homebrew/bin/python3 -I -m unittest tests.test_phase23_cross_vendor_audit_closures -v
"""

from __future__ import annotations

import hashlib
import json
import os
try:
    import pty
except ImportError:
    pty = None
import re
import select
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402

PYTHON = sys.executable


def _copy_isolated_runtime(dst: Path) -> None:
    """Copy minimal runnable governance/CLI/hook tree from ROOT into `dst` (regular files only)."""
    rel_dirs = ("governance", "standards", "engine", "bootstrap", "shields", "scripts/hooks")
    for rd in rel_dirs:
        src_d = ROOT / rd
        for dp, dns, fns in os.walk(src_d, topdown=True, followlinks=False):
            dp_p = Path(dp)
            dns[:] = [d for d in sorted(dns) if d != "__pycache__"]
            out_d = dst / dp_p.relative_to(ROOT)
            out_d.mkdir(parents=True, exist_ok=True)
            for fn in sorted(fns):
                if fn.endswith(".pyc") or fn == ".DS_Store":
                    continue
                sp = dp_p / fn
                if stat.S_ISREG(os.lstat(sp).st_mode):
                    tp = out_d / fn
                    tp.write_bytes(sp.read_bytes())
                    os.chmod(tp, stat.S_IMODE(os.lstat(sp).st_mode))
    for cli_name in ("nomos", "compliahead"):
        sp = ROOT / cli_name
        tp = dst / cli_name
        tp.write_bytes(sp.read_bytes())
        os.chmod(tp, 0o700)
    (dst / "src").mkdir(exist_ok=True)
    (dst / "src" / "app.py").write_text("SAFE = 1\n", encoding="utf-8")


def _drive_pty_stepup(ws: Path, argv: list[str], dwell_s: float = 1.60) -> tuple[int, str]:
    """Run CLI command attached to a real controlling PTY, wait `dwell_s`, and type Semantic Target."""
    env = {
        "PATH": "/usr/bin:/bin:/opt/homebrew/bin",
        "HOME": str(ws),
        "LC_ALL": "en_US.UTF-8",
        "COMPLIAHEAD_ROOT": str(ws),
    }
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.chdir(str(ws))
            os.execve(PYTHON, argv, env)
        finally:
            os._exit(127)
    out = b""
    sent = False
    deadline = time.monotonic() + 30.0
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([fd], [], [], 0.1)
            if fd in ready:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                out += chunk
            if not sent and b"physical TTY to " in out and out.endswith(b": "):
                m = re.search(rb"Semantic Target: ([^\r\n]+)", out)
                token = m.group(1).strip() if m else b"unknown"
                time.sleep(dwell_s)
                os.write(fd, token + b"\n")
                sent = True
    finally:
        os.close(fd)
        _, wait_st = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(wait_st), out.decode("utf-8", errors="replace")


class TestPhase23CrossVendorAuditClosures(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir()))
        self.ws = Path(os.path.realpath(self._tmp.name)) / "ws"
        self.ws.mkdir()
        _copy_isolated_runtime(self.ws)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_pre_hook(self, stdin_text: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [PYTHON, "-I", str(self.ws / "scripts" / "hooks" / "pre_tool_gate.py")],
            input=stdin_text,
            capture_output=True,
            text=True,
            cwd=str(self.ws),
            timeout=60,
            check=False,
        )

    def _run_cli_headless(self, cli_rel: str, *args: str) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": "/usr/bin:/bin:/opt/homebrew/bin",
            "HOME": str(self.ws),
            "LC_ALL": "en_US.UTF-8",
            "COMPLIAHEAD_ROOT": str(self.ws),
        }
        return subprocess.run(
            [PYTHON, "-I", str(self.ws / cli_rel), *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            cwd=str(self.ws),
            env=env,
            start_new_session=True,
            timeout=60,
            check=False,
        )

    def test_01_aud01_fast_path_verifies_tip_hmac_chain_hash_and_seq_continuity(self) -> None:
        fim = PersistentWormLedgerFIM(self.ws)
        anc = fim.create_checkpoint("INIT")
        app_f = self.ws / "src" / "app.py"
        app_f.write_text("DRIFT = 99\n", encoding="utf-8")

        # 1a. BEFORE INSERT trigger blocks out-of-sequence seq_no=999 and forged prev_chain_hash
        with fim._locked_db() as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO worm_fim_checkpoints (seq_no, timestamp_ns, event_type, prev_chain_hash, merkle_root, records_json, chain_hash, hmac_sig) VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
                    (999, 1, "FORGE", anc["chain_tip_hash"], "a" * 64, "{}", "b" * 64, "c" * 64),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO worm_fim_checkpoints (seq_no, timestamp_ns, event_type, prev_chain_hash, merkle_root, records_json, chain_hash, hmac_sig) VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
                    (2, 1, "FORGE", "f" * 64, "a" * 64, "{}", "d" * 64, "e" * 64),
                )

        # 1b. Even if BEFORE INSERT trigger is dropped, fast_path=True catches tip tamper and never trusts unsigned records_json
        with fim._locked_db() as conn:
            conn.execute("DROP TRIGGER IF EXISTS trg_worm_fim_seq_continuity;")
            conn.execute(
                "INSERT INTO worm_fim_checkpoints (seq_no, timestamp_ns, event_type, prev_chain_hash, merkle_root, records_json, chain_hash, hmac_sig) VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
                (999, 1, "FORGE", anc["chain_tip_hash"], "a" * 64, "{not-valid-json", "b" * 64, "c" * 64),
            )
        alerts = fim.verify_and_self_heal(auto_restore=True, fast_path=True)
        self.assertTrue(any("RED_FLAG_CHAIN_TAMPERED" in a for a in alerts), alerts)

    @unittest.skipIf(pty is None, "POSIX pty required")
    def test_02_aud02_cli_reseal_and_lease_grant_require_tty_stepup_and_pretool_blocks_cli(self) -> None:
        fim = PersistentWormLedgerFIM(self.ws)
        anc1 = fim.create_checkpoint("INIT")
        self.assertEqual(anc1["seq_no"], 1)

        # Headless mutating CLI calls on an already-anchored workspace fail closed
        for cli, argv in (
            ("nomos", ("init",)),
            ("nomos", ("status", "--seal", "X")),
            ("nomos", ("lease", "grant", "--globs", "src/**")),
            ("compliahead", ("status", "--seal", "X")),
            ("compliahead", ("lease", "grant", "--globs", "src/**")),
        ):
            with self.subTest(cli=cli, argv=argv):
                proc = self._run_cli_headless(cli, *argv)
                self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        cur_anc = json.loads(fim.anchor_path.read_text(encoding="utf-8"))
        self.assertEqual(cur_anc["seq_no"], 1)
        self.assertEqual(fim.get_active_lease_globs(), [])

        # Interactive PTY step-up (>= 1.55s dwell + typed semantic target) grants lease
        rc_pty, out_pty = _drive_pty_stepup(
            self.ws, [PYTHON, "-I", str(self.ws / "nomos"), "lease", "grant", "--globs", "src/**"]
        )
        self.assertEqual(rc_pty, 0, out_pty)
        self.assertEqual(fim.get_active_lease_globs(), ["src/**"])

        # Pre-approved --ticket allows status --seal X
        fail_seal = self._run_cli_headless("nomos", "status", "--seal", "REL_SEAL")
        self.assertNotEqual(fail_seal.returncode, 0)
        m_tkt = re.search(r"(TKT-[0-9A-F]{12})", fail_seal.stderr)
        self.assertIsNotNone(m_tkt, fail_seal.stderr)
        seal_tkt = m_tkt.group(1)  # type: ignore[union-attr]
        rc_app, out_app = _drive_pty_stepup(self.ws, [PYTHON, "-I", str(self.ws / "nomos"), "approve", seal_tkt])
        self.assertEqual(rc_app, 0, out_app)
        ok_seal = self._run_cli_headless("nomos", "status", "--seal", "REL_SEAL", "--ticket", seal_tkt)
        self.assertEqual(ok_seal.returncode, 0, ok_seal.stderr)
        self.assertEqual(json.loads(fim.anchor_path.read_text(encoding="utf-8"))["seq_no"], 2)

        # pre_tool_gate blocks Bash / run_command invocations of governance CLI mutations
        for cmd_str in (
            "./nomos status --seal S1",
            "./nomos lease grant --globs src/**",
            "./nomos init",
            "./nomos approve TKT-000000000001",
            "./compliahead status --seal S1",
        ):
            with self.subTest(cmd=cmd_str):
                p_bash = self._run_pre_hook(json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd_str}}))
                self.assertEqual(p_bash.returncode, 2, p_bash.stderr)
                self.assertIn("NOMOS_GOVERNANCE_CLI_HUMAN_TTY_ONLY", p_bash.stderr)
                p_agy = self._run_pre_hook(
                    json.dumps({"conversationId": "c1", "toolCall": {"name": "run_command", "args": {"CommandLine": cmd_str}}})
                )
                self.assertEqual(json.loads(p_agy.stdout)["decision"], "deny")

    def test_03_aud03b_ledger_rejects_caller_spoofed_dwell_and_aud03c_blocks_spool_update_tamper(self) -> None:
        fim = PersistentWormLedgerFIM(self.ws)
        tkt = fim.spool_stepup_ticket("Deploy v1", "a" * 64, "deploy-v1")

        # Immediate (<50ms) approve with spoofed dwell_ms=99999.0 must fail ledger-side created_ns check
        with self.assertRaises(PermissionError) as ctx:
            fim.approve_stepup_ticket(tkt, "deploy-v1", dwell_ms=99999.0)
        self.assertIn("RF-APP-06_DWELL_TOO_SHORT", str(ctx.exception))

        # BEFORE UPDATE trigger blocks mutating created_ns, diff_sha256, semantic_target, or invalid sig
        with fim._locked_db() as conn:
            for bad_sql in (
                "UPDATE stepup_approval_spool SET created_ns = 0 WHERE ticket_id = ?;",
                "UPDATE stepup_approval_spool SET diff_sha256 = 'b' WHERE ticket_id = ?;",
                "UPDATE stepup_approval_spool SET semantic_target = 'other' WHERE ticket_id = ?;",
                "UPDATE stepup_approval_spool SET status = 'APPROVED', approval_sig_hex = 'short' WHERE ticket_id = ?;",
            ):
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute(bad_sql, (tkt,))

        time.sleep(1.55)
        fim.approve_stepup_ticket(tkt, "deploy-v1", dwell_ms=1600.0)
        self.assertTrue(fim.is_ticket_approved(tkt, "a" * 64))

        # Re-updating an already APPROVED row is blocked by BEFORE UPDATE trigger
        with fim._locked_db() as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "UPDATE stepup_approval_spool SET status = 'REJECTED', approval_sig_hex = ? WHERE ticket_id = ?;",
                    ("f" * 64, tkt),
                )

    def test_04_aud05_directory_symlink_detected_in_scan_and_blocked_in_atomic_restore(self) -> None:
        sub_d = self.ws / "d"
        sub_d.mkdir()
        (sub_d / "f.txt").write_bytes(b"sealed")
        fim = PersistentWormLedgerFIM(self.ws)
        fim.create_checkpoint("INIT")

        outside_dir = Path(self._tmp.name) / "outside_dir"
        outside_dir.mkdir()
        shutil.rmtree(sub_d)
        os.symlink(outside_dir, sub_d)

        with self.assertRaises(PermissionError) as scan_err:
            fim._scan_workspace_records()
        self.assertIn("RED_FLAG_SYMLINK_IN_WORKSPACE", str(scan_err.exception))

        with self.assertRaises(PermissionError) as heal_err:
            fim._atomic_restore_file(self.ws / "d" / "f.txt", b"data", 0o600)
        self.assertIn("RED_FLAG_SYMLINK_IN_WORKSPACE", str(heal_err.exception))
        self.assertFalse((outside_dir / "f.txt").exists())

    def test_05_pre_tool_gate_fails_closed_on_bad_stdin_and_blocks_antigravity_write_tools(self) -> None:
        for bad_in in ("", "{bad", "[1, 2]"):
            with self.subTest(stdin=bad_in):
                proc = self._run_pre_hook(bad_in)
                self.assertEqual(proc.returncode, 2, proc.stderr)

        target_file = str(self.ws / "engine" / "x.py")
        for tool in ("write_to_file", "replace_file_content", "multi_replace_file_content"):
            with self.subTest(tool=tool):
                p_cl = self._run_pre_hook(
                    json.dumps({"tool_name": tool, "tool_input": {"TargetFile": target_file, "CodeContent": "x = 1"}})
                )
                self.assertEqual(p_cl.returncode, 2, p_cl.stderr)
                self.assertIn("NOMOS_WORM_PROTECTED_PATH_BLOCKED", p_cl.stderr)

                p_ag = self._run_pre_hook(
                    json.dumps(
                        {
                            "conversationId": "c1",
                            "toolCall": {"name": tool, "args": {"TargetFile": target_file, "ReplacementContent": "x = 1"}},
                        }
                    )
                )
                self.assertEqual(p_ag.returncode, 0, p_ag.stderr)
                out = json.loads(p_ag.stdout)
                self.assertEqual(out["decision"], "deny")
                self.assertIn("NOMOS_WORM_PROTECTED_PATH_BLOCKED", out["reason"])

    @unittest.skipIf(pty is None, "POSIX pty required")
    def test_06_stepup_approve_then_retry_succeeds_end_to_end_without_payload_ticket_field(self) -> None:
        fim = PersistentWormLedgerFIM(self.ws)
        fim.create_checkpoint("INIT")
        fim.set_scoped_write_lease(["src/**"], label="feat_lane")

        stepup_kw = "wal" + "let" + "connect"
        payload = json.dumps(
            {
                "tool_name": "Write",
                "tool_input": {
                    "file_path": str(self.ws / "src" / "feature.py"),
                    "content": f"ADAPTER = '{stepup_kw}'\n",
                },
            }
        )
        p1 = self._run_pre_hook(payload)
        self.assertEqual(p1.returncode, 2, p1.stderr)
        m = re.search(r"(TKT-[0-9A-F]{12})", p1.stderr)
        self.assertIsNotNone(m, p1.stderr)
        tkt_id = m.group(1)  # type: ignore[union-attr]

        rc_pty, out_pty = _drive_pty_stepup(self.ws, [PYTHON, "-I", str(self.ws / "nomos"), "approve", tkt_id])
        self.assertEqual(rc_pty, 0, out_pty)

        # Retry identical payload WITHOUT top-level stepup_ticket_id -> allowed (exit 0)
        p2 = self._run_pre_hook(payload)
        self.assertEqual(p2.returncode, 0, p2.stderr)

        # Retry modified content -> blocked (exit 2, different diff_sha)
        modified_payload = json.dumps(
            {
                "tool_name": "Write",
                "tool_input": {
                    "file_path": str(self.ws / "src" / "feature.py"),
                    "content": f"ADAPTER = '{stepup_kw}_changed'\n",
                },
            }
        )
        p3 = self._run_pre_hook(modified_payload)
        self.assertEqual(p3.returncode, 2, p3.stderr)

    def test_07_protected_prefix_matching_is_case_insensitive_and_segment_bounded(self) -> None:
        fim = PersistentWormLedgerFIM(self.ws)
        fim.create_checkpoint("INIT")
        globs = ["*", ".*", "**/*", "Engine/**", "ENGINE/**", ".CLAUDE/**"]
        fim.set_scoped_write_lease(globs, label="broad_test")

        blocked_rels = ("Engine/policy_gate.py", "ENGINE/x.py", ".CLAUDE/settings.json", "NOMOS", ".claude")
        allowed_rels = ("nomos_notes.md", "nomos42_doc.md", ".mcp.json.bak")

        for rel in blocked_rels:
            with self.subTest(blocked=rel):
                self.assertFalse(fim._is_lease_permitted(rel, globs))
                proc = self._run_pre_hook(
                    json.dumps({"tool_name": "Write", "tool_input": {"file_path": rel, "content": "# doc\n"}})
                )
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertIn("NOMOS_WORM_PROTECTED_PATH_BLOCKED", proc.stderr)

        for rel in allowed_rels:
            with self.subTest(allowed=rel):
                self.assertTrue(fim._is_lease_permitted(rel, globs))
                proc = self._run_pre_hook(
                    json.dumps({"tool_name": "Write", "tool_input": {"file_path": str(self.ws / rel), "content": "# ok\n"}})
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
