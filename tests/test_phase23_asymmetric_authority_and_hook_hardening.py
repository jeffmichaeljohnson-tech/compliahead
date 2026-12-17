"""
Phase 23 Asymmetric P-256 Authority (`CLAUDE-AUD-03c`), Fail-Closed Lease (`AUD-07`), Shell Target Gate (`AUD-10`),
RFC 6962 Empty Root (`AUD-18`), Hook Exit Codes (`AUD-08`) and Governance-CLI Bypass Closures (`AUD-02`).
Run: /opt/homebrew/bin/python3 -I -m unittest discover -s tests -t . -p 'test_phase23_asymmetric*.py' -v
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import hmac
import importlib
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from tests.test_phase23_cross_vendor_audit_closures import _copy_isolated_runtime  # noqa: E402

PYTHON = sys.executable
ENV = ({"PATH": os.environ.get("PATH", ""), **{k: os.environ[k] for k in ("SYSTEMROOT", "COMSPEC", "TEMP", "TMP", "NOMOS42_OPENSSL_PATH") if k in os.environ}} if sys.platform == "win32" else {"PATH": "/usr/bin:/bin:/opt/homebrew/bin", "LC_ALL": "en_US.UTF-8"})
LATER = mock.patch("engine.stepup_review._now_ns", side_effect=lambda: time.time_ns() + 5_000_000_000)


def _pv():
    return importlib.import_module("engine.p256_verify")


def _signer_pair(d: int) -> tuple[dict, object]:
    """Test-only ECDSA signer over the verifier's own curve math; k = SHA-256(d || msg) mod n."""
    pv = _pv()
    q = pv._mul(d, (pv.GX, pv.GY))
    qx, qy = f"{q[0]:064x}", f"{q[1]:064x}"

    def sign(msg: bytes) -> str:
        e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
        k = int.from_bytes(hashlib.sha256(d.to_bytes(32, "big") + msg).digest(), "big") % (pv.N - 1) + 1
        r = pv._mul(k, (pv.GX, pv.GY))[0] % pv.N
        return f"{r:064x}:{pow(k, -1, pv.N) * (e + r * d) % pv.N:064x}"

    return {"alg": "ES256", "qx": qx, "qy": qy, "key_id": pv.p256_key_id(qx, qy), "store": "test"}, sign


class TestPhase23AsymmetricAuthorityAndHookHardening(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir()))
        self.ws = Path(os.path.realpath(self._tmp.name)) / "ws"
        (self.ws / "src").mkdir(parents=True)
        (self.ws / "src" / "app.py").write_text("SAFE = 1\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _enrolled(self, checkpoints: int = 1) -> tuple[PersistentWormLedgerFIM, dict, object]:
        fim = PersistentWormLedgerFIM(self.ws)
        for i in range(checkpoints):
            fim.create_checkpoint(f"C{i + 1}")
        pub, sign = _signer_pair(0xC0FFEE1234567890ABCDEF)
        fim.enroll_authority(pub, sign)
        return fim, pub, sign

    def _hook(self, name: str, payload: object) -> subprocess.CompletedProcess[str]:
        text = payload if isinstance(payload, str) else json.dumps(payload)
        return subprocess.run([PYTHON, "-I", str(self.ws / "scripts" / "hooks" / f"{name}.py")], input=text, capture_output=True, text=True, cwd=str(self.ws), env=ENV, timeout=60, check=False)

    def _bash(self, cmd: str) -> subprocess.CompletedProcess[str]:
        return self._hook("pre_tool_gate", {"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": str(self.ws)})

    def _cli(self, cli: str, *args: str, extra: dict | None = None) -> subprocess.CompletedProcess[str]:
        env = {**ENV, "HOME": str(self.ws), "COMPLIAHEAD_ROOT": str(self.ws), **(extra or {})}
        cmd = [PYTHON, "-I", str(self.ws / cli), *args]
        return subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, cwd=str(self.ws), env=env, start_new_session=True, timeout=60, check=False)

    def test_01_p256_verifier_accepts_openssl_signature_and_rejects_malformed_inputs(self) -> None:
        pv, asg = _pv(), importlib.import_module("bootstrap.authority_signer")
        self.assertIsNone(pv._mul(pv.N, (pv.GX, pv.GY)))
        pem = asg.generate_private_pem(self.ws)
        qx, qy = asg.public_point_from_pem(self.ws, pem)
        r_hex, s_hex = asg.sign_with_pem(self.ws, pem, b"nomos42-probe").split(":")
        self.assertTrue(pv.verify_p256_sha256(qx, qy, b"nomos42-probe", r_hex, s_hex))
        for args in (
            (qx, qy, b"nomos42-probE", r_hex, s_hex), (qx, qy, b"nomos42-probe", "0", s_hex),
            (qx, qy, b"nomos42-probe", r_hex, f"{pv.N:x}"), (qx, f"{(int(qy, 16) + 1) % pv.P:064x}", b"nomos42-probe", r_hex, s_hex),
            ("0", "0", b"nomos42-probe", r_hex, s_hex), (f"{pv.P:x}", qy, b"nomos42-probe", r_hex, s_hex),
            (qx, qy, b"nomos42-probe", "0x" + r_hex, s_hex), (qx, qy, b"nomos42-probe", "zz", s_hex),
        ):
            with self.subTest(args=args[2:4]):
                self.assertFalse(pv.verify_p256_sha256(*args))

    def test_02_enroll_migrates_40_hmac_checkpoints_and_seq41_anchor_is_p256_signed(self) -> None:
        fim = PersistentWormLedgerFIM(self.ws)
        for i in range(40):
            fim.create_checkpoint(f"C{i + 1}")
        with fim._locked_db() as conn:
            before = conn.execute("SELECT seq_no, chain_hash FROM worm_fim_checkpoints ORDER BY seq_no;").fetchall()
        pub, sign = _signer_pair(0xA11CE)
        self.assertRaises(PermissionError, fim.enroll_authority, pub, _signer_pair(0xB0B)[1])
        self.assertFalse((fim.anchors_dir / "fim_authority_pub.json").exists())
        anchor = fim.enroll_authority(pub, sign)
        self.assertEqual((anchor["seq_no"], "anchor_p256_sig" in anchor), (41, True))
        with fim._locked_db() as conn:
            after = conn.execute("SELECT seq_no, chain_hash FROM worm_fim_checkpoints ORDER BY seq_no;").fetchall()
        self.assertEqual(after[:40], before)
        doc = json.loads((fim.anchors_dir / "fim_authority_pub.json").read_text(encoding="utf-8"))
        self.assertEqual(set(doc), {"alg", "qx", "qy", "key_id", "store"})
        fresh = PersistentWormLedgerFIM(self.ws)
        self.assertEqual(fresh.authority_pub["key_id"], pub["key_id"])
        self.assertEqual(fresh.verify_and_self_heal(auto_restore=False, fast_path=False), [])
        self.assertEqual(fresh.verify_and_self_heal(auto_restore=False, fast_path=True), [])

    def test_03_hmac_key_holder_cannot_forge_anchor_lease_or_spool_approval(self) -> None:
        fim, _, _ = self._enrolled()
        old_sig = json.loads(fim.anchor_path.read_text(encoding="utf-8"))["anchor_p256_sig"]
        attacker = PersistentWormLedgerFIM(self.ws)
        attacker.authority_pub = None
        (self.ws / "src" / "app.py").write_text("DRIFT = 1\n", encoding="utf-8")
        attacker.create_checkpoint("FORGED_RESEAL")
        for fast in (True, False):
            self.assertIn("RED_FLAG_ANCHOR_FORGERY", PersistentWormLedgerFIM(self.ws).verify_and_self_heal(False, fast))
        forged = json.loads(fim.anchor_path.read_text(encoding="utf-8"))
        forged.pop("anchor_hmac")
        forged.update({"anchor_p256_sig": old_sig, "authority_key_id": fim.authority_pub["key_id"]})
        raw = json.dumps(forged, sort_keys=True, separators=(",", ":")).encode("utf-8")
        forged["anchor_hmac"] = hmac.new(attacker._hmac_key, raw, hashlib.sha256).hexdigest()
        fim.anchor_path.write_text(json.dumps(forged), encoding="utf-8")
        self.assertIn("RED_FLAG_ANCHOR_FORGERY", PersistentWormLedgerFIM(self.ws).verify_and_self_heal(False, True))
        attacker.set_scoped_write_lease(["src/**"], label="forged")
        self.assertEqual(PersistentWormLedgerFIM(self.ws).get_active_lease_state(), ("LEASE_INVALID_OR_EXPIRED", []))
        self.assertEqual(PersistentWormLedgerFIM(self.ws).get_active_lease_globs(), [])
        for suffix in ("", ":" + "1" * 64 + ":" + "2" * 64):
            tkt = fim.spool_stepup_ticket("deploy", "a" * 64, "deploy-v1")
            sig = hmac.new(attacker._hmac_key, f"APPROVE|{tkt}|{'a' * 64}|deploy-v1".encode(), hashlib.sha256).hexdigest()
            with fim._locked_db() as conn:
                conn.execute("UPDATE stepup_approval_spool SET status='APPROVED', approval_sig_hex=? WHERE ticket_id=?;", (sig + suffix, tkt))
            verifier = PersistentWormLedgerFIM(self.ws)
            self.assertFalse(verifier.is_ticket_approved(tkt, "a" * 64))
            self.assertFalse(verifier.is_diff_approved("a" * 64, "deploy-v1"))

    def test_04_signed_lease_and_approval_verify_and_missing_signer_fails_closed(self) -> None:
        _, _, sign = self._enrolled()
        lead = PersistentWormLedgerFIM(self.ws, authority_signer=sign)
        lead.set_scoped_write_lease(["src/**"], label="lane")
        self.assertEqual(PersistentWormLedgerFIM(self.ws).get_active_lease_state(), ("LEASE_VALID", ["src/**"]))
        agent = PersistentWormLedgerFIM(self.ws)
        self.assertRaises(PermissionError, agent.set_scoped_write_lease, ["**/*"], label="agent")
        self.assertRaises(PermissionError, agent.create_checkpoint, "AGENT_RESEAL")
        with contextlib.closing(sqlite3.connect(agent.db_path)) as db: self.assertEqual(db.execute("SELECT MAX(seq_no) FROM worm_fim_checkpoints;").fetchone()[0], 2)
        t_ok, t_agent, t_rej = (lead.spool_stepup_ticket("deploy", d * 64, "deploy-v1") for d in "abc")
        with LATER:
            self.assertEqual(len(lead.approve_stepup_ticket(t_ok, "deploy-v1", 1600.0)), 194)
            with self.assertRaises(PermissionError):
                agent.approve_stepup_ticket(t_agent, "deploy-v1", 1600.0)
            lead.reject_stepup_ticket(t_rej, "deploy-v1", 1600.0)
        verifier = PersistentWormLedgerFIM(self.ws)
        self.assertTrue(verifier.is_ticket_approved(t_ok, "a" * 64))
        self.assertTrue(verifier.is_diff_approved("a" * 64, "deploy-v1"))
        self.assertFalse(verifier.is_ticket_approved(t_rej, "c" * 64))
        self.assertEqual([t["ticket_id"] for t in verifier.list_pending_tickets()], [t_agent])
        agent.store_subject_dek("subject-1")
        agent.shred_subject_dek("subject-1")
        self.assertEqual(verifier.verify_and_self_heal(auto_restore=False, fast_path=False), [])

    def test_05_malformed_pub_fails_closed_and_deleted_pub_is_flagged_as_downgrade(self) -> None:
        fim, _, _ = self._enrolled()
        pub_path = fim.anchors_dir / "fim_authority_pub.json"
        good = pub_path.read_text(encoding="utf-8")
        pub_path.write_text('{"alg": "ES256", "qx": "00", "qy": "00", "key_id": "x"}', encoding="utf-8")
        self.assertEqual(PersistentWormLedgerFIM(self.ws).verify_and_self_heal(False, True), ["RED_FLAG_ANCHOR_FORGERY"])
        pub_path.write_text(good, encoding="utf-8")
        self.assertEqual(PersistentWormLedgerFIM(self.ws).verify_and_self_heal(False, True), [])
        pub_path.unlink()
        self.assertEqual(PersistentWormLedgerFIM(self.ws).verify_and_self_heal(False, True), ["RED_FLAG_AUTHORITY_DOWNGRADE"])
        agent = PersistentWormLedgerFIM(self.ws)
        agent.set_scoped_write_lease(["src/**"], label="hmac-only")
        self.assertEqual(agent.get_active_lease_state(), ("LEASE_INVALID_OR_EXPIRED", []))
        with LATER, self.assertRaises(PermissionError):
            agent.approve_stepup_ticket(agent.spool_stepup_ticket("deploy", "d" * 64, "deploy-v1"), "deploy-v1", 1600.0)
        PersistentWormLedgerFIM(self.ws).create_checkpoint("RESEAL_WITHOUT_PIN")
        self.assertEqual([PersistentWormLedgerFIM(self.ws).verify_and_self_heal(False, f) for f in (True, False)], [["RED_FLAG_AUTHORITY_DOWNGRADE"]] * 2)
        pub2, sign2 = _signer_pair(0xBAD5EED)
        importlib.import_module("engine.ledger_verify").write_authority_pub(pub_path, pub2)
        PersistentWormLedgerFIM(self.ws, authority_signer=sign2).create_checkpoint("RESEAL_WITH_SUBSTITUTED_KEY")
        PersistentWormLedgerFIM(self.ws, authority_signer=sign2).set_scoped_write_lease(["**/*"], label="swapped-key")
        self.assertEqual(PersistentWormLedgerFIM(self.ws).get_active_lease_state(), ("LEASE_INVALID_OR_EXPIRED", []))
        self.assertEqual([PersistentWormLedgerFIM(self.ws).verify_and_self_heal(False, f) for f in (True, False)], [["RED_FLAG_AUTHORITY_PUBKEY_SUBSTITUTED"]] * 2)

    def test_06_cli_enroll_authority_requires_stepup_and_migrates_with_external_key(self) -> None:
        _copy_isolated_runtime(self.ws)
        shutil.copytree(ROOT / "shields", self.ws / "shields", ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store"))
        fim = PersistentWormLedgerFIM(self.ws)
        fim.create_checkpoint("INIT")
        key_path = Path(self._tmp.name) / "keys" / "authority.pem"
        extra = {"NOMOS42_AUTHORITY_PRIVKEY_PATH": str(key_path)}
        denied = self._cli("nomos", "enroll-authority", extra=extra)
        self.assertNotEqual(denied.returncode, 0, denied.stdout)
        self.assertFalse((fim.anchors_dir / "fim_authority_pub.json").exists())
        tkt = re.search(r"(TKT-[0-9A-F]{12})", denied.stderr).group(1)  # type: ignore[union-attr]
        with LATER:
            fim.approve_stepup_ticket(tkt, "enroll-authority", 1600.0)
        ok = self._cli("nomos", "enroll-authority", "--ticket", tkt, extra=extra)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(json.loads(ok.stdout)["seq_no"], 2)
        if sys.platform != "win32": self.assertEqual(os.stat(key_path).st_mode & 0o777, 0o600)
        self.assertNotIn(b"PRIVATE KEY", b"".join(p.read_bytes() for p in fim.anchors_dir.iterdir() if p.is_file()))
        for cli in ("nomos", "compliahead"):
            st = self._cli(cli, "status", extra=extra)
            self.assertEqual((st.returncode, json.loads(st.stdout)["status"]), (0, "CLEAN"), st.stdout + st.stderr)
        self.assertNotEqual(self._cli("compliahead", "enroll-authority", extra=extra).returncode, 0)
        (fim.anchors_dir / "fim_authority_pub.json").unlink()
        self.assertIn("RED_FLAG_AUTHORITY_DOWNGRADE", json.loads(self._cli("nomos", "status", extra=extra).stdout)["alerts"])

    def test_07_keychain_store_uses_security_cli_with_empty_trust_list(self) -> None:
        asg, store, calls = importlib.import_module("bootstrap.authority_signer"), {}, []
        def fake(args: list[str], input_text: str | None = None) -> subprocess.CompletedProcess[str]:
            calls.append((list(args), input_text))
            if args == ["-i"] and input_text and input_text.startswith("add-generic-password "):
                parts = input_text.split()
                store["w"], store["j"] = parts[parts.index("-w") + 1], parts[parts.index("-j") + 1]
                return subprocess.CompletedProcess(args, 0, "", "")
            out = store.get("w", "") + "\n" if "-w" in args else f'    "icmt"<blob>="{store.get("j", "")}"\n'
            return subprocess.CompletedProcess(args, 0 if store else 44, out, "")

        with mock.patch.object(asg, "_run_security", side_effect=fake), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(asg.cli_enroll_authority(self.ws, "keychain", ""), 0)
            fim = PersistentWormLedgerFIM(self.ws)
            sig = asg.lazy_cli_signer(self.ws, fim.authority_pub)(b"probe")
            self.assertEqual(asg.check_authority_pin(self.ws, fim.authority_pub, keychain=True), [])
        self.assertTrue(calls[0][0] == ["-i"] and "-w" not in calls[0][0] and '-T ""' in (calls[0][1] or "") and f"-s {asg.SERVICE}" in (calls[0][1] or ""))
        self.assertEqual(json.loads(out.getvalue())["store"], "keychain")
        self.assertTrue(_pv().verify_p256_sha256(fim.authority_pub["qx"], fim.authority_pub["qy"], b"probe", *sig.split(":")))
        self.assertEqual(fim.verify_and_self_heal(auto_restore=False, fast_path=False), [])
        self.assertFalse(any(b"PRIVATE KEY" in p.read_bytes() for p in self.ws.rglob("*") if p.is_file()))

    def test_08_invalid_or_expired_lease_fails_closed_for_write_tools(self) -> None:
        _copy_isolated_runtime(self.ws)
        fim = PersistentWormLedgerFIM(self.ws)
        fim.create_checkpoint("INIT")
        write = {"tool_name": "Write", "tool_input": {"file_path": str(self.ws / "src" / "new.py"), "content": "X = 1\n"}}
        self.assertEqual(self._hook("pre_tool_gate", write).returncode, 0)
        fim.set_scoped_write_lease(["src/**"], label="lane")
        self.assertEqual(self._hook("pre_tool_gate", write).returncode, 0)
        good = fim.lease_path.read_text(encoding="utf-8")
        for bad in (good.replace(json.loads(good)["lease_hmac"], "0" * 64), "{not json", None):
            fim.set_scoped_write_lease(["src/**"], label="lane", ttl_seconds=-10) if bad is None else fim.lease_path.write_text(bad, encoding="utf-8")
            with self.subTest(lease=str(bad)[:20]):
                self.assertEqual(fim.get_active_lease_globs(), [])
                proc = self._hook("pre_tool_gate", write)
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertIn("NOMOS_SCOPED_LEASE_INVALID_FAIL_CLOSED", proc.stderr)
                agy = self._hook("pre_tool_gate", {"conversationId": "c", "toolCall": {"name": "write_to_file", "args": {"TargetFile": write["tool_input"]["file_path"], "CodeContent": "X = 1"}}})
                self.assertEqual(json.loads(agy.stdout)["decision"], "deny")
        fim.lease_path.unlink()
        for payload, code in (({"tool_name": "Write", "tool_input": {"content": "X = 1\n"}}, "NOMOS_WRITE_TARGET_UNRESOLVED"),
                              ({"tool_name": "Write", "tool_input": {"file_path": str(fim.anchors_dir / "x.json"), "content": "{}"}}, "NOMOS_WORM_PROTECTED_PATH_BLOCKED")):
            proc = self._hook("pre_tool_gate", payload)
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn(code, proc.stderr)

    def test_09_tests_dir_writes_pass_through_policy_gate(self) -> None:
        _copy_isolated_runtime(self.ws)
        for rel, content, rc in (("src/x.py", 'pickle.loads(b"")\n', 2), ("tests/x.py", 'pickle.loads(b"")\n', 2), ("tests/test_ok.py", "X = 1\n", 0)):
            with self.subTest(rel=rel):
                proc = self._hook("pre_tool_gate", {"tool_name": "Write", "tool_input": {"file_path": str(self.ws / rel), "content": content}})
                self.assertEqual(proc.returncode, rc, proc.stderr)

    def test_10_shell_writes_into_protected_targets_are_blocked(self) -> None:
        _copy_isolated_runtime(self.ws)
        for cmd in (
            "echo x > engine/a.py", "echo x >> .nomos42_data/anchors/fim_anchor.json", "printf x | tee -a nomos",
            f"cp /tmp/x {self.ws}/engine/policy_gate.py", "mv engine/policy_gate.py /tmp/pg.py", "truncate -s 0 scripts/hooks/pre_tool_gate.py",
            "dd if=/dev/zero of=.claude/settings.json bs=1 count=1", "sqlite3 .nomos42_data/worm_ledger.sqlite3 'DROP TRIGGER t'",
            "echo x > ENGINE/a.py", "cd engine && echo x > a.py", "echo x 2>&1 >governance/CORE-VALUES-MASTER.md",
            "rm -f .nomos42_data/anchors/fim_authority_pub.json", "bash -c 'echo x > engine/a.py'", "echo x > $UNSET_NOMOS_VAR/a.py",
            "tar -xf a.tar -C engine", "unzip a.zip -d engine", "patch -p1 < x.diff", "git checkout -- engine/a.py", "git -C engine apply x.diff", "awk -i inplace 1 nomos", "tar cf engine/a.tar src",
        ):
            with self.subTest(cmd=cmd):
                proc = self._bash(cmd)
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertIn("NOMOS_WORM_PROTECTED_SHELL_TARGET_BLOCKED", proc.stderr)
        for cmd in ("echo x > src/out.txt", "cp engine/policy_gate.py /tmp/pg_copy.py", "cat engine/policy_gate.py", "ls -la .nomos42_data", "printf nomos42 > src/notes.txt",
                    "tar -tf a.tar", "tar -xf a.tar -C /tmp", "unzip -l a.zip", "git status", "git diff engine", "git -C /tmp/elsewhere checkout main", "awk 1 nomos"):
            with self.subTest(allowed=cmd):
                self.assertEqual(self._bash(cmd).returncode, 0, cmd)

    def test_11_governance_cli_bypass_forms_are_denied(self) -> None:
        _copy_isolated_runtime(self.ws)
        for cmd in (
            "bash -c './nomos init'", "sh -lc \"./nomos status --seal X\"", "eval './nomos approve TKT-000000000001'",
            "(nomos init)", "$(nomos init)", "`nomos lease grant --globs x`", "{ nomos init; }", "./nomos status --sea X",
            "./nomos status --s=X", 'FOO=1 "./nomos" init', "/opt/homebrew/bin/python3 -I ./nomos lease clear",
            "python3 -I -m bootstrap.cli_main init", "python3 -mbootstrap.cli_main status --seal X",
            "python3 -I -c \"from bootstrap.cli_main import main; main(['init'])\"", "echo init | xargs ./nomos",
            "python3 -c 'import engine.integrity_ledger as m; m.PersistentWormLedgerFIM(\".\").create_checkpoint()'",
            "./nomos enroll-authority", "./compliahead enroll-authority --store keychain", "./nomos bootstrap .", "env -i ./no''mos init",
        ):
            with self.subTest(cmd=cmd):
                proc = self._bash(cmd)
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertIn("NOMOS_GOVERNANCE_CLI_HUMAN_TTY_ONLY", proc.stderr)
        for cmd in ("./nomos status", "./nomos scan src/app.py", "./nomos lease show", "./nomos --help", "grep -rn create_checkpoint engine"):
            with self.subTest(allowed=cmd):
                self.assertEqual(self._bash(cmd).returncode, 0, cmd)

    def test_12_rfc6962_empty_root_and_full_verify_recomputes_merkle_root(self) -> None:
        from engine.integrity_ledger import compute_rfc6962_merkle_root

        self.assertEqual(compute_rfc6962_merkle_root([]), hashlib.sha256(b"").hexdigest())
        self.assertEqual(compute_rfc6962_merkle_root([b"a"]), hashlib.sha256(b"\x00a").hexdigest())
        fim = PersistentWormLedgerFIM(self.ws)
        anc = fim.create_checkpoint("INIT")
        with fim._locked_db() as conn:
            rj = conn.execute("SELECT records_json FROM worm_fim_checkpoints WHERE seq_no = 1;").fetchone()[0]
            ts, bogus = time.time_ns(), "0" * 64
            ch = hashlib.sha256(f"2|{ts}|FORGE|{anc['chain_tip_hash']}|{bogus}|{rj}".encode("utf-8")).hexdigest()
            hs = hmac.new(fim._hmac_key, ch.encode("utf-8"), hashlib.sha256).hexdigest()
            conn.execute("INSERT INTO worm_fim_checkpoints VALUES (?, ?, ?, ?, ?, ?, ?, ?);", (2, ts, "FORGE", anc["chain_tip_hash"], bogus, rj, ch, hs))
        fim._write_signed_anchor(2, ch, bogus)
        self.assertIn("RED_FLAG_CHAIN_TAMPERED:seq=2", fim.verify_and_self_heal(auto_restore=False, fast_path=False))

    def test_13_hook_exceptions_and_import_failures_exit_2(self) -> None:
        _copy_isolated_runtime(self.ws)
        cv = self.ws / "governance" / "CORE-VALUES-MASTER.md"
        cv.write_bytes(cv.read_bytes() + b" ")
        stop = self._hook("stop_gate", {"last_assistant_message": "Done."})
        self.assertEqual(stop.returncode, 2, stop.stderr)
        self.assertIn("NOMOS_STOP_GATE_FAIL_CLOSED", stop.stderr)
        self.assertEqual(self._hook("stop_gate", {"last_assistant_message": "Done.", "stop_hook_active": True}).returncode, 0)
        init = self.ws / "engine" / "__init__.py"
        init.write_text(init.read_text(encoding="utf-8") + "\nraise RuntimeError('probe')\n", encoding="utf-8")
        for name in ("pre_tool_gate", "stop_gate"):
            with self.subTest(hook=name):
                proc = self._hook(name, {"tool_name": "Bash", "tool_input": {"command": "ls"}})
                self.assertEqual(proc.returncode, 2, proc.stderr)

    def test_14_staged_bundle_is_synced_with_live_files(self) -> None:
        from patches.staged.integrity_ledger_v23_win32_lock import render_win32_safe_integrity_ledger as w32_il
        from patches.staged.stepup_review_v23_win32_tty import transform_nomos_win32_tty as w32_nm
        w32 = {"integrity_ledger_v23.py": w32_il, "nomos_v23.py": w32_nm}
        for staged, live in (("integrity_ledger_v23.py", "engine/integrity_ledger.py"), ("ledger_verify.py", "engine/ledger_verify.py"), ("stop_gate_v23.py", "scripts/hooks/stop_gate.py"), ("nomos_v23.py", "nomos")):
            raw_b, live_b = (ROOT / "patches" / "staged" / staged).read_bytes(), (ROOT / live).read_bytes()
            self.assertIn(live_b, (raw_b, w32[staged](raw_b.decode("utf-8")).encode("utf-8") if staged in w32 else raw_b), staged)
        spec = importlib.util.spec_from_file_location("p23_hook_patch", ROOT / "patches" / "staged" / "hooks_v23_hardened.py")
        patch = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
        spec.loader.exec_module(patch)  # type: ignore[union-attr]
        for name in ("pre_tool_gate", "stop_gate"):
            src = (ROOT / "scripts" / "hooks" / f"{name}.py").read_text(encoding="utf-8")
            self.assertEqual(patch.render_hardened_hook(name, src), src)
            self.assertTrue(any("FAIL_CLOSED" in m for m in patch.ALREADY_HARDENED_MARKERS[name]))

    def test_15_loc_caps_and_no_subprocess_or_signer_import_in_engine_or_hooks(self) -> None:
        caps = {"engine/p256_verify.py": 140, "bootstrap/authority_signer.py": 220}
        for rel in ("engine/integrity_ledger.py", "engine/ledger_verify.py", "engine/stepup_review.py", "bootstrap/cli_main.py", "nomos", *caps):
            with self.subTest(rel=rel):
                self.assertLessEqual(len((ROOT / rel).read_text(encoding="utf-8").splitlines()), caps.get(rel, 380))
        for path in [*(ROOT / "engine").glob("*.py"), *(ROOT / "scripts" / "hooks").glob("*.py")]:
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""] if isinstance(node, ast.ImportFrom) else []
                for n in names:
                    self.assertNotIn(n.split(".")[0], {"subprocess", "ctypes"}, path.name)
                    self.assertNotIn("authority_signer", n, path.name)
        self.assertIn("engine/p256_verify.py", {p.relative_to(ROOT).as_posix() for p in (ROOT / "engine").glob("*.py")})


if __name__ == "__main__":
    unittest.main()
