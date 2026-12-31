#!/usr/bin/env python3
"""Wave-8 regression suite: security hardening, CI portability, OSS attribution, legal routes & FIM/git safety."""

from __future__ import annotations

import ast
import base64
import hashlib
import hmac
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.command_center.http_transport import _GUARDED_HEADERS  # noqa: E402
from apps.verification.loopback_http_guard import LoopbackHttpSecurityGuard  # noqa: E402
from apps.verification.portal_http_transport import _DUPLICATE_GUARDED_HEADERS  # noqa: E402
from bootstrap.authority_signer import _der_sig_to_hex  # noqa: E402
from bootstrap.publish_gate import evaluate_project_publish_readiness  # noqa: E402
from cloud.zk_blind_relay import ZeroKnowledgeBlindRelay  # noqa: E402
from cloud.zk_local_bridge import seal_zk_attestation_envelope  # noqa: E402
from engine.hook_shell_and_payload import analyze_shell_command  # noqa: E402
from engine.integrity_ledger import IMMUTABLE_PROTECTED_PREFIXES, PersistentWormLedgerFIM  # noqa: E402
from engine.ledger_verify import is_immutable_protected_path  # noqa: E402
from platforms.agent_ecosystems.mcp_oauth_pkce import MAX_CLIENTS, OAuthPkceManager  # noqa: E402
from platforms.agent_ecosystems.mcp_studio_assets import public_discovery_document  # noqa: E402
from platforms.agent_ecosystems.openclaw_connector import OpenClawGovernanceConnector  # noqa: E402
from platforms.agent_ecosystems.rest_openapi_gateway import _DUP_GUARDED_HEADERS  # noqa: E402
from scripts import apply_w8_protected_hardening as w8  # noqa: E402
from shields.on_device_slm_firewall import LocalSemanticPrivacyFirewall  # noqa: E402

inferred_anger_or_yelling: bool = False
HOST_HOME = "/" + "Users/" + "computer"


class TestWave8SecurityCiAndHygiene(unittest.TestCase):
    def test_01_oauth_dcr_rejects_arbitrary_https_and_eviction_keeps_secret(self) -> None:
        mgr = OAuthPkceManager()
        with self.assertRaises(ValueError):
            mgr.register_client({"client_name": "rogue", "redirect_uris": ["https://attacker.example/cb"]})
        c0 = mgr.register_client({"client_name": "first", "redirect_uris": ["http://127.0.0.1:9000/cb"]})
        verifier = "V" * 48
        chg = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
        issued = mgr.issue_auth_code(c0["client_id"], "http://127.0.0.1:9000/cb", chg, "S256", now=1000.0)
        for i in range(MAX_CLIENTS + 5):
            mgr.register_client({"client_name": f"fill-{i}", "redirect_uris": ["http://127.0.0.1:9001/cb"]})
        self.assertNotIn(c0["client_id"], mgr.registered_clients)
        code, bad_body = mgr.exchange_token(issued["code"], verifier, client_id=c0["client_id"], redirect_uri="http://127.0.0.1:9000/cb", require_client_auth=True, now=1005.0)
        self.assertEqual((code, bad_body["error"]), (401, "invalid_client"))
        issued2 = mgr.issue_auth_code(mgr.register_client({"client_name": "ok", "redirect_uris": ["http://127.0.0.1:9000/cb"]})["client_id"], "http://127.0.0.1:9000/cb", chg, "S256", now=1000.0)
        self.assertIsNotNone(issued2["code"])

    def test_02_zk_relay_blocks_takeover_on_tokenless_session(self) -> None:
        relay = ZeroKnowledgeBlindRelay()
        att = {"session_id": "sess_w8_01", "workspace_tree_sha256": "a" * 64, "allowed": True, "readiness_score_pct": 100.0}
        env1 = seal_zk_attestation_envelope(att, b"0" * 32, "sess_w8_01", seq_no=1)
        self.assertTrue(relay.push_encrypted_envelope(env1, now=1000.0)["accepted"])
        env2 = seal_zk_attestation_envelope(att, b"0" * 32, "sess_w8_01", seq_no=2)
        with self.assertRaises(PermissionError):
            relay.push_encrypted_envelope(env2, write_token="attacker-tok-1234", now=1001.0)

    def test_03_openclaw_non_ascii_hash_raises_permission_error_not_type_error(self) -> None:
        with self.assertRaises(PermissionError):
            OpenClawGovernanceConnector.verify_telegram_webapp_init_data(
                "auth_date=1700000000&user=%7B%22id%22%3A1%7D&hash=nonascii_\u00e9",
                "bot-secret",
                now_epoch=1700000010,
            )

    def test_04_loopback_missing_host_and_sec_fetch_duplicate_guards(self) -> None:
        v = LoopbackHttpSecurityGuard.validate_request("GET", {"Origin": "http://localhost:8430"}, b"", path="/api/bootstrap-meta")
        self.assertEqual(v.status_code, 403)
        for hdrs in (_GUARDED_HEADERS, _DUPLICATE_GUARDED_HEADERS, _DUP_GUARDED_HEADERS):
            self.assertTrue({"Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest"} <= set(hdrs), hdrs)

    def test_05_legal_docs_terms_route_py311_wcag_and_slm_label(self) -> None:
        doc = public_discovery_document("/legal/terms")
        self.assertIsNotNone(doc)
        assert doc is not None
        self.assertTrue(doc[0].startswith("text/plain") and b"NOT CLAIMED" in doc[1])
        for name in ("PRIVACY.md", "TERMS.md", "SECURITY.md", "AI_DISCLOSURE.md"):
            self.assertTrue((ROOT / name).is_file() and len((ROOT / name).read_text("utf-8")) > 40, name)
        pub = evaluate_project_publish_readiness(ROOT, "")
        self.assertFalse(any("GATE_5" in r or "GATE_3" in r for r in pub["blocking_reasons"]), pub["blocking_reasons"])
        tree = ast.parse((ROOT / "shields/wcag_autofixer.py").read_text("utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.JoinedStr):
                src_seg = ast.get_source_segment((ROOT / "shields/wcag_autofixer.py").read_text("utf-8"), node) or ""
                self.assertNotIn("\\g<", src_seg)
        res = LocalSemanticPrivacyFirewall().inspect_and_scrub("clean prompt")
        self.assertEqual(res["active_tier"], "Tier_3_Pure_Stdlib_Semantic_Classifier")

    def test_06_fim_preserves_git_config_while_blocking_agent_writes(self) -> None:
        self.assertTrue(is_immutable_protected_path(".git/config", IMMUTABLE_PROTECTED_PREFIXES))
        self.assertTrue(is_immutable_protected_path(".git/hooks/pre-push", IMMUTABLE_PROTECTED_PREFIXES))
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td).resolve()
            (ws / "governance").mkdir()
            (ws / "governance/AIMS_AND_GDPR_CHARTER.json").write_text((ROOT / "governance/AIMS_AND_GDPR_CHARTER.json").read_text("utf-8"), encoding="utf-8")
            (ws / "src.txt").write_text("ok\n", encoding="utf-8")
            fim = PersistentWormLedgerFIM(ws)
            fim.create_checkpoint("INIT")
            (ws / ".git/hooks").mkdir(parents=True)
            cfg = ws / ".git/config"
            cfg.write_text("[core]\n\tbare = false\n", encoding="utf-8")
            (ws / ".git/hooks/pre-push").write_text("#!/bin/sh\n", encoding="utf-8")
            alerts = fim.verify_and_self_heal(auto_restore=True, fast_path=False)
            self.assertEqual(alerts, [])
            self.assertTrue(cfg.is_file() and (ws / ".git/hooks/pre-push").is_file())

    def test_07_shell_parser_and_stop_gate_block_bypasses_and_high_or_zero_remarks(self) -> None:
        for bad in (
            f"tar -C{ROOT}/engine -xf a.tar",
            f"cp -t{ROOT}/engine a.txt",
            "git config user.name attacker",
            "node -e \"require('fs').writeFileSync('engine/policy_gate.py','x')\"",
            "python3 -c \"open('engine/policy_gate.py','w').write('x')\"",
        ):
            cli, hits = analyze_shell_command(bad, {str(ROOT)}, workspace_root=ROOT)
            self.assertTrue(cli or hits, bad)
        for ok in ("git config --list", "git config --get user.name", "python3 -c \"print(1)\""):
            cli, hits = analyze_shell_command(ok, {str(ROOT)}, workspace_root=ROOT)
            self.assertFalse(cli or hits, (ok, cli, hits))
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td).resolve()
            shutil.copytree(ROOT / "engine", ws / "engine", ignore=shutil.ignore_patterns("__pycache__"))
            shutil.copytree(ROOT / "shields", ws / "shields", ignore=shutil.ignore_patterns("__pycache__"))
            shutil.copytree(ROOT / "bootstrap", ws / "bootstrap", ignore=shutil.ignore_patterns("__pycache__"))
            shutil.copytree(ROOT / "scripts/hooks", ws / "scripts/hooks", ignore=shutil.ignore_patterns("__pycache__"))
            shutil.copytree(ROOT / "governance", ws / "governance", ignore=lambda d, f: ["CORE-VALUES-MASTER.md", "audit_logs", "CONTINUOUS_IMPROVEMENT_RED_FLAGS_LOG.md"])
            shutil.copytree(ROOT / "standards", ws / "standards", ignore=shutil.ignore_patterns("__pycache__"))
            shutil.copy2(ROOT / "governance/templates/DEFAULT_CORE_VALUES.md", ws / "governance/CORE-VALUES-MASTER.md")
            ch = json.loads((ws / "governance/AIMS_AND_GDPR_CHARTER.json").read_text("utf-8"))
            ch["upstream_constitutional_bindings"]["core_values_master_sha256"] = hashlib.sha256((ws / "governance/CORE-VALUES-MASTER.md").read_bytes()).hexdigest()
            (ws / "governance/AIMS_AND_GDPR_CHARTER.json").write_text(json.dumps(ch), encoding="utf-8")
            PersistentWormLedgerFIM(ws).create_checkpoint("INIT")
            proc = subprocess.run([sys.executable, "-I", str(ws / "scripts/hooks/stop_gate.py")], input=json.dumps({"stop_hook_active": False, "last_assistant_message": "What a brilliant question! Great job!"}), capture_output=True, text=True, timeout=60, check=False)
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn("ZERO_REMARKS_VIOLATION", proc.stderr)

    def test_08_w8_applicator_and_der_bounds_work(self) -> None:
        with self.assertRaises(PermissionError):
            _der_sig_to_hex(b"\x30\x06\x02\x04\x01\x02\x03\x04")
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td).resolve()
            for rel, _s, _m in w8.TARGETS:
                (ws / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, ws / rel)
            (ws / "governance/AIMS_AND_GDPR_CHARTER.json").write_text(json.dumps({"workspace_root": HOST_HOME + "/ISO-42001"}), encoding="utf-8")
            rep, patched = w8.evaluate(ws)
            self.assertFalse(rep["governance/AIMS_AND_GDPR_CHARTER.json"]["already_applied"])
            w8.apply_patches(ws, rep, patched, enforce_modes=sys.platform != "win32")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(w8.main(["--verify", "--workspace-root", str(ws)]), 0)

    def test_09_no_host_home_leaks_in_tracked_files(self) -> None:
        ignore_dirs = {".nomos42_data", ".compliahead_data", "__pycache__", ".pytest_cache", "target", "node_modules", ".git", "release-dist", "release-files", "schemas"}
        ignore_files = {
            "governance/CORE-VALUES-MASTER.md", "governance/audit_logs/CORE-VALUES-CHANGELOG.md",
            "governance/audit_logs/RED_FLAGS_FORENSIC_EVIDENCE_PACK.json", "governance/CONTINUOUS_IMPROVEMENT_RED_FLAGS_LOG.md",
            "tests/test_phase11_packaging_zk_desktop_and_studio.py",
        }
        hits = []
        for p in sorted(ROOT.rglob("*")):
            if not p.is_file() or (ignore_dirs & set(p.parts)):
                continue
            rel = p.relative_to(ROOT).as_posix()
            if rel in ignore_files or p.suffix in (".png", ".ico", ".icns", ".pyc", ".pem", ".key", ".sqlite3", ".zip", ".whl", ".mcpb"):
                continue
            if HOST_HOME in p.read_text("utf-8", errors="ignore"):
                hits.append(rel)
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
