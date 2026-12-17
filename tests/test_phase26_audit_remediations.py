#!/opt/homebrew/bin/python3 -I
"""
Phase 26 Cross-Vendor Audit Remediations Suite (`tests/test_phase26_audit_remediations.py`).

Covers:
1. Lane 1 Cross-Vendor Review (`google` auditing `anthropic`):
   - `platforms.agent_ecosystems.hyperscaler_gateways.is_immutable_protected_path` and
     `platforms.codex_plugin.scripts.hook_runner._protected_write_reason` enforce `.gemini/`,
     `**/SKILL.md`, and `**/hooks.json` parity with `engine.ledger_verify.is_immutable_protected_path`.
2. Lane 2 Cross-Vendor Audit Remediations (`CLAUDE-P24-01` .. `CLAUDE-P24-15`):
   - `CLAUDE-P24-01`: `load_covenant_status` cryptographically verifies `HUMAN_AI_COMPLIANCE_COVENANT.json`
     via `verify_human_ai_covenant` + FIM HMAC key and binds `COVENANT_ACCOUNTABLE_HUMAN.json` by
     `covenant_payload_sha256` (rejecting 64-char forged hex/non-hex strings).
   - `CLAUDE-P24-02`: `POST /api/os-layer/authorize-release` requires a verified single-use passkey/companion
     challenge, verified HMAC covenant, and clean WORM snapshot, issuing an HMAC-signed `server_receipt`.
   - `CLAUDE-P24-03`, `CLAUDE-P24-07`, `CLAUDE-P24-08`, `CLAUDE-P24-12`: `os_layer.js` marks rehearsal
     receipts (`rehearsal: true`, `challengeTicket: 'LOCAL_REHEARSAL'`), checks `covenantSigned` inside
     `finalizeRelease`, records `UNKNOWN_OFFLINE` when disconnected, and preserves `customize_sections` /
     `bring_your_own` in `onboarding_state.json` when changing scenes.
   - `CLAUDE-P24-04`, `CLAUDE-P24-05`, `CLAUDE-P24-09`, `CLAUDE-P24-11`, `CLAUDE-P24-13`, `CLAUDE-P24-14`,
     `CLAUDE-P24-15`: `CSP_POLICY` `base-uri`/`form-action`, `compliahead://pair` Studio confirmation routing,
     `zk_local_bridge.py` overwrite refusal without `--replace`, and `shell_process.rs` + `main.rs` guards.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.command_center.autopilot_detail_routes import (  # noqa: E402
    load_covenant_status,
    load_onboarding_draft,
    merge_and_save_onboarding_draft,
)
from apps.command_center.http_transport import CSP_POLICY  # noqa: E402
from apps.command_center.server import CommandCenterStudio  # noqa: E402
from apps.desktop_shell.deep_link_router import parse_and_validate_deep_link, studio_navigation_path  # noqa: E402
from cloud.zk_local_bridge import cli_run_zk_bridge  # noqa: E402
from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from platforms.agent_ecosystems.hyperscaler_gateways import HyperscalerAgentGateways  # noqa: E402
from platforms.codex_plugin.scripts.hook_runner import run_hook_event  # noqa: E402

inferred_anger_or_yelling: bool = False


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sign_es256(payload: bytes) -> tuple[str, bytes]:
    openssl = os.environ.get("NOMOS42_OPENSSL_PATH") or shutil.which("openssl") or "/usr/bin/openssl"
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        priv, pub, msg, sig = td_p / "priv.pem", td_p / "pub.pem", td_p / "msg.bin", td_p / "sig.der"
        subprocess.run([openssl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv)], stdin=subprocess.DEVNULL, timeout=60, check=True, capture_output=True)
        subprocess.run([openssl, "ec", "-in", str(priv), "-pubout", "-out", str(pub)], stdin=subprocess.DEVNULL, timeout=60, check=True, capture_output=True)
        msg.write_bytes(payload)
        subprocess.run([openssl, "dgst", "-sha256", "-sign", str(priv), "-out", str(sig), str(msg)], stdin=subprocess.DEVNULL, timeout=60, check=True, capture_output=True)
        return pub.read_text(encoding="utf-8"), sig.read_bytes()


class TestPhase26CrossVendorAuditRemediations(unittest.TestCase):
    def test_01_lane1_hyperscaler_and_codex_hook_honor_nested_skill_and_hooks_prefixes(self) -> None:
        for protected_rel in (".gemini/settings.json", "plugins/foo/SKILL.md", "nested/dir/hooks.json"):
            verdict = HyperscalerAgentGateways.evaluate_cedar_guardrail(
                "ModifyFile", target_path=protected_rel, owner_stepup_approved=False
            )
            self.assertEqual(verdict["decision"], "DENY", protected_rel)
            self.assertIn("CEDAR_FORBID_IMMUTABLE_PROTECTED_PREFIX", verdict["reasons"])

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            for protected_rel in (".gemini/settings.json", "plugins/demo/SKILL.md", "plugins/demo/hooks.json"):
                code, resp = run_hook_event(
                    "pre-tool",
                    {"tool_name": "Write", "tool_input": {"file_path": str(ws / protected_rel)}},
                    workspace_root=ws,
                )
                self.assertEqual(code, 2, protected_rel)
                self.assertFalse(resp["continue"])
                self.assertIn("PROTECTED_PATH_REQUIRES_STEPUP", resp["reason"])

    def test_02_p24_01_covenant_status_verifies_hmac_and_signer_payload_digest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            PersistentWormLedgerFIM(ws)
            gov = ws / "governance"
            gov.mkdir(parents=True, exist_ok=True)
            cov_path = gov / "HUMAN_AI_COMPLIANCE_COVENANT.json"

            # 1. Forged 64-char hex or non-hex strings MUST return signed=False
            for forged_sig in ("z" * 64, "0" * 64):
                cov_path.write_text(
                    json.dumps(
                        {
                            "covenant_model": "95_5_HUMAN_AI_COMPLIANCE_COVENANT",
                            "covenant_payload_sha256": "a" * 64,
                            "covenant_hmac_sha256": forged_sig,
                            "accessibility_neutrality": {"inferred_anger_or_yelling": False},
                        }
                    ),
                    encoding="utf-8",
                )
                st_forged = load_covenant_status(ws)
                self.assertFalse(st_forged["signed"], forged_sig)
                self.assertNotEqual(st_forged.get("verification_reason", ""), "VERIFIED")

            # 2. Real signed covenant via studio returns signed=True, and mismatched signer file is ignored
            studio = CommandCenterStudio(workspace_root=ws, rp_id="localhost", origin="http://localhost:8432")
            hdrs = {
                "Host": "localhost:8432",
                "Origin": "http://localhost:8432",
                "X-CompliAhead-CSRF": studio.csrf_token,
            }
            sign_body = json.dumps(
                {
                    "compliance_tier": "shield",
                    "core_values_mode": "founder_default",
                    "accountable_human_name": "ADA FOUNDER",
                    "accountable_human_email": "ada@local.invalid",
                    "covenant_confirmation": "I ACCEPT",
                    "sign_covenant": True,
                }
            ).encode("utf-8")
            sc, _, _ = studio.dispatch_request("POST", "/api/questionnaire-evaluate", hdrs, sign_body)
            self.assertEqual(sc, 200)
            st_valid = load_covenant_status(ws)
            self.assertTrue(st_valid["signed"])
            self.assertEqual(st_valid["verification_reason"], "VERIFIED")
            self.assertEqual(st_valid["accountable_human_name"], "ADA FOUNDER")

            # Tamper signer file's covenant_payload_sha256 -> signer name must not bind
            ident_path = gov / "COVENANT_ACCOUNTABLE_HUMAN.json"
            ident = json.loads(ident_path.read_text(encoding="utf-8"))
            ident["covenant_payload_sha256"] = "f" * 64
            ident_path.write_text(json.dumps(ident), encoding="utf-8")
            st_unbound = load_covenant_status(ws)
            self.assertTrue(st_unbound["signed"])
            self.assertEqual(st_unbound["accountable_human_name"], "")

    def test_03_p24_02_server_authorize_release_requires_passkey_covenant_and_clean_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "src").mkdir()
            (ws / "src/app.py").write_text("x = 1\n", encoding="utf-8")
            ledger = PersistentWormLedgerFIM(ws)
            studio = CommandCenterStudio(workspace_root=ws, rp_id="localhost", origin="http://localhost:8432")
            hdrs = {
                "Host": "localhost:8432",
                "Origin": "http://localhost:8432",
                "X-CompliAhead-CSRF": studio.csrf_token,
            }
            anchor = ledger.create_checkpoint("P26_BASE_SEAL")
            _, _, snap_raw = studio.dispatch_request("GET", "/api/os-layer/snapshot", hdrs)
            snap = json.loads(snap_raw)

            # Mint challenge
            _, _, ch_raw = studio.dispatch_request("GET", "/api/challenge?semantic_target=PUBLISH_RELEASE", hdrs)
            ch_id = json.loads(ch_raw)["challenge"]["challenge_b64url"]

            # 1. Without verified passkey -> 403 PASSKEY_OR_COMPANION_VERIFICATION_REQUIRED
            c1, _, b1 = studio.dispatch_request(
                "POST",
                "/api/os-layer/authorize-release",
                hdrs,
                json.dumps(
                    {
                        "challenge_b64url": ch_id,
                        "expected_seq_no": anchor["seq_no"],
                        "expected_merkle_root": anchor["merkle_root"],
                        "expected_workspace_digest": snap["workspace_digest"],
                    }
                ).encode("utf-8"),
            )
            self.assertEqual(c1, 403)
            self.assertEqual(json.loads(b1)["code"], "PASSKEY_OR_COMPANION_VERIFICATION_REQUIRED")

            # Enroll & verify ES256 passkey on challenge
            client_data = json.dumps(
                {"type": "webauthn.get", "challenge": ch_id, "origin": "http://localhost:8432", "crossOrigin": False}
            ).encode("utf-8")
            auth_data = hashlib.sha256(b"localhost").digest() + bytes([0x05]) + struct.pack(">I", 1)
            spki_pem, der_sig = _sign_es256(auth_data + hashlib.sha256(client_data).digest())
            studio.portal._pin_guardians_beside_ledger()
            studio.portal.guardian_store.enroll_guardian(
                credential_id="g-p26", public_key_spki_pem=spki_pem, guardian_label="TouchID", check_curve_point=True
            )
            vp_code, _, _ = studio.dispatch_request(
                "POST",
                "/api/verify-passkey",
                hdrs,
                json.dumps(
                    {
                        "challenge_b64url": ch_id,
                        "webauthn_assertion": {
                            "credential_id": "g-p26",
                            "client_data_json_b64url": _b64url(client_data),
                            "authenticator_data_b64url": _b64url(auth_data),
                            "signature_b64url": _b64url(der_sig),
                        },
                    }
                ).encode("utf-8"),
            )
            self.assertEqual(vp_code, 200)

            # 2. Passkey verified, but Covenant NOT signed yet -> 403 COVENANT_SIGNATURE_REQUIRED
            c2, _, b2 = studio.dispatch_request(
                "POST",
                "/api/os-layer/authorize-release",
                hdrs,
                json.dumps(
                    {
                        "challenge_b64url": ch_id,
                        "expected_seq_no": anchor["seq_no"],
                        "expected_merkle_root": anchor["merkle_root"],
                        "expected_workspace_digest": snap["workspace_digest"],
                    }
                ).encode("utf-8"),
            )
            self.assertEqual(c2, 403)
            self.assertEqual(json.loads(b2)["code"], "COVENANT_SIGNATURE_REQUIRED")

            # Sign Covenant, reseal workspace cleanly, and authorize -> 200 with server_receipt_hmac_sha256
            sc_cov, _, _ = studio.dispatch_request(
                "POST",
                "/api/questionnaire-evaluate",
                hdrs,
                json.dumps(
                    {
                        "compliance_tier": "shield",
                        "core_values_mode": "founder_default",
                        "accountable_human_name": "Grace",
                        "accountable_human_email": "grace@local.invalid",
                        "covenant_confirmation": "I ACCEPT",
                        "sign_covenant": True,
                    }
                ).encode("utf-8"),
            )
            self.assertEqual(sc_cov, 200)
            anchor2 = ledger.create_checkpoint("P26_COV_SEAL")
            _, _, snap_raw2 = studio.dispatch_request("GET", "/api/os-layer/snapshot", hdrs)
            snap2 = json.loads(snap_raw2)

            c3, _, b3 = studio.dispatch_request(
                "POST",
                "/api/os-layer/authorize-release",
                hdrs,
                json.dumps(
                    {
                        "challenge_b64url": ch_id,
                        "expected_seq_no": anchor2["seq_no"],
                        "expected_merkle_root": anchor2["merkle_root"],
                        "expected_workspace_digest": snap2["workspace_digest"],
                    }
                ).encode("utf-8"),
            )
            r3 = json.loads(b3)
            self.assertEqual(c3, 200, r3)
            self.assertTrue(r3["allowed"])
            self.assertRegex(r3["server_receipt_hmac_sha256"], r"^[0-9a-f]{64}$")

            # 3. Single-use: replaying the same challenge_b64url on /api/os-layer/authorize-release fails closed
            c4, _, b4 = studio.dispatch_request(
                "POST",
                "/api/os-layer/authorize-release",
                hdrs,
                json.dumps(
                    {
                        "challenge_b64url": ch_id,
                        "expected_seq_no": anchor2["seq_no"],
                        "expected_merkle_root": anchor2["merkle_root"],
                        "expected_workspace_digest": snap2["workspace_digest"],
                    }
                ).encode("utf-8"),
            )
            self.assertEqual(c4, 403)
            self.assertEqual(json.loads(b4)["code"], "CHALLENGE_ALREADY_CONSUMED_FOR_RELEASE")

    def test_04_csp_draft_flock_pair_deeplink_zk_overwrite_and_rust_guards(self) -> None:
        # CLAUDE-P24-11: CSP base-uri & form-action
        self.assertIn("base-uri 'self'", CSP_POLICY)
        self.assertIn("form-action 'self'", CSP_POLICY)

        # CLAUDE-P24-10 & CLAUDE-P24-12: flock draft merge + scene patch preserves customize_sections
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            merge_and_save_onboarding_draft(ws, {"core_values_mode": "customize_sections", "beliefs_enabled": True})
            merge_and_save_onboarding_draft(ws, {"scene": "midnight"})
            loaded = load_onboarding_draft(ws)
            self.assertEqual(loaded["core_values_mode"], "customize_sections")
            self.assertEqual(loaded["scene"], "midnight")
            self.assertTrue((ws / ".nomos42_data/autopilot/.onboarding_state.lock").is_file())

        # CLAUDE-P24-05: compliahead://pair routes to in-app Studio confirmation view & zk-bridge refuses overwrite
        parsed_pair = parse_and_validate_deep_link(f"compliahead://pair?session_id=zk_p26&pub_sha256={'e' * 64}")
        nav_path = studio_navigation_path(parsed_pair)
        self.assertEqual(nav_path, "/?tab=quorum&pair_session_id=zk_p26")

        with tempfile.TemporaryDirectory() as tmp:
            buf1 = io.StringIO()
            with redirect_stdout(buf1):
                rc1 = cli_run_zk_bridge(["pair", "--session-id", "dup_01", "--workspace", tmp])
            self.assertEqual(rc1, 0)

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli_run_zk_bridge(["pair", "--session-id", "dup_01", "--workspace", tmp])
            self.assertEqual(rc2, 2)
            self.assertIn("PAIR_KEYSTORE_EXISTS_USE_REPLACE", json.loads(buf2.getvalue())["error"])

            buf3 = io.StringIO()
            with redirect_stdout(buf3):
                rc3 = cli_run_zk_bridge(["pair", "--session-id", "dup_01", "--workspace", tmp, "--replace"])
            self.assertEqual(rc3, 0)

        # CLAUDE-P24-03, 07, 08, 12 in os_layer.js & CLAUDE-P24-04, 05, 09, 13, 14, 15 in src-tauri
        os_js = (ROOT / "apps/command_center/static/os_layer.js").read_text(encoding="utf-8")
        self.assertIn("'/api/os-layer/authorize-release'", os_js)
        self.assertIn("UNKNOWN_OFFLINE", os_js)
        self.assertIn("rehearsal: isRehearsal", os_js)

        main_rs = (ROOT / "apps/desktop_shell/src-tauri/src/main.rs").read_text(encoding="utf-8")
        self.assertLessEqual(len(main_rs.splitlines()), 380)
        self.assertNotIn('raw_uri.starts_with("compliahead://pair") || raw_uri.starts_with("compliahead://trademark")', main_rs)
        self.assertIn("RunEvent::Reopen", main_rs)
        self.assertTrue((ROOT / "apps/desktop_shell/src-tauri/src/shell_process.rs").is_file())

    def test_05_os_layer_dom_rehearsal_offline_and_scene_patch_preservation(self) -> None:
        node = shutil.which("node") or "/opt/homebrew/bin/node"
        if not Path(node).exists():
            self.skipTest("node is required")
        if str(ROOT / "tests") not in sys.path:
            sys.path.insert(0, str(ROOT / "tests"))
        from apps.command_center.http_transport import create_command_center_http_server
        from test_phase18_full_surface_wiring import NODE_HARNESS, _free_port, _page_tree
        import threading

        dom_scenarios = r"""
  async p26SceneAndRehearsal() {
    await until(() => $("live-telemetry-badge").getAttribute("data-live") === "true", "live telemetry");
    $("open-materials").click();
    document.querySelector('[data-scene-choice="midnight"]').click();
    await wait(120);
    $("close-utility").click();
    $("authorize-release").click();
    await until(() => /^Confirm code:\s*\d+/.test($("confirmation-label").textContent), "challenge mint");
    const code = ($("confirmation-label").textContent.match(/Confirm code:\s*(\d+)/) || [0, "42"])[1];
    $("simulate-passkey").click();
    document.querySelectorAll("#watch-card [data-number]").find((b) => b.getAttribute("data-number") === code).click();
    await until(() => $("receipt-view").getAttribute("hidden") === null, "rehearsal receipt");
    report.receipt = JSON.parse($("receipt-json").textContent);
  },
  async p26OfflineSpecimen() {
    await until(() => $("popover-anchor").getAttribute("data-anchor-state") === "offline", "offline popover");
    $("authorize-release").click();
    await until(() => $("confirmation-label").textContent.includes("Offline rehearsal"), "offline mint");
    $("verify-hardware-passkey").click();
    report.offlineHwMsg = $("ceremony-message").textContent;
    $("simulate-passkey").click();
    document.querySelectorAll("#watch-card [data-number]").find((b) => b.getAttribute("data-number") === "42").click();
    await until(() => $("receipt-view").getAttribute("hidden") === null, "offline receipt");
    report.receipt = JSON.parse($("receipt-json").textContent);
  },
"""
        harness = NODE_HARNESS.replace("const scenarios = {", "const scenarios = {" + dom_scenarios, 1)
        static_dir = ROOT / "apps/command_center/static"

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            for rel in ("governance/CORE-VALUES-MASTER.md", "governance/AIMS_AND_GDPR_CHARTER.json", "standards/domain_rules.json"):
                dst = ws / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes((ROOT / rel).read_bytes())
            merge_and_save_onboarding_draft(
                ws, {"core_values_mode": "customize_sections", "beliefs_enabled": True, "v5_setup_completed": True}
            )
            ledger = PersistentWormLedgerFIM(ws)
            port = _free_port()
            server, _ = create_command_center_http_server(port=port, workspace_root=ws)
            srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
            srv_thread.start()
            try:
                ledger.create_checkpoint("P26_DOM_SEAL")

                spec1 = {
                    "scenario": "p26SceneAndRehearsal",
                    "path": "/os-layer",
                    "base": f"http://localhost:{port}",
                    "tree": _page_tree(static_dir / "os_layer.html"),
                    "scripts": [str(static_dir / "sensor_sdk.js"), str(static_dir / "os_layer.js")],
                }
                p1 = subprocess.run([node, "-e", harness], input=json.dumps(spec1), capture_output=True, text=True, timeout=90, check=False)
                self.assertEqual(p1.returncode, 0, p1.stderr[-1000:])
                r1 = json.loads(p1.stdout)
                self.assertEqual(r1["errors"], [], r1)
                self.assertTrue(r1["receipt"]["rehearsal"])
                self.assertEqual(r1["receipt"]["challengeTicket"], "LOCAL_REHEARSAL")
                self.assertEqual(r1["receipt"]["covenant"]["status"], "UNSIGNED")

                draft_after = load_onboarding_draft(ws)
                self.assertEqual(draft_after["scene"], "midnight")
                self.assertEqual(draft_after["core_values_mode"], "customize_sections")
            finally:
                server.shutdown()
                server.server_close()
                srv_thread.join(timeout=5)

        spec2 = {
            "scenario": "p26OfflineSpecimen",
            "path": "/os-layer",
            "base": f"http://localhost:{_free_port()}",
            "tree": _page_tree(static_dir / "os_layer.html"),
            "scripts": [str(static_dir / "sensor_sdk.js"), str(static_dir / "os_layer.js")],
        }
        p2 = subprocess.run([node, "-e", harness], input=json.dumps(spec2), capture_output=True, text=True, timeout=90, check=False)
        self.assertEqual(p2.returncode, 0, p2.stderr[-1000:])
        r2 = json.loads(p2.stdout)
        self.assertEqual(r2["errors"], [], r2)
        self.assertIn("LIVE_ANCHOR_UNVERIFIED", r2["offlineHwMsg"])
        self.assertEqual(r2["receipt"]["covenant"]["status"], "UNKNOWN_OFFLINE")
        self.assertFalse(r2["receipt"]["covenant"]["signed"])


if __name__ == "__main__":
    unittest.main()
