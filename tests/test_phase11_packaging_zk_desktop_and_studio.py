"""
Phase 11 Mechanistic Verification & Adversarial Test Suite (`REQ-35`..`REQ-38`):
1. PEP 621 Packaging, PEP 427 Wheel `RECORD`, Sdist, v23 `.mcpb` & External Clean-Room Dogfood (`REQ-35`)
2. Tier B Zero-Knowledge ECDH P-256 + HKDF-SHA256 + Pure-Stdlib FIPS 197 AES-256-CTR Blind Relay (`REQ-36`)
3. Cross-Platform Tauri v2 Desktop Shell & Adversarial `compliahead://` Deep-Link Router (`REQ-37`)
4. End-to-End Studio Covenant Signing, Real Cognitive Dwell, WebAuthn/Wallet & Zero-Inline PWA (`REQ-38`)
"""

from __future__ import annotations

import base64
import io
import json
import os
import stat
import sys
import tarfile
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.command_center.server import CommandCenterStudio
from apps.desktop_shell.deep_link_router import (
    cli_route_deep_link,
    generate_os_protocol_manifests,
    parse_and_validate_deep_link,
)
from apps.verification.portal_server import CSP_HEADER, MultiModalVerificationPortal
from bootstrap.cli_main import main as compliahead_cli_main
from bootstrap.project_installer import bootstrap_project
from bootstrap.questionnaire_wizard import verify_human_ai_covenant
from cloud.zk_crypto import _expand_aes256_key, aes256_encrypt_block, extract_verified_p256_spki_der
from cloud.zk_local_bridge import (
    ZeroKnowledgeBlindRelay,
    build_pairing_deep_link,
    cli_run_zk_bridge,
    derive_ecdh_shared_key,
    generate_p256_ephemeral_keypair,
    open_zk_attestation_envelope,
    seal_zk_attestation_envelope,
    verify_zero_source_code_leakage,
)
from engine.integrity_ledger import PersistentWormLedgerFIM, derive_fim_hmac_key
from engine.policy_gate import PolicyGate
from platforms.agent_ecosystems.remote_mcp_apps_server import (
    RemoteMcpAppsGateway,
    create_remote_mcp_http_server,
)
from readiness.clean_room_smoke import run_clean_room_smoke_test
from scripts.build_release_distributions import build_all_release_distributions


class _MockSocket:
    def __init__(self, raw_request: bytes) -> None:
        self._rfile = io.BytesIO(raw_request)
        self._wfile = io.BytesIO()

    def makefile(self, mode: str, *args: object, **kwargs: object) -> io.BytesIO:
        return self._rfile if "r" in mode else self._wfile

    def sendall(self, data: bytes) -> None:
        self._wfile.write(data)

    def close(self) -> None:
        return None


def _dispatch_raw_http(server: object, method: str, path: str, body: bytes = b"", headers: dict[str, str] | None = None) -> tuple[int, bytes]:
    hdrs = {"Host": "127.0.0.1:8431", **(headers or {})}
    if body:
        hdrs["Content-Length"] = str(len(body))
        hdrs.setdefault("Content-Type", "application/json")
    lines = [f"{method} {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in hdrs.items()]
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body
    sock = _MockSocket(raw)
    server.RequestHandlerClass(sock, ("127.0.0.1", 55421), server)  # type: ignore[attr-defined]
    resp = sock._wfile.getvalue()
    head, _, resp_body = resp.partition(b"\r\n\r\n")
    status_code = int(head.splitlines()[0].split()[1])
    return status_code, resp_body


class TestPhase11PackagingZkDesktopAndStudio(unittest.TestCase):
    def test_01_pep427_wheel_sdist_mcpb_v23_and_clean_room_external_dogfood(self) -> None:
        smoke = run_clean_room_smoke_test(ROOT)
        self.assertTrue(smoke.get("clean_room_verified"), f"Clean-room smoke failed: {smoke}")
        self.assertTrue(smoke["wheel_record"]["record_verified"])
        self.assertGreaterEqual(smoke["wheel_record"]["verified_files_count"], 100)
        self.assertTrue(smoke["distributions"]["excluded_private_constitutional_master"])
        self.assertTrue(smoke["external_dogfood"]["publish_allowed"])
        self.assertEqual(smoke["external_dogfood"]["readiness_score_pct"], 100.0)
        self.assertEqual(smoke["external_dogfood"]["cli_status"], "CLEAN")

        with tempfile.TemporaryDirectory() as tmp:
            dist_dir = Path(tmp) / "dist"
            rep = build_all_release_distributions(ROOT, output_dir=dist_dir)
            whl_path = Path(rep["wheel"]["wheel_path"])
            sdist_path = Path(rep["sdist"]["sdist_path"])
            mcpb_path = Path(rep["mcpb"]["bundle_path"])
            self.assertTrue(whl_path.is_file() and sdist_path.is_file() and mcpb_path.is_file())

            with zipfile.ZipFile(whl_path, "r") as zf:
                names = set(zf.namelist())
                self.assertNotIn("governance/CORE-VALUES-MASTER.md", names)
                self.assertIn("governance/REQUIREMENTS_LOCK.json", names)
                self.assertIn("compliahead-23.16.2.dist-info/entry_points.txt", names)
                charter = json.loads(zf.read("governance/AIMS_AND_GDPR_CHARTER.json").decode("utf-8"))
                self.assertEqual(charter["workspace_root"], ".")

            with zipfile.ZipFile(mcpb_path, "r") as zf:
                m_names = set(zf.namelist())
                self.assertNotIn("governance/CORE-VALUES-MASTER.md", m_names)
                self.assertIn("governance/REQUIREMENTS_LOCK.json", m_names)
                manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
                self.assertEqual(manifest["name"], "compliahead")
                self.assertEqual(manifest["version"], "23.16.2")
                self.assertEqual(manifest["server"]["mcp_config"]["command"], "python3")

            with tarfile.open(sdist_path, "r:gz") as tf:
                t_names = set(tf.getnames())
                self.assertFalse(any(n.endswith("CORE-VALUES-MASTER.md") for n in t_names))

            # Verify emergency & builder profiles do not crash PolicyGate or downgrade builder
            for tier_val, exp_prof in (("builder", "builder"), ("emergency", "enterprise")):
                ws_tier = Path(tmp) / f"ws_{tier_val}"
                ws_tier.mkdir()
                bootstrap_project(
                    ws_tier,
                    answers_override={
                        "project_stage": "greenfield",
                        "compliance_tier": tier_val,
                        "core_values_mode": "founder_default",
                        "covenant_confirmation": "I ACCEPT",
                    },
                )
                self.assertEqual(PolicyGate(ws_tier).get_active_profile(), exp_prof)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = compliahead_cli_main(["deep-link", "compliahead://studio?tab=readiness"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(buf.getvalue())["valid"])

    def test_02_zero_knowledge_ecdh_aead_bridge_replay_tamper_and_source_leak_block(self) -> None:
        # Verify pure-stdlib FIPS 197 Appendix C.3 AES-256 test vector
        fips_key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        fips_pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        fips_ct = aes256_encrypt_block(fips_pt, _expand_aes256_key(fips_key))
        self.assertEqual(fips_ct.hex(), "8ea2b7ca516745bfeafc49904b496089")

        cloud_kp = generate_p256_ephemeral_keypair()
        local_kp = generate_p256_ephemeral_keypair()
        session_id = "zk_sess_phase11_test01"

        # Self-reflection peer key & non-prime256v1 SPKI must be rejected
        with self.assertRaisesRegex(ValueError, "SELF_REFLECTION_ECDH_PEER_KEY_REJECTED"):
            derive_ecdh_shared_key(local_kp.private_key_pem, local_kp.public_key_pem, session_id)
        fake_spki = base64.b64encode(b"\x30\x2a" + b"\x00" * 42).decode("ascii")
        with self.assertRaisesRegex(ValueError, "UNSUPPORTED_CURVE_OR_SPKI_NOT_PRIME256V1"):
            extract_verified_p256_spki_der(f"-----BEGIN PUBLIC KEY-----\n{fake_spki}\n-----END PUBLIC KEY-----\n")

        k_local = derive_ecdh_shared_key(local_kp.private_key_pem, cloud_kp.public_key_pem, session_id)
        k_cloud = derive_ecdh_shared_key(cloud_kp.private_key_pem, local_kp.public_key_pem, session_id)
        self.assertEqual(k_local, k_cloud)
        self.assertEqual(len(k_local), 32)

        pair_uri = build_pairing_deep_link(session_id, cloud_kp.public_key_pem)
        self.assertTrue(pair_uri.startswith(f"compliahead://pair?session_id={session_id}&pub_sha256="))

        att = {
            "session_id": session_id,
            "seq_no": 1,
            "timestamp_ns": 1793248000000000000,
            "workspace_tree_sha256": "a" * 64,
            "worm_merkle_root": "b" * 64,
            "worm_seq_no": 19,
            "readiness_score_pct": 100.0,
            "allowed": True,
            "blocking_gate_ids": [],
            "profile": "shield",
        }
        env1 = seal_zk_attestation_envelope(att, k_local, session_id, seq_no=1)
        opened = open_zk_attestation_envelope(env1, k_cloud, expected_session_id=session_id, min_seq_no=1)
        self.assertEqual(opened["workspace_tree_sha256"], "a" * 64)
        self.assertTrue(opened["allowed"])

        # 1-bit tamper on ciphertext must fail constant-time HMAC tag before decryption
        tampered = dict(env1)
        ct_chars = list(tampered["ciphertext_b64url"])
        ct_chars[0] = "B" if ct_chars[0] != "B" else "C"
        tampered["ciphertext_b64url"] = "".join(ct_chars)
        with self.assertRaisesRegex(ValueError, "AEAD_AUTH_TAG_MISMATCH"):
            open_zk_attestation_envelope(tampered, k_cloud, expected_session_id=session_id)

        with self.assertRaisesRegex(ValueError, "REPLAY_SEQ_NO_REJECTED"):
            open_zk_attestation_envelope(env1, k_cloud, expected_session_id=session_id, min_seq_no=2)

        for bad_att in (
            {"session_id": session_id},
            {**att, "source_code": "print(1)"},
            {**att, "blocking_gate_ids": ["/Users/computer/secret.py"]},
            {**att, "blocking_gate_ids": ["def leaked_fn"]},
            {**att, "readiness_score_pct": float("nan")},
        ):
            with self.assertRaises(ValueError):
                verify_zero_source_code_leakage(bad_att)

        # Blind relay capacity (256), TTL (600s), persistent eviction tombstones, and write_token guard
        relay = ZeroKnowledgeBlindRelay()
        reg_tok = relay.register_session("tok_guarded_sess", now=900.0, require_write_token=True)
        env_tok = seal_zk_attestation_envelope({**att, "session_id": "tok_guarded_sess"}, k_local, "tok_guarded_sess", seq_no=1)
        with self.assertRaisesRegex(ValueError, "SESSION_WRITE_TOKEN_MISMATCH"):
            relay.push_encrypted_envelope(env_tok, now=901.0, write_token="wrong")
        relay.push_encrypted_envelope(env_tok, now=901.0, write_token=reg_tok["write_token"])

        relay.push_encrypted_envelope(env1, now=1000.0)
        with self.assertRaisesRegex(ValueError, "REPLAY_ATTACK_BLOCKED"):
            relay.push_encrypted_envelope(env1, now=1001.0)
        self.assertIsNotNone(relay.poll_encrypted_envelope(session_id, now=1200.0))
        self.assertIsNone(relay.poll_encrypted_envelope(session_id, now=1601.0))
        # Even after 600s TTL eviction, replaying seq_no=1 is blocked by high-water tombstone
        with self.assertRaisesRegex(ValueError, "REPLAY_ATTACK_BLOCKED"):
            relay.push_encrypted_envelope(env1, now=1602.0)

        for idx in range(260):
            relay.register_session(f"cap_sess_{idx:03d}", now=2000.0 + idx)
        self.assertLessEqual(len(relay._sessions), ZeroKnowledgeBlindRelay.MAX_SESSIONS)

        # Verify CLI pair persists 0o600 keystore
        with tempfile.TemporaryDirectory() as tmp:
            p_buf = io.StringIO()
            with redirect_stdout(p_buf):
                rc_p = cli_run_zk_bridge(["pair", "--session-id", "pair_persist_01", "--workspace", tmp, "--pub-sha256", "d" * 64])
            self.assertEqual(rc_p, 0)
            ks_path = Path(tmp) / ".nomos42_data" / "anchors" / "zk_pair_pair_persist_01.json"
            self.assertTrue(ks_path.is_file())
            if sys.platform != "win32": self.assertEqual(stat.S_IMODE(ks_path.stat().st_mode), 0o600)

        gw = RemoteMcpAppsGateway(ROOT, require_auth=True, master_token="secret_zk_bearer_tok")
        srv = create_remote_mcp_http_server(gateway=gw, bind_and_activate=False)
        self.addCleanup(srv.server_close)
        env2 = seal_zk_attestation_envelope({**att, "seq_no": 2}, k_local, session_id, seq_no=2)

        # Unauthenticated POST /oauth/authorize & POST /zk/envelope blocked when require_auth=True
        sc_oauth_unauth, _ = _dispatch_raw_http(srv, "POST", "/oauth/authorize", b'{"client_id":"c"}')
        self.assertEqual(sc_oauth_unauth, 401)
        sc_unauth, _ = _dispatch_raw_http(srv, "POST", "/zk/envelope", json.dumps(env2).encode("utf-8"))
        self.assertEqual(sc_unauth, 401)

        auth_hdr = {"Authorization": "Bearer secret_zk_bearer_tok"}
        sc_push, push_raw = _dispatch_raw_http(srv, "POST", "/zk/envelope", json.dumps(env2).encode("utf-8"), auth_hdr)
        self.assertEqual(sc_push, 200)
        self.assertTrue(json.loads(push_raw)["accepted"])

        sc_poll, poll_raw = _dispatch_raw_http(srv, "GET", f"/zk/envelope?session_id={session_id}", b"", auth_hdr)
        self.assertEqual(sc_poll, 200)
        polled = open_zk_attestation_envelope(json.loads(poll_raw), k_cloud, expected_session_id=session_id, min_seq_no=2)
        self.assertEqual(polled["seq_no"], 2)

    def test_03_tauri_v2_desktop_shell_and_deep_link_router_injection_guards(self) -> None:
        p_boot = parse_and_validate_deep_link("compliahead://bootstrap?profile=builder")
        self.assertEqual(p_boot.argv, ("bootstrap", ".", "--profile", "builder"))

        p_studio = parse_and_validate_deep_link("compliahead://studio?tab=biometric&port=8430")
        self.assertEqual(p_studio.argv, ("studio", "--host", "127.0.0.1", "--port", "8430"))

        p_pair = parse_and_validate_deep_link(f"compliahead://pair?session_id=zk_01&pub_sha256={'c' * 64}")
        self.assertEqual(p_pair.argv, ("zk-bridge", "pair", "--session-id", "zk_01", "--pub-sha256", "c" * 64))

        p_tm = parse_and_validate_deep_link("compliahead://trademark?candidate=ZephyrAudit")
        self.assertEqual(p_tm.argv, ("trademark", "ZephyrAudit"))

        for malicious_uri in (
            "javascript://alert(1)",
            "https://evil.example/bootstrap",
            "compliahead://bootstrap?workspace=../../etc/passwd",
            "compliahead://bootstrap?workspace=--malicious-flag",
            "compliahead://bootstrap?workspace=repo;rm+-rf+/",
            "compliahead://bootstrap?profile=nonexistent_lite",
            "compliahead://studio?tab=readiness\u202e",
            "compliahead://studio?tab=readiness\x00",
            "compliahead://user:pass@studio?tab=readiness",
            "compliahead://studio/extra/path?tab=readiness",
            "compliahead://studio?tab=readiness&tab=shield",
            "compliahead://studio?unknown_key=1",
        ):
            with self.assertRaises(ValueError, msg=f"Expected rejection for {malicious_uri!r}"):
                parse_and_validate_deep_link(malicious_uri)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            real_dir = base / "real_ws"
            real_dir.mkdir()
            sym_dir = base / "sym_ws"
            os.symlink(real_dir, sym_dir)
            with self.assertRaisesRegex(ValueError, "SYMLINK_WORKSPACE_REJECTED"):
                parse_and_validate_deep_link(f"compliahead://bootstrap?workspace={sym_dir.as_posix()}")

        manifests = generate_os_protocol_manifests("/Applications/CompliAhead.app/Contents/MacOS/compliahead-desktop")
        self.assertIn("<string>compliahead</string>", manifests["macos_info_plist"])
        self.assertIn("x-scheme-handler/compliahead;", manifests["linux_desktop_entry"])
        self.assertIn("HKEY_CURRENT_USER\\Software\\Classes\\compliahead", manifests["windows_registry_reg"])
        with self.assertRaises(ValueError):
            generate_os_protocol_manifests("relative/bin/compliahead")

        tauri_conf = json.loads((ROOT / "apps" / "desktop_shell" / "tauri.conf.json").read_text(encoding="utf-8"))
        self.assertEqual(tauri_conf["plugins"]["deep-link"]["desktop"]["schemes"], ["compliahead"])
        self.assertEqual(tauri_conf["app"]["windows"][0]["url"], "http://localhost:8430")
        self.assertNotIn("unsafe-inline", tauri_conf["app"]["security"]["csp"])
        self.assertNotIn("shell", tauri_conf["plugins"])
        cargo_toml = (ROOT / "apps" / "desktop_shell" / "src-tauri" / "Cargo.toml").read_text(encoding="utf-8")
        self.assertNotIn("tauri-plugin-shell", cargo_toml)
        rust_src = (ROOT / "apps" / "desktop_shell" / "src-tauri" / "src" / "main.rs").read_text(encoding="utf-8")
        self.assertNotIn("sh -c", rust_src)
        self.assertNotIn("current_dir()", rust_src)
        self.assertIn("terminate_worker", rust_src)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_unconf = cli_route_deep_link(["compliahead://bootstrap?profile=shield", "--execute"])
        self.assertEqual(rc_unconf, 2)

    def test_04_studio_covenant_signing_real_dwell_and_zero_inline_mobile_pwa(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            ledger = PersistentWormLedgerFIM(ws)
            studio = CommandCenterStudio(workspace_root=ws, rp_id="127.0.0.1", origin="http://localhost:8430")
            self.assertEqual(studio.rp_id, "localhost")
            hdrs = {
                "Host": "localhost:8430",
                "Origin": "http://localhost:8430",
                "X-CompliAhead-CSRF": studio.csrf_token,
            }

            # 1. customize_sections strips optional 2.5 zero_remarks + signs HMAC covenant + ALL CAPS neutrality
            body_cust = json.dumps({
                "core_values_mode": "customize_sections",
                "disabled_core_values_sections": ["zero_remarks"],
                "compliance_tier": "shield",
                "covenant_confirmation": "I ACCEPT THE 95/5 COVENANT",
                "sign_covenant": True,
            }).encode("utf-8")
            sc1, _, raw1 = studio.dispatch_request("POST", "/api/questionnaire-evaluate", hdrs, body_cust)
            self.assertEqual(sc1, 200)
            res1 = json.loads(raw1)
            self.assertNotIn("### 2.5 Optional Concise Mode", res1["rendered_core_values_md"])
            self.assertIn("### 1.4 Visual Accessibility Neutrality", res1["rendered_core_values_md"])
            self.assertIn("signed_covenant", res1)
            self.assertEqual(res1["signed_covenant"]["accessibility_neutrality"]["tone_penalty"], 0.0)
            self.assertTrue(res1["signed_covenant"]["accessibility_neutrality"]["all_caps_input_detected"])

            # Declined confirmation or stripping mandatory floor section must return HTTP 400
            sc_decline, _, _ = studio.dispatch_request(
                "POST", "/api/questionnaire-evaluate", hdrs,
                json.dumps({"sign_covenant": True, "covenant_confirmation": "DECLINE"}).encode("utf-8"),
            )
            self.assertEqual(sc_decline, 400)
            sc_floor, _, _ = studio.dispatch_request(
                "POST", "/api/questionnaire-evaluate", hdrs,
                json.dumps({"core_values_mode": "customize_sections", "disabled_core_values_sections": ["all_caps_neutrality"]}).encode("utf-8"),
            )
            self.assertEqual(sc_floor, 400)

            cov_file = ws / "HUMAN_AI_COMPLIANCE_COVENANT.json"
            cov_file.write_text(json.dumps(res1["signed_covenant"], indent=2), encoding="utf-8")
            raw_k = ledger.key_path.read_bytes()
            hmac_key = derive_fim_hmac_key(raw_k[:32], raw_k[32:])
            ok_sig, _ = verify_human_ai_covenant(cov_file, hmac_key)
            self.assertTrue(ok_sig)

            # 2. bring_your_own valid vs Trojan-Source bidi rejected with HTTP 400
            body_byo = json.dumps({
                "core_values_mode": "bring_your_own",
                "custom_core_values_text": "# Custom Team Charter\n1. Zero silent telemetry.\n2. Deterministic audit logs.\n",
            }).encode("utf-8")
            sc2, _, raw2 = studio.dispatch_request("POST", "/api/questionnaire-evaluate", hdrs, body_byo)
            self.assertEqual(sc2, 200)
            self.assertIn("Zero silent telemetry", json.loads(raw2)["rendered_core_values_md"])

            body_bidi = json.dumps({
                "core_values_mode": "bring_your_own",
                "custom_core_values_text": "# Bad Charter \u202e hidden bidi",
            }).encode("utf-8")
            sc3, _, _ = studio.dispatch_request("POST", "/api/questionnaire-evaluate", hdrs, body_bidi)
            self.assertEqual(sc3, 400)

            # 3. In-chat simulation exposes Stage-2 compliahead://bootstrap lock CTA
            sc4, _, raw4 = studio.dispatch_request(
                "POST", "/api/inchat-simulate", hdrs, json.dumps({"chat_prompt": "Check ISO 42001 compliance gaps"}).encode("utf-8")
            )
            self.assertEqual(sc4, 200)
            sim = json.loads(raw4)
            self.assertEqual(sim["openai_apps_sdk"]["stage2_local_lock_uri"], "compliahead://bootstrap")
            self.assertEqual(sim["claude_mcp_apps"]["stage2_local_lock_uri"], "compliahead://bootstrap")

            # 4. Zero-Inline Mobile PWA CSP, external assets & cross-site subresource challenge guard
            self.assertNotIn("unsafe-inline", CSP_HEADER)
            portal = MultiModalVerificationPortal(ws, rp_id="127.0.0.1")
            self.assertEqual(portal.rp_id, "localhost")
            sc_xsite, _, _ = portal.dispatch_request(
                "GET", "/api/challenge", {"Host": "127.0.0.1:8421", "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors"}
            )
            self.assertEqual(sc_xsite, 403)
            for pwa_route in ("/pwa/index.html", "/pwa/pwa.css", "/pwa/pwa.js"):
                psc, phdrs, pbody = portal.dispatch_request("GET", pwa_route, {"Host": "127.0.0.1:8421"})
                self.assertEqual(psc, 200)
                self.assertNotIn("unsafe-inline", phdrs.get("Content-Security-Policy", ""))
                self.assertGreater(len(pbody), 40)

        # 5. Static frontend invariants: zero hardcoded dwell shortcuts, zero inline style mutations
        app_js = (ROOT / "apps" / "command_center" / "static" / "app.js").read_text(encoding="utf-8")
        pwa_js = (ROOT / "apps" / "verification" / "mobile_pwa" / "pwa.js").read_text(encoding="utf-8")
        pwa_html = (ROOT / "apps" / "verification" / "mobile_pwa" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("1850.0", app_js)
        self.assertNotIn(".style.", app_js)
        self.assertNotIn("Math.max(1600", pwa_js)
        self.assertNotIn(".style.", pwa_js)
        self.assertNotIn("<style", pwa_html.lower())
        self.assertIn('/pwa/pwa.js"', pwa_html)


if __name__ == "__main__":
    unittest.main()
