"""Regression and integration tests for Wave 2A-2C adversarial fixes and Wave 2D-2F capabilities."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.autopilot.live_monitor import poll_github_readonly_prs
from apps.command_center.extension_receipts_bridge import (
    EXTENSION_PROVENANCE_SCHEMA,
    MAX_STORE_BYTES,
    ingest_extension_receipts,
    load_extension_receipts,
    validate_extension_receipt_bundle,
)
from apps.command_center.server import CommandCenterStudio
from bootstrap.cli_main import main as cli_main
from bootstrap.gdpr_subject_vault import (
    decrypt_subject_record,
    gdpr_vault_status,
    shred_subject_dek,
    store_subject_record,
)
from bootstrap.schema_valid_exporters import (
    export_oscal_1_1_2,
    export_spdx_3_0_1,
    validate_oscal_1_1_2_structure,
    validate_spdx_3_0_1_structure,
)
from cloud.zk_bridge_cli import cli_run_zk_bridge
from platforms.agent_ecosystems.mcp_oauth_http import handle_zk_register_session
from platforms.agent_ecosystems.mcp_studio_assets import STUDIO_CSP, STUDIO_HTML
from platforms.agent_ecosystems.remote_mcp_apps_server import RemoteMcpAppsGateway, create_remote_mcp_http_server
from shields.wcag_autofixer import audit_and_autofix_wcag_html


class TestWave2AdversarialFixes(unittest.TestCase):
    def test_app_and_pwa_quorum_guards(self) -> None:
        app_js = (ROOT / "apps/command_center/static/app.js").read_text(encoding="utf-8")
        pwa_js = (ROOT / "apps/verification/mobile_pwa/pwa.js").read_text(encoding="utf-8")
        self.assertIn("active_challenge_preserved: true", app_js)
        self.assertIn("async function verifyPasskeyStandalone()", app_js)
        self.assertIn('const livenessPath = (lastChromaEvidence && hasGesture) ? "CAMERA_MULTIMODAL" : "CAMERALESS";', app_js)
        self.assertIn("observed_orb_track: lastOrbTrack", app_js)
        self.assertIn('const livenessPath = (visualEvidence && hasGesture) ? "CAMERA_MULTIMODAL" : signals.LIVENESS_PATH;', pwa_js)
        self.assertIn("observed_orb_track: orbTrack", pwa_js)
        self.assertIn("pair_session_id", app_js)

    def test_studio_wiring_and_popup_hardening(self) -> None:
        wiring = (ROOT / "apps/command_center/static/studio_wiring.js").read_text(encoding="utf-8")
        popup = (ROOT / "platforms/browser_extension/popup.js").read_text(encoding="utf-8")
        self.assertIn("if (!frame || !frame.contentWindow || ev.source !== frame.contentWindow", wiring)
        self.assertIn(r"/^\d{4,5}$/.test(rawStr)", popup)

    def test_extension_receipts_oversized_and_case_and_origin(self) -> None:
        _, err = validate_extension_receipt_bundle({
            "schema": EXTENSION_PROVENANCE_SCHEMA,
            "zero_raw_pixels_transmitted": True,
            "receipts": [{"event_type": "hash", "studio_domain": "example.com", "PIXELS": "raw"}],
        })
        self.assertEqual(err, "RAW_PIXEL_PAYLOAD_REJECTED")
        for bad_origin in ("https://example.com/path", "https://example.com?q=1", "https://user@example.com"):
            _, err_o = validate_extension_receipt_bundle({
                "schema": EXTENSION_PROVENANCE_SCHEMA,
                "zero_raw_pixels_transmitted": True,
                "receipts": [{"event_type": "hash", "studio_domain": "example.com", "url_origin": bad_origin}],
            })
            self.assertEqual(err_o, "INVALID_URL_ORIGIN", bad_origin)
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            store = ws / ".nomos42_data" / "extension_provenance_receipts.json"
            store.parent.mkdir(parents=True)
            store.write_bytes(b"x" * (MAX_STORE_BYTES + 10))
            code, body = ingest_extension_receipts(ws, {
                "schema": EXTENSION_PROVENANCE_SCHEMA,
                "zero_raw_pixels_transmitted": True,
                "receipts": [{"event_type": "hash", "studio_domain": "example.com"}],
            })
            self.assertEqual(code, 409)
            self.assertEqual(body["error"], "RECEIPT_STORE_OVERSIZED")
            self.assertEqual(load_extension_receipts(ws)["store_error"], "RECEIPT_STORE_OVERSIZED")
            self.assertGreater(store.stat().st_size, MAX_STORE_BYTES)

    def test_wcag_autofixer_adversarial_cases(self) -> None:
        r_lbl = audit_and_autofix_wcag_html('<label for="a">Name</label><input id="a"><input id="b"><input id="c" aria-label="">')
        self.assertIn('<input id="a">', r_lbl["fixed_html"])
        self.assertIn('<input aria-label="Form input" id="b">', r_lbl["fixed_html"])
        self.assertIn('id="c" aria-label="Form input"', r_lbl["fixed_html"])
        self.assertTrue(r_lbl["compliant_after"])

        r_mid = audit_and_autofix_wcag_html('<p style="color:#777777;background-color:#767676">x</p>')
        self.assertFalse(r_mid["compliant_before"])
        self.assertTrue(r_mid["compliant_after"])

        r_named = audit_and_autofix_wcag_html('<p style="color:white;background:url(x.png) #ffffff">x</p>')
        self.assertFalse(r_named["compliant_before"])
        self.assertTrue(r_named["compliant_after"])

        r_badhex = audit_and_autofix_wcag_html('<p style="color:#12345;background:#ffffff">x</p>')
        self.assertTrue(r_badhex["compliant_before"])

    def test_live_monitor_slug_validation(self) -> None:
        for bad in ("-evil/repo", "owner/..", "owner/.", "owner/-flag"):
            with self.assertRaises(ValueError):
                poll_github_readonly_prs(ROOT, bad, opt_in=True)


class TestWave2DGdprSubjectVault(unittest.TestCase):
    def test_kek_wrapped_dek_roundtrip_tamper_and_shred(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            self.assertEqual(gdpr_vault_status(ws)["subjects_total"], 0)
            self.assertFalse(gdpr_vault_status(ws)["kek_present"])

            res = store_subject_record(ws, "user-42@example.org", {"name": "Ada", "consent": True})
            self.assertTrue(res["kek_wrapped_dek"])
            kek_path = ws / ".nomos42_data" / "anchors" / "gdpr_vault_kek.key"
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(kek_path.stat().st_mode), 0o600)

            dec = decrypt_subject_record(ws, "user-42@example.org")
            self.assertEqual(dec["payload"], {"name": "Ada", "consent": True})

            rec_path = next((ws / ".nomos42_data" / "gdpr_vault" / "subjects").glob("*.json"))
            raw_rec = json.loads(rec_path.read_text(encoding="utf-8"))
            self.assertNotIn("dek", raw_rec)
            self.assertTrue(raw_rec["wrapped_dek_ct_b64"])

            # Tamper wrapped DEK ciphertext -> tag mismatch
            tampered = dict(raw_rec)
            ct = bytearray(base64.b64decode(tampered["wrapped_dek_ct_b64"]))
            ct[0] ^= 0xFF
            tampered["wrapped_dek_ct_b64"] = base64.b64encode(bytes(ct)).decode("ascii")
            rec_path.write_text(json.dumps(tampered), encoding="utf-8")
            with self.assertRaises(ValueError):
                decrypt_subject_record(ws, "user-42@example.org")
            rec_path.write_text(json.dumps(raw_rec), encoding="utf-8")

            shred_res = shred_subject_dek(ws, "user-42@example.org")
            self.assertTrue(shred_res["shredded"])
            with self.assertRaises(PermissionError):
                decrypt_subject_record(ws, "user-42@example.org")
            st = gdpr_vault_status(ws)
            self.assertEqual((st["subjects_total"], st["active_subjects"], st["shredded_subjects"]), (1, 0, 1))

    def test_gdpr_cli_and_studio_routes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            studio = CommandCenterStudio(workspace_root=ws)
            hdrs = {"Host": "127.0.0.1:8430", "X-CompliAhead-CSRF": studio.csrf_token}
            sc, _, body = studio.dispatch_request(
                "POST",
                "/api/gdpr/subject-vault",
                hdrs,
                json.dumps({"action": "store", "subject_id": "s1", "payload": {"k": "v"}}).encode("utf-8"),
            )
            self.assertEqual(sc, 200)
            self.assertEqual(json.loads(body)["status"], "STORED")
            sc2, _, body2 = studio.dispatch_request("GET", "/api/gdpr/subject-vault", {"Host": "127.0.0.1:8430"})
            self.assertEqual(sc2, 200)
            self.assertEqual(json.loads(body2)["active_subjects"], 1)
            with mock.patch.dict(os.environ, {"COMPLIAHEAD_ROOT": str(ws)}):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli_main(["gdpr", "decrypt", "--subject-id", "s1"])
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(buf.getvalue())["payload"], {"k": "v"})


class TestWave2EZkBridgeParity(unittest.TestCase):
    def test_unique_pair_ids_and_two_peer_push_pull_and_shred(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ws_a, ws_b = base / "a", base / "b"
            ws_a.mkdir(); ws_b.mkdir()
            (ws_a / "README.md").write_text("hello", encoding="utf-8")
            (ws_b / "README.md").write_text("hello", encoding="utf-8")

            def _run(argv: list[str]) -> tuple[int, dict]:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli_run_zk_bridge(argv)
                return rc, json.loads(buf.getvalue())

            rc1, p1 = _run(["pair", "--workspace", str(ws_a)])
            rc2, p2 = _run(["pair", "--workspace", str(ws_a)])
            self.assertEqual((rc1, rc2), (0, 0))
            self.assertNotEqual(p1["session_id"], p2["session_id"])
            self.assertIn("BEGIN PUBLIC KEY", p1["public_key_pem"])

            sid = "zk_wave2e_pair"
            pub_a, pub_b, env_file = base / "a.pem", base / "b.pem", base / "env.json"
            self.assertEqual(_run(["pair", "--workspace", str(ws_a), "--session-id", sid, "--output-pem", str(pub_a)])[0], 0)
            self.assertEqual(_run(["pair", "--workspace", str(ws_b), "--session-id", sid, "--output-pem", str(pub_b)])[0], 0)
            rc_push, out_push = _run([
                "push", "--workspace", str(ws_a), "--session-id", sid,
                "--peer-pub", str(pub_b), "--envelope-file", str(env_file),
            ])
            self.assertEqual(rc_push, 0)
            self.assertEqual(out_push["status"], "ENVELOPE_SEALED")
            rc_pull, out_pull = _run([
                "pull", "--workspace", str(ws_b), "--session-id", sid,
                "--peer-pub", str(pub_a), "--envelope-file", str(env_file),
            ])
            self.assertEqual(rc_pull, 0)
            self.assertEqual(out_pull["status"], "ENVELOPE_OPENED")
            self.assertEqual(out_pull["attestation"]["session_id"], sid)
            self.assertEqual(_run(["shred", "--workspace", str(ws_a), "--session-id", sid])[0], 0)

    def test_remote_mcp_zk_register_session_auth_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gw = RemoteMcpAppsGateway(workspace_root=Path(td), require_auth=True, master_token="tok-owner")
            sc, body = handle_zk_register_session(gw, {"session_id": "zk_reg_1", "require_write_token": True})
            self.assertEqual(sc, 200)
            self.assertTrue(body["registered"])
            self.assertIn("write_token", body)
            srv = create_remote_mcp_http_server(host="127.0.0.1", port=0, gateway=gw)
            try:
                import threading, urllib.error, urllib.request
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                port = srv.server_address[1]
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/zk/register-session",
                    data=json.dumps({"session_id": "zk_http_1"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req, timeout=5)
                self.assertEqual(ctx.exception.code, 401)
                req2 = urllib.request.Request(
                    f"http://127.0.0.1:{port}/zk/register-session",
                    data=json.dumps({"session_id": "zk_http_2"}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Authorization": "Bearer tok-owner"},
                    method="POST",
                )
                with urllib.request.urlopen(req2, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertTrue(json.loads(resp.read().decode("utf-8"))["registered"])
            finally:
                srv.shutdown()
                srv.server_close()


class TestWave2FExportersAndSkybridge(unittest.TestCase):
    def test_oscal_1_1_2_and_spdx_3_0_1_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            (ws / "requirements.txt").write_text("openai>=1.0\nanthropic>=0.2\n", encoding="utf-8")
            oscal = export_oscal_1_1_2(ws)
            self.assertEqual(validate_oscal_1_1_2_structure(oscal), [])
            self.assertEqual(oscal["assessment-results"]["metadata"]["oscal-version"], "1.1.2")

            spdx = export_spdx_3_0_1(ws)
            self.assertEqual(validate_spdx_3_0_1_structure(spdx), [])
            ai_pkgs = [n for n in spdx["@graph"] if n.get("type") == "ai_AIPackage"]
            self.assertEqual(sorted(n["name"] for n in ai_pkgs), ["anthropic", "openai"])

            with mock.patch.dict(os.environ, {"COMPLIAHEAD_ROOT": str(ws)}):
                for fmt, validator in (("oscal-1.1.2", validate_oscal_1_1_2_structure), ("spdx-3.0.1", validate_spdx_3_0_1_structure)):
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        rc = cli_main(["export", "--format", fmt])
                    self.assertEqual(rc, 0)
                    self.assertEqual(validator(json.loads(buf.getvalue())), [])

    def test_skybridge_widget_csp_hashes_and_forbidden_words(self) -> None:
        script = re.search(r"<script>(.*?)</script>", STUDIO_HTML, re.S).group(1)
        style = re.search(r"<style>(.*?)</style>", STUDIO_HTML, re.S).group(1)
        for body, directive in ((script, "script-src"), (style, "style-src")):
            digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii")
            self.assertIn(f"{directive} 'self' 'sha256-{digest}'", STUDIO_CSP)
        self.assertIn("ui/initialize", script)
        self.assertIn("tools/call", script)
        self.assertIn("ev.origin===origin", script)
        self.assertIn("allow.indexOf(ev.origin)!==-1", script)
        self.assertIn("This page runs no checks", script)
        self.assertIn("Conformity: NOT CLAIMED", script)
        self.assertIn('<p class="tag">Conformity: NOT CLAIMED</p>', STUDIO_HTML)
        self.assertIn('<a class="lock-uri" href="compliahead://bootstrap">', STUDIO_HTML)
        self.assertIsNone(re.search(r"verified|Active|drift alerts", STUDIO_HTML))


class TestWave2Turn3Remediation(unittest.TestCase):
    def test_get_zk_register_session_returns_404_and_scope_checks(self) -> None:
        import threading, urllib.error, urllib.request
        with tempfile.TemporaryDirectory() as td:
            gw = RemoteMcpAppsGateway(workspace_root=Path(td), require_auth=True, master_token="tok-owner")
            gw.oauth.valid_access_tokens["tok-read"] = float("inf")
            gw.oauth.token_scopes["tok-read"] = frozenset({"mcp:read"})
            sc_null, _ = handle_zk_register_session(gw, {"session_id": None})
            self.assertEqual(sc_null, 400)
            sc_conf, _ = handle_zk_register_session(gw, {"session_id": "zk_c1", "require_write_token": True, "write_token": "abc"})
            self.assertEqual(sc_conf, 400)
            gw.zk_relay.register_session("zk_no_tok")
            srv = create_remote_mcp_http_server(host="127.0.0.1", port=0, gateway=gw)
            try:
                threading.Thread(target=srv.serve_forever, daemon=True).start()
                port = srv.server_address[1]
                req_get = urllib.request.Request(f"http://127.0.0.1:{port}/zk/register-session", headers={"Authorization": "Bearer tok-owner"})
                with self.assertRaises(urllib.error.HTTPError) as ctx_get:
                    urllib.request.urlopen(req_get, timeout=5)
                self.assertEqual(ctx_get.exception.code, 404)
                req_ro = urllib.request.Request(
                    f"http://127.0.0.1:{port}/zk/register-session",
                    data=json.dumps({"session_id": "zk_ro"}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Authorization": "Bearer tok-read"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_ro:
                    urllib.request.urlopen(req_ro, timeout=5)
                self.assertEqual(ctx_ro.exception.code, 403)
                req_take = urllib.request.Request(
                    f"http://127.0.0.1:{port}/zk/envelope",
                    data=json.dumps({
                        "session_id": "zk_no_tok", "seq_no": 1,
                        "iv_b64url": base64.urlsafe_b64encode(b"0" * 16).decode("ascii").rstrip("="),
                        "ciphertext_b64url": base64.urlsafe_b64encode(b"00").decode("ascii").rstrip("="),
                        "tag_b64url": base64.urlsafe_b64encode(b"0" * 32).decode("ascii").rstrip("="),
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Authorization": "Bearer tok-owner", "X-ZK-Write-Token": "attacker"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_take:
                    urllib.request.urlopen(req_take, timeout=5)
                self.assertEqual(ctx_take.exception.code, 403)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_zk_cli_ssrf_pin_seq_and_replay_floor(self) -> None:
        from cloud.zk_relay_client import validate_relay_url
        for bad_url in ("https://169.254.169.254", "https://127.0.0.1", "https://example.com/path", "https://example.com?a=1"):
            with self.assertRaises(ValueError):
                validate_relay_url(bad_url, enable_network=True)
        with self.assertRaises(PermissionError):
            validate_relay_url("https://relay.example.com", enable_network=False)
        self.assertEqual(validate_relay_url("http://127.0.0.1:8431", enable_network=True), ("http://127.0.0.1:8431", True))

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ws_a, ws_b = base / "a", base / "b"
            ws_a.mkdir(); ws_b.mkdir()
            (ws_a / "README.md").write_text("hi", encoding="utf-8")
            (ws_b / "README.md").write_text("hi", encoding="utf-8")
            def _run(argv: list[str]) -> tuple[int, dict]:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli_run_zk_bridge(argv)
                return rc, json.loads(buf.getvalue())
            pub_a, pub_b, env_f = base / "a.pem", base / "b.pem", base / "env.json"
            sid = "zk_turn3_pin"
            _, pa = _run(["pair", "--workspace", str(ws_a), "--session-id", sid, "--output-pem", str(pub_a)])
            _, pb = _run(["pair", "--workspace", str(ws_b), "--session-id", sid, "--output-pem", str(pub_b)])
            # Re-pair A pinned to wrong digest
            wrong_sha = "0" * 64
            _run(["pair", "--workspace", str(ws_a), "--session-id", sid, "--replace", "--pub-sha256", wrong_sha])
            rc_pin, out_pin = _run(["push", "--workspace", str(ws_a), "--session-id", sid, "--peer-pub", str(pub_b), "--envelope-file", str(env_f)])
            self.assertEqual(rc_pin, 2)
            self.assertIn("PIN_MISMATCH", out_pin["error"])
            # Correct pin, bad seq_no=0 rejected
            _run(["pair", "--workspace", str(ws_a), "--session-id", sid, "--replace", "--pub-sha256", pb["public_key_sha256"], "--output-pem", str(pub_a)])
            rc_seq, out_seq = _run(["push", "--workspace", str(ws_a), "--session-id", sid, "--peer-pub", str(pub_b), "--seq-no", "0"])
            self.assertEqual(rc_seq, 2)
            self.assertIn("INVALID_SEQ_NO", out_seq["error"])
            # Valid push + pull, second pull replay rejected
            self.assertEqual(_run(["push", "--workspace", str(ws_a), "--session-id", sid, "--peer-pub", str(pub_b), "--seq-no", "1", "--envelope-file", str(env_f)])[0], 0)
            self.assertEqual(_run(["pull", "--workspace", str(ws_b), "--session-id", sid, "--peer-pub", str(pub_a), "--envelope-file", str(env_f)])[0], 0)
            rc_rep, out_rep = _run(["pull", "--workspace", str(ws_b), "--session-id", sid, "--peer-pub", str(pub_a), "--envelope-file", str(env_f)])
            self.assertEqual(rc_rep, 2)
            self.assertIn("REPLAY_SEQ_NO_REJECTED", out_rep["error"])

    def test_gdpr_concurrent_store_and_equals_workspace_and_exporters_and_app_js(self) -> None:
        import concurrent.futures
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            def _store_one(i: int) -> str:
                return store_subject_record(ws, f"subj-{i}", {"i": i})["subject_hash"]
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
                list(ex.map(_store_one, range(6)))
            for i in range(6):
                self.assertEqual(decrypt_subject_record(ws, f"subj-{i}")["payload"], {"i": i})
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["gdpr", "status", f"--workspace={ws}"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["active_subjects"], 6)

        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            with mock.patch("bootstrap.schema_valid_exporters._safe_scan", return_value={"detected_ai_sdks": ["foo/bar", "foo_bar", "foo@1", "foo!1"]}):
                spdx = export_spdx_3_0_1(ws)
            self.assertEqual(validate_spdx_3_0_1_structure(spdx), [])
            dup = json.loads(json.dumps(spdx))
            dup["@graph"].append(dict(dup["@graph"][-2]))
            self.assertTrue(any(e.startswith("DUPLICATE_SPDX_ID:") for e in validate_spdx_3_0_1_structure(dup)))
            broken = json.loads(json.dumps(spdx))
            broken["@graph"][-1]["to"] = ["urn:missing"]
            self.assertIn("BROKEN_RELATIONSHIP_REF", validate_spdx_3_0_1_structure(broken))
            oscal_nl = export_oscal_1_1_2(ws)
            oscal_nl["assessment-results"]["uuid"] += "\n"
            self.assertIn("INVALID_ROOT_UUID", validate_oscal_1_1_2_structure(oscal_nl))

        app_js = (ROOT / "apps/command_center/static/app.js").read_text(encoding="utf-8")
        self.assertIn('advView.classList.remove("is-hidden");', app_js)
        self.assertIn("lastWebAuthnAssertion = null;\n      lastOrbTrack = null;\n      lastAudioEvidence = null;\n      lastChromaEvidence = null;", app_js)


if __name__ == "__main__":
    unittest.main()
