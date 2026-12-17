#!/opt/homebrew/bin/python3 -I
"""
Phase 10.2 Adversarial Regression Suite (Lane A):
Covers Command Center Studio CSRF bypass closure, Cross-Origin / Request-Smuggling HTTP guards,
W3C WebAuthn rpId IP-literal normalization (RF-APP-04), strict zero-'unsafe-inline' CSP,
WAI-ARIA tablist & SVG DOMParser scrubbing, and Bootstrap Covenant input validation.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.command_center.server import CSP_POLICY, CommandCenterStudio, normalize_webauthn_rp_id
from apps.verification.biometric_quorum_engine import (
    generate_multimodal_challenge,
    verify_multimodal_human_quorum,
    verify_visual_screen_chroma_liveness,
)
from apps.verification.loopback_http_guard import LoopbackHttpSecurityGuard
from apps.verification.portal_server import MultiModalVerificationPortal
from apps.verification.webauthn_crypto import GuardianKeyStore
from bootstrap.questionnaire_wizard import (
    render_project_core_values,
    run_cli_questionnaire,
    validate_core_values_mode,
)


class TestPhase10GuiAndBootstrapAdversarial(unittest.TestCase):
    def test_01_csrf_enforced_on_all_command_center_post_routes_including_quorum(self) -> None:
        studio = CommandCenterStudio(workspace_root=ROOT)
        no_csrf_headers = {
            "Host": "127.0.0.1:8430",
            "Origin": "http://127.0.0.1:8430",
            "Content-Type": "application/json",
        }
        for protected_route in (
            "/api/quorum-verify",
            "/api/enroll-guardian",
            "/api/wallet-pass",
            "/api/questionnaire-evaluate",
            "/api/shield-studio",
            "/api/inchat-simulate",
        ):
            code, _, raw = studio.dispatch_request("POST", protected_route, no_csrf_headers, b"{}")
            self.assertEqual(code, 403, f"Route {protected_route} allowed POST without CSRF token!")
            self.assertIn("CSRF_TOKEN_MISMATCH", json.loads(raw)["error"])

        # With valid X-CompliAhead-CSRF, /api/quorum-verify reaches quorum validation cleanly (no CSRF rejection)
        valid_headers = {**no_csrf_headers, "X-CompliAhead-CSRF": studio.csrf_token}
        code_ok, _, raw_ok = studio.dispatch_request(
            "POST", "/api/quorum-verify", valid_headers, json.dumps({"challenge_b64url": "nonexistent"}).encode("utf-8")
        )
        self.assertEqual(code_ok, 400)
        self.assertEqual(json.loads(raw_ok)["reason"], "UNKNOWN_OR_REPLAYED_CHALLENGE")

    def test_02_loopback_guard_blocks_empty_host_userinfo_smuggling_and_cross_origin_post(self) -> None:
        # Empty Host header must NOT coerce to localhost
        v_empty = LoopbackHttpSecurityGuard.validate_request("GET", {"Host": ""})
        self.assertEqual(v_empty.status_code, 403)

        # Userinfo / path smuggling in Host header
        for bad_host in ("localhost:8430@evil.example", "127.0.0.1.evil.example", "[::1]:abc", "127.0.0.1/path"):
            v_bad = LoopbackHttpSecurityGuard.validate_request("GET", {"Host": bad_host})
            self.assertEqual(v_bad.status_code, 403, f"Failed to block Host: {bad_host}")

        # Transfer-Encoding smuggling rejected
        v_te = LoopbackHttpSecurityGuard.validate_request("POST", {"Host": "localhost:8430", "Transfer-Encoding": "chunked"})
        self.assertEqual(v_te.status_code, 400)
        self.assertEqual(v_te.message, "TRANSFER_ENCODING_NOT_SUPPORTED")

        # Cross-origin Origin & Sec-Fetch-Site: cross-site blocked on POST
        for evil_origin in ("https://evil.example", "null", "http://127.0.0.1.evil.example", "https://localhost@evil.com"):
            v_orig = LoopbackHttpSecurityGuard.validate_request("POST", {"Host": "localhost:8430", "Origin": evil_origin})
            self.assertEqual(v_orig.status_code, 403, f"Failed to block Origin: {evil_origin}")
            self.assertIn("CROSS_ORIGIN_POST_BLOCKED", v_orig.message)

        v_sfs = LoopbackHttpSecurityGuard.validate_request("POST", {"Host": "localhost:8430", "Sec-Fetch-Site": "cross-site"})
        self.assertEqual(v_sfs.status_code, 403)
        self.assertEqual(v_sfs.message, "CROSS_SITE_FETCH_BLOCKED")

        # Legitimate loopback Origin passes
        for good_origin in ("http://localhost:8430", "http://127.0.0.1:8430", "http://[::1]:8430"):
            v_good = LoopbackHttpSecurityGuard.validate_request("POST", {"Host": "localhost:8430", "Origin": good_origin})
            self.assertEqual(v_good.status_code, 200)

    def test_03_non_dict_json_and_type_confusion_fail_gracefully_without_500_crashes(self) -> None:
        studio = CommandCenterStudio(workspace_root=ROOT)
        portal = MultiModalVerificationPortal(workspace_root=ROOT)
        s_hdrs = {"Host": "localhost:8430", "X-CompliAhead-CSRF": studio.csrf_token}
        p_hdrs = {"Host": "localhost:8421", "X-Nomos-CSRF": portal.csrf_token}

        for body in (b"[]", b"123", b'"string"', b"true"):
            sc_s, _, raw_s = studio.dispatch_request("POST", "/api/shield-studio", s_hdrs, body)
            self.assertEqual(sc_s, 400)
            self.assertEqual(json.loads(raw_s)["error"], "JSON_OBJECT_REQUIRED")

            sc_p, _, raw_p = portal.dispatch_request("POST", "/api/enroll-guardian", p_hdrs, body)
            self.assertEqual(sc_p, 400)
            self.assertEqual(json.loads(raw_p)["error"], "JSON_OBJECT_REQUIRED")

        # Missing / invalid guardian PEM returns 400 cleanly instead of KeyError/ValueError
        sc_g, _, _ = portal.dispatch_request("POST", "/api/enroll-guardian", p_hdrs, b'{"credential_id":"c1","public_key_spki_pem":"not-a-pem"}')
        self.assertEqual(sc_g, 400)

        # Malformed nested types in biometric quorum return structured verified=False
        self.assertFalse(verify_visual_screen_chroma_liveness({"camera_device_label": "FaceTime HD", "chroma_frames_rgb": ["bad", 2, None]})["verified"])
        ch = generate_multimodal_challenge("PUBLISH_RELEASE")
        q_res = verify_multimodal_human_quorum(
            submission={"human_dwell_ms": 2000.0, "webauthn_assertion": "not-a-dict", "visual_evidence": "not-a-dict"},
            challenge=ch,
            expected_rp_id="localhost",
            expected_origin="http://localhost:8430",
            guardian_store=GuardianKeyStore(None),
        )
        self.assertFalse(q_res["quorum_verified"])

    def test_04_webauthn_rpid_normalization_zero_inline_csp_aria_and_svg_scrubber(self) -> None:
        self.assertEqual(normalize_webauthn_rp_id("127.0.0.1"), "localhost")
        self.assertEqual(normalize_webauthn_rp_id("[::1]"), "localhost")
        self.assertEqual(normalize_webauthn_rp_id("compliahead.local"), "compliahead.local")

        studio = CommandCenterStudio(workspace_root=ROOT, rp_id="127.0.0.1")
        self.assertEqual(studio.rp_id, "localhost")
        self.assertNotIn("unsafe-inline", CSP_POLICY)

        static_dir = ROOT / "apps" / "command_center" / "static"
        widget_html = (static_dir / "widget.html").read_text(encoding="utf-8")
        index_html = (static_dir / "index.html").read_text(encoding="utf-8")
        app_js = (static_dir / "app.js").read_text(encoding="utf-8")
        sdk_js = (static_dir / "sensor_sdk.js").read_text(encoding="utf-8")

        self.assertNotIn("<style", widget_html.lower())
        self.assertEqual(widget_html.lower().count("<script"), 1)
        self.assertNotIn('style="', widget_html)
        self.assertNotIn('style="', index_html)
        self.assertIn('role="tablist"', index_html)
        self.assertIn('role="tab"', index_html)
        self.assertIn('role="tabpanel"', index_html)
        self.assertIn("foreignObject", app_js)
        self.assertIn("WEBAUTHN_REQUIRES_LOCALHOST_DOMAIN", sdk_js)

    def test_05_bootstrap_covenant_mode_validation_and_trojan_source_bidi_rejection(self) -> None:
        with self.assertRaises(ValueError):
            validate_core_values_mode("nonexistent_mode")
        with self.assertRaises(ValueError):
            render_project_core_values("invalid_mode")
        with self.assertRaises(ValueError):
            render_project_core_values("bring_your_own", custom_text="Malicious \u202e Trojan Source Charter")
        with self.assertRaises(ValueError):
            render_project_core_values("bring_your_own", custom_text="x" * 140_000)
        with self.assertRaises(ValueError):
            run_cli_questionnaire(
                {"project_mode": "GREENFIELD"},
                answers_override={"core_values_mode": "rogue_mode", "covenant_confirmation": "I ACCEPT"},
            )

        studio = CommandCenterStudio(workspace_root=ROOT)
        hdrs = {"Host": "localhost:8430", "X-CompliAhead-CSRF": studio.csrf_token}
        code_bad, _, raw_bad = studio.dispatch_request(
            "POST", "/api/questionnaire-evaluate", hdrs, b'{"core_values_mode":"rogue_mode"}'
        )
        self.assertEqual(code_bad, 400)
        self.assertIn("INVALID_CORE_VALUES_MODE", json.loads(raw_bad)["error"])


if __name__ == "__main__":
    unittest.main()
