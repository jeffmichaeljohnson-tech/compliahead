"""Wave 2A / 2B / 2C regression tests: quorum/TouchID, extension receipts bridge, WCAG, shields, MCP editors & gh polling."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.autopilot.live_monitor import poll_github_readonly_prs  # noqa: E402
from apps.command_center.extension_receipts_bridge import (  # noqa: E402
    EXTENSION_PROVENANCE_SCHEMA,
    ingest_extension_receipts,
    load_extension_receipts,
)
from apps.command_center.inchat_cards import DEFAULT_SHIELD_SAMPLE, build_inchat_simulation_response  # noqa: E402
from apps.command_center.server import CommandCenterStudio  # noqa: E402
from bootstrap.editor_status import HOSTS, MANUAL_MCP_HOSTS  # noqa: E402
from shields.pipeline_shields import run_solopreneur_shields  # noqa: E402
from shields.wcag_autofixer import audit_and_autofix_wcag_html  # noqa: E402


def _seed_ws(dst: Path) -> Path:
    for rel in ("governance/CORE-VALUES-MASTER.md", "governance/AIMS_AND_GDPR_CHARTER.json", "standards/domain_rules.json"):
        t = dst / rel
        t.parent.mkdir(parents=True, exist_ok=True)
        t.write_bytes((ROOT / rel).read_bytes())
    return dst


class TestWave2AQuorumAndWave2BExtensionBridge(unittest.TestCase):
    def test_quorum_touchid_calls_verify_passkey_and_dynamic_liveness_path(self) -> None:
        app_js = (ROOT / "apps/command_center/static/app.js").read_text(encoding="utf-8")
        pwa_js = (ROOT / "apps/verification/mobile_pwa/pwa.js").read_text(encoding="utf-8")
        self.assertIn('"/api/verify-passkey"', app_js)
        self.assertIn("active_challenge_preserved: true", app_js)
        self.assertIn('(lastChromaEvidence && hasGesture) ? "CAMERA_MULTIMODAL" : "CAMERALESS"', app_js)
        self.assertIn('(visualEvidence && hasGesture) ? "CAMERA_MULTIMODAL" : signals.LIVENESS_PATH', pwa_js)

    def test_extension_receipts_bridge_ingest_dedupe_reject_pixels_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = _seed_ws(Path(td) / "ws")
            bundle = {
                "schema": EXTENSION_PROVENANCE_SCHEMA,
                "zero_raw_pixels_transmitted": True,
                "receipts": [
                    {
                        "event_type": "CANVAS_TO_BLOB",
                        "studio_domain": "runwayml.com",
                        "sha256_hex": "a" * 64,
                        "timestamp_ms": 1700000000000,
                        "url_origin": "https://runwayml.com",
                    }
                ],
            }
            sc1, b1 = ingest_extension_receipts(ws, bundle)
            self.assertEqual((sc1, b1["ingested"], b1["total"]), (200, 1, 1))
            sc2, b2 = ingest_extension_receipts(ws, bundle)
            self.assertEqual((sc2, b2["ingested"], b2["total"]), (200, 0, 1))
            self.assertEqual(load_extension_receipts(ws)["count"], 1)

            bad_schema = {**bundle, "schema": "wrong"}
            self.assertEqual(ingest_extension_receipts(ws, bad_schema)[0], 400)
            bad_pixel = {**bundle, "receipts": [{**bundle["receipts"][0], "image_b64": "AAAA"}]}
            self.assertEqual(ingest_extension_receipts(ws, bad_pixel)[0], 400)
            bad_attest = {**bundle, "zero_raw_pixels_transmitted": False}
            self.assertEqual(ingest_extension_receipts(ws, bad_attest)[0], 400)

            studio = CommandCenterStudio(workspace_root=ws)
            hdr = {
                "Host": "localhost:8430",
                "Origin": studio.origin,
                "Sec-Fetch-Site": "same-origin",
                "X-CompliAhead-CSRF": studio.csrf_token,
                "Content-Type": "application/json",
            }
            gc, _, graw = studio.dispatch_request("GET", "/api/extension/provenance-receipts", hdr)
            self.assertEqual(gc, 200)
            self.assertEqual(json.loads(graw.decode("utf-8"))["count"], 1)
            pc, _, praw = studio.dispatch_request(
                "POST", "/api/extension/provenance-receipts", hdr, json.dumps(bundle).encode("utf-8")
            )
            self.assertEqual(pc, 200)
            self.assertTrue(json.loads(praw.decode("utf-8"))["ok"])

            ws_sym = Path(td) / "sym_ws"
            ws_sym.mkdir()
            (ws_sym / ".nomos42_data").symlink_to(ws / ".nomos42_data")
            self.assertEqual(ingest_extension_receipts(ws_sym, bundle)[0], 403)

    def test_popup_preserves_csp_and_supports_configurable_port(self) -> None:
        html = (ROOT / "platforms/browser_extension/popup.html").read_text(encoding="utf-8")
        js = (ROOT / "platforms/browser_extension/popup.js").read_text(encoding="utf-8")
        self.assertIn("connect-src 'none'", html)
        self.assertIn('id="extStudioPort"', html)
        self.assertIn("compliahead_studio_port", js)


class TestWave2CAdvancedStudioAndGhPolling(unittest.TestCase):
    def test_wcag_autofixer_handles_textarea_select_and_low_contrast(self) -> None:
        snippet = '<textarea name="bio"></textarea><select name="tier"></select><p style="color:#999999;background-color:#ffffff">Hi</p>'
        res = audit_and_autofix_wcag_html(snippet)
        self.assertFalse(res["compliant_before"])
        self.assertTrue(res["compliant_after"], res)
        codes = {v["code"] for v in res["violations"]}
        self.assertTrue({"WCAG_1_3_1_UNLABELED_TEXTAREA", "WCAG_1_3_1_UNLABELED_SELECT", "WCAG_1_4_3_LOW_CONTRAST"}.issubset(codes))
        self.assertIn("#000000", res["fixed_html"])

    def test_default_shield_sample_deep_link_studio_wiring_and_editors(self) -> None:
        out = run_solopreneur_shields(DEFAULT_SHIELD_SAMPLE)
        self.assertTrue(out["allowed"], out)
        with tempfile.TemporaryDirectory() as td:
            ws = _seed_ws(Path(td))
            card = build_inchat_simulation_response(ws, "http://127.0.0.1:8432", "check compliance")
            self.assertEqual(card["openai_apps_sdk"]["deep_link"], "http://127.0.0.1:8432/studio?tab=readiness")
        wiring = (ROOT / "apps/command_center/static/studio_wiring.js").read_text(encoding="utf-8")
        self.assertIn('msg.method === "ui/initialize"', wiring)
        self.assertIn("solopreneur-shields-grid", wiring)
        for host in ("claude", "vscode", "antigravity"):
            self.assertIn(host, (*HOSTS, *MANUAL_MCP_HOSTS))
        idx_html = (ROOT / "apps/command_center/static/index.html").read_text(encoding="utf-8")
        for host in ("claude", "vscode", "antigravity"):
            self.assertIn(f'<option value="{host}">', idx_html)

    def test_poll_github_readonly_prs_opt_in_validation_and_mocked_read(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            off = poll_github_readonly_prs(ws, "owner/repo", opt_in=False)
            self.assertEqual((off["status"], off["network_used"]), ("disabled", False))
            with self.assertRaises(ValueError):
                poll_github_readonly_prs(ws, "ghp_" + "A" * 36, opt_in=True)
            fake_proc = subprocess.CompletedProcess(
                ["gh"], 0, stdout=json.dumps([{"number": 1, "title": "Draft", "headRefName": "feat", "updatedAt": "2026-12-26T00:00:00Z", "url": "https://github.com/o/r/pull/1"}]), stderr=""
            )
            with mock.patch("apps.autopilot.live_monitor.shutil.which", return_value="/opt/homebrew/bin/gh"), \
                 mock.patch("apps.autopilot.live_monitor.subprocess.run", return_value=fake_proc) as m_run:
                ok = poll_github_readonly_prs(ws, "owner/repo", opt_in=True, limit=5)
                self.assertEqual((ok["status"], ok["count"], ok["read_only"], ok["network_used"]), ("ok", 1, True, True))
                self.assertEqual(m_run.call_args[0][0][1:3], ["pr", "list"])


if __name__ == "__main__":
    unittest.main()
