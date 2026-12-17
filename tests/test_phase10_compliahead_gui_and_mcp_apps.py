#!/opt/homebrew/bin/python3 -I
"""
Behavioral Verification Suite for Phase 10 — CompliAhead Brand Decoupling,
Jeffrey Michael Johnson's Founder's Covenant, 5-Tab Interactive Studio GUI,
and Remote Streamable-HTTP MCP Apps (`2025-03-26`) + Cross-Vendor Discovery.
"""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.command_center.server import CommandCenterStudio
from bootstrap import (
    CORE_VALUES_MODES,
    bootstrap_project,
    load_brand_tokens,
    load_default_core_values_template,
    load_founders_note,
    resolve_portable_python,
    resolve_workspace_data_dir,
)
from platforms.agent_ecosystems.remote_mcp_apps_server import RemoteMcpAppsGateway
from shields.brand_clearance import DEFAULT_PROTECTED_AI_MARKS, evaluate_brand_trademark_clearance

inferred_anger_or_yelling: bool = False


def _sandbox_workspace(tmp: str) -> Path:
    """Copy the governance inputs into a temp workspace so no test writes `.nomos42_data` into the repository."""
    ws = Path(tmp).resolve()
    for rel in ("governance/CORE-VALUES-MASTER.md", "governance/AIMS_AND_GDPR_CHARTER.json", "governance/brand_tokens.json",
                "governance/FOUNDERS_NOTE.md", "standards/domain_rules.json"):
        if (ROOT / rel).is_file():
            (ws / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / rel, ws / rel)
    return ws


class TestPhase10CompliAheadGuiAndMcpApps(unittest.TestCase):
    def test_01_brand_tokens_portable_python_and_class9_42_trademark_dogfooding(self) -> None:
        tokens = load_brand_tokens(ROOT)
        self.assertEqual(tokens["codename"], "CompliAhead")
        self.assertEqual(tokens["cli_primary"], "compliahead")
        self.assertEqual(tokens["firefox_gecko_id"], "extension@compliahead.org")

        py_bin = resolve_portable_python()
        self.assertTrue(Path(py_bin).exists() or "python" in py_bin)

        # Preserve legacy .nomos42_data on existing workspaces, use .compliahead_data on fresh ones (both in temp dirs,
        # so the result never depends on whether an earlier test left `.nomos42_data` in the repository)
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".nomos42_data").mkdir()
            self.assertEqual(resolve_workspace_data_dir(Path(tmp)).name, ".nomos42_data")
        with tempfile.TemporaryDirectory() as tmp:
            fresh_dir = resolve_workspace_data_dir(Path(tmp))
            self.assertEqual(fresh_dir.name, ".compliahead_data")

        # Class 9/42 compliance marks dogfooding: "Nomos" & "NormAi" must be protected
        for mark in ("Nomos", "NormAi", "ComplyAdvantage", "Vanta", "Drata", "OneTrust"):
            self.assertIn(mark, DEFAULT_PROTECTED_AI_MARKS)
        nomos_check = evaluate_brand_trademark_clearance({"package.json": json.dumps({"name": "Nomos"})})
        self.assertFalse(nomos_check["cleared"])

    def test_02_founders_note_and_four_core_values_questionnaire_modes(self) -> None:
        note = load_founders_note(ROOT)
        self.assertIn("Jeffrey Michael Johnson", note)
        self.assertIn("ISO/IEC 42006", note)

        default_cv = load_default_core_values_template(ROOT)
        self.assertIn("beliefs", default_cv.lower())
        self.assertIn("inferred_anger_or_yelling = False", default_cv)
        self.assertNotIn("vegan", default_cv.lower())

        mode_ids = {m["value"] for m in CORE_VALUES_MODES}
        self.assertEqual(mode_ids, {"founder_default", "customize_sections", "bring_your_own", "statutory_floor_only"})

        for mode in ("founder_default", "customize_sections", "bring_your_own", "statutory_floor_only"):
            with tempfile.TemporaryDirectory() as tmp:
                ws = Path(tmp)
                res = bootstrap_project(
                    ws,
                    answers_override={
                        "project_stage": "greenfield",
                        "compliance_tier": "shield",
                        "core_values_mode": mode,
                        "custom_core_values_text": "# Custom Enterprise Charter\nBound to humane safety.\n",
                        "disabled_core_values_sections": ["nonviolent_terminology"],
                        "covenant_confirmation": "I ACCEPT",
                    },
                )
                self.assertEqual(res["core_values_mode"], mode)
                self.assertTrue((ws / "governance" / "CORE_VALUES.md").is_file())
                covenant = json.loads((ws / "governance" / "HUMAN_AI_COMPLIANCE_COVENANT.json").read_text(encoding="utf-8"))
                self.assertEqual(covenant["core_values_mode"], mode)
                self.assertEqual(len(covenant["core_values_sha256"]), 64)
                if mode == "statutory_floor_only":
                    self.assertFalse((ws / "governance" / "FOUNDERS_NOTE.md").exists())
                else:
                    self.assertTrue((ws / "governance" / "FOUNDERS_NOTE.md").is_file())

    def test_03_command_center_studio_5_tabs_and_sensor_sdk_cleanliness(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        studio = CommandCenterStudio(workspace_root=_sandbox_workspace(tmp.name))
        base_hdrs = {"Host": "127.0.0.1:8430"}

        for static_route in ("/", "/widget/mcp-app", "/static/styles.css", "/static/sensor_sdk.js", "/static/app.js"):
            code, _, body = studio.dispatch_request("GET", static_route, base_hdrs)
            self.assertEqual(code, 200, f"Static route failed: {static_route}")
            self.assertGreater(len(body), 100)

        code_meta, _, raw_meta = studio.dispatch_request("GET", "/api/bootstrap-meta", base_hdrs)
        self.assertEqual(code_meta, 200)
        meta = json.loads(raw_meta)
        csrf = meta["csrf_token"]
        self.assertEqual(meta["brand_tokens"]["codename"], "CompliAhead")
        self.assertIn("Jeffrey Michael Johnson", meta["founders_note"])

        # Verify quorum-challenge shares the unified session CSRF token so subsequent POSTs succeed
        code_chal, _, raw_chal = studio.dispatch_request("GET", "/api/quorum-challenge?semantic_target=PUBLISH_RELEASE", base_hdrs)
        self.assertEqual(code_chal, 200)
        self.assertEqual(json.loads(raw_chal)["csrf_token"], csrf)

        post_hdrs = {
            "Host": "127.0.0.1:8430",
            "Origin": "http://127.0.0.1:8430",
            "Content-Type": "application/json",
            "X-CompliAhead-CSRF": csrf,
        }

        code_q, _, raw_q = studio.dispatch_request(
            "POST",
            "/api/questionnaire-evaluate",
            post_hdrs,
            json.dumps({"compliance_tier": "shield", "core_values_mode": "founder_default"}).encode("utf-8"),
        )
        self.assertEqual(code_q, 200)
        self.assertEqual(json.loads(raw_q)["covenant_preview"]["core_values_mode"], "founder_default")

        code_sh, _, raw_sh = studio.dispatch_request(
            "POST",
            "/api/shield-studio",
            post_hdrs,
            json.dumps({"candidate_brand": "Nomos", "html_snippet": '<img src="hero.png"><button></button>'}).encode("utf-8"),
        )
        self.assertEqual(code_sh, 200)
        sh_data = json.loads(raw_sh)
        self.assertFalse(sh_data["brand_clearance"]["cleared"])
        self.assertEqual(len(sh_data["solopreneur_shields"]["shields"]), 6)
        self.assertTrue(sh_data["wcag_diff"]["compliant_after"])

        code_ic, _, raw_ic = studio.dispatch_request(
            "POST",
            "/api/inchat-simulate",
            post_hdrs,
            json.dumps({"chat_prompt": "Check my repo for compliance gaps"}).encode("utf-8"),
        )
        self.assertEqual(code_ic, 200)
        ic_data = json.loads(raw_ic)
        self.assertTrue(ic_data["intent_detected"])
        self.assertEqual(ic_data["claude_mcp_apps"]["resource_uri"], "ui://compliahead/compliance-studio")

        # Zero unsafe DOM sink substrings across all UI files
        banned_sink = "inner" + "HTML"
        for asset in (
            ROOT / "apps" / "command_center" / "static" / "index.html",
            ROOT / "apps" / "command_center" / "static" / "widget.html",
            ROOT / "apps" / "command_center" / "static" / "app.js",
            ROOT / "apps" / "command_center" / "static" / "sensor_sdk.js",
            ROOT / "apps" / "verification" / "mobile_pwa" / "index.html",
        ):
            self.assertNotIn(banned_sink, asset.read_text(encoding="utf-8"))

    def test_04_remote_mcp_apps_2025_03_26_and_oauth_pkce_s256(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        gw = RemoteMcpAppsGateway(workspace_root=_sandbox_workspace(tmp.name))
        disc = gw.get_oauth_discovery("http://127.0.0.1:8431")
        self.assertEqual(disc["code_challenge_methods_supported"], ["S256"])

        client = gw.register_client({"client_name": "Claude Desktop", "redirect_uris": ["https://claude.ai/api/auth/callback"]})
        verifier = "compliahead-pkce-s256-verifier-token-string-43chars"
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")

        bad_code = gw.issue_auth_code(client["client_id"], "https://claude.ai/api/auth/callback", challenge)["code"]
        sc_bad, _ = gw.exchange_token(bad_code, "wrong-verifier")
        self.assertEqual(sc_bad, 400)

        good_code = gw.issue_auth_code(client["client_id"], "https://claude.ai/api/auth/callback", challenge)["code"]
        sc_ok, tok_res = gw.exchange_token(good_code, verifier)
        self.assertEqual(sc_ok, 200)
        self.assertTrue(gw.verify_auth_header(f"Bearer {tok_res['access_token']}"))

        init_res = gw.dispatch_mcp_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init_res["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(init_res["result"]["serverInfo"]["name"], "CompliAhead")

        res_read = gw.dispatch_mcp_jsonrpc(
            {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": "ui://compliahead/compliance-studio"}}
        )
        self.assertEqual(res_read["result"]["contents"][0]["mimeType"], "text/html+skybridge")

        tools_list = gw.dispatch_mcp_jsonrpc({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        tool_names = {t["name"] for t in tools_list["result"]["tools"]}
        self.assertEqual(
            tool_names,
            {
                "check_compliance_gaps",
                "run_compliance_check",
                "start_compliance_questionnaire",
                "vet_brand_trademark_ipa",
                "verify_publish_readiness",
                "compliahead_autopilot_binder",
                "verify_compliance_binder",
                "check_brand_alignment",
                "get_readiness_summary",
            },
        )

        gap_call = gw.dispatch_mcp_jsonrpc(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "check_compliance_gaps", "arguments": {}}}
        )
        gap_payload = json.loads(gap_call["result"]["content"][0]["text"])
        self.assertIn("tree_sha256", gap_payload)

        tm_call = gw.dispatch_mcp_jsonrpc(
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "vet_brand_trademark_ipa", "arguments": {"candidate_name": "Nomos"}}}
        )
        self.assertFalse(json.loads(tm_call["result"]["content"][0]["text"])["cleared"])

    def test_05_firefox_chrome_mv3_raycast_registry_and_compliahead_cli(self) -> None:
        ff_manifest = json.loads((ROOT / "platforms" / "browser_extension" / "manifest.firefox.json").read_text(encoding="utf-8"))
        self.assertEqual(ff_manifest["browser_specific_settings"]["gecko"]["id"], "extension@compliahead.org")

        cr_manifest = json.loads((ROOT / "platforms" / "browser_extension" / "manifest.chrome.json").read_text(encoding="utf-8"))
        self.assertLessEqual(len(cr_manifest["name"]), 45)
        self.assertLessEqual(len(cr_manifest["description"]), 132)

        for rel_json in (
            "platforms/raycast_extension/package.json",
            "platforms/mcp_registry/server.json",
            "platforms/agent_ecosystems/chatgpt_app_manifest.json",
            "platforms/agent_ecosystems/claude_connector_manifest.json",
        ):
            parsed = json.loads((ROOT / rel_json).read_text(encoding="utf-8"))
            self.assertTrue(isinstance(parsed, dict) and len(parsed) > 0, f"Invalid JSON manifest: {rel_json}")

        proc = subprocess.run(
            [sys.executable, "-I", str(ROOT / "compliahead"), "ui", "--once-json"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        dump = json.loads(proc.stdout)
        self.assertEqual(dump["status"], "HEALTHY")
        self.assertEqual(dump["bootstrap_meta"]["brand_tokens"]["codename"], "CompliAhead")


if __name__ == "__main__":
    unittest.main()
