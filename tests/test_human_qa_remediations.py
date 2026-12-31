"""Regression tests for bugs found during end-to-end human QA across CLI, MCP, and Studio UI."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.cli_main import main as cli_main
from mcp.nomos_mcp_server import handle_jsonrpc_request


def _seed_workspace(dest: Path) -> Path:
    gov = dest / "governance"
    gov.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / "governance" / "templates" / "DEFAULT_CORE_VALUES.md", gov / "CORE-VALUES-MASTER.md")
    shutil.copyfile(ROOT / "governance" / "AIMS_AND_GDPR_CHARTER.json", gov / "AIMS_AND_GDPR_CHARTER.json")
    ch_path = gov / "AIMS_AND_GDPR_CHARTER.json"
    ch = json.loads(ch_path.read_text(encoding="utf-8"))
    ch.setdefault("upstream_constitutional_bindings", {})["core_values_master_sha256"] = hashlib.sha256(
        (gov / "CORE-VALUES-MASTER.md").read_bytes()
    ).hexdigest()
    ch_path.write_text(json.dumps(ch, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return dest


class TestHumanQARemediations(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = _seed_workspace(Path(self.tmp.name).resolve())

    def test_mcp_scan_content_fails_closed_on_invalid_params(self) -> None:
        bad_cases = [
            ("missing_arguments", {}),
            ("null_arguments", {"arguments": None}),
            ("list_arguments", {"arguments": ["secret"]}),
            ("empty_arguments", {"arguments": {}}),
            ("wrong_key_text", {"arguments": {"text": "sk-" + ("A" * 32)}}),
            ("wrong_key_content", {"arguments": {"content": "sk-" + ("A" * 32)}}),
            ("non_string_content_text", {"arguments": {"content_text": 12345}}),
            ("extra_key", {"arguments": {"content_text": "clean", "unexpected": True}}),
            ("non_string_target_path", {"arguments": {"content_text": "clean", "target_path": 99}}),
            ("non_string_tool_name", {"arguments": {"content_text": "clean", "tool_name": ["x"]}}),
        ]
        for label, extra_params in bad_cases:
            with self.subTest(case=label):
                req = {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "compliahead_scan_content", **extra_params},
                }
                resp = handle_jsonrpc_request(req, workspace_root=self.ws)
                self.assertIsNotNone(resp)
                self.assertIn("error", resp, f"{label} should return JSON-RPC error")
                self.assertEqual(resp["error"]["code"], -32602, label)

        # Valid call still catches a real hardcoded secret
        secret_req = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "compliahead_scan_content", "arguments": {"content_text": 'API_KEY = "sk-' + ("Z" * 32) + '"'}},
        }
        secret_resp = handle_jsonrpc_request(secret_req, workspace_root=self.ws)
        payload = json.loads(secret_resp["result"]["content"][0]["text"])
        self.assertFalse(payload["allowed"])
        self.assertTrue(any(f["code"] == "HARDCODED_SECRET_DETECTED" for f in payload["findings"]))

    def test_status_reports_tampered_core_values_cleanly_and_blocks_seal(self) -> None:
        cv = self.ws / "governance" / "CORE-VALUES-MASTER.md"
        cv.write_text(cv.read_text(encoding="utf-8") + "\n<!-- unauthorized edit -->\n", encoding="utf-8")
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"COMPLIAHEAD_ROOT": str(self.ws)}), redirect_stdout(out_buf), redirect_stderr(err_buf):
            rc = cli_main(["status"])
        self.assertEqual(rc, 1)
        self.assertNotIn("Traceback", err_buf.getvalue())
        data = json.loads(out_buf.getvalue())
        self.assertEqual(data["status"], "DRIFT_DETECTED")
        self.assertEqual(data["profile"], "shield")
        self.assertTrue(any(a.startswith("CHARTER_VERIFICATION_FAILED:") for a in data["alerts"]), data["alerts"])

        # Attempting to seal over tampered beliefs must fail closed with exit 2
        seal_out, seal_err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"COMPLIAHEAD_ROOT": str(self.ws)}), redirect_stdout(seal_out), redirect_stderr(seal_err):
            rc_seal = cli_main(["status", "--seal", "BAD_SEAL"])
        self.assertEqual(rc_seal, 2)
        self.assertTrue(seal_err.getvalue().strip())

        # --heal must NOT report HEALED when charter/beliefs hash still fails verification
        heal_out, heal_err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"COMPLIAHEAD_ROOT": str(self.ws)}), redirect_stdout(heal_out), redirect_stderr(heal_err):
            rc_heal = cli_main(["status", "--heal"])
        self.assertEqual(rc_heal, 1)
        heal_data = json.loads(heal_out.getvalue())
        self.assertEqual(heal_data["status"], "DRIFT_DETECTED")
        self.assertTrue(any(a.startswith("CHARTER_VERIFICATION_FAILED:") for a in heal_data["alerts"]))

        # MCP compliahead_status also returns structured drift alert instead of crashing
        mcp_resp = handle_jsonrpc_request(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "compliahead_status", "arguments": {}}},
            workspace_root=self.ws,
        )
        mcp_data = json.loads(mcp_resp["result"]["content"][0]["text"])
        self.assertTrue(any(a.startswith("CHARTER_VERIFICATION_FAILED:") for a in mcp_data["alerts"]), mcp_data)

    def test_studio_js_renders_all_gate_remediations_safely_and_syncs_tier(self) -> None:
        node = shutil.which("node")
        app_js = (ROOT / "apps/command_center/static/app.js").read_text(encoding="utf-8")
        cl_js = (ROOT / "apps/command_center/static/compliance_launch.js").read_text(encoding="utf-8")
        onb_js = (ROOT / "apps/command_center/static/onboarding.js").read_text(encoding="utf-8")

        if node:
            for rel in ("app.js", "compliance_launch.js", "onboarding.js"):
                chk = subprocess.run([node, "--check", str(ROOT / "apps/command_center/static" / rel)], capture_output=True, text=True, timeout=15)
                self.assertEqual(chk.returncode, 0, f"{rel}: {chk.stderr}")

            # Extract and execute showGatePreview with multiple remediations + duplicate + XSS string
            fn_start = app_js.index("function showGatePreview(data) {")
            fn_end = app_js.index("async function testPublication()", fn_start)
            fn_src = app_js[fn_start:fn_end]
            script = (
                "const els = { 'gate-decision-badge': { className: '', textContent: '' }, 'gate-guidance': { textContent: '' } };\n"
                "const document = { getElementById: (id) => els[id] || null };\n"
                "function setSafeText(id, txt) { if (els[id]) els[id].textContent = String(txt); }\n"
                + fn_src
                + "\nshowGatePreview({ allowed: false, is_publishing_command: true, blocking_reasons: ['R1', 'R2'], "
                "remediations: ['Remove secret key.', 'Remove CC-BY-NC license.', 'Remove secret key.', '<img src=x onerror=alert(1)>'] });\n"
                "console.log(JSON.stringify(els));\n"
            )
            proc = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=15, check=True)
            els = json.loads(proc.stdout.strip())
            guidance = els["gate-guidance"]["textContent"]
            self.assertEqual(
                guidance,
                "Remove secret key. · Remove CC-BY-NC license. · <img src=x onerror=alert(1)>",
            )
            self.assertEqual(els["gate-decision-badge"]["textContent"], "Preview · command held")

            fallback_script = (
                "const els = { 'gate-decision-badge': { className: '', textContent: '' }, 'gate-guidance': { textContent: '' } };\n"
                "const document = { getElementById: (id) => els[id] || null };\n"
                "function setSafeText(id, txt) { if (els[id]) els[id].textContent = String(txt); }\n"
                + fn_src
                + "\nshowGatePreview({ allowed: false, is_publishing_command: true, blocking_reasons: ['R1', 'R2', 'R1'], "
                "remediations: ['', '   '] });\n"
                "console.log(JSON.stringify(els));\n"
            )
            fb_proc = subprocess.run([node, "-e", fallback_script], capture_output=True, text=True, timeout=15, check=True)
            self.assertEqual(json.loads(fb_proc.stdout.strip())["gate-guidance"]["textContent"], "R1 · R2")

        self.assertIn("$('#stepper-tier-badge')", cl_js)
        self.assertIn("syncStepperTierBadge()", onb_js)
        self.assertIn('stData.covenant?.signed === true', onb_js)
        self.assertIn("initGovBtn.disabled = true", onb_js)


if __name__ == "__main__":
    unittest.main()
