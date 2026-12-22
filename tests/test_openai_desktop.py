"""Run the packaged stdio process without site packages or an installed creator kit."""
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.build_openai_submission import assemble, verify
from readiness.openai_submission import NAME


def request(tool, **args):
    return dict(id=1, jsonrpc="2.0", method="tools/call", params=dict(name=tool, arguments=args))


class DesktopTools(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blob = assemble()

    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.project = self.base / "Test project"
        self.project.mkdir()
        self.plugin = self.base / "Unpacked plugin"
        with ZipFile(BytesIO(self.blob)) as z:
            z.extractall(self.plugin)
            self.server = json.loads(z.read("mcp.json"))["mcpServers"][NAME]

    def exchange(self, calls, *, cwd=None, **values):
        env = {key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR") if key in os.environ}
        env.update(dict.fromkeys(("HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP"), str(self.base)))
        env.update(PATH=os.defpath, **values)
        data = "".join((s if isinstance(s, str) else json.dumps(s)) + "\n" for s in calls)
        args = [s.replace("${PLUGIN_ROOT}", str(self.plugin)) for s in self.server["args"]]
        proc = subprocess.run([sys.executable, *args], cwd=cwd or self.project, env=env, text=True,
                              input=data, capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr[-300:])
        self.assertFalse((self.plugin / ".nomos42_data").exists())
        return [json.loads(line) for line in proc.stdout.splitlines()]

    def test_rebuilt_zip_with_saved_credits_and_no_site_packages(self):
        result = verify(self.blob)
        self.assertTrue(result["local_readiness"])
        self.assertEqual(result["tools"], 9)

    def test_discovery_without_a_project_does_not_make_one(self):
        hello, listing, refused = self.exchange([
            dict(jsonrpc="2.0", id=1, method="initialize"),
            dict(jsonrpc="2.0", method="notifications/initialized"),
            dict(jsonrpc="2.0", id=2, method="tools/list"),
            request("compliahead_scan_content", content_text="sample")])
        self.assertIn("COMPLIAHEAD_WORKSPACE_ROOT", hello["result"]["instructions"])
        hints = {tool["name"]: tool["annotations"] for tool in listing["result"]["tools"]}
        self.assertEqual(len(hints), 9)
        self.assertTrue(hints["compliahead_readiness_status"]["readOnlyHint"])
        self.assertTrue(hints["compliahead_status"]["destructiveHint"])
        self.assertTrue(hints["compliahead_autopilot_binder"]["destructiveHint"])
        self.assertEqual(refused["error"]["code"], -32000)
        self.assertEqual(list(self.project.iterdir()), [])

    def test_explicit_host_project_and_invalid_input(self):
        (self.project / "bootstrap.py").write_text('raise RuntimeError("project was imported")')
        requests = [request("compliahead_status"), request("compliahead_list_pending_tickets"),
                    request("compliahead_status", auto_restore="false"),
                    request("compliahead_scan_content", content_text=7), request("unknown"),
                    '{"method":"tools/call","method":"tools/list","id":3}', {"id":4, "method":"ping"}]
        rows = self.exchange(requests, cwd=self.plugin, COMPLIAHEAD_WORKSPACE_ROOT=str(self.project))
        self.assertFalse(json.loads(rows[0]["result"]["content"][0]["text"])["bootstrapped"])
        self.assertEqual(json.loads(rows[1]["result"]["content"][0]["text"])["pending_tickets"], [])
        self.assertEqual([row["error"]["code"] for row in rows[2:6]], [-32602]*3 + [-32700])
        self.assertEqual(rows[-1]["result"], {})
        self.assertFalse((self.project / ".nomos42_data").exists())


    def test_nine_tools_on_disposable_project(self):
        from apps.autopilot.os_service import persist_autopilot_state
        from bootstrap.project_installer import bootstrap_project
        from unittest.mock import patch
        with patch.dict(os.environ, dict.fromkeys(("HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP"), str(self.base))):
            bootstrap_project(self.project, answers_override=dict(
                actor_role="creator", compliance_tier="builder", project_mode="GREENFIELD",
                regional_industry_packs=["general_software", "creator_c2pa_shield"],
                core_values_mode="statutory_floor_only", covenant_confirmation="I ACCEPT"))
            persist_autopilot_state(self.project, dict(installed=False, watch_scope="all_files"))
        # The command is data for the checker. No program for publishing is invoked.
        scan = request("compliahead_scan_content", tool_name="Bash", content_text="npm publish")
        before, = self.exchange([scan])
        def payload(reply):
            return json.loads(reply["result"]["content"][0]["text"])
        self.assertTrue(payload(before)["allowed"])
        (self.project / "clip.wav").write_bytes(b"sample")
        responses = self.exchange([
            request("compliahead_readiness_status"), request("compliahead_status"), scan,
            request("compliahead_export_evidence", format="oscal"),
            request("compliahead_autopilot_binder", refresh=True),
            request("compliahead_verify_binder", binder_path="missing.zip"),
            request("compliahead_brand_sync_check"),
            request("compliahead_spool_stepup", action_summary="Temporary sample", semantic_target="sample-check"),
            request("compliahead_list_pending_tickets")])
        self.assertEqual([r["result"]["isError"] for r in responses], [False]*5 + [True] + [False]*3)
        ready, status, check, export, binder, missing, brand, ticket, pending = map(payload, responses)
        self.assertIn("policy_review", ready)
        self.assertFalse(ready["ok"])
        self.assertTrue(ready["missing_files"])
        self.assertIn("alerts", status)
        self.assertFalse(check["allowed"])
        self.assertEqual(check["publication"]["status"], "HELD")
        self.assertIn("GATE_4_UNSIGNED_SYNTHETIC_MEDIA", check["publication"]["reasons"])
        self.assertIn("assessment-results", export)
        self.assertEqual(binder["status"], "SCAN_COMPLETE")
        self.assertFalse(missing["verified"])
        self.assertEqual((brand["checked_count"], brand["repo_checkout_detected"]), (0, False))
        self.assertEqual(ticket["status"], "SPOOLED")
        self.assertIn(ticket["ticket_id"], json.dumps(pending["pending_tickets"]))

    def test_invalid_selection_cannot_fall_back_to_configured_cwd(self):
        (self.project / ".nomos42_data").mkdir()
        for bad in ("", ".", "/", str(self.plugin), str(self.base), str(self.base / "gone")):
            with self.subTest(bad=bad):
                row, = self.exchange([request("compliahead_status")], COMPLIAHEAD_WORKSPACE_ROOT=bad)
                self.assertEqual(row["error"]["code"], -32000)
        row, = self.exchange([request("compliahead_status")], COMPLIAHEAD_ROOT=str(self.project),
                             NOMOS_WORKSPACE_ROOT=str(self.base))
        self.assertEqual(row["error"]["code"], -32000)
