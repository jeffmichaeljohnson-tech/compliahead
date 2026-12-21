"""Interface parity tests in a temporary project. No command under review is executed."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.autopilot.os_service import persist_autopilot_state
from apps.command_center.server import CommandCenterStudio
from bootstrap.project_installer import bootstrap_project
from bootstrap.publish_gate import evaluate_project_publish_readiness
from bootstrap.release_decision import (
    DestinationGrant, Release, Review, Rule, assess, command_review, review_project, prepare_delivery, dispatch_delivery,
)
from bootstrap.release_assets import Asset, AssetOption, EvidenceIndex, RightsEvidence, EvidenceStatus
from mcp.nomos_mcp_server import handle_jsonrpc_request
from platforms.agent_ecosystems.openai_agents_guardrail import OpenAIAgentsNomosGuardrail
from platforms.agent_ecosystems.remote_mcp_apps_server import RemoteMcpAppsGateway
from platforms.codex_plugin.scripts.hook_runner import run_hook_event


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.ws = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.studio = CommandCenterStudio(self.ws)

    def setup_project(self, tier="shield"):
        bootstrap_project(self.ws, answers_override={
            "project_mode": "GREENFIELD", "actor_role": "deployer", "compliance_tier": tier,
            "regulatory_tracks": ["iso_42001_42005_42006"], "regional_industry_packs": ["general_software"],
            "publishing_surfaces": ["git_push"], "commercial_publishing": True,
            "core_values_mode": "statutory_floor_only", "covenant_confirmation": "I ACCEPT",
        })
        persist_autopilot_state(self.ws, {"installed": False, "watch_scope": "all_files"})
        self.remote = RemoteMcpAppsGateway(workspace_root=self.ws)
        self.agents = OpenAIAgentsNomosGuardrail(self.ws)

    def studio_check(self, cmd, expected=200, **extra):
        headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                   "X-CompliAhead-CSRF": self.studio.csrf_token}
        code, _, raw = self.studio.dispatch_request("POST", "/api/compliance-gate/evaluate", headers,
                                                  json.dumps(dict(command_line=cmd, **extra)).encode())
        self.assertEqual(code, expected)
        return json.loads(raw)

    def rpc(self, name, args, *, remote=True):
        req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}
        reply = self.remote.dispatch_mcp_jsonrpc(req) if remote else handle_jsonrpc_request(req, self.ws)
        result = reply["result"]
        self.assertFalse(result["isError"])
        return json.loads(result["content"][0]["text"])

    def compare(self, command, expected):
        with self.subTest(command=command, expected=expected):
            self.assertIs(evaluate_project_publish_readiness(self.ws, command)["allowed"], expected)
            self.assertIs(self.studio_check(command)["allowed"], expected)
            self.assertIs(self.agents.check_command(command)["allowed"], expected)
            self.assertIs(self.rpc("verify_publish_readiness", {"target_command": command})["ready"], expected)
            args = {"content_text": command, "tool_name": "bash"}
            self.assertIs(self.rpc("run_compliance_check", args)["allowed"], expected)
            self.assertIs(self.rpc("compliahead_scan_content", args, remote=False)["allowed"], expected)
            rc, hook = run_hook_event("pre-tool", {"tool_name":"Bash", "tool_input":{"command":command}}, self.ws)
            self.assertEqual(rc, 0 if expected else 2)
            self.assertIs(hook["continue"], expected)

    def test_agent_review_is_cached_and_omits_private_details(self):
        from bootstrap.jurisdiction_rules import DEFAULT_FACTS
        from bootstrap.policy_review import update
        from bootstrap.policy_monitor import PolicyMonitor
        (self.ws / "private-example").mkdir()
        (self.ws / "private-example/terms.md").write_text("Synthetic terms about distribution.")
        self.setup_project()
        state = update(self.ws, dict(action="save", states=["NV", "DC"], facts=DEFAULT_FACTS, revision=None))
        self.assertEqual(state["unsupported"], [])
        original = PolicyMonitor(self.ws).read()
        with patch("bootstrap.policy_review.scan_target_project", side_effect=AssertionError):
            summary = self.agents.policy_review_status()
            self.assertEqual(summary["status"], "REVIEW")
            self.assertEqual(summary["changed_documents"], 1)
            self.assertEqual(summary["unsupported_regions"], 0)
            for name, call in (("get_readiness_summary", self.remote.dispatch_mcp_jsonrpc),
                               ("compliahead_readiness_status", lambda req: handle_jsonrpc_request(req, self.ws))):
                result = call({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": name, "arguments": {}}})["result"]
                self.assertEqual(result["structuredContent"], {"policy_review": summary})
                self.assertEqual(json.loads(result["content"][0]["text"])["policy_review"], summary)
                for item in ("private-example", "Synthetic terms", state["review_id"], "NV", "DC",
                             "Nevada", "District of Columbia", "sha256"):
                    self.assertNotIn(item, str(result["structuredContent"]))
        self.assertEqual(PolicyMonitor(self.ws).read(), original)

    def test_same_publication_decisions_and_independent_edit(self):
        self.setup_project()
        self.compare("git push", True)
        self.compare("youtube-upload clip.y4m", False)
        self.compare("git push && social-upload clip.y4m", False)
        self.compare("git push", True)
        (self.ws / "site").mkdir()
        persist_autopilot_state(self.ws, {"watch_scope": "workspace_only",
                                          "onboarding_profile": {"selected_folders": ["site"]}})
        with patch("bootstrap.publish_gate.scan_target_project", side_effect=AssertionError), \
             patch("platforms.agent_ecosystems.mcp_jsonrpc_router.compute_project_tree_sha256", side_effect=AssertionError):
            self.compare("git push", False)
            self.assertFalse(self.rpc("check_compliance_gaps", {"target_path": "site"})["ready"])
            self.assertEqual(self.agents.check_command("git status")["status"], "NOT_A_RELEASE")
            self.assertFalse(self.rpc("verify_publish_readiness", {"target_command": "git status"})["ready"])
            self.assertEqual(run_hook_event("pre-tool", {"tool_name": "Bash",
                             "tool_input": {"command": "git status"}}, self.ws)[0], 0)
        persist_autopilot_state(self.ws, {"installed": False, "watch_scope": "all_files"})
        self.compare("git push", True)

    def test_tree_digest_requires_complete_read(self):
        from bootstrap.publish_command_detector import compute_project_tree_sha256
        with self.assertRaises(OSError):
            compute_project_tree_sha256(self.ws / "missing")
        file = self.ws / "example.txt"
        file.write_text("synthetic")
        import os
        original = os.lstat

        def restricted(path, *args, **kwargs):
            if path == file:
                raise PermissionError("Synthetic read error")
            return original(path, *args, **kwargs)

        with patch("bootstrap.publish_command_detector.os.lstat", side_effect=restricted), \
             self.assertRaises(PermissionError):
            compute_project_tree_sha256(self.ws)

    def test_folder_change_during_review_stops_tree_read(self):
        self.setup_project()
        router = "platforms.agent_ecosystems.mcp_jsonrpc_router."

        def narrow(*args, **kwargs):
            persist_autopilot_state(self.ws, {"watch_scope": "workspace_only",
                                              "onboarding_profile": {"selected_folders": []}})
            return {"allowed": True, "is_publishing_command": True, "status": "CHECKED",
                    "blocking_reasons": []}

        for tool, check in (("verify_publish_readiness", "command_review"),
                            ("check_compliance_gaps", "evaluate_project_publish_readiness")):
            persist_autopilot_state(self.ws, {"watch_scope": "all_files"})
            with patch(router + check, side_effect=narrow) as review, \
                 patch(router + "compute_project_tree_sha256") as tree:
                result = self.rpc(tool, {})
                review.assert_called_once()
                tree.assert_not_called()
                self.assertFalse(result["ready"])
                self.assertIsNone(result["tree_sha256"])

    def test_older_request_cannot_weaken_the_active_mode(self):
        self.setup_project()
        self.assertFalse(self.studio_check("git push", 403, compliance_mode="skip")["allowed"])
        self.assertFalse(self.studio_check("git push", 400, payload_text="x" * 16385)["allowed"])
        self.assertFalse(self.studio_check("git push", 400, log_worm="false")["allowed"])
        self.assertFalse(self.studio_check(" " * 16500 + "git push", 400)["allowed"])

    def test_unreadable_source_and_check_error_hold_the_action(self):
        self.setup_project()
        target = self.ws / "site.py"
        target.write_text("sample = True")
        original = Path.read_text

        def read(path, *args, **kwargs):
            if path == target:
                raise PermissionError("Synthetic unreadable file")
            return original(path, *args, **kwargs)

        with patch.object(Path, "read_text", read):
            result = command_review(self.ws, "git push")
            self.assertFalse(result["allowed"])
            self.assertTrue(any(s.startswith("SCAN_INCOMPLETE") for s in result["blocking_reasons"]))
        with patch("bootstrap.publish_gate.scan_target_project", side_effect=OSError):
            self.assertFalse(command_review(self.ws, "git push")["allowed"])
            self.assertFalse(self.studio_check("git push", 503)["allowed"])
            self.assertTrue(command_review(self.ws, "git status")["allowed"])

    def test_platform_copies_and_hidden_text_cannot_supply_project_notices(self):
        (self.ws / "example.py").write_text("import openai")
        self.setup_project("builder")
        vendor = self.ws / "policies/platforms/youtube_studio"
        vendor.mkdir(parents=True)
        for name in ("terms.md", "privacy.md"):
            (vendor / name).write_text("Sample vendor privacy and personal data description for automated AI.")
        def needs_review():
            result = command_review(self.ws, "git push")
            self.assertEqual(result["status"], "HELD")
            return any(reason.startswith("GATE_5_") for reason in result["blocking_reasons"])
        self.assertTrue(needs_review())
        (self.ws / "privacy-notice.html").write_text(
            "<script>AI privacy and personal data</script><p>Sample project introduction</p>")
        (self.ws / "terms-of-use.md").write_text("This sample project uses automated AI features.")
        self.assertTrue(needs_review())
        (self.ws / "privacy-notice.html").write_text("<p>Sample AI project personal data handling.</p>")
        self.assertFalse(needs_review())

    def test_status_is_passive_and_project_check_is_mandatory(self):
        with patch("apps.command_center.compliance_mode_routes.evaluate_mode_aware_gate", side_effect=AssertionError):
            code, _, data = self.studio.dispatch_request("GET", "/api/compliance-mode")
            self.assertEqual(code, 200)
            info = json.loads(data)
            self.assertFalse(info["audit_ready_realtime"])
            self.assertIsNone(info["readiness_score_pct"])
            self.assertEqual(info["compliance_mode"], "builder")
        release = Release("fixture", "one", "video", "demo", "general", "public", "", "now", b"sample")
        now = int(time.time())
        review = Review("creator", "solo_owner", "1", release.fingerprint(), now + 600,
                        (Rule("permission", "required", True),))
        before = assess(release, review_project(self.ws, release, review), now)
        self.assertEqual(before.reasons, ("PROJECT_GATE",))
        self.setup_project()
        self.assertEqual(assess(release, review_project(self.ws, release, review), now).status, "eligible")

    def test_rebuild_before_handoff_checks_asset_and_team_permissions(self):
        self.setup_project()
        start = datetime.now(timezone.utc)
        original = AssetOption(Asset("clip.au", b"original"), RightsEvidence(EvidenceStatus.CONFLICT, "pending"))
        alternate = AssetOption(Asset("other.au", b"alternative"), RightsEvidence(
            EvidenceStatus.LICENSED, "fixture", frozenset({"video"}), account="demo",
            expires_at=start + timedelta(minutes=5), requires_attribution=True, attribution="Test credit"))
        action = Release("sample", "scheduled", "video", "demo", "general", "public", "", "now", original.asset.data)
        def rules(outgoing):
            return Review("creator", "team_publisher", "rev1", outgoing.fingerprint(),
                          int(start.timestamp()) + 600, (Rule("team_rule", "organization", True),))

        def source():
            return action, original, (alternate,)

        approved = prepare_delivery(self.ws, *source(), rules)
        self.assertEqual(approved.decision.status, "eligible")
        self.assertTrue(approved.substituted)
        self.assertIn(b"Test credit", approved.release.content)
        send = Mock(return_value=True)
        expired = replace(alternate, evidence=replace(alternate.evidence, expires_at=start))
        revised = replace(alternate, evidence=replace(alternate.evidence, reference="updated"))
        edited = replace(original, asset=Asset("clip.au", b"creator edit"))
        for current in (lambda: (action, original, (expired,)),
                        lambda: (action, original, (revised,)),
                        lambda: (replace(action, content=b"creator edit"), original, (alternate,)),
                        lambda: (replace(action, content=edited.asset.data), edited, (alternate,)),
                        lambda: (replace(action, account="other"), original, (alternate,))):
            self.assertEqual(dispatch_delivery(self.ws, approved, current, rules, send).status, "held")
        def removed_role(outgoing):
            return replace(rules(outgoing), role="viewer")
        self.assertEqual(dispatch_delivery(self.ws, approved, source, removed_role, send).status, "held")
        send.assert_not_called()
        self.assertEqual(dispatch_delivery(self.ws, approved, source, rules, send).status, "accepted")
        self.assertEqual(dispatch_delivery(self.ws, approved, source, rules, send).status, "held")
        send.assert_called_once_with(approved.release.envelope())

    def test_account_permission_and_attribution_are_independent_at_delivery(self):
        self.setup_project()
        channel = dict(destination="youtube_studio", account="demo-channel")
        clip = Asset("clip.au", b"sample audio")
        credit = RightsEvidence(EvidenceStatus.LICENSED, "sample license", frozenset({"video"}),
                                "Sample credit", requires_attribution=True, asset_sha256=clip.digest, **channel)
        records = (credit,)
        action = Release("fixture", "first", "video", channel["account"], "general", "public",
                         "", "now", clip.data, channel["destination"])
        deadline = int(time.time()) + 600
        permission = DestinationGrant(channel["destination"], action.project, "creator", action.route,
                                      action.account, action.audience, action.visibility, "publish", "v1", deadline)

        def source():
            return action, EvidenceIndex(records).lookup(clip, action.route, **channel), ()

        def policy(outgoing):
            return Review("creator", "solo_owner", "v1", outgoing.fingerprint(), deadline,
                          (Rule("platform_check", "platform", True),), grant=permission)

        expected = prepare_delivery(self.ws, *source(), policy)
        self.assertEqual(expected.decision.status, "eligible")
        send = Mock(return_value=True)
        saved = permission
        permission = None
        self.assertEqual(dispatch_delivery(self.ws, expected, source, policy, send).status, "held")
        permission = saved
        for records in ((), (replace(credit, status=EvidenceStatus.CONFLICT),),
                        (replace(credit, attribution="Revised"),), (replace(credit, account="other"),)):
            self.assertEqual(dispatch_delivery(self.ws, expected, source, policy, send).status, "held")
        send.assert_not_called()
        records = (credit,)
        self.assertEqual(dispatch_delivery(self.ws, expected, source, policy, send).status, "accepted")
        send.assert_called_once_with(expected.release.envelope())
        self.assertIn(b"Sample credit", expected.release.content)

    def test_preview_screen_avoids_broad_reads(self):
        with patch("bootstrap.publish_gate.scan_target_project", side_effect=AssertionError):
            self.assertTrue(self.studio_check("git status")["allowed"])
            self.assertFalse(self.studio_check("git push", 409)["allowed"])
            code, _, _ = self.studio.dispatch_request("GET", "/api/readiness-live?cmd=" + "a" * 16385)
            self.assertEqual(code, 400)
