"""Studio review actions using local synthetic policies and temporary folders."""
from pathlib import Path
import sys
import json
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot.os_service import persist_autopilot_state
from apps.command_center.server import CommandCenterStudio
from bootstrap.jurisdiction_rules import COVERED, DEFAULT_FACTS, STATE_NAMES, TOPICS
from bootstrap.project_installer import bootstrap_project
from bootstrap.release_decision import command_review


class PolicyRoutesTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        (self.root / "terms.md").write_text("Sample terms for this demonstration.")
        bootstrap_project(self.root, answers_override={
            "project_mode": "GREENFIELD", "actor_role": "deployer", "compliance_tier": "shield",
            "regulatory_tracks": ["iso_42001_42005_42006"], "regional_industry_packs": ["general_software"],
            "publishing_surfaces": ["git_push"], "commercial_publishing": True,
            "core_values_mode": "statutory_floor_only", "covenant_confirmation": "I ACCEPT",
        })
        persist_autopilot_state(self.root, {"installed": False, "watch_scope": "all_files"})
        self.studio = CommandCenterStudio(self.root)
        self.headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                        "X-CompliAhead-CSRF": self.studio.csrf_token}
        self.save = dict(action="save", states=["NV", "CO", "DC"], facts=DEFAULT_FACTS, revision=None)

    def request(self, body=None, expected=200, **headers):
        verb = "POST" if body is not None else "GET"
        code, _, raw = self.studio.dispatch_request(verb, "/api/policy-review", self.headers | headers,
                                                  json.dumps(body).encode() if body is not None else b"")
        self.assertEqual(code, expected, raw[:150])
        return json.loads(raw)

    def test_invalid_input_and_passive_view(self):
        with patch("bootstrap.policy_review.scan_target_project", side_effect=AssertionError):
            self.assertFalse(self.request()["enabled"])
            self.request(self.save, 403, **{"X-CompliAhead-CSRF": ""})
            self.request(None, 403, **{"Sec-Fetch-Site": "cross-site"})
            for change in (dict(states=["unknown"]), dict(facts={}), dict(approved=True),
                           dict(action="disable"), dict(baseline={}), dict(url="https://site.example")):
                self.request(self.save | change, 400)
            self.assertFalse(self.request()["enabled"])

    def test_save_acknowledge_and_gate_recheck(self):
        self.assertTrue(command_review(self.root, "git push")["allowed"])
        state = self.request(self.save)
        self.assertEqual(state["status"], "REVIEW")
        self.assertEqual(state["unsupported"], [])
        self.assertIn("NV", [row.get("jurisdiction") for row in state["guidance"]])
        self.assertFalse(command_review(self.root, "git push")["allowed"])
        self.assertTrue(command_review(self.root, "git status")["allowed"])
        ack = dict(action="acknowledge", review_id=state["review_id"])
        self.request(ack | dict(baseline=state["documents"]), 400)
        result = self.request(ack)
        self.assertEqual(result["status"], "OBSERVED")
        self.assertTrue(command_review(self.root, "git push")["allowed"])
        self.request(ack, 409)
        self.request(self.save, 409)
        (self.root / "terms.md").write_text("Updated after review")
        self.assertIn("CHECK_POLICY_VERSION", command_review(self.root, "git push")["blocking_reasons"])
        result = self.request(dict(action="scan", revision=result["revision"]))
        self.assertEqual(result["documents"][0]["event"], "changed")

    def test_all_states_and_district_round_trip_without_assuming_applicability(self):
        view = self.request(self.save | dict(states=list(STATE_NAMES)))
        self.assertEqual(view["unsupported"], [])
        self.assertCountEqual([r["id"] for r in view["regions"]], COVERED | {"US"})
        self.assertEqual(view["facts"], DEFAULT_FACTS)
        self.assertFalse(view["drafts"])
        confirmed = dict.fromkeys(DEFAULT_FACTS, True)
        saved = self.request(self.save | dict(states=["DC"], facts=confirmed, revision=view["revision"]))
        self.assertEqual(saved["unsupported"], [])
        self.assertEqual(saved["states"], sorted(STATE_NAMES))
        self.assertCountEqual([d["jurisdiction"] for d in saved["drafts"]], [t.jurisdiction for t in TOPICS])
        self.assertEqual(len({d["id"] for d in saved["drafts"]}), len(TOPICS))
        self.assertTrue(all(not d["approved"] and not d["complete"] for d in saved["drafts"]))
        self.assertEqual(self.request()["facts"], confirmed)

    def test_linked_version_requires_consent_and_fresh_review(self):
        state = self.request(self.save | dict(facts=dict(DEFAULT_FACTS, virginia_notice=True)))
        self.assertEqual(state["drafts"][0]["jurisdiction"], "VA")
        self.assertIn("VA", [r["id"] for r in state["regions"]])
        self.assertIn("youtube_studio", [p["id"] for p in state["providers"]])
        sample = self.root / "synced.md"
        sample.write_text("A sample source describing distribution.")
        payload = dict(action="link", kind="terms", target="youtube_studio", path=sample.name,
                       authorized=True, revision=state["revision"])
        self.request(payload, 403, **{"X-CompliAhead-CSRF": ""})
        self.request(payload | dict(authorized=False), 400)
        self.request(payload | dict(verdict="approved"), 400)
        self.request(payload | dict(path="https://example.org/terms"), 400)
        self.assertEqual(self.request()["sources"], [])
        result = self.request(payload)
        self.assertIn("distribution", result["sources"][0]["topics"])
        self.request(payload, 409)
        self.request(dict(action="acknowledge", review_id=result["review_id"]))
        sample.write_text("Current copy with an attribution clause.")
        self.assertIn("CHECK_SOURCE_VERSION", command_review(self.root, "git push")["blocking_reasons"])
        self.assertTrue(command_review(self.root, "git status")["allowed"])

    def test_invalid_local_state_blocks_publication(self):
        self.request(self.save)
        (self.root / ".nomos42_data/policy-review/state.json").write_text("invalid")
        self.request(None, 503)
        self.assertIn("CHECK_POLICY_UNAVAILABLE", command_review(self.root, "git push")["blocking_reasons"])
        self.assertTrue(command_review(self.root, "git status")["allowed"])

    def test_connector_delivery_does_not_edit_the_sealed_project(self):
        import time
        from bootstrap.policy_sources import ConnectorCopy
        from bootstrap.policy_review import receive_connector_copy
        from bootstrap.publish_gate import evaluate_project_publish_readiness
        start = self.request(self.save)
        self.request(dict(action="acknowledge", review_id=start["review_id"]))
        self.request(dict(action="receive_connector_copy", target="youtube_studio", authorized=True), 400)
        delivery = ConnectorCopy(self.root, "terms", "youtube_studio", 1, int(time.time())+300, True)
        before = receive_connector_copy(self.root, delivery, b"Sample terms for distribution.")
        for target in ("website", "tiktok_direct_post", "youtube_studio"):
            gate = evaluate_project_publish_readiness(self.root, destination=target)
            self.assertEqual(gate["blocking_reasons"], ["CHECK_SOURCE_VERSION"] if target == "youtube_studio" else [])
        self.request(dict(action="acknowledge", review_id=before["review_id"]))
        self.assertTrue(evaluate_project_publish_readiness(self.root, destination="youtube_studio")["allowed"])
