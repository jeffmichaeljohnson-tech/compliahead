"""Bounded suggestions and explicitly requested retries in local projects."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot import live_monitor
from apps.autopilot.os_service import persist_autopilot_state
from bootstrap import monitor_settings, policy_review
from bootstrap.jurisdiction_rules import DEFAULT_FACTS
from bootstrap.review_actions import next_steps
from platforms.agent_ecosystems.openai_agents_guardrail import OpenAIAgentsNomosGuardrail


class ReviewActions(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.agent = OpenAIAgentsNomosGuardrail(self.root, gate=object())

    def test_empty_when_current(self):
        self.assertEqual(next_steps({"status": "OBSERVED"}, dict(website="current", federal="current")), [])

    def test_only_fixed_text_and_targets(self):
        result = next_steps(dict(status="REVIEW", unavailable_sources=1, draft_count=1, external="sample text"),
                            dict(website="expired", new_rules=1, federal="unavailable", url="example.invalid"),
                            youtube="unavailable")
        self.assertEqual([item["code"] for item in result],
                         ["RESTORE_SOURCE", "REVIEW_VERSIONS", "REFRESH_SITE", "REVIEW_FTC",
                          "REFRESH_FTC", "RECONNECT_CHANNEL", "REVIEW_DRAFTS"])
        self.assertNotIn("example.invalid", str(result))
        self.assertNotIn("sample text", str(result))
        self.assertEqual(result[0]["priority"], "review")

    def test_no_agent_enrollment_or_acknowledgment(self):
        persist_autopilot_state(self.root, {"watch_scope": "all_files"})
        (self.root / "terms.md").write_text("Example local notice for the test project.")
        original = policy_review.update(self.root, dict(action="save", states=["MN"], revision=None,
                                        facts=dict(DEFAULT_FACTS, minnesota_update=True)))
        status = self.agent.policy_review_status()
        self.assertEqual([item["code"] for item in status["actions"]], ["REVIEW_VERSIONS", "REVIEW_DRAFTS"])
        for code in ("REVIEW_VERSIONS", "REVIEW_DRAFTS", "REFRESH_SITE", "REFRESH_FTC", "site_enable", {}):
            with self.assertRaises(PermissionError):
                self.agent.retry_policy_check(code)
        self.assertEqual(policy_review.snapshot(self.root), original)

    def test_explicit_retry_after_enabled_feed_failure(self):
        with patch("bootstrap.federal_register.fetch_ftc_rules", side_effect=OSError):
            live_monitor.update(self.root, dict(action="federal_enable", authorized=True, revision=None))
            live_monitor.tick(self.root)
        saved = monitor_settings.load(self.root)
        self.assertEqual(saved["federal"]["status"], "unavailable")
        sample = dict(number="2026-00001", date="2026-01-01",
                      url="https://www.federalregister.gov/documents/2026/01/01/2026-00001")
        with patch("bootstrap.federal_register.fetch_ftc_rules", return_value=[sample]) as fetch:
            self.assertIn("REFRESH_FTC", str(self.agent.policy_review_status()["actions"]))
            fetch.assert_not_called()
            with self.assertRaises(ValueError):
                self.agent.retry_policy_check("REFRESH_FTC")
            with patch("time.time", return_value=saved["federal"]["checked_at"]+31):
                result = self.agent.retry_policy_check("REFRESH_FTC")
                self.assertEqual(result["monitoring"]["federal"], "current")
                self.assertNotIn("REFRESH_FTC", str(result["actions"]))
                with self.assertRaises(PermissionError):
                    self.agent.retry_policy_check("REFRESH_FTC")
            self.assertNotIn(sample["url"], str(result))
            fetch.assert_called_once()

    def test_disabled_source_not_suggested_for_refresh(self):
        self.assertEqual(next_steps(dict(status="OBSERVED"), dict(website="off", paused=True))[0]["code"],
                         "WEBSITE_PAUSED")
        self.assertEqual(next_steps(dict(status="OBSERVED"), dict(website="unavailable", detached=True))[0]["code"],
                         "RESELECT_SITE")
