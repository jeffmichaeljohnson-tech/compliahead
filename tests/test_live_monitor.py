"""Scheduling, local-only status and website handoff checks in temporary projects."""
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot import live_monitor as live
from apps.autopilot.os_service import persist_autopilot_state
from bootstrap import monitor_settings as settings, policy_review, website_monitor
from bootstrap.creator_connections import CreatorConnections
from bootstrap.jurisdiction_rules import DEFAULT_FACTS
from bootstrap.policy_monitor import StaleReview


def rule(number):
    return dict(number=number, date="2026-01-01",
                url="https://www.federalregister.gov/documents/2026/01/01/" + number)


class LiveTests(unittest.TestCase):
    origin = "https://creator.example"

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.site = self.enterContext(patch("bootstrap.website_monitor.fetch_manifest"))
        self.feed = self.enterContext(patch("bootstrap.federal_register.fetch_ftc_rules"))
        self.now = int(time.time())
        self.clock = self.enterContext(patch("time.time", return_value=self.now))

    def action(self, name, **extra):
        state = settings.load(self.root)
        return live.update(self.root, dict(action=name, revision=state["revision"], **extra))

    def enroll(self):
        root = self.root
        persist_autopilot_state(root, {"installed": False, "watch_scope": "all_files"})
        for name in ("terms.md", "privacy.md"):
            (root / name).write_text("This is the sample document for " + name)
        result = policy_review.update(root, dict(action="save", revision=None, states=[], facts=DEFAULT_FACTS))
        policy_review.update(root, dict(action="acknowledge", review_id=result["review_id"]))
        self.connections = CreatorConnections(root)
        self.connections.select("website", self.origin, enabled=True)
        data = self.action("site_enable", origin=self.origin, authorized=True)
        self.docs = policy_review.website_documents(root)
        self.recon = dict(policy_documents=[dict(path=k, sha256=v) for k, v in self.docs.items()])
        self.site.return_value = website_monitor.local_hashes(self.docs)
        self.assertEqual(data["site"]["template"], self.site.return_value)
        self.assertIsNotNone(self.site.return_value)
        live.tick(root)
        self.site.assert_not_called()

    def reason(self):
        return policy_review.review_reason(self.root, self.recon, "website")

    def test_disabled_and_consent(self):
        live.tick(self.root)
        live.snapshot(self.root)
        self.assertFalse((self.root / ".nomos42_data").exists())
        for value in (False, 1, "true"):
            with self.assertRaises(PermissionError):
                self.action("federal_enable", authorized=value)
        with self.assertRaises(PermissionError):
            self.action("site_enable", authorized=True, origin=self.origin)
        self.site.assert_not_called()
        self.feed.assert_not_called()

    def test_daily_feed_retains_unseen_and_reports_gaps(self):
        self.action("federal_enable", authorized=True)
        first, second, third = map(rule, ["2026-00001", "2026-00002", "2026-00003"])
        self.feed.side_effect = [[first], [second, first], OSError(), [third]]
        live.tick(self.root)
        live.tick(self.root)
        self.assertEqual(self.feed.call_count, 1)
        self.assertFalse(live.snapshot(self.root)["federal"]["new"])
        self.clock.return_value += 86400
        live.tick(self.root)
        self.assertEqual(live.snapshot(self.root)["federal"]["new"], [second["number"]])
        self.clock.return_value += 86400
        live.tick(self.root)
        self.assertEqual(live.snapshot(self.root)["federal"]["status"], "unavailable")
        live.tick(self.root)
        self.assertEqual(self.feed.call_count, 3)
        self.clock.return_value += 900
        live.tick(self.root)
        self.assertTrue(live.snapshot(self.root)["federal"]["gap"])
        self.assertFalse(self.action("federal_seen")["federal"]["new"])
        self.action("federal_stop")
        self.clock.return_value += 86400
        live.tick(self.root)
        self.assertEqual(self.feed.call_count, 4)

    def test_stop_wins_over_delayed_result(self):
        self.action("federal_enable", authorized=True)
        def delayed():
            self.action("federal_stop")
            return [rule("2026-00001")]
        self.feed.side_effect = delayed
        live.tick(self.root)
        self.assertEqual(settings.load(self.root)["federal"], settings.initial()["federal"])

    def test_site_refresh_and_expiration(self):
        self.enroll()
        self.assertEqual(self.reason(), "CHECK_WEBSITE_UNAVAILABLE")
        self.assertEqual(self.action("site_check")["site"]["status"], "current")
        self.assertFalse(self.reason())
        with self.assertRaises(ValueError):
            self.action("site_check")
        self.clock.return_value += 172800
        self.assertEqual(self.reason(), "CHECK_WEBSITE_UNAVAILABLE")
        self.site.return_value = dict(self.site.return_value, terms_sha256="d"*64)
        live.tick(self.root)
        self.assertEqual(self.reason(), "CHECK_WEBSITE_VERSION")
        self.assertFalse(policy_review.review_reason(self.root, self.recon, "youtube_studio"))
        self.assertNotIn("creator.example", str(policy_review.agent_summary(self.root)))
        self.site.side_effect = OSError()
        self.clock.return_value += 86400
        live.tick(self.root)
        self.assertEqual(self.reason(), "CHECK_WEBSITE_UNAVAILABLE")
        self.action("site_stop")
        self.clock.return_value += 86400
        live.tick(self.root)
        self.assertEqual(self.site.call_count, 3)
        self.assertTrue(self.reason())
        self.connections.select("website", self.origin, enabled=False)
        self.assertFalse(self.reason())

    def test_selection_revocation_and_handoff(self):
        self.enroll()
        self.action("site_check")
        def handoff(account):
            return policy_review.release_context(self.root, "website", "website", handoff=True, account=account)
        self.assertTrue(handoff(self.origin)[0])
        with self.assertRaises(StaleReview):
            handoff("https://other.example")
        self.connections.select("website", self.origin, enabled=False)
        self.connections.select("website", self.origin, enabled=True)
        self.clock.return_value += 86400
        live.tick(self.root)
        self.assertEqual(self.site.call_count, 1)
        with self.assertRaises(StaleReview):
            handoff(self.origin)

    def test_changed_selection_while_checking(self):
        self.enroll()
        def disconnect(*args):
            self.connections.select("website", self.origin, enabled=False)
            return website_monitor.local_hashes(self.docs)
        self.site.side_effect = disconnect
        self.assertEqual(self.action("site_check")["site"]["status"], "unavailable")
        self.assertTrue(self.reason())

    def test_invalid_saved_state(self):
        self.enroll()
        path = self.root / ".nomos42_data/live-monitor/settings.json"
        path.write_text("{}")
        with self.assertRaises(ValueError):
            self.reason()
        self.assertEqual(policy_review.agent_summary(self.root)["status"], "UNAVAILABLE")
