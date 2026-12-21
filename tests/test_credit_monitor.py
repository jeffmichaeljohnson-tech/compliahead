"""Exercise automatic credit preparation without reading assets or contacting a provider."""
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot import live_monitor, credit_monitor
from bootstrap.attribution_library import AttributionLibrary
from bootstrap.creator_connections import CreatorConnections
from bootstrap.policy_review import agent_summary
from bootstrap.release_assets import EvidenceStatus, RightsEvidence


class CreditProject:
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.connections = CreatorConnections(self.root)
        self.library = AttributionLibrary(self.root)
        self.entry = RightsEvidence(EvidenceStatus.LICENSED, "sample", frozenset({"video"}),
                                    "Sample score", requires_attribution=True, account="sample-channel",
                                    destination="youtube_studio", asset_sha256="a"*64)
        self.channel = self.entry.destination, self.entry.account

    def rows(self, selection=None):
        return credit_monitor.snapshot(self.root, selection)["rows"]


class MonitorTests(CreditProject, unittest.TestCase):
    def test_empty_worker_creates_nothing(self):
        live_monitor.tick(self.root)
        self.assertFalse(self.rows())
        self.assertFalse((self.root / ".nomos42_data").exists())

    def test_background_preview_refresh_and_withdrawal(self):
        self.connections.select(*self.channel, enabled=True)
        self.library.record(self.entry)
        with patch.object(credit_monitor, "prepare_credits", wraps=credit_monitor.prepare_credits) as render:
            live_monitor.tick(self.root)
            render.assert_called_once()
            rows = self.rows()
            rows[0]["credits"].clear()
            self.assertEqual(self.rows()[0]["credits"], [self.entry.attribution])
            render.assert_called_once()
            self.library.withdraw(self.entry)
            self.assertFalse(self.rows())
            self.assertEqual(self.rows((self.entry.asset_sha256,))[0]["status"], "review")

    def test_fractional_expiry_rechecked_on_cached_row(self):
        self.connections.select(*self.channel, enabled=True)
        exp = 1800000000.750
        self.library.record(replace(self.entry, expires_at=datetime.fromtimestamp(exp, timezone.utc)))
        with patch("apps.autopilot.credit_monitor.time.time", return_value=exp-0.2) as clock:
            self.assertEqual(self.rows()[0]["status"], "prepared")
            clock.return_value = exp
            self.assertEqual(self.rows()[0]["reasons"], ["evidence_expired"])
            self.assertEqual(self.rows()[0]["credits"], [])
            status = agent_summary(self.root)
            self.assertEqual(status["media_credits"], {"prepared": 0, "review": 1})
            self.assertIn("REVIEW_CREDITS", [a["code"] for a in status["actions"]])
            for private in (self.entry.account, self.entry.asset_sha256, self.entry.attribution):
                self.assertNotIn(private, str(status))

    def test_independent_account_rows_and_disconnection(self):
        for key in (self.channel, ("website", "https://creator.example"), ("instagram", "shop")):
            self.connections.select(*key, enabled=True)
        self.library.record(self.entry)
        self.assertEqual(len(self.rows()), 1)
        reply = credit_monitor.snapshot(self.root, (self.entry.asset_sha256,))
        self.assertEqual(reply["unsupported"], 1)
        self.assertEqual({r["provider"]: r["status"] for r in reply["rows"]},
                         {"youtube_studio": "prepared", "website": "review"})
        self.connections.select(*self.channel, enabled=False)
        self.assertFalse(self.rows())
        self.assertNotIn("Sample score", str(self.rows((self.entry.asset_sha256,))))

    def test_corrupt_or_missing_library_cannot_return_saved_wording(self):
        self.connections.select(*self.channel, enabled=True)
        self.library.record(self.entry)
        self.assertEqual(self.rows()[0]["status"], "prepared")
        with patch.object(AttributionLibrary, "index", side_effect=OSError):
            live_monitor.tick(self.root)
            with self.assertRaises(OSError):
                self.rows()
            self.assertTrue(agent_summary(self.root)["media_credits"]["unavailable"])
