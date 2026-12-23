"""Exercise real monitoring logic with synthetic providers and accelerated clocks."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests import test_creator_workflow
from apps.autopilot import live_monitor
from bootstrap import monitor_settings
from readiness import creator_endurance


class EnduranceTests(unittest.TestCase):
    def test_schedule_checks_detect_missed_or_extra_requests(self):
        for result in (True, False):
            with patch.object(creator_endurance, "due_at", return_value=result):
                with self.assertRaises(ValueError):
                    creator_endurance.schedule_week()

    def test_full_week_with_expiry_outage_policy_change_and_stop(self):
        test = test_creator_workflow.WorkflowTests()
        self.addCleanup(test.doCleanups)
        test.setUp()
        test.website()
        channel = test.channel()
        self.assertEqual(test.plan()["targets"], ["youtube", "website"])
        same = test.site.return_value.copy()
        test.site.side_effect = [OSError("offline"), same, dict.fromkeys(same, "a"*64),
                                 same, same, same, same]
        site_checks, channel_checks = [], []
        for n in range(1, 673):
            test.fixture.clock.return_value += 900
            channel.advance(900)
            channel.auth.refresh_monitor()
            live_monitor.tick(test.root)
            if test.site.call_count > len(site_checks):
                site_checks.append((n, monitor_settings.load(test.root)["site"]["status"]))
            if channel.api.call_count > len(channel_checks):
                channel_checks.append(n)
            if n == 4:
                self.assertEqual(test.plan()["targets"], ["website"])
            if n == 577:
                test.fixture.action("site_stop")
        self.assertEqual(channel_checks, [1, 2, 3])
        self.assertEqual(channel.auth.monitor_status()["status"], "expired")
        self.assertEqual(site_checks, [(96, "unavailable"), (97, "current"), (193, "changed"),
                                       (289, "current"), (385, "current"), (481, "current"), (577, "current")])
        self.assertEqual(test.site.call_count, creator_endurance.schedule_week()["scheduled_checks"])
        self.assertEqual(monitor_settings.load(test.root)["site"]["status"], "off")
        test.fixture.feed.assert_not_called()
        self.assertEqual(test.plan()["targets"], [])
