"""The observation labels are descriptive and contain no destination identifiers."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests import test_creator_workflow
from bootstrap.creator_pilot import observations
from bootstrap.website_monitor import ManifestResponse
from bootstrap.youtube_monitor import ChannelResponse


class PilotTests(unittest.TestCase):
    def setUp(self):
        self.case = case = test_creator_workflow.WorkflowTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.website()
        self.channel = case.channel()

    def check(self):
        result = self.case.run_checks(self.case.plan())
        self.assertIs(result["release_check_required"], True)
        return result["observations"]

    def test_simulated_and_then_cooldown(self):
        self.assertEqual(self.check(), dict(youtube="simulated", website="simulated"))
        self.assertEqual(self.check(), dict(youtube="unconfirmed", website="unconfirmed"))

    def test_transport_markers_in_synthetic_fixtures(self):
        self.case.site.return_value = ManifestResponse(self.case.site.return_value)
        self.channel.api.return_value = ChannelResponse(self.channel.api.return_value)
        self.assertEqual(self.check(), dict(youtube="matched", website="matched"))

    def test_changed_site_and_empty_channel_response(self):
        self.case.site.return_value = ManifestResponse.fromkeys(self.case.site.return_value, "a" * 64)
        self.channel.api.return_value = ChannelResponse(items=[])
        self.assertEqual(self.check(), dict(youtube="different", website="different"))

    def test_independent_error_is_not_reported_as_live(self):
        self.case.site.side_effect = OSError("offline")
        self.assertEqual(self.check(), dict(youtube="simulated", website="unconfirmed"))

    def test_reject_extra_fields_and_inconsistent_results(self):
        self.case.call(dict(action="check_sources", revision=self.case.plan()["revision"],
                            observations={"website":"matched"}), 400)
        self.case.site.assert_not_called()
        self.channel.api.assert_not_called()
        for count in [True, -1, 0, 2, None]:
            result = observations(dict(youtube=dict(source="youtube_api", selected=1, matched=count,
                                                    status="responded")), manifest_received=False)
            self.assertEqual(result, {"youtube": "unconfirmed"})
