"""Exercise launch choices with temporary Studio projects and local senders."""
from dataclasses import replace
from io import BytesIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests import test_connected_release as fixtures
from bootstrap.connected_release import SourceAsset
from bootstrap.launch_preflight import DestinationPlan, deliver_selected, preflight
from bootstrap.release_assets import EvidenceStatus, RightsEvidence


class LaunchPreflightTests(unittest.TestCase):
    def setUp(self):
        self.project = fixtures.ConnectedTests()
        self.addCleanup(self.project.doCleanups)
        self.project.setUp()
        self.host = self.project.connected
        self.youtube = self.project.channel
        self.video = DestinationPlan(*self.youtube, self.project.source)
        self.sender = self.project.sender

    def add_destination(self, key, description=""):
        provider, account = key
        self.host.connections.select(*key, enabled=True)
        self.project.host.return_value += (replace(self.project.access, provider=provider, account=account),)
        draft = replace(self.project.draft, destination=provider, account=account, description=description,
                        route="website" if provider == "website" else "video")
        return DestinationPlan(*key, Mock(return_value=(draft, SourceAsset(self.project.asset), ())))

    def record_video(self, key, credit=""):
        evidence = RightsEvidence(EvidenceStatus.LICENSED, "sample reference", frozenset({"video"}),
                                  credit, requires_attribution=bool(credit), destination=key[0],
                                  account=key[1], asset_sha256=self.project.asset.digest)
        self.host.library.record(evidence)
        return evidence

    def test_website_without_evidence_does_not_hold_youtube(self):
        site = ("website", "https://sample.example")
        plans = (self.add_destination(site), self.video)
        site_sender = Mock(return_value=True)
        with patch.object(self.host, "dispatch", wraps=self.host.dispatch) as dispatch:
            preview = preflight(self.host, plans)
            dispatch.assert_not_called()
        self.assertEqual(preview[0].decision.status, "held")
        self.assertEqual(preview[0].decision.reasons, ("unresolved",))
        self.assertIsNone(preview[0].delivery)
        self.assertEqual(preview[1].decision.status, "eligible")
        outcomes = deliver_selected(self.host, plans, preview, {site: site_sender, self.youtube: self.sender})
        self.assertEqual(outcomes[0].decision, preview[0].decision)
        self.assertEqual(outcomes[1].decision.status, "accepted")
        site_sender.assert_not_called()
        self.sender.assert_called_once_with(preview[1].delivery.release.envelope())

    def test_sender_cannot_expand_selection_during_delivery(self):
        second = ("tiktok_direct_post", "second")
        plans = (self.video, self.add_destination(second))
        self.record_video(second)
        preview = self.host.preflight(plans)
        self.assertEqual([row.decision.status for row in preview], ["eligible", "eligible"])
        extra = Mock(return_value=True)
        def first(payload):
            senders[second] = extra
            return True
        senders = {self.youtube: first}
        results = self.host.deliver_selected(plans, preview, senders)
        self.assertEqual(results[0].decision.status, "accepted")
        self.assertEqual(results[1].decision.reasons, ("NOT_SELECTED",))
        extra.assert_not_called()

    def test_exact_credit_added_once_and_accounts_matched_by_key(self):
        first = ("tiktok_direct_post", "first")
        second = ("tiktok_direct_post", "second")
        credit = "Sample audio – take 2\nVersion A"
        expected = "Original description\n\n" + credit
        plans = (self.add_destination(first, "Original description"), self.add_destination(second, expected))
        self.record_video(first, credit)
        self.record_video(second, credit)
        preview = preflight(self.host, plans)
        self.assertEqual([row.decision.status for row in preview], ["eligible", "eligible"])
        senders = {second: Mock(return_value=True), first: Mock(return_value=True)}
        outcomes = deliver_selected(self.host, plans[::-1], preview, senders)
        self.assertEqual([row.decision.status for row in outcomes], ["accepted", "accepted"])
        for key, row in zip((first, second), preview):
            senders[key].assert_called_once_with(row.delivery.release.envelope())
            header, content = senders[key].call_args.args[0].split(b"\n", 1)
            fields = json.loads(header)
            self.assertEqual((fields["destination"], fields["account"]), key)
            self.assertEqual(fields["description"], expected)
            with ZipFile(BytesIO(content)) as archive:
                self.assertEqual(archive.read("ATTRIBUTION.txt"), credit.encode())
                self.assertEqual(archive.read(self.project.asset.name), self.project.asset.data)

    def test_replaced_evidence_requires_review_even_for_identical_envelopes(self):
        key = ("tiktok_direct_post", "demo")
        plans = (self.add_destination(key), self.video)
        original = self.record_video(key, "Sample credit")
        preview = preflight(self.host, plans)
        self.assertEqual([row.decision.status for row in preview], ["eligible", "eligible"])
        self.host.library.withdraw(original)
        self.host.library.record(replace(original, reference="new reference"))
        fresh = preflight(self.host, plans)
        self.assertEqual(fresh[0].decision.status, "eligible")
        self.assertEqual(preview[0].delivery.release.envelope(), fresh[0].delivery.release.envelope())
        other = Mock(return_value=True)
        results = deliver_selected(self.host, plans, preview, {key: other, self.youtube: self.sender})
        self.assertEqual([row.decision.status for row in results], ["held", "accepted"])
        other.assert_not_called()
        self.sender.assert_called_once_with(preview[1].delivery.release.envelope())
        renewed = deliver_selected(self.host, plans, fresh, {key: other})
        self.assertEqual(renewed[0].decision.status, "accepted")
        other.assert_called_once_with(fresh[0].delivery.release.envelope())

    def test_disabled_selection_and_revoked_access_are_rechecked(self):
        plans = (self.video,)
        preview = preflight(self.host, plans)
        self.assertEqual(preview[0].decision.status, "eligible")
        for grants in ((), (replace(self.project.access, permission="read"),)):
            self.project.host.return_value = grants
            result, = deliver_selected(self.host, plans, preview, {self.youtube: self.sender})
            self.assertEqual(result.decision.status, "held")
            self.assertEqual(result.decision.reasons, ("DESTINATION_PERMISSION_REQUIRED",))
        self.project.host.return_value = (self.project.access,)
        self.host.connections.select(*self.youtube, enabled=False)
        result, = deliver_selected(self.host, plans, preview, {self.youtube: self.sender})
        self.assertEqual(result.decision.status, "held")
        self.sender.assert_not_called()

    def test_unselected_account_is_not_reloaded_or_reserved_and_replay_is_held(self):
        second = ("youtube_studio", "other")
        other_plan = self.add_destination(second)
        self.record_video(second)
        plans = (self.video, other_plan)
        preview = preflight(self.host, plans)
        self.assertEqual([row.decision.status for row in preview], ["eligible", "eligible"])
        other_plan.source.reset_mock()
        result = deliver_selected(self.host, plans, preview, {self.youtube: self.sender})
        self.assertEqual(result[0].decision.status, "accepted")
        self.assertEqual(result[1].decision.reasons, ("NOT_SELECTED",))
        other_plan.source.assert_not_called()
        other = Mock(return_value=True)
        again = deliver_selected(self.host, plans, preview, {self.youtube: self.sender, second: other})
        self.assertEqual(again[0].decision.status, "held")
        self.assertEqual(again[0].decision.reasons, ("ALREADY_RESERVED",))
        self.assertEqual(again[1].decision.status, "accepted")
        self.sender.assert_called_once_with(preview[0].delivery.release.envelope())
        other.assert_called_once_with(preview[1].delivery.release.envelope())

    def test_valid_account_cannot_use_another_accounts_source_or_review(self):
        second = ("youtube_studio", "other")
        other_plan = self.add_destination(second)
        self.record_video(second)
        plans = (self.video, other_plan)
        preview = preflight(self.host, plans)
        self.assertEqual([row.decision.status for row in preview], ["eligible", "eligible"])
        changed = replace(self.video, source=other_plan.source)
        self.assertEqual(preflight(self.host, (changed,))[0].decision.status, "held")
        result = deliver_selected(self.host, (changed, other_plan), preview, {self.youtube: self.sender})
        self.assertEqual(result[0].decision.status, "held")
        switched = replace(preview[1], account=self.youtube[1])
        result = deliver_selected(self.host, plans, (switched, preview[1]), {self.youtube: self.sender})
        self.assertEqual(result[0].decision.reasons, ("SELECTION_CHANGED",))
        self.sender.assert_not_called()

    def test_ambiguous_choices_and_unknown_senders_are_rejected_before_dispatch(self):
        with self.assertRaises(ValueError):
            preflight(self.host, (self.video, self.video))
        plans = (self.video,)
        preview = preflight(self.host, plans)
        self.assertEqual(preview[0].decision.status, "eligible")
        with self.assertRaises(ValueError):
            deliver_selected(self.host, plans, preview * 2, {self.youtube: self.sender})
        with self.assertRaises(ValueError):
            deliver_selected(self.host, plans, preview, {self.youtube: self.sender, ("website", "other"): Mock()})
        self.sender.assert_not_called()
