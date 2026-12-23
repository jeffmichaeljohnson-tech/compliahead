"""Verify conditional platform checks using a synthetic project and in-memory sender."""
from dataclasses import replace
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap import distribution_rules
from bootstrap.jurisdiction_rules import DEFAULT_FACTS
from bootstrap.policy_review import release_context, update
from bootstrap.release_decision import Rule
from tests import test_connected_release as fixture


class DistributionTests(unittest.TestCase):
    def setUp(self):
        self.case = fixture.ConnectedTests()
        self.addCleanup(self.case.doCleanups)
        self.case.setUp()
        self.root = self.case.root
        self.revision = None

    def choose(self, **answers):
        result = update(self.root, dict(action="save", states=[], facts=DEFAULT_FACTS | answers,
                                        revision=self.revision))
        self.revision = result["revision"]
        return result

    def test_question_does_not_grant_or_require_a_platform_check(self):
        for answer in (None, False):
            view = self.choose(endorsement=True, youtube_paid_promotion=answer)
            self.assertEqual([d["jurisdiction"] for d in view["drafts"]], ["US"])
            self.assertEqual(distribution_rules.SOURCE in str(view["guidance"]), answer is None)
            self.assertEqual(release_context(self.root, "youtube_studio", "video")[1],
                             ("ENDORSEMENT_PLACEMENT",))
        script = Path(__file__).resolve().parents[1] / "apps/command_center/static/policy_review.js"
        text = script.read_text()
        self.assertIn('youtube_paid_promotion: "', text)
        self.assertIn('"support.google.com"', text)

    def test_only_youtube_is_affected_by_confirmed_selection(self):
        self.choose()
        website = release_context(self.root, "website", "website")
        other = release_context(self.root, "tiktok_direct_post", "video")
        old = release_context(self.root, "youtube_studio", "video")
        view = self.choose(youtube_paid_promotion=True)
        self.assertIn(distribution_rules.SOURCE, str(view["guidance"]))
        self.assertFalse(view["drafts"])
        self.assertEqual(release_context(self.root, "website", "website", handoff=True), website)
        self.assertEqual(release_context(self.root, "tiktok_direct_post", "video", handoff=True), other)
        revised = release_context(self.root, "youtube_studio", "video", handoff=True)
        self.assertNotEqual(revised[0], old[0])
        self.assertEqual(revised[1], ("YOUTUBE_PAID_PROMOTION",))
        with self.assertRaises(ValueError):
            release_context(self.root, "youtube_studio", "website")
        self.choose(youtube_paid_promotion=True, endorsement=True)
        self.assertEqual(release_context(self.root, "youtube_studio", "video")[1],
                         ("ENDORSEMENT_PLACEMENT", "YOUTUBE_PAID_PROMOTION"))

    def test_connected_release_needs_fresh_independent_confirmation(self):
        case = self.case
        self.choose()
        prior = case.connected.prepare(case.source)
        self.choose(youtube_paid_promotion=True)
        self.assertEqual(case.connected.dispatch(prior, case.source, case.sender).status, "held")
        self.assertIn("CHECK_YOUTUBE_PAID_PROMOTION", case.connected.prepare(case.source).decision.reasons)
        for owner, confirmed in (("personal", True), ("platform", False), ("platform", True)):
            case.connected.policy = lambda action: replace(case.policy(action), rules=(
                Rule("YOUTUBE_PAID_PROMOTION", owner, confirmed),))
            result = case.connected.prepare(case.source)
            if owner == "personal" or not confirmed:
                self.assertEqual(result.decision.status, "held")
        case.sender.assert_not_called()
        self.assertEqual(result.decision.status, "eligible")
        self.assertEqual(case.connected.dispatch(result, case.source, case.sender).status, "accepted")
        case.sender.assert_called_once_with(result.release.envelope())
