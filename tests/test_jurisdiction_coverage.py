"""Check topic and release requirements using synthetic local review metadata."""
from dataclasses import replace
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot.os_service import persist_autopilot_state
from bootstrap import jurisdiction_coverage as coverage, jurisdiction_rules as rules
from bootstrap import policy_review as review
from bootstrap.policy_sources import ConnectorCopy


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def configure(self, states=(), **facts):
        persist_autopilot_state(self.root, {"watch_scope": "all_files"})
        return review.update(self.root, dict(action="save", states=list(states), revision=None,
                                             facts=rules.DEFAULT_FACTS | facts))

    def test_catalog_is_not_a_project_review(self):
        data = coverage.snapshot(self.root)
        self.assertFalse(list(self.root.iterdir()))
        self.assertEqual(data["status"],"no_folders")
        self.assertEqual(data["summary"]["states"],50)
        self.assertEqual(data["summary"]["questions"],len(rules.TOPICS))
        self.assertTrue(data["summary"]["district"] and data["summary"]["federal"])
        self.assertEqual(data["summary"]["selected"],0)
        self.assertFalse(data["checks"])

    def test_each_active_topic_maps_to_the_actual_release_check(self):
        facts = dict.fromkeys(rules.DEFAULT_FACTS, True)
        self.configure(**facts)
        data = coverage.snapshot(self.root)
        self.assertEqual(data["summary"]["required"], len(rules.TOPICS))
        self.assertEqual(data["summary"]["unanswered"], 0)
        self.assertEqual(data["summary"]["selected"], 52)
        for destination, route in (("website", "website"), ("youtube_studio", "video")):
            self.assertEqual(data["checks"][destination],sorted(rules.required_checks([], facts,route)))
        self.assertEqual(data["summary"]["unsupported"],0)
        self.assertFalse(data["holds"])

    def test_positive_facts_apply_and_unknowns_do_not_become_checks(self):
        self.configure(["TX"], california_notice=True, texas_notice=False)
        data = coverage.snapshot(self.root)
        self.assertEqual(data["status"],"questions")
        self.assertEqual(data["checks"],{"website":["CA_NOTICE_REVIEW"]})
        rows = {r["id"]: r for r in data["rows"]}
        self.assertTrue(rows["CA"]["selected"])
        self.assertEqual(rows["TX"]["declined"],1)
        self.assertFalse(rows["FL"]["tasks"])
        self.assertTrue(rows["US"]["unanswered"])

    def test_changed_edition_affects_only_its_routes(self):
        self.configure(["CA"])
        first = coverage.snapshot(self.root)
        updated = tuple(replace(t,question=t.question+" Revised") if t.jurisdiction=="CA" else t
                        for t in rules.TOPICS)
        with patch.object(rules,"TOPICS",updated):
            after = coverage.snapshot(self.root)
            self.assertNotEqual(after["revision"], first["revision"])
            self.assertNotEqual(after["edition"], first["edition"])
            self.assertEqual(after["holds"],{"website":["CHECK_GUIDANCE_VERSION"]})
            self.assertEqual(after["status"],"review")

    def test_damaged_or_missing_topic_mapping(self):
        self.configure(["TX"])
        with patch.dict(rules._WEBSITE_CHECKS, {"texas_notice": "CA_NOTICE_REVIEW"}):
            self.assertEqual(coverage.snapshot(self.root)["status"], "unavailable")
        with patch.object(rules, "TOPICS", tuple(t for t in rules.TOPICS if t.jurisdiction != "TX")):
            after = coverage.snapshot(self.root)
            self.assertEqual(after["summary"]["unsupported"],1)
            self.assertIn("CHECK_GUIDANCE_VERSION", after["holds"]["website"])
        invalid = replace(rules.TOPICS[0], source_url="file:///invalid")
        with patch.object(rules, "TOPICS", (invalid, *rules.TOPICS[1:])):
            self.assertEqual(coverage.snapshot(self.root)["status"], "unavailable")

    def test_stale_region_copy_and_unchanged_sibling_route(self):
        self.configure(["TX"])
        deadline = int(time.time())+300
        sample = ConnectorCopy(self.root, "regulation","TX", 1, deadline, True)
        new = review.receive_connector_copy(self.root, sample, b"Local synthetic example of regional text.")
        self.assertEqual(coverage.snapshot(self.root)["holds"],{"website":["CHECK_SOURCE_VERSION"]})
        review.update(self.root, dict(action="acknowledge", review_id=new["review_id"]))
        self.assertFalse(coverage.snapshot(self.root)["holds"])
        with patch("bootstrap.policy_sources.time.time",return_value=deadline):
            self.assertEqual(coverage.snapshot(self.root)["holds"],{"website":["CHECK_SOURCE_UNAVAILABLE"]})

    def test_bad_citation_holds_only_the_affected_route_at_handoff(self):
        self.configure(["TX"])
        for region, blocked in (("TX", {"website"}), ("CA", set()), ("US", {"website", "youtube_studio"})):
            altered = tuple(replace(t, source_url="file:///invalid") if t.jurisdiction == region else t
                            for t in rules.TOPICS)
            with self.subTest(region=region), patch.object(rules, "TOPICS", altered):
                data = coverage.snapshot(self.root)
                self.assertEqual(data["status"], "unavailable")
                for provider, route in (("website", "website"), ("youtube_studio", "video")):
                    self.assertEqual(provider in data["holds"], provider in blocked)
                    reason = review.review_reason(self.root, {"policy_documents":[]}, provider)
                    if provider in blocked:
                        self.assertEqual(reason,"CHECK_GUIDANCE_VERSION")
                        with self.assertRaises(review.StaleReview):
                            review.release_context(self.root, provider, route, handoff=True)
                    else:
                        self.assertFalse(reason)
                        self.assertFalse(review.release_context(self.root, provider, route, handoff=True)[1])
