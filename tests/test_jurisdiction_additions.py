"""Independent website topics and upgrades, using temporary synthetic projects."""
from dataclasses import replace
from itertools import product
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot.os_service import persist_autopilot_state
from bootstrap import jurisdiction_rules as catalog, regulatory_updates as rules
from bootstrap.policy_monitor import PolicyMonitor, StaleReview
from bootstrap.policy_remediation import revise_draft
from bootstrap.policy_review import release_context, snapshot, update


ADDED = {
    "california_digital_license": ("CA", "CA_DIGITAL_LICENSE_REVIEW"),
    "california_reminder": ("CA", "CA_REMINDER_REVIEW"),
    "california_likeness": ("CA", "CA_LIKENESS_REVIEW"),
    "dc_trial": ("DC", "DC_TRIAL_REVIEW"),
    "dc_pricing": ("DC", "DC_PRICING_REVIEW"),
    "florida_likeness": ("FL", "FL_LIKENESS_REVIEW"),
    "illinois_identity": ("IL", "IL_IDENTITY_REVIEW"),
    "illinois_cancellation": ("IL", "IL_CANCELLATION_REVIEW"),
    "new_york_synthetic": ("NY", "NY_SYNTHETIC_REVIEW"),
    "new_york_likeness": ("NY", "NY_LIKENESS_REVIEW"),
    "new_york_renewal": ("NY", "NY_RENEWAL_REVIEW"),
    "utah_ai_chat": ("UT", "UT_AI_CHAT_REVIEW"),
    "washington_identity": ("WA", "WA_IDENTITY_REVIEW"),
}


class IndependentTopicTests(unittest.TestCase):
    def project(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        persist_autopilot_state(root, {"watch_scope": "all_files"})
        return root

    def test_each_topic_has_its_own_answer_draft_and_check(self):
        self.assertEqual(len(catalog.DEFAULT_FACTS), 65)
        self.assertEqual(len(catalog.TOPICS), 64)
        self.assertEqual(len({t.fact for t in catalog.TOPICS}), len(catalog.TOPICS))
        self.assertEqual(len({t.source_label for t in catalog.TOPICS}), len(catalog.TOPICS))
        for region in sorted({code for code, _ in ADDED.values()}):
            group = {key: check for key, (code, check) in ADDED.items() if code == region}
            for values in product((True, False, None), repeat=len(group)):
                answers = dict.fromkeys(catalog.DEFAULT_FACTS, False)
                answers.update(zip(group, values, strict=True))
                self.assertEqual(catalog.validate([], answers)[0], [region] if any(values) else [])
                questions = catalog.guidance([region], answers, [])
                self.assertEqual([(q["fact"], q["jurisdiction"], bool(q["draft"])) for q in questions],
                                 [(key, region, bool(answers[key])) for key in group if answers[key] is not False])
                self.assertEqual(catalog.required_checks([], answers, "website"),
                                 tuple(check for key, check in group.items() if answers[key]))
                self.assertEqual(catalog.required_checks([], answers, "video"), ())

    def test_complete_stored_fifty_two_answer_profile_only(self):
        root = self.project()
        selected = ["CA", "DC", "FL", "IL", "NY", "UT", "WA"]
        facts = dict(catalog.DEFAULT_FACTS, california_notice=True, illinois_biometrics=False,
                     youtube_paid_promotion=True)
        update(root, dict(action="save", revision=None, states=selected, facts=facts))
        monitor = PolicyMonitor(root)
        state = monitor.read()
        old = {key: value for key, value in facts.items() if key not in ADDED}
        self.assertEqual(len(old), 52)
        state["facts"] = old
        state["rules"] = {key: value for key, value in state["rules"].items()
                          if key.split(".")[1] not in ADDED}
        saved = monitor.write(state, state["revision"])
        pending = snapshot(root)
        self.assertEqual(monitor.read(), saved)
        self.assertEqual(pending["facts"], facts)
        self.assertCountEqual([u["jurisdiction"] for u in pending["updates"]], [v[0] for v in ADDED.values()])
        self.assertTrue(all(u["status"] == "new" for u in pending["updates"]))
        self.assertEqual([d["jurisdiction"] for d in pending["drafts"]], ["CA"])
        self.assertEqual([r["id"] for r in pending["regions"]], ["US"] + selected)
        self.assertEqual(pending["unsupported"], [])
        with self.assertRaises(ValueError):
            update(root, dict(action="save", states=selected, facts=old, revision=pending["revision"]))
        for key in ADDED:
            with self.assertRaises(ValueError):
                catalog.validate([], old | {key: None}, stored=True)
        with self.assertRaises(StaleReview):
            release_context(root, "website", "website", handoff=True)
        self.assertEqual(release_context(root, "youtube_studio", "video", handoff=True)[1],
                         ("YOUTUBE_PAID_PROMOTION",))
        reviewed = update(root, dict(action="acknowledge", review_id=pending["review_id"]))
        self.assertEqual(reviewed["updates"], [])
        self.assertEqual(monitor.read()["facts"], facts)
        self.assertEqual(release_context(root, "website", "website", handoff=True)[1], ("CA_NOTICE_REVIEW",))

    def test_same_region_drafts_and_versions_are_distinct(self):
        root = self.project()
        facts = dict(catalog.DEFAULT_FACTS, california_notice=True, california_likeness=True,
                     california_digital_license=True, california_reminder=False)
        view = update(root, dict(action="save", revision=None, states=[], facts=facts))
        self.assertEqual(view["states"], ["CA"])
        self.assertEqual([d["jurisdiction"] for d in view["drafts"]], ["CA"] * 3)
        self.assertEqual(len({d["id"] for d in view["drafts"]}), 3)
        first, license_draft, third = view["drafts"]
        values = dict.fromkeys(license_draft["placeholders"], "sample")
        revised = revise_draft(view, license_draft["id"], values)
        self.assertTrue(revised["complete"])
        self.assertFalse(revised["approved"])
        self.assertEqual(view["drafts"], snapshot(root)["drafts"])
        before = rules.versions(["CA"])
        amended = tuple(replace(t, task="Updated sample") if t.fact == "california_likeness" else t
                        for t in catalog.TOPICS)
        with patch.object(catalog, "TOPICS", amended):
            after = rules.versions(["CA"])
            self.assertEqual([k for k in after if before[k] != after[k]], ["CA.california_likeness"])
            changes = snapshot(root)["updates"]
            self.assertEqual([u["title"] for u in changes], [third["title"]])
            self.assertNotEqual(first["title"], changes[0]["title"])
