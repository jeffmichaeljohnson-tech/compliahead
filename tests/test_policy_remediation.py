"""Exercise reversible drafts with synthetic policy-review views."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap.jurisdiction_rules import DEFAULT_FACTS, guidance
from bootstrap.policy_monitor import StaleReview
from bootstrap.policy_remediation import prepare_drafts, revise_draft


class PolicyRemediationTests(unittest.TestCase):
    def setUp(self):
        self.view = dict(
            configured=True, enabled=True, status="REVIEW", revision="a" * 32,
            checked_at="2026-01-01T00:00:00+00:00", review_id="b" * 64,
            states=["CA", "CO", "TX", "VA"],
            facts=dict(DEFAULT_FACTS, california_notice=True, colorado_opt_out=False, virginia_notice=True),
            documents=[dict(path="site/privacy.md", kind="privacy", provider="", topics=["opt_out_signal"])],
            guidance=[dict(title="Synthetic document text", draft="Do not reuse this display text")],
        )

    def test_prepares_deterministic_suggestions_only_for_confirmed_facts(self):
        drafts = prepare_drafts(self.view)
        self.assertEqual(drafts, prepare_drafts(dict(reversed(list(self.view.items())))))
        self.assertEqual(drafts, prepare_drafts(dict(self.view, drafts=drafts)))
        self.assertEqual(drafts, json.loads(json.dumps(drafts)))
        self.assertEqual([item["jurisdiction"] for item in drafts], ["CA", "VA"])
        catalog = {item["title"]: item for item in guidance(self.view["states"], self.view["facts"], [])}
        for draft in drafts:
            self.assertRegex(draft["id"], r"^[0-9a-f]{64}$")
            for name in ("title", "source_url", "draft"):
                self.assertEqual(draft[name], catalog[draft["title"]][name])
            self.assertEqual(draft["original"], draft["draft"])
            self.assertFalse(draft["approved"])
            self.assertFalse(draft["complete"])

    def test_partial_complete_and_reset_render_from_same_template(self):
        original_view = deepcopy(self.view)
        ca, va = prepare_drafts(self.view)
        self.assertEqual(ca["placeholders"], ["confirmed date", "collected categories", "purposes", "shared categories and recipients, if any"])
        partial = revise_draft(self.view, ca["id"], {"collected categories": "email addresses", "purposes": " "})
        self.assertEqual(partial["draft"].count("email addresses"), 1)
        self.assertIn("[purposes]", partial["draft"])
        self.assertEqual(partial["placeholders"], ["confirmed date", "purposes", "shared categories and recipients, if any"])
        self.assertFalse(partial["complete"])
        va_field = va["placeholders"][0]
        complete = revise_draft(self.view, va["id"], {va_field: "  the privacy contact form  "})
        self.assertTrue(complete["complete"])
        self.assertFalse(complete["approved"])
        self.assertEqual(complete["id"], va["id"])
        self.assertEqual(complete["placeholders"], [])
        self.assertEqual(complete["original"], va["draft"])
        self.assertTrue(complete["draft"].endswith("use the privacy contact form."))
        self.assertEqual(revise_draft(self.view, va["id"], {}), va)
        self.assertEqual(self.view, original_view)

    def test_incomplete_or_unconfigured_view_produces_no_drafts(self):
        draft_id = prepare_drafts(self.view)[0]["id"]
        for change in ({"status": "INCOMPLETE"}, {"status": "NOT_CHECKED"}, {"configured": False},
                       {"enabled": False}, {"revision": None}, {"checked_at": None}):
            with self.subTest(change=change):
                view = dict(self.view, **change)
                self.assertEqual(prepare_drafts(view), [])
                with self.assertRaises(StaleReview):
                    revise_draft(view, draft_id, {})
        self.assertEqual(prepare_drafts({}), [])
        self.assertEqual(len(prepare_drafts(dict(self.view, status="OBSERVED"))), 2)

    def test_rejects_stale_ids_after_revision_or_view_changes(self):
        draft_id = prepare_drafts(self.view)[0]["id"]
        for change in ({"revision": "c" * 32}, {"documents": []}, {"review_id": "d" * 64},
                       {"facts": dict(self.view["facts"], california_notice=False)}):
            with self.subTest(change=change), self.assertRaises(StaleReview):
                revise_draft(dict(self.view, **change), draft_id, {})

    def test_rejects_invalid_ids_and_field_values(self):
        draft = prepare_drafts(self.view)[0]
        for draft_id in (None, 3, "xyz", "a" * 64 + "\n"):
            with self.subTest(draft_id=draft_id), self.assertRaises(ValueError):
                revise_draft(self.view, draft_id, {})
        invalid_fields = [None, [], {"unknown": "value"}, {1: "value"}]
        invalid_fields.extend({"collected categories": value} for value in (
            None, False, 1, "a" * 501, "[purposes]", "name]", "new\nline", "\x00", "\u2028", "\u202e",
        ))
        for values in invalid_fields:
            with self.subTest(values=values), self.assertRaises(ValueError):
                revise_draft(self.view, draft["id"], values)

    def test_draft_operations_use_no_files_or_network(self):
        with (patch("builtins.open", side_effect=AssertionError("Opened a file")),
              patch("io.open", side_effect=AssertionError("Opened a file")),
              patch("socket.socket", side_effect=AssertionError("Created a socket"))):
            draft = prepare_drafts(self.view)[0]
            self.assertEqual(revise_draft(self.view, draft["id"], {}), draft)


if __name__ == "__main__":
    unittest.main()
