"""A credit edit only counts when the destination and final wording agree."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from readiness.creator_trial import compare_credits


class CreatorTrialTests(unittest.TestCase):
    def setUp(self):
        self.call = self.enterContext(patch("readiness.creator_trial._call"))
        self.inputs = [(dict(draft="Launch", accounts=["site"]), "Sample")]
        self.initial = dict(rows=[dict(id="site", status="held", reasons=["MISSING_CREDITS"])])
        self.preview = dict(preview_only=True, updates=[dict(id="site", append="\n\nSample")])
        self.after = dict(rows=[dict(id="site", status="checked", attribution="present", missing=[], reasons=[])])

    def test_wrong_destination_or_text_cannot_count_as_an_edit(self):
        for key, suffix in (("video", "\n\nSample"), ("site", "\n\nOther")):
            self.call.side_effect = [self.initial, dict(preview_only=True, updates=[dict(id=key, append=suffix)])]
            with self.assertRaisesRegex(ValueError, "manual correction"):
                compare_credits(None, self.inputs)

    def test_held_or_repeated_suggestion_cannot_count(self):
        for after, repeated in ((self.initial, dict(preview_only=True, updates=[])), (self.after, self.preview)):
            self.call.side_effect = [self.initial, self.preview, after, repeated]
            with self.assertRaises(ValueError):
                compare_credits(None, self.inputs)

    def test_no_samples_is_not_a_trial(self):
        with self.assertRaises(ValueError):
            compare_credits(None, [])
        self.call.assert_not_called()
