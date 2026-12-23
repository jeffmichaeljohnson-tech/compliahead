"""Plain-text final descriptions, exact blocks and permission holds."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap.draft_attribution import check_draft
from bootstrap.media_credits import CreditDraft
from bootstrap.release_assets import ReleasePreparationError


class DraftTests(unittest.TestCase):
    def setUp(self):
        self.words = ("Score by Example", "Version 2\nSee example.test")
        self.credits = CreditDraft("prepared", self.words, 0, ())

    def test_whole_blocks_and_repeated_review(self):
        for text in ("", "Score by Example studio", "New Score by Example", "Score by Example.",
                     "score by example", "Version 2\nSee example.test/other"):
            result = check_draft(text, self.credits)
            self.assertEqual(result.status, "missing")
            self.assertEqual(result.missing, self.words)
            corrected = result.corrected(text)
            self.assertTrue(corrected.startswith(text))
            second = check_draft(corrected, self.credits)
            self.assertEqual(second.status, "present")
            self.assertEqual(second.corrected(corrected), corrected)

    def test_only_append_missing_and_preserve_line_breaks(self):
        original = "Launch\r\n\r\nVersion 2\r\nSee example.test\r\n"
        result = check_draft(original, self.credits)
        self.assertEqual(result.missing, (self.words[0],))
        self.assertEqual(result.corrected(original), original + "\n\n" + self.words[0])
        self.assertEqual(check_draft("", CreditDraft("prepared", (), 0, ())).status, "none")

    def test_existing_wording_cannot_clear_unknown_permission(self):
        for status in ("prepared", "review"):
            result = check_draft("Score by Example", CreditDraft(status, self.words, 1, ("conflict",)))
            self.assertEqual(result.status, "review")
            self.assertFalse(result.missing)
            with self.assertRaises(ReleasePreparationError):
                result.corrected("before")

    def test_invalid_text(self):
        for value in (1, None, "a\0b", "x"*262145, "\udfff"):
            with self.assertRaises(ValueError):
                check_draft(value, self.credits)
