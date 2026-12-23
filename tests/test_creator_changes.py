"""Verify the offline trial detects stale results and incomplete transitions."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from readiness.creator_changes import verify


class TrialTests(unittest.TestCase):
    def test_each_stage_must_match(self):
        old = dict(media=dict(status="ready", revision="a"), files=[dict(id="first")])
        new = dict(media=dict(status="ready", revision="b"), files=old["files"]+[dict(id="extra")])
        held = dict(media=new["media"], rows=[dict(status="held", reasons=["GATE_2_WORM_FIM_DRIFT"])])
        restored = dict(media=old["media"], rows=[dict(status="checked", bundle=dict(count=1))])
        self.assertTrue(verify(old, new, "first", held, restored)["restored"])
        for inventory, result, final in (
            (old, held, restored), (new, restored, restored), (new, held, held),
            (new, dict(held, rows=[dict(held["rows"][0], bundle=dict(count=1))]), restored),
            (dict(new, files=[dict(id="other"), dict(id="extra")]), held, restored)
        ):
            with self.assertRaises(ValueError):
                verify(old, inventory, "first", result, final)
