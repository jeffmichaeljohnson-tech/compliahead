"""Bounded local choices and export history."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap import correction_preferences as prefs
from bootstrap.correction_drafts import asset_id


class PreferenceTests(unittest.TestCase):
    def test_history_rolls_over(self):
        data = dict(choices={}, exports=[])
        actor = "a"*64
        row = dict(path="sample.wav",digest="b"*64, correction=dict(revision="c"*64,kind="credit",paused=False))
        for stamp in range(75):
            prefs.change(data,actor,"d"*64,[row],dict(action="correction",revision="c"*64),{},stamp)
        prefs.validate(data)
        receipts = prefs.receipts(data,actor,[])
        self.assertEqual(len(receipts),64)
        self.assertEqual((receipts[0]["prepared"], receipts[-1]["prepared"]), (74,11))
        self.assertIsNone(receipts[0]["path"])
        self.assertFalse(prefs.receipts(data,"e"*64,[row]))

    def test_reject_unexpected_content(self):
        for value in (None,{},dict(choices={},exports=[["sample.wav"]]),
                      dict(choices={"f"*64:["a"*64]*4},exports=[]),
                      dict(choices={},exports=[["b"*64]*3+["credit",True]])):
            with self.assertRaises(ValueError):
                prefs.validate(value)

    def test_changed_correction_does_not_inherit_undo(self):
        use,item = "a"*64,asset_id(dict(path="a.wav",digest="d"*64))
        slot = "b"*64
        data = dict(choices={slot:[use,item,"","c"*64,"e"*64]},exports=[])
        prefs.retire(data,{use:{item:["f"*64,"credit","a"*64]}},set())
        self.assertEqual(data["choices"][slot][3],"")
        prefs.retire(data,{},set())
        self.assertFalse(data["choices"])
