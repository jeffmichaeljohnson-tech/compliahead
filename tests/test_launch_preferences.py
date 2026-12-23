"""Remembering a proposed draft never creates account access or new evidence."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.command_center.server import CommandCenterStudio
from bootstrap.launch_preferences import Preferences
from tests.test_launch_bundle import Project


class PreferenceTests(Project, unittest.TestCase):
    def test_explicit_save_restart_forget(self):
        library = self.library.index()
        pref = Preferences(self.case.root)
        remember = self.request("remember")
        self.assertFalse(pref.path.exists())
        self.assertEqual(self.send(remember, False)[0],403)
        self.assertFalse(pref.path.exists())
        self.assertEqual(self.send(remember)[0],200)
        self.assertEqual(self.send(remember)[0],400)
        self.assertFalse(any(text in pref.path.read_text() for text in ("wav","Private evidence","Sample","demo")))
        self.studio = CommandCenterStudio(self.case.root, account_source=self.case.host)
        self.assertTrue(self.row()["bundle"]["remembered"])
        self.payload["draft"] = "Another caption"
        self.assertTrue(self.row()["bundle"]["remembered"])
        self.assertEqual(self.send(self.request("forget"))[0],200)
        self.assertFalse(self.row()["bundle"]["remembered"])
        self.assertEqual(library,self.library.index())

    def test_changed_context_and_revocation(self):
        self.assertEqual(self.send(self.request("remember"))[0],200)
        with patch("bootstrap.launch_bundle.release_context", return_value=("new", ())):
            self.assertFalse(self.row()["bundle"]["remembered"])
        old = self.request()
        self.library.record(self.proofs[4])
        self.library.withdraw(self.proofs[2])
        self.assertFalse(self.row()["bundle"]["remembered"])
        self.assertEqual(self.send(old)[0],400)

    def test_invalid_preference_is_never_reused(self):
        p = Preferences(self.case.root)
        p.path.write_text('{"example":[]}')
        self.assertNotIn("bundle",self.row())
        self.assertEqual(self.row()["status"],"held")

    def test_concurrent_preference_changes(self):
        pref = Preferences(self.case.root)
        pref.change("a"*64, [], ["b"*64])
        with self.assertRaises(ValueError):
            pref.change("a"*64, [], ["c"*64])
        self.assertEqual(pref.load("a"*64),["b"*64])
