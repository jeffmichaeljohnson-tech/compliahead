"""Exercise restart, concurrency, expiry and retirement using local Studio requests."""
from dataclasses import replace
import json
import os
from pathlib import Path
from types import SimpleNamespace
import subprocess
import sys
import unittest
from unittest.mock import patch
from io import BytesIO
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from apps.autopilot import correction_history, media_progress as progress
from bootstrap import correction_preferences as preferences, launch_bundle, windows_access
from bootstrap.release_assets import EvidenceStatus
from tests import test_media_corrections as base


class OwnerTests(unittest.TestCase):
    def test_windows_choices_follow_the_account_and_destination(self):
        source = SimpleNamespace(monitor_host_id="host", monitor_project="sample", monitor_actor="one")
        with patch.object(preferences, "os", SimpleNamespace(name="nt")), \
                patch.object(windows_access, "current_user_sid", return_value="S-1-5-21-101") as sid:
            first = preferences.owner("scope", "video", source)
            self.assertTrue(preferences.token(first))
            self.assertEqual(first, preferences.owner("scope", "video", source))
            self.assertNotEqual(first, preferences.owner("scope", "website", source))
            sid.return_value = "S-1-5-21-102"
            self.assertNotEqual(first, preferences.owner("scope", "video", source))
            sid.side_effect = PermissionError("Unavailable account")
            with self.assertRaises(PermissionError):
                preferences.owner("scope", "video", source)

    def test_existing_posix_choices_keep_their_owner(self):
        with patch.object(preferences, "os", SimpleNamespace(name="posix", getuid=lambda: 321)):
            self.assertEqual(preferences.owner("scope", "video", None),
                             preferences._revision("creator-corrections-v1", "scope", "video", 321, None))


class HistoryTests(base.Project, unittest.TestCase):
    media = base.CorrectionTests.media
    drafts = base.CorrectionTests.drafts
    check_pass = base.CorrectionTests.check_pass
    prepare = base.CorrectionTests.prepare

    def setUp(self):
        super().setUp()
        self.root = self.case.root
        self.original, self.other = self.proofs[2:4]
        self.settings = self.root / ".nomos42_data/autopilot" / correction_history.NAME
        self.check_pass()
        self.assertFalse(self.settings.exists())
        self.initial = self.prepare()
        self.addCleanup(self.case.sender.assert_not_called)

    def response(self):
        code, _, body = self.media()
        self.assertEqual(code, 200)
        return json.loads(body)

    def request(self, action, **fields):
        return dict(self.initial, revision=self.drafts()["c.wav"]["revision"], action=action, **fields)

    def update(self, action, **fields):
        code, _, body = self.media(self.request(action, **fields))
        self.assertEqual(code, 200, body[:150])
        self.assertEqual(json.loads(body), {"updated":True})

    def test_restart_and_stale_tabs(self):
        self.update("pause")
        self.assertTrue(self.drafts()["c.wav"]["paused"])
        self.assertEqual(self.media(self.initial)[0], 409)
        self.assertEqual(self.media(self.request("correction"))[0], 409)
        self.assertEqual(self.check_pass()["set_aside"], 1)
        code = """
from pathlib import Path
import sys,json
sys.path.insert(0,sys.argv[1])
from apps.command_center.server import CommandCenterStudio
from apps.command_center.media_routes import media_response
from apps.autopilot.media_progress import advance
root=Path(sys.argv[2])
assert advance(root)=="checked"
studio=CommandCenterStudio(root)
result=json.loads(media_response(studio)[2])
assert result["accounts"][0]["set_aside"]==1
plan,=[r["correction"] for r in result["items"] if "correction" in r]
assert plan["paused"]
"""
        subprocess.run([sys.executable,"-I","-B","-c",code,str(ROOT),str(self.root)],timeout=20,check=True)
        self.update("resume")
        self.assertFalse(self.drafts()["c.wav"]["paused"])
        self.assertEqual(self.media(self.initial)[0],409)
        self.assertEqual(self.media(self.request("correction"))[0],200)

    def test_prefer_alternate_and_forget(self):
        self.library.record(self.proofs[4])
        self.check_pass()
        rows = {r["path"]:r for r in self.response()["items"]}
        for invalid in (rows["c.wav"]["revision"], rows["a.wav"]["revision"], "e.wav"):
            self.assertEqual(self.media(self.request("prefer", choice=invalid))[0],409)
        self.update("prefer", choice=rows["e.wav"]["revision"])
        self.check_pass()
        self.assertEqual(self.drafts()["c.wav"]["path"],"e.wav")
        code, _, body = self.media(self.request("correction"))
        self.assertEqual(code,200)
        with ZipFile(BytesIO(body)) as kit:
            self.assertEqual(kit.read("media/01.wav"), self.assets[4].data)
        self.update("automatic")
        self.assertEqual(self.drafts()["c.wav"]["path"],"d.wav")
        self.assertNotIn("preferred",self.drafts()["c.wav"])

    def test_changed_evidence_retires_preference_and_pause(self):
        self.library.record(self.proofs[4])
        self.check_pass()
        item, = [r for r in self.response()["items"] if r["path"] == "e.wav"]
        self.update("prefer",choice=item["revision"])
        self.update("pause")
        self.library.withdraw(self.proofs[4])
        self.check_pass()
        self.library.record(self.proofs[4])
        self.check_pass()
        self.assertEqual(self.drafts()["c.wav"]["path"],"d.wav")
        self.assertFalse(self.drafts()["c.wav"]["paused"])

    def test_export_history_private_and_survives_retirement(self):
        self.assertEqual(self.media(self.initial)[0],200)
        if os.name == "nt":
            from bootstrap.windows_access import regular
            with regular(self.settings, os.O_RDONLY) as fd:
                self.assertEqual(os.fstat(fd).st_nlink, 1)
        else:
            self.assertEqual(self.settings.stat().st_mode & 0o777,0o600)
        for value in ("c.wav","d.wav","Private evidence","Sample credit",str(self.root),self.case.channel[1]):
            self.assertNotIn(value,self.settings.read_text())
        self.update("pause")
        self.library.record(self.original)
        self.assertNotIn("corrections",self.check_pass())
        self.assertFalse(self.drafts())
        self.assertEqual(json.loads(self.settings.read_text())["choices"],{})
        receipt, = self.response()["correction_history"]
        self.assertEqual((receipt["kind"],receipt["path"]),("substitute","c.wav"))
        self.library.withdraw(self.original)
        self.check_pass()
        self.assertFalse(self.drafts()["c.wav"]["paused"])

    def test_partial_scan_preserves_preference(self):
        self.update("pause")
        before = self.settings.read_bytes()
        from collections import OrderedDict
        scan = dict(status="partial",pending=1,items=[])
        with patch.object(progress.credits, "project_media", return_value=scan), \
                patch.object(progress, "_NEXT", OrderedDict()):
            self.assertEqual(progress.advance(self.root),"indexing")
        self.assertEqual(self.settings.read_bytes(),before)
        self.assertEqual(self.media(self.initial)[0],409)
        self.assertEqual(self.check_pass()["set_aside"],1)

    def test_independent_actor_and_destination(self):
        source = self.studio.connections.source
        source.monitor_host_id, source.monitor_project, source.monitor_actor = "host","example","first"
        self.assertEqual(self.media(self.initial)[0],409)
        self.assertEqual(self.media(self.request("correction"))[0],200)
        self.update("pause")
        source.monitor_actor = "second"
        self.assertFalse(self.drafts()["c.wav"]["paused"])
        self.assertNotIn("correction_history", self.response())
        source.monitor_actor = "first"
        self.assertTrue(self.drafts()["c.wav"]["paused"])
        self.studio.connections.select(*self.case.channel,enabled=False)
        self.check_pass()
        self.studio.connections.select(*self.case.channel,enabled=True)
        self.check_pass()
        self.assertNotIn("correction_history",self.response())
        self.assertFalse(self.drafts())

    def test_missing_csrf_extra_fields_and_damaged_store(self):
        request = self.request("pause")
        self.assertEqual(self.media(request,False)[0],403)
        self.assertEqual(self.media(dict(request,path="c.wav"))[0],400)
        self.assertFalse(self.settings.exists())
        self.update("pause")
        self.settings.write_text("{}")
        self.assertEqual(self.media(self.initial)[0],409)
        self.assertEqual(progress.snapshot(self.root)["state"],"unavailable")
        if os.name == "nt":
            # Recreate with the parent's inherited ACL instead of the private file ACL.
            self.settings.unlink()
            self.settings.write_text("{}")
        else:
            self.settings.chmod(0o644)
        self.assertEqual(self.media(request)[0],503)

    def test_interleaved_pause_prevents_export_receipt(self):
        original = launch_bundle.read_asset
        def interleave(*args):
            result = original(*args)
            self.update("pause")
            return result
        with patch.object(launch_bundle, "read_asset", side_effect=interleave) as lookup:
            self.assertEqual(self.media(self.initial)[0],409)
            lookup.assert_called_once()
        self.assertNotIn("correction_history",self.response())

    def test_conflict_retires_choice_and_failed_download_is_not_recorded(self):
        self.update("pause")
        self.library.record(replace(self.original,status=EvidenceStatus.CONFLICT))
        self.assertEqual(self.check_pass()["review"],1)
        self.assertEqual(self.media(self.initial)[0],409)
        self.assertEqual(json.loads(self.settings.read_text())["choices"],{})
        self.assertNotIn("correction_history",self.response())
