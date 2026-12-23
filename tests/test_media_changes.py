"""Check selection continuity and real project integrity in disposable workspaces."""
from dataclasses import replace
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap.launch_review import choices
from engine.integrity_ledger import PersistentWormLedgerFIM
from readiness.creator_launch import _audio
from tests.test_launch_bundle import Project


class ChangeTests(Project, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.root = self.case.root
        self.ledger = PersistentWormLedgerFIM(self.root)
        self.extra = _audio("new.wav", 48)

    def options(self):
        return choices(self.studio.connections)

    def test_authorized_addition_updates_only_eligible_media(self):
        before = self.options()
        self.library.withdraw(self.proofs[3])
        self.assertNotIn("bundle", self.row())
        self.ledger.set_scoped_write_lease([self.extra.name], "fixture-add")
        (self.root / self.extra.name).write_bytes(self.extra.data)
        after = self.options()
        self.assertNotEqual(after["media"], before["media"])
        self.assertTrue(all(f in after["files"] for f in before["files"]))
        self.assertNotIn("bundle", self.row())
        record = replace(self.proofs[3], asset_sha256=self.extra.digest, attribution="Additional credit")
        self.library.record(record)
        bundle = self.row()["bundle"]
        self.assertEqual(bundle["swaps"][-1]["replacement"], self.extra.name)
        self.assertIn("Additional credit", bundle["credits"])
        request = self.request()
        self.assertEqual(self.send(request)[0], 200)
        self.ledger.clear_scoped_write_lease()
        self.assertEqual(self.send(request)[0], 400)
        self.assertIn("GATE_2_WORM_FIM_DRIFT", self.row()["reasons"])
        self.assertEqual(self.options()["media"], after["media"])
        self.case.sender.assert_not_called()

    def test_evidence_alone_does_not_authorize_project_changes(self):
        old = self.request()
        (self.root / self.extra.name).write_bytes(self.extra.data)
        self.library.record(replace(self.proofs[3], asset_sha256=self.extra.digest))
        self.assertIn("GATE_2_WORM_FIM_DRIFT", self.row()["reasons"])
        self.assertEqual(self.send(old)[0], 400)
        self.ledger.set_scoped_write_lease([self.extra.name], "fixture-add")
        self.assertIn("bundle", self.row())
        (self.root / "outside.txt").write_text("sample")
        self.assertNotIn("bundle", self.row())
        self.assertEqual(self.ledger.get_active_lease_globs(), [self.extra.name])

    def test_changed_selected_documents_and_bytes_need_new_selection(self):
        self.ledger.set_scoped_write_lease(["a.wav", "a.wav.license.txt"], "fixture-change")
        before = self.options()
        old = self.request()
        (self.root / "a.wav.license.txt").write_text("Example")
        second = self.options()
        self.assertNotEqual(before["media"], second["media"])
        self.assertIn("MEDIA_CHANGED", self.row()["reasons"])
        (self.root / "a.wav").write_bytes(self.extra.data)
        self.assertNotEqual(second["media"], self.options()["media"])
        self.assertEqual(self.send(old)[0], 400)
        self.assertNotIn("bundle", self.row())
        self.assertEqual(self.options()["files"][1], before["files"][1])

    def test_no_second_scan_or_raw_paths_in_review_marker(self):
        from bootstrap import launch_review
        import json
        with patch.object(launch_review, "project_media", wraps=launch_review.project_media) as scan:
            marker = json.loads(self.send(self.payload)[2])["media"]
            self.assertEqual(scan.call_count, 1)
        self.assertEqual(marker, self.options()["media"])
        self.assertEqual(set(marker), {"status","revision"})
        self.assertRegex(marker["revision"], "^[a-f0-9]{64}$")
        self.assertNotIn(self.assets[0].digest, str(marker))
        for status in ("partial", "unavailable", "inactive"):
            with patch.object(launch_review, "project_media", return_value=dict(status=status, items=[])):
                self.assertNotIn("bundle", self.row())
                self.assertNotEqual(marker, self.options()["media"])
