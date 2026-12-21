"""Offline, real Studio requests with synthetic permission changes."""
from collections import OrderedDict
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from io import BytesIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests.test_launch_bundle import Project
from apps.autopilot import media_progress as progress
from bootstrap import launch_bundle
from bootstrap.release_assets import EvidenceStatus


class CorrectionTests(Project, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.root = self.case.root
        self.marker = self.root / ".nomos42_data/autopilot" / progress.NAME
        self.original, self.other = self.proofs[2:4]
        self.check_pass()
        self.assertFalse(self.drafts())

    def check_pass(self):
        with patch.object(progress, "_NEXT", OrderedDict()):
            self.assertEqual(progress.advance(self.root), "checked")
        report = progress.snapshot(self.root)
        self.assertEqual(report["state"], "checked")
        return report

    def media(self, payload=None, csrf=True):
        headers = {"Host":"localhost:8430", "Origin":"http://localhost:8430", "Content-Type":"application/json"}
        if csrf:
            headers["X-CompliAhead-CSRF"] = self.studio.csrf_token
        return self.studio.dispatch_request("POST" if payload else "GET", "/api/project-media", headers,
                                            json.dumps(payload).encode() if payload else b"")

    def drafts(self):
        code, _, body = self.media()
        self.assertEqual(code, 200)
        return {r["path"]: r["correction"] for r in json.loads(body)["items"] if "correction" in r}

    def prepare(self, change=None):
        self.library.withdraw(self.original)
        if change:
            self.library.record(change)
        self.assertEqual(progress.snapshot(self.root)["state"], "waiting")
        self.assertFalse(self.drafts())
        report = self.check_pass()
        self.assertEqual((report["corrections"], report["review"]), (1, 0))
        draft = self.drafts()["c.wav"]
        return dict(action="correction", provider=self.case.channel[0], account=self.case.channel[1],
                    revision=draft["revision"])

    def verify_zip(self, payload, kind, chosen, credit):
        code, headers, data = self.media(payload)
        self.assertEqual(code, 200, data[:100])
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertIn("media-correction.zip", headers["Content-Disposition"])
        with ZipFile(BytesIO(data)) as archive:
            report = json.loads(archive.read("CHECKS.json"))
            self.assertFalse(report["publishing_authorized"])
            self.assertEqual(report["correction"], kind)
            entry, = report["assets"]
            self.assertEqual(entry["original_sha256"], self.assets[2].digest)
            self.assertEqual(entry["sha256"], chosen.digest)
            self.assertEqual(entry["substituted"], kind == "substitute")
            self.assertEqual(archive.read(entry["member"]), chosen.data)
            self.assertEqual(archive.read("VIDEO-CAPTION.txt"), credit.encode())
            self.assertNotIn(b"Private evidence", data)
        for item in self.assets:
            self.assertEqual((self.root / item.name).read_bytes(), item.data)
        self.case.sender.assert_not_called()

    def test_changed_credit_then_restored(self):
        changed = replace(self.original, attribution="Updated music credit")
        payload = self.prepare(changed)
        self.verify_zip(payload, "credit", self.assets[2], changed.attribution)
        for value in ("c.wav", "Private evidence", "Updated music credit", self.case.channel[1]):
            self.assertNotIn(value, self.marker.read_text())
        self.library.withdraw(changed)
        self.library.record(self.original)
        self.assertEqual(self.media(payload)[0], 409)
        self.assertNotIn("corrections", self.check_pass())
        self.assertFalse(self.drafts())

    def test_withdrawal_and_loss_of_alternate(self):
        payload = self.prepare()
        self.assertEqual(self.drafts()["c.wav"]["path"], "d.wav")
        self.verify_zip(payload, "substitute", self.assets[3], self.other.attribution)
        self.library.withdraw(self.other)
        self.assertEqual(self.media(payload)[0], 409)
        self.assertEqual(self.check_pass()["review"], 2)
        self.assertFalse(self.drafts())

    def test_expiry_and_request_validation(self):
        payload = self.prepare(replace(self.original, expires_at=datetime.now(timezone.utc)-timedelta(days=1)))
        self.verify_zip(payload, "substitute", self.assets[3], self.other.attribution)
        self.assertEqual(self.media(payload, False)[0], 403)
        self.assertEqual(self.media(dict(payload, path="d.wav"))[0], 400)
        self.assertEqual(self.media(dict(payload, revision="a"*64))[0], 409)
        self.studio.connections.select(*self.case.channel, enabled=False)
        self.assertEqual(self.media(payload)[0], 400)
        self.studio.connections.select(*self.case.channel, enabled=True)
        self.assertEqual(self.media(payload)[0], 409)

    def test_conflict_requires_review_even_with_alternative(self):
        self.library.record(replace(self.original, status=EvidenceStatus.CONFLICT))
        self.assertEqual(self.check_pass()["review"], 1)
        self.assertFalse(self.drafts())

    def test_archive_rechecks_permissions_after_read(self):
        payload = self.prepare()
        read = launch_bundle.read_asset
        def change(*args):
            data = read(*args)
            self.library.withdraw(self.other)
            return data
        with patch.object(launch_bundle, "read_asset", side_effect=change) as read_mock:
            self.assertEqual(self.media(payload)[0], 409)
            read_mock.assert_called_once()
        self.case.sender.assert_not_called()

    def test_stale_summary_policy_and_incomplete_scan(self):
        payload = self.prepare()
        with patch("bootstrap.launch_review._project", return_value=["SCOPE_REQUIRED"]):
            self.assertEqual(self.media(payload)[0], 409)
        with patch("apps.command_center.media_routes.project_media", return_value=dict(status="partial",items=[])):
            self.assertEqual(self.media(payload)[0], 409)
        self.marker.write_text("{}")
        self.assertEqual(progress.snapshot(self.root)["state"], "unavailable")
        self.assertFalse(self.drafts())
        self.assertEqual(self.media(payload)[0], 409)
