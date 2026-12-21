"""Test coordinated media choices against local Studio with synthetic assets."""
from dataclasses import replace
from io import BytesIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.command_center.server import CommandCenterStudio
from bootstrap import launch_bundle
from bootstrap.launch_review import choices
from bootstrap.release_assets import RightsEvidence, EvidenceStatus
from readiness.creator_launch import _audio
from tests import test_connected_release as fixtures


class Project:
    def setUp(self):
        case = self.case = fixtures.ConnectedTests()
        self.addCleanup(case.doCleanups)
        self.assets = [_audio(name+".wav", 3+i) for i, name in enumerate(("a", "b", "c", "d", "e"))]
        case.initial_assets = tuple(self.assets)
        case.setUp()
        self.studio = case.studio
        self.library = case.connected.library
        self.proofs = [RightsEvidence(EvidenceStatus.LICENSED, "Private evidence", frozenset({"video"}),
                                      "Sample credit", requires_attribution=True, destination=case.channel[0],
                                      account=case.channel[1], asset_sha256=a.digest) for a in self.assets]
        for record in self.proofs[2:4]:
            self.library.record(record)
        setup = choices(self.studio.connections)
        ids = {row["label"]:row["id"] for row in setup["files"]}
        self.payload = dict(accounts=[setup["accounts"][0]["id"]], files=[ids["a.wav"], ids["b.wav"]],
                            software=[], draft="Sample caption", text_only=False)

    def send(self, payload, csrf=True):
        headers = {"Host":"localhost:8430", "Origin":"http://localhost:8430", "Content-Type":"application/json"}
        if csrf:
            headers["X-CompliAhead-CSRF"] = self.studio.csrf_token
        return self.studio.dispatch_request("POST", "/api/launch-review", headers, json.dumps(payload).encode())

    def row(self):
        code, hdr, body = self.send(self.payload)
        self.assertEqual(code, 200)
        self.assertNotIn(b"Private evidence", body)
        return json.loads(body)["rows"][0]

    def request(self, action="download"):
        return dict(self.payload, package=dict(action=action, revision=self.row()["bundle"]["revision"]))


class BundleTests(Project, unittest.TestCase):
    def test_two_unique_substitutes_and_single_credit(self):
        row = self.row()
        self.assertEqual(row["status"], "held")
        self.assertEqual([a["replacement"] for a in row["bundle"]["swaps"]], ["c.wav","d.wav"])
        code, headers, body = self.send(self.request())
        self.assertEqual((code, headers["Content-Type"], headers["Cache-Control"]), (200,"application/zip","no-store"))
        with ZipFile(BytesIO(body)) as z:
            self.assertEqual(z.read("VIDEO-CAPTION.txt"), b"Sample caption\n\nSample credit")
            self.assertNotIn("ATTRIBUTION.html", z.namelist())
            report = z.read("CHECKS.json")
            self.assertNotIn(b"Private evidence", report)
            self.assertNotIn(str(self.case.root).encode(), report)
            self.assertFalse(json.loads(report)["publishing_authorized"])
            for item, asset in zip(json.loads(report)["assets"], self.assets[2:4], strict=True):
                self.assertTrue(item["substituted"])
                self.assertEqual(z.read(item["member"]), asset.data)
                self.assertEqual(item["sha256"], asset.digest)
        for asset in self.assets:
            self.assertEqual((self.case.root / asset.name).read_bytes(), asset.data)
        self.case.sender.assert_not_called()

    def test_partial_selection_duplicate_and_conflict(self):
        old = self.request()
        self.library.withdraw(self.proofs[3])
        self.assertNotIn("bundle", self.row())
        self.assertEqual(self.send(old)[0], 400)
        self.library.record(self.proofs[0])
        self.assertEqual(len(self.row()["bundle"]["swaps"]), 1)
        self.library.record(replace(self.proofs[0], status=EvidenceStatus.CONFLICT))
        self.assertNotIn("bundle", self.row())

    def test_changed_draft_policy_scope_and_account(self):
        request = self.request()
        self.assertEqual(self.send(request, False)[0], 403)
        for change in (dict(draft="new"),dict(files=self.payload["files"][::-1]),dict(software=["npm"]),
                       dict(package=request["package"] | {"path":"other"}),dict(export={}),dict(preview=True)):
            self.assertEqual(self.send(request | change)[0],400)
        with patch("bootstrap.launch_bundle.release_context", return_value=("changed", ())):
            self.assertEqual(self.send(request)[0],400)
        with patch("bootstrap.launch_review._project", return_value=["SCOPE_REQUIRED"]):
            self.assertNotIn("bundle", self.row())
        self.studio.connections.select(*self.case.channel, enabled=False)
        self.studio.connections.select(*self.case.channel, enabled=True)
        self.assertEqual(self.send(request)[0],400)

    def test_change_during_download_is_refused(self):
        request = self.request()
        original = launch_bundle.read_asset
        def read(*args):
            data = original(*args)
            if args[1] == "d.wav":
                self.library.withdraw(self.proofs[2])
            return data
        with patch.object(launch_bundle,"read_asset",side_effect=read):
            self.assertEqual(self.send(request)[0],400)

    def test_size_bound_and_changed_asset(self):
        old = self.request()
        with patch.object(launch_bundle, "MAX_BYTES", 1):
            self.assertEqual(self.send(old)[0],400)
        (self.case.root / "d.wav").write_bytes(self.assets[2].data)
        self.assertNotIn("bundle", self.row())
        self.assertEqual(self.send(old)[0],400)
