"""Independent, reversible launch options in temporary synthetic projects."""
from dataclasses import replace
from io import BytesIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap.launch_assistance import ARCHIVE, summarize
from bootstrap.launch_review import choices
from tests import test_media_replacements


class LaunchAssistanceTests(unittest.TestCase):
    def setUp(self):
        case = self.fixture = test_media_replacements.ReplacementTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.studio = case.project.studio
        self.connections = self.studio.connections
        self.site = ("website", "https://creator.example")
        self.connections.select(*self.site, enabled=True)
        setup = choices(self.connections)
        self.files = {item["label"]: item["id"] for item in setup["files"]}
        self.video, = [item["id"] for item in setup["accounts"] if item["label"].startswith("YouTube")]
        self.web, = [item["id"] for item in setup["accounts"] if item["label"].startswith("Website")]
        self.inputs = dict(files=[self.files[case.original.name]], accounts=[self.video],
                           software=[], text_only=False, draft="Sample local caption")

    def request(self, data, csrf=True):
        headers = {"Host":"localhost:8430", "Origin":"http://localhost:8430",
                   "Content-Type":"application/json"}
        if csrf:
            headers["X-CompliAhead-CSRF"] = self.studio.csrf_token
        return self.studio.dispatch_request("POST", "/api/launch-review", headers, json.dumps(data).encode())

    def review(self, **change):
        code, headers, body = self.request(self.inputs | change)
        self.assertEqual(code, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn(self.inputs["draft"].encode(), body)
        return json.loads(body)

    def export(self):
        row, = self.review()["rows"]
        return self.inputs | dict(export=dict(filename=ARCHIVE, revision=row["alternative"]["revision"]))

    def test_one_topic_for_two_outputs_without_expanding_permissions(self):
        result = self.review(accounts=[self.video, self.web], software=["npm"])
        video, web, package = result["rows"]
        self.assertEqual([video["status"], web["status"], package["status"]], ["held","held","checked"])
        self.assertEqual(result["assistance"], dict(alternatives=1, corrected=0, existing=0,
            decisions=[dict(topic="permissions", outputs=[self.video, self.web])]))
        self.assertNotIn("alternative", web)
        self.assertEqual(video["alternative"]["credits"], ["Second credit"])
        self.assertEqual(video["formats"], {})
        self.fixture.project.sender.assert_not_called()

    def test_reversible_local_copy_and_no_background_suggestion(self):
        case = self.fixture
        before = case.host.library.index()
        with patch("bootstrap.launch_assistance.proposals", side_effect=AssertionError) as match:
            self.assertEqual(self.review(preview=True)["updates"], [])
            match.assert_not_called()
        code, headers, raw = self.request(self.export())
        self.assertEqual(code, 200)
        self.assertEqual(headers["Content-Type"], "application/zip")
        self.assertEqual(headers["Cache-Control"], "no-store")
        with ZipFile(BytesIO(raw)) as archive:
            self.assertEqual(archive.namelist(), [case.alternate.name, "ATTRIBUTION.txt"])
            self.assertEqual(archive.read(case.alternate.name), case.alternate.data)
            self.assertEqual(archive.read("ATTRIBUTION.txt"), b"Second credit")
        self.assertEqual(before, case.host.library.index())
        for asset in (case.original, case.alternate):
            self.assertEqual((case.root / asset.name).read_bytes(), asset.data)
        case.project.sender.assert_not_called()

    def test_changed_input_no_longer_downloads(self):
        export = self.export()
        self.assertEqual(self.request(export, csrf=False)[0], 403)
        for change in (dict(draft="Edited"), dict(accounts=[self.web]),
                       dict(files=list(self.files.values())), dict(path="another.wav"),
                       dict(export=dict(filename=ARCHIVE, revision="0"*64))):
            self.assertEqual(self.request(export | change)[0], 400)
        self.connections.select(*self.fixture.key, enabled=False)
        self.connections.select(*self.fixture.key, enabled=True)
        self.assertEqual(self.request(export)[0], 400)

    def test_withdrawal_and_restored_original_invalidate_the_copy(self):
        export = self.export()
        case = self.fixture
        case.host.library.withdraw(case.entry)
        self.assertEqual(self.request(export)[0], 400)
        case.host.library.record(case.entry)
        case.host.library.record(replace(case.entry, asset_sha256=case.original.digest))
        self.assertEqual(self.request(export)[0], 400)
        result = self.review()
        self.assertEqual(result["assistance"], dict(corrected=1, existing=0, alternatives=0, decisions=[]))
        row, = result["rows"]
        fresh = self.review(draft=self.inputs["draft"] + row["append"])
        self.assertEqual(fresh["checked"], 1)
        self.assertEqual(fresh["assistance"]["existing"], 1)
        self.assertNotIn("append", fresh["rows"][0])

    def test_modified_asset_and_multiple_files_do_not_get_an_alternative(self):
        export = self.export()
        self.assertNotIn("alternative", self.review(files=list(self.files.values()))["rows"][0])
        (self.fixture.root / self.fixture.alternate.name).write_bytes(b"changed")
        self.assertEqual(self.request(export)[0], 400)
        self.assertNotIn("alternative", self.review()["rows"][0])

    def test_other_checks_stay_visible_and_cannot_produce_an_archive(self):
        export = self.export()
        with patch("bootstrap.launch_review._project", return_value=["CHECK_UNAVAILABLE"]):
            result = self.review()
            self.assertNotIn("alternative", result["rows"][0])
            self.assertEqual([d["topic"] for d in result["assistance"]["decisions"]], ["project","permissions"])
            self.assertEqual(self.request(export)[0], 400)

    def test_multiple_reasons_in_one_topic_are_counted_once(self):
        row = dict(id="video", status="held", reasons=["conflict","unresolved","POLICY_REVIEW"])
        self.assertEqual(summarize([row])["decisions"], [
            dict(topic="permissions", outputs=["video"]), dict(topic="policies", outputs=["video"])])
