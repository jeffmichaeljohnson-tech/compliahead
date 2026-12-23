"""One synthetic launch. Independent choices are rebuilt at ZIP creation."""
from dataclasses import replace
from io import BytesIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap import launch_bundle
from bootstrap.policy_monitor import StaleReview
from tests.test_launch_bundle import Project
from tests.test_launch_review import LaunchProject


class CoordinatedProject(LaunchProject):
    def setUp(self):
        super().setUp()
        self.project.host.reset_mock()
        self.addCleanup(self.project.sender.assert_not_called)
        self.addCleanup(self.project.host.assert_not_called)
        self.studio = self.project.studio

    def send(self, payload, csrf=True):
        return Project.send(self, payload, csrf)

    def view(self, **kwargs):
        status, _, body = self.send(self.selection | kwargs)
        self.assertEqual(status, 200, body[:80])
        return json.loads(body)

    def request(self, action="drafts", **params):
        result = self.view(**params)["coordination"]
        coordinate = dict(action=action, revision=result["revision"])
        if action == "drafts":
            coordinate["outputs"] = [entry["id"] for entry in result["drafts"]]
        return self.selection | params | dict(coordinate=coordinate)


class CoordinatedTests(CoordinatedProject, unittest.TestCase):
    def test_declared_media_has_a_working_preview_while_release_stays_held(self):
        from bootstrap.release_assets import EvidenceStatus
        self.library.withdraw(self.evidence)
        declared = replace(self.evidence, status=EvidenceStatus.OWNERSHIP_DECLARED, origin="creator")
        self.library.record(declared)
        with patch("bootstrap.launch_review._project", return_value=["GATE_4_UNSIGNED_SYNTHETIC_MEDIA"]), \
                patch("bootstrap.launch_review.has_media_provenance", return_value=False):
            video, site = self.view(software=[])["rows"]
            preview = video["working_copy"]
            self.assertEqual(preview["markers_detected"], 0)
            self.assertEqual(preview["selected"], 1)
            self.assertEqual(preview["append"].strip(), self.evidence.attribution)
            self.assertEqual(video["status"], "held")
            self.assertFalse(video["formats"])
            self.assertNotIn("bundle", video)
            self.assertNotIn("working_copy", site)
            self.assertEqual(self.send(self.request(software=[]))[0], 400)
            request = self.request("audit", software=[])
            code, _, raw = self.send(request)
            self.assertEqual(code, 200)
            with ZipFile(BytesIO(raw)) as receipt:
                row = json.loads(receipt.read("review.json"))["outputs"][0]
                self.assertEqual(row["ownership_declared"], 1)
                self.assertEqual(row["provenance_markers_detected"], 0)
                self.assertFalse(row["local_checks_passed"])
                self.assertNotIn("draft", row)
            self.assertNotIn(self.evidence.attribution.encode(), raw)
            self.assertNotIn(self.selection["draft"].encode(), raw)
            with patch("bootstrap.launch_review.has_media_provenance", return_value=True):
                self.assertEqual(self.send(request)[0], 400)
                self.assertEqual(self.view()["rows"][0]["working_copy"]["markers_detected"], 1)
            self.library.record(replace(declared, reference="Other terms"))
            self.assertNotIn("working_copy", self.view()["rows"][0])
            self.assertEqual(self.send(request)[0], 400)

    def test_legacy_credit_cannot_move_to_another_actor(self):
        row = self.view()["rows"][0]
        selection = self.selection | dict(accounts=[self.video], software=[], export=dict(
            filename="VIDEO-CAPTION.txt",revision=row["formats"]["VIDEO-CAPTION.txt"]))
        with patch("bootstrap.launch_review.identity",return_value=("host","one","another")):
            self.assertEqual(self.send(selection)[0],400)

    def test_inconsistent_software_response_is_not_counted_as_checked(self):
        response = dict(status="HELD", allowed=True, is_publishing_command=True, blocking_reasons=[])
        with patch("bootstrap.launch_review.command_review",return_value=response):
            row, = self.view(accounts=[],draft="",files=[])["rows"]
            self.assertEqual(row["reasons"],["CHECK_UNAVAILABLE"])

    def test_changed_guidance_only_holds_the_affected_destination(self):
        def check(root, provider, route, *, account):
            if provider == self.site[0]:
                raise StaleReview("CHECK_GUIDANCE_VERSION")
            return "", ()
        with patch("bootstrap.launch_review.release_context", side_effect=check):
            video, site, software = self.view()["rows"]
            self.assertIn("bundle",video)
            self.assertIn("POLICY_REVIEW",site["reasons"])
            self.assertNotIn("bundle",site)
            self.assertEqual(software["status"],"checked")
            self.assertEqual(self.send(self.request())[0],200)

    def test_credited_copy_independent_of_held_site_and_software(self):
        request = self.request()
        self.assertEqual(request["coordinate"]["outputs"], [self.video])
        code, headers, body = self.send(request)
        self.assertEqual(code, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertIn("launch-drafts.zip", headers["Content-Disposition"])
        with ZipFile(BytesIO(body)) as outer:
            self.assertEqual(outer.namelist(), ["01-video.zip"])
            with ZipFile(BytesIO(outer.read("01-video.zip"))) as video:
                self.assertEqual(video.read("VIDEO-CAPTION.txt"), b"Launch description\n\nSample score")
                self.assertEqual(video.read("media/01.wav"), self.asset.data)
                self.assertFalse(json.loads(video.read("CHECKS.json"))["publishing_authorized"])

    def test_two_destinations_or_only_selected_copy(self):
        self.library.record(replace(self.evidence, destination=self.site[0], account=self.site[1],
                                    uses=frozenset({"website"}), attribution="Test <artist>"))
        request = self.request()
        for outputs in ([self.video,self.web], [self.web]):
            request["coordinate"]["outputs"] = outputs
            code, _, raw = self.send(request)
            self.assertEqual(code, 200)
            with ZipFile(BytesIO(raw)) as outer:
                self.assertEqual(len(outer.namelist()), len(outputs))
                with ZipFile(BytesIO(outer.read("02-website.zip"))) as site:
                    self.assertIn(b"&lt;artist&gt;", site.read("ATTRIBUTION.html"))
                    self.assertNotIn("VIDEO-CAPTION.txt", site.namelist())

    def test_combined_limit_includes_archive_directory(self):
        request = self.request(files=[], text_only=True, accounts=[self.video], software=[])
        code, _, raw = self.send(request)
        self.assertEqual(code, 200)
        with patch.object(launch_bundle, "MAX_BYTES", len(raw) - 1):
            self.assertEqual(self.send(request)[0], 400)
        with patch.object(launch_bundle, "MAX_BYTES", len(raw)):
            self.assertEqual(self.send(request)[0], 200)

    def test_unknown_or_stale_input_is_refused(self):
        request = self.request()
        self.assertEqual(self.send(request,False)[0],403)
        for outputs in ([],[self.video,self.video],["npm"],[self.web],None):
            change = dict(request,coordinate=dict(request["coordinate"],outputs=outputs))
            self.assertEqual(self.send(change)[0],400)
        for change in (dict(draft="changed"),dict(files=[]),dict(software=[]),dict(accounts=[self.video]),
                       dict(preview=True),dict(coordinate=dict(request["coordinate"],path="other")),
                       dict(coordinate=dict(request["coordinate"],action="publish"))):
            self.assertEqual(self.send(request|change)[0],400)
        with patch.object(launch_bundle,"MAX_BYTES",1):
            self.assertEqual(self.send(request)[0],400)

    def test_policy_change_invalidates_text_only_even_when_checks_still_pass(self):
        with patch("bootstrap.launch_review.release_context",return_value=("a"*64,())) as context:
            request = self.request(files=[], text_only=True, accounts=[self.video], software=[])
            code,_,raw = self.send(request)
            self.assertEqual(code,200)
            with ZipFile(BytesIO(raw)) as z:
                self.assertEqual(z.read("01-video.txt"), b"Launch description")
            context.return_value = ("b"*64,())
            self.assertEqual(self.send(request)[0],400)
            context.side_effect = ValueError("Refresh")
            self.assertFalse(self.view(files=[],text_only=True)["coordination"]["drafts"])

    def test_blank_strict_mode_blocks_old_single_and_combined_drafts(self):
        empty = dict(accounts=[self.video],software=[],draft="")
        before = self.view(**empty)["rows"][0]
        request = self.request(**empty)
        single = self.selection | empty | dict(package=dict(action="download",revision=before["bundle"]["revision"]))
        with patch("bootstrap.launch_review.draft_check",return_value=dict(level="strict",revision="a"*64,
                   reasons=["CREATOR_DESCRIPTION_REQUIRED"], hints=[])):
            held = self.view(**empty)
            self.assertFalse(held["coordination"]["drafts"])
            self.assertFalse(held["rows"][0]["formats"])
            self.assertEqual(self.send(request)[0],400)
            self.assertEqual(self.send(single)[0],400)

    def test_permission_change_during_assembly_suppresses_entire_stale_zip(self):
        request = self.request()
        original = launch_bundle.read_asset
        def change(*args):
            body = original(*args)
            self.library.withdraw(self.evidence)
            return body
        with patch.object(launch_bundle, "read_asset",side_effect=change) as read:
            self.assertEqual(self.send(request)[0],400)
            read.assert_called_once()
        self.assertFalse(self.view()["coordination"]["drafts"])


class AlternativeTests(Project, unittest.TestCase):
    def test_distinct_alternatives_in_separate_copy(self):
        data = json.loads(self.send(self.payload)[2])["coordination"]
        self.assertEqual(data["drafts"][0]["kind"],"replacement")
        request = dict(self.payload,coordinate=dict(action="drafts",outputs=self.payload["accounts"],
                                                   revision=data["revision"]))
        code,_,raw = self.send(request)
        self.assertEqual(code,200)
        with ZipFile(BytesIO(raw)) as archive:
            with ZipFile(BytesIO(archive.read("01-video.zip"))) as pack:
                self.assertEqual(pack.read("media/01.wav"),self.assets[2].data)
                self.assertEqual(pack.read("media/02.wav"),self.assets[3].data)
        for item in self.assets:
            self.assertEqual((self.case.root/item.name).read_bytes(),item.data)
        self.case.sender.assert_not_called()
