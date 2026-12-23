"""Studio launch review uses the loopback guard and reviewed data only."""
import json
from dataclasses import replace
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests.test_launch_review import LaunchProject


class LaunchRoutes(LaunchProject, unittest.TestCase):
    def call(self, data=None, expected=200, route="/api/launch-review", **extra):
        headers = {"Host":"localhost:8430", "Origin":"http://localhost:8430",
                   "X-CompliAhead-CSRF":self.project.studio.csrf_token}
        code, _, raw = self.project.studio.dispatch_request("GET" if data is None else "POST",route,headers|extra,
                                                          b"" if data is None else json.dumps(data).encode())
        self.assertEqual(code, expected, raw[:150])
        return json.loads(raw) if route.startswith("/api/") else raw

    def test_synthetic_review_does_not_echo_or_save_draft(self):
        options = self.call()
        self.assertEqual([f["label"] for f in options["files"]], ["launch.wav"])
        self.assertNotIn(self.asset.digest, str(options))
        before = self.library.index()
        review = self.call(self.selection)
        self.assertEqual(review["checked"], 1)
        self.assertNotIn(self.selection["draft"], str(review))
        self.assertNotIn(str(self.root), str(review))
        self.assertEqual(self.library.index(), before)

    def test_incomplete_requests_and_extra_actions(self):
        self.call(self.selection, 403, **{"X-CompliAhead-CSRF":""})
        self.call(self.selection, 403, Origin="https://other.example")
        for changes in (dict(sender="other"), dict(software=["echo test"]), dict(publish=True), dict(files=[]),
                        dict(accounts=[self.video]*2), dict(draft="x"*32769), dict(text_only=True),
                        dict(files=[[]]), dict(draft=None),dict(text_only=1),dict(accounts=[],software=[])):
            self.call(self.selection | changes, 400)

    def test_credit_update_preview_only(self):
        request = self.selection | dict(preview=True, software=[])
        result = self.call(request)
        self.assertTrue(result["preview_only"])
        update, = result["updates"]
        self.assertEqual(set(update), {"id", "label", "append"})
        self.assertEqual(update["append"], "\n\nSample score")
        self.assertEqual(self.call(self.selection)["rows"][0]["append"], update["append"])
        self.assertNotIn(request["draft"], str(result))
        self.call(request, 403, **{"X-CompliAhead-CSRF":""})
        for extra in (dict(preview=1), dict(preview=False), dict(software=["git"]), dict(export={}),
                      dict(files=[], text_only=True), dict(sender="none"), dict(preview=None)):
            self.call(request | extra, 400)
        self.project.sender.assert_not_called()

    def test_changed_document_requires_a_new_review(self):
        path = self.root / "launch.wav.license.txt"
        path.write_text("Local description")
        row = self.call(route="/api/project-media")["items"][0]
        self.assertEqual(row["documents"][0]["basis"], "filename")
        self.assertNotIn("Local description", str(row))
        first = self.call()["files"][0]["id"]
        path.write_text("asset_sha256: " + "0"*64)
        self.assertIn("MEDIA_CHANGED", self.call(self.selection | dict(files=[first]))["rows"][0]["reasons"])
        second = self.call()["files"][0]["id"]
        self.assertIn("DOCUMENT_REVIEW",self.call(self.selection | dict(files=[second]))["rows"][0]["reasons"])

    def test_ui_resources(self):
        for path, text in (("/studio", b'id="launch-review"'), ("/static/launch_review.js", b"/api/launch-review"),
                           ("/static/launch_review.css", b"#launch-review")):
            self.assertIn(text, self.call(route=path))

    def download(self, key, filename, revision, **change):
        data = self.selection | dict(accounts=[key], software=[], export=dict(filename=filename, revision=revision)) | change
        studio = self.project.studio
        headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430", "X-CompliAhead-CSRF": studio.csrf_token}
        return studio.dispatch_request("POST", "/api/launch-review", headers, json.dumps(data).encode())

    def test_only_current_reviewed_caption_is_returned(self):
        video, website, _ = self.call(self.selection)["rows"]
        self.assertFalse(website["formats"])
        filename = "VIDEO-CAPTION.txt"
        revision = video["formats"][filename]
        code, headers, content = self.download(self.video, filename, revision)
        self.assertEqual(code, 200)
        self.assertEqual(content.decode(), self.selection["draft"] + "\n\nSample score")
        self.assertEqual(headers["Content-Disposition"], 'attachment; filename="VIDEO-CAPTION.txt"')
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        for change in (dict(draft="Changed"), dict(accounts=[self.web]), dict(software=["npm"]),
                       dict(accounts=[self.video, self.web]), dict(export=None)):
            self.assertEqual(self.download(self.video, filename, revision, **change)[0], 400)
        self.assertEqual(self.download(self.video, "../sample", revision)[0], 400)
        self.library.withdraw(self.evidence)
        self.assertEqual(self.download(self.video, filename, revision)[0], 400)
        self.project.sender.assert_not_called()

    def test_website_fragment_is_a_download_and_escapes_markup(self):
        self.library.record(replace(self.evidence, destination=self.site[0], account=self.site[1],
                                    uses=frozenset({"website"}), attribution="Music by <Sample> & Studio"))
        row = self.call(self.selection)["rows"][1]
        filename = "ATTRIBUTION.html"
        self.assertEqual(set(row["formats"]), {filename, "ATTRIBUTION.txt"})
        code, headers, body = self.download(self.web, filename, row["formats"][filename])
        self.assertEqual((code, headers["Content-Type"]), (200, "application/octet-stream"))
        self.assertIn(b"&lt;Sample&gt; &amp; Studio", body)
        self.assertNotIn(b"<Sample>", body)
        self.assertNotIn(self.selection["draft"].encode(), body)
