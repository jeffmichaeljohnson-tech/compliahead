"""End-to-end Studio media workflows with synthetic audio and no provider account."""
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot import live_monitor, media_discovery
from apps.autopilot.os_service import persist_autopilot_state
from apps.command_center.server import CommandCenterStudio
from tests.test_credit_monitor import CreditProject
from tests.test_media_metadata import riff, wave


class MediaRoutes(CreditProject, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.studio = CommandCenterStudio(self.root)
        self.headers = {"Host":"localhost:8430", "Origin":"http://localhost:8430",
                        "X-CompliAhead-CSRF":self.studio.csrf_token}
        self.connections.select(*self.channel, enabled=True)
        self.key = dict(provider=self.channel[0], account=self.channel[1])
        self.clip = self.root / "clip.wav"
        self.clip.write_bytes(wave(riff(b"IART", b"Demo credit")))
        self.second = wave(riff(b"IART", b"Second credit"))
        (self.root / "music.wav").write_bytes(self.second)
        self.entry = replace(self.entry, asset_sha256=sha256(self.second).hexdigest())
        self.library.record(self.entry)
        persist_autopilot_state(self.root, dict(watch_scope="all_files"))

    def request(self, data=None, expected=200, **extra):
        method = "GET" if data is None else "POST"
        code, headers, raw = self.studio.dispatch_request(method, "/api/project-media", self.headers | extra,
                                                         json.dumps(data).encode() if data is not None else b"")
        self.assertEqual(code, expected, raw[:100])
        if headers.get("Content-Type") == "application/zip":
            self.assertEqual(headers["Cache-Control"], "no-store")
            return raw
        return json.loads(raw)

    def test_local_hints_do_not_authorize_use(self):
        row, other = self.request()["items"]
        self.assertEqual(row["metadata"]["credit"], "Demo credit")
        self.assertEqual(row["status"], "review")
        self.assertEqual(other["status"], "prepared")
        self.assertEqual(row["replacement"]["path"], "music.wav")
        download = dict(self.key, action="download", revision=row["replacement"]["revision"])
        with ZipFile(BytesIO(self.request(download))) as archive:
            self.assertEqual(archive.read("music.wav"), self.second)
            self.assertEqual(archive.read("ATTRIBUTION.txt"), self.entry.attribution.encode())
        self.library.withdraw(self.entry)
        self.request(download, 409)

    def test_explicit_declaration_reuses_digest_but_never_an_old_selection(self):
        row = self.request()["items"][0]
        declaration = dict(self.key, action="record", revision=row["revision"], status="ownership_declared",
                           reference="", attribution="Approved wording")
        self.clip.write_bytes(self.second)
        self.request(declaration, 409)
        self.assertEqual(len(self.library.index().records), 1)
        self.clip.write_bytes(wave(riff(b"IART", b"Demo credit")))
        self.assertTrue(self.request(declaration)["recorded"])
        row = self.request()["items"][0]
        self.assertEqual(row["status"], "prepared")
        self.assertEqual(row["credits"], ["Approved wording"])
        self.assertIsNone(row["replacement"])
        self.request(declaration, 409)

    def test_unconfirmed_license_stays_pending(self):
        row = self.request()["items"][0]
        payload = dict(self.key, action="record", revision=row["revision"], status="licensed",
                       reference="reference", attribution="Demo credit")
        self.request(payload | {"status": "trusted"}, 400)
        self.request(payload)
        self.assertEqual(self.request()["items"][0]["status"], "review")

    def test_destinations_never_share_an_implicit_grant(self):
        site = dict(provider="website", account="https://creator.example")
        self.connections.select(*site.values(), enabled=True)
        data = self.request(dict(site, action="preview"))
        self.assertEqual([r["status"] for r in data["items"]], ["review", "review"])
        self.assertFalse(any(r["replacement"] for r in data["items"]))
        self.assertNotIn("Sample score", str(data))

    def test_csrf_scope_and_untrusted_fields(self):
        payload = dict(self.key, action="preview")
        self.request(payload, 403, **{"X-CompliAhead-CSRF": ""})
        self.request(None, 403, **{"Sec-Fetch-Site": "cross-site"})
        for changes in (dict(account="other"), dict(path="elsewhere"), dict(action="publish"),
                        dict(source="/other"), dict(account=[]), dict(status="licensed")):
            self.request(payload | changes, 400)
        row = self.request()["items"][0]
        persist_autopilot_state(self.root, dict(watch_scope="workspace_only", onboarding_profile={}))
        self.assertFalse(self.request()["items"])
        self.request(dict(self.key, action="download", revision=row["replacement"]["revision"]), 409)

    def test_worker_and_panel(self):
        with patch.object(media_discovery, "_inspect", wraps=media_discovery._inspect) as inspect:
            live_monitor.tick(self.root)
            self.assertEqual(inspect.call_count, 2)
            self.request()
            self.assertEqual(inspect.call_count, 2)
        for path, text in (("/studio", b'id="project-media"'), ("/static/media_library.js", b"/api/project-media"),
                           ("/static/media_library.css", b"#project-media")):
            status, _, raw = self.studio.dispatch_request("GET", path, self.headers)
            self.assertEqual(status, 200)
            self.assertIn(text, raw)
