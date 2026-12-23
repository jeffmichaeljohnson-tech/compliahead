"""Installed rehearsal exercises local Studio routes without opening a socket or invoking npm."""
from contextlib import redirect_stdout
from io import BytesIO, StringIO
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from readiness import packaged_launch as rehearsal


class PackagedLaunchTests(unittest.TestCase):
    def test_one_project_independent_outcomes_and_local_artifacts(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp).resolve()
            with (patch.object(tempfile, "tempdir", str(folder)),
                  patch("socket.socket.connect", side_effect=AssertionError) as connect,
                  patch("socket.getaddrinfo", side_effect=AssertionError) as dns,
                  patch("subprocess.Popen", side_effect=AssertionError) as process,
                  patch("os.system", side_effect=AssertionError) as system,
                  patch("apps.command_center.onboarding_routes.install_persistent_os_services",
                        side_effect=AssertionError) as register):
                report = rehearsal.run_launch()
                for action in (connect, dns, process, system, register):
                    action.assert_not_called()
            self.assertEqual(list(folder.iterdir()), [])
            self.assertNotIn(str(folder), json.dumps(report))
        self.assertIs(report["simulation"], True)
        self.assertEqual((report["video"], report["website"], report["software_preview"]),
                         ("accepted", "held", "checked"))
        self.assertEqual((report["withdrawn"], report["renewed_before_review"], report["duplicate"]),
                         ("DESTINATION_PERMISSION_REQUIRED", "SELECTION_CHANGED", "ALREADY_RESERVED"))
        self.assertEqual(report["substitution"]["archive"], ["alternate.wav", "ATTRIBUTION.txt", "ATTRIBUTION.html"])
        self.assertEqual(report["substitution"]["restored"], "launch.wav")
        self.assertTrue(report["substitution"]["originals_unchanged"])
        self.assertEqual(report["credit_trial"], dict(manual_insertions=2, matching_copies=2,
                                                     repeat_suggestions=0, remaining_holds=0))
        self.assertEqual(report["schedule_trial"], dict(simulated=True, days=7, intervals=672,
                                                       scheduled_checks=7, retry_minutes=15, after_stop=0))
        self.assertEqual(report["assistance_trial"], dict(alternatives=1, corrected=1, decisions=1,
                                                         original_held=True, stale_download_refused=True))
        self.assertEqual(report["rehearsal"], {
            "video_caption": "verified", "website_html": "verified", "stale_export": "held",
            "software": "checked", "software_changed": "held", "software_archive": ["package/package.json"],
            "restored_website": "accepted", "revoked_video": "held", "live_publications": 0,
            "resume": {"saved_context": "restored", "stale_session": "held", "stale_credit": "held",
                       "revoked_video": "held", "website": "accepted", "duplicate": "held",
                       "refreshed_credit": "verified"}})
        for label in ("csrf", "launch.example", "token", "account", "revision", "sha256", "credential"):
            self.assertNotIn(label, json.dumps(report).lower())

    def test_software_manifest_and_members_must_match(self):
        manifest = b'{"name":"sample-launch","version":"1.0.0"}'
        with self.assertRaisesRegex(ValueError, "package manifest"):
            rehearsal._inspect_software(rehearsal._archive(manifest.replace(b"1.0.0", b"1.0.1")), manifest)
        for names in (["other.json"], ["package/package.json", "other.json"],
                      ["package/package.json", "package/package.json"]):
            with self.subTest(names=names):
                output = BytesIO()
                with tarfile.open(fileobj=output, mode="w:gz") as archive:
                    for name in names:
                        item = tarfile.TarInfo(name)
                        item.size = len(manifest)
                        archive.addfile(item, BytesIO(manifest))
                with self.assertRaisesRegex(ValueError, "package members"):
                    rehearsal._inspect_software(output.getvalue(), manifest)

    def test_unavailable_command_does_not_count_as_an_observed_software_hold(self):
        with tempfile.TemporaryDirectory() as temp:
            studio = Mock(workspace_root=Path(temp))
            manifest = studio.workspace_root / "package.json"
            initial = b'{"name":"sample-launch","version":"1.0.0"}'
            manifest.write_bytes(initial)
            rows = [{"status":"checked", "reasons":[]}, {"status":"held", "reasons":["CHECK_UNAVAILABLE"]}]
            with patch.object(rehearsal, "_software_check", side_effect=rows), \
                 patch.object(rehearsal, "_archive", side_effect=AssertionError) as archive:
                with self.assertRaisesRegex(ValueError, "software edit"):
                    rehearsal._software(studio)
                archive.assert_not_called()
            self.assertEqual(manifest.read_bytes(), initial)

    def test_credit_download_rejects_wrong_bytes_and_stale_success(self):
        selection = dict(accounts=[dict(label="YouTube", id="video")], files=[dict(label="launch.wav", id="clip")])
        preview = dict(preview_only=True, rows=[dict(status="held", reasons=["MISSING_CREDITS"],
                                                     formats={"VIDEO-CAPTION.txt":"original"})])
        headers = {"Content-Disposition":'attachment; filename="VIDEO-CAPTION.txt"',
                   "Cache-Control":"no-store", "Content-Type":"application/octet-stream"}
        for content, reason in ((b"changed", "credit file"), (b"correct", "changed draft")):
            with patch.object(rehearsal.demo, "_call", side_effect=[selection, preview]), \
                 patch.object(rehearsal, "_download", return_value=(200, headers, content)):
                with self.assertRaisesRegex(ValueError, reason):
                    rehearsal._check_credit(Mock(), "YouTube", "launch.wav", {"VIDEO-CAPTION.txt":"correct"})

    def test_cli_failure_does_not_return_local_detail(self):
        buf = StringIO()
        with redirect_stdout(buf), patch.object(rehearsal.os, "umask"), \
             patch.object(rehearsal, "run_launch", side_effect=PermissionError("Local fixture detail")):
            self.assertEqual(rehearsal.main(), 1)
        self.assertEqual(json.loads(buf.getvalue()), {"simulation":True, "status":"unavailable"})
