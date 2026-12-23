"""Synthetic creator launch using Studio's guards, current rights and captured export."""
from dataclasses import replace
from io import BytesIO
from pathlib import Path
import runpy
from shutil import copyfile
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap.release_decision import Release
from readiness import creator_launch as demo


class CreatorLaunchTests(unittest.TestCase):
    def test_solo_launch_without_network_processes_or_leftover_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp).resolve()
            with (patch.object(tempfile, "tempdir", str(parent)),
                  patch("socket.socket.connect", side_effect=AssertionError) as connect,
                  patch("socket.getaddrinfo", side_effect=AssertionError) as dns,
                  patch("subprocess.Popen", side_effect=AssertionError) as process,
                  patch("os.system", side_effect=AssertionError) as system):
                result = demo.run_launch()
                for operation in (connect, dns, process, system):
                    operation.assert_not_called()
            self.assertEqual(list(parent.iterdir()), [])
        self.assertEqual(result, dict(
            simulation=True, onboarding="AUTOPILOT_ONBOARDED_MANUAL_MODE", pending="review",
            confirmed="prepared", initial_video="held", video="accepted", website="held",
            software_preview="checked", attribution="present", archive=["launch.wav", "ATTRIBUTION.txt"],
            local_captures=1, withdrawn="DESTINATION_PERMISSION_REQUIRED",
            renewed_before_review="SELECTION_CHANGED", duplicate="ALREADY_RESERVED",
            substitution=dict(website="accepted", video="NOT_SELECTED", stale="held", restored="launch.wav",
                              originals_unchanged=True, local_captures=1,
                              archive=["alternate.wav", "ATTRIBUTION.txt", "ATTRIBUTION.html"])))

    def test_copied_runner_never_adds_a_source_search_path(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(sys, "path", sys.path.copy()):
            directory = Path(tmp) / "runner"
            directory.mkdir()
            script = copyfile(demo.__file__, directory / "creator_launch.py")
            previous = sys.path.copy()
            copied = runpy.run_path(str(script))
            self.assertIsNone(copied["ROOT"])
            self.assertEqual(sys.path, previous)

    def test_website_capture_needs_exact_alternate_and_escaped_credit(self):
        asset = demo._audio("alternate.wav", 10)
        credit = demo.ALTERNATE_CREDIT
        fragment = '<pre class="media-credit"><span>Alternate by Sample &amp; Co.</span></pre>'
        for html in (fragment, None, fragment.replace("&amp;", "&"), fragment.replace("Alternate", "Original")):
            output = BytesIO()
            with ZipFile(output, "w") as archive:
                archive.writestr(asset.name, asset.data)
                archive.writestr("ATTRIBUTION.txt", credit)
                if html:
                    archive.writestr("ATTRIBUTION.html", html)
            release = Release(demo.PROJECT, "opening", "website", demo.SITE[1], "general", "public",
                              demo.DRAFT + "\n\n" + credit, "now", output.getvalue(), demo.SITE[0])
            with self.subTest(html=html):
                if html == fragment:
                    demo._inspect(release.envelope(), asset, release, destination=demo.SITE, credit=credit)
                else:
                    with self.assertRaisesRegex(ValueError, "final archive"):
                        demo._inspect(release.envelope(), asset, release, destination=demo.SITE, credit=credit)

    def test_recipient_checks_description_account_bytes_and_zip_contents(self):
        asset = demo._audio()

        def archive(media=asset.data, credit=demo.CREDIT, extra=False):
            output = BytesIO()
            with ZipFile(output, "w") as files:
                files.writestr(asset.name, media)
                files.writestr("ATTRIBUTION.txt", credit.encode())
                if extra:
                    files.writestr("other.txt", b"extra")
            return output.getvalue()

        correct = Release(demo.PROJECT, "opening", "video", demo.VIDEO[1], "general", "public",
                          demo.DRAFT + "\n\n" + demo.CREDIT, "now", archive(), demo.VIDEO[0])
        self.assertEqual(demo._inspect(correct.envelope(), asset, correct), [asset.name, "ATTRIBUTION.txt"])
        for changed in (dict(account="other"), dict(destination="website"), dict(description=demo.DRAFT),
                        dict(project="other"), dict(route="website"), dict(audience="other"), dict(visibility="private"),
                        dict(description=correct.description + "\n" + demo.CREDIT), dict(content=archive(credit="")),
                        dict(content=archive(media=b"changed")), dict(content=archive(extra=True))):
            # The independent checks must also reject an incorrect preview and matching outgoing envelope.
            release = replace(correct, **changed)
            with self.assertRaises(ValueError):
                demo._inspect(release.envelope(), asset, release)
        with self.assertRaisesRegex(ValueError, "reviewed bytes"):
            demo._inspect(correct.envelope() + b"extra", asset, correct)
