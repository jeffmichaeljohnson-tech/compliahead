"""Synthetic creator copy, ZIP and host delivery checks."""
from dataclasses import replace
from html.parser import HTMLParser
from io import BytesIO
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap.export_attribution import render_outputs
from bootstrap.final_export import verify_final_export
from bootstrap.media_credits import CreditDraft
from bootstrap.release_assets import Asset, AssetOption, EvidenceStatus, ReleasePreparationError, RightsEvidence, prepare_release
from bootstrap.release_decision import Release
from tests import test_connected_release as fixtures


class Fragment(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.tags, self.words = [], []
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, attrs))

    def handle_data(self, data):
        self.words.append(data)


class OutputTests(unittest.TestCase):
    def setUp(self):
        self.asset = Asset("sample.png", b"synthetic bytes")
        self.credit = '\n  "Sample" & <img src=x>\r\n</span>\tCafé — A\'s 🍐 &lt;\n'
        self.prepared = CreditDraft("prepared", (self.credit,), 0, ())
        self.account = "https://sample.example"
        self.evidence = RightsEvidence(EvidenceStatus.LICENSED, "sample reference", frozenset({"website"}),
                                       self.credit, requires_attribution=True, account=self.account,
                                       destination="website", asset_sha256=self.asset.digest)
        self.primary = AssetOption(self.asset, self.evidence)
        self.draft = Release("sample", "one", "website", self.account, "general", "public", "Intro", "now",
                             self.asset.data, "website")

    def test_html_recovers_exact_plain_credit_without_active_elements_or_original_copy(self):
        outputs = render_outputs("website", "Intro", self.prepared)
        self.assertEqual(set(outputs), {"ATTRIBUTION.txt", "ATTRIBUTION.html"})
        self.assertEqual(outputs["ATTRIBUTION.txt"], self.credit)
        page = Fragment(outputs["ATTRIBUTION.html"])
        self.assertEqual(page.tags, [("pre", [("class", "media-credit")]), ("span", [])])
        self.assertEqual("".join(page.words), self.credit)
        self.assertTrue(outputs["ATTRIBUTION.html"].isascii())

    def test_corrected_video_caption_is_idempotent_and_preserves_partial_wording(self):
        prepared = replace(self.prepared, credits=("Music\nOne", "Photo", "Music\r\nOne", "Photo"))
        original = "Intro\r\nMusic\r\nOne\r\nPhoto set"
        files = render_outputs("video", original, prepared)
        self.assertEqual(files, {"ATTRIBUTION.txt": "Music\nOne\n\nPhoto",
                                 "VIDEO-CAPTION.txt": original + "\n\nPhoto"})
        self.assertEqual(render_outputs("video", files["VIDEO-CAPTION.txt"], prepared), files)

    def test_no_actionable_output_for_incomplete_or_invalid_selections(self):
        for route in ("website", "video"):
            self.assertEqual(render_outputs(route, "Intro", replace(self.prepared, credits=())), {})
            for change in (dict(status="review"), dict(unresolved=1), dict(reasons=("conflict",)),
                           dict(credits=("",)), dict(credits=("credit\0",)), dict(credits=("a",)*33)):
                with self.subTest(change=change), self.assertRaises(ReleasePreparationError):
                    render_outputs(route, "Intro", replace(self.prepared, **change))
        with self.assertRaises(ReleasePreparationError):
            render_outputs("video", "x"*262144, self.prepared)
        with self.assertRaises(ReleasePreparationError):
            render_outputs("other", "", self.prepared)
        with self.assertRaises(ValueError):
            Asset("Attribution.HTML", b"file")

    def test_independent_check_of_selected_website_fragment_and_original_bytes(self):
        original = replace(self.primary, asset=Asset("old.png", b"old"))
        draft = replace(self.draft, content=b"old")
        args = {"account": self.account, "destination": "website"}
        package = prepare_release(original, "website", (self.primary,), **args)
        self.assertTrue(package.substituted)
        outgoing = replace(draft, content=package.data, description=draft.description + "\n\n" + self.credit)
        self.assertEqual(verify_final_export(draft, outgoing, original, (self.primary,)), self.primary)
        with ZipFile(BytesIO(package.data)) as archive:
            self.assertEqual(archive.namelist(), ["sample.png", "ATTRIBUTION.txt", "ATTRIBUTION.html"])
            self.assertEqual(archive.read("sample.png"), self.asset.data)
            self.assertEqual(archive.read("ATTRIBUTION.txt"), self.credit.encode())
        with patch("bootstrap.export_attribution.website_fragment", return_value="<p>Changed</p>"):
            altered = prepare_release(original, "website", (self.primary,), **args)
            with self.assertRaisesRegex(ReleasePreparationError, "export_changed"):
                verify_final_export(draft, replace(outgoing, content=altered.data), original, (self.primary,))

    def test_connected_sender_receives_approved_credit_and_holds_on_changed_fragment(self):
        demo = fixtures.ConnectedTests()
        self.addCleanup(demo.doCleanups)
        demo.setUp()
        demo.asset, demo.draft = self.asset, self.draft
        demo.studio.connections.select("website", self.account, enabled=True)
        demo.host.return_value = (replace(demo.access, provider="website", account=self.account),)
        demo.connected.library.record(self.evidence)
        ready = demo.connected.prepare(demo.source)
        self.assertEqual(ready.decision.status, "eligible")
        with patch("bootstrap.export_attribution.website_fragment", return_value="<p>Different credit</p>"):
            self.assertEqual(demo.connected.dispatch(ready, demo.source, demo.sender).status, "held")
            demo.sender.assert_not_called()
        self.assertEqual(demo.connected.dispatch(ready, demo.source, demo.sender).status, "accepted")
        demo.sender.assert_called_once_with(ready.release.envelope())
        with ZipFile(BytesIO(demo.sender.call_args.args[0].split(b"\n", 1)[1])) as archive:
            expected = render_outputs("website", "Intro", self.prepared)
            for name, text in expected.items():
                self.assertEqual(archive.read(name).decode(), text)
