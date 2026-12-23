"""Exercise reversible packages and the sender boundary with local synthetic inputs."""
from dataclasses import replace
from io import BytesIO
from pathlib import Path
import sys
import unittest
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests import test_connected_release as fixtures
from tests.test_media_metadata import wave, riff
from apps.autopilot.media_discovery import discover
from bootstrap.media_replacements import MediaRef, media_source, package_copy, proposals
from bootstrap.release_assets import Asset, EvidenceStatus, ReleasePreparationError, RightsEvidence


class ReplacementTests(unittest.TestCase):
    def setUp(self):
        project = self.project = fixtures.ConnectedTests()
        self.original = Asset("original.wav", wave(riff(b"IART", b"Sample audio")))
        self.alternate = Asset("alternate.wav", wave(riff(b"IART", b"Second audio")))
        project.initial_assets = (self.original, self.alternate)
        self.addCleanup(project.doCleanups)
        project.setUp()
        self.host = project.connected
        self.root = self.host.root
        self.key = project.channel
        self.refs = []
        for asset in (self.original, self.alternate):
            self.refs.append(MediaRef(asset.name, asset.digest))
        self.entry = RightsEvidence(EvidenceStatus.LICENSED, "sample", frozenset({"video"}),
                                    "Second credit", requires_attribution=True, account=self.key[1],
                                    destination=self.key[0], asset_sha256=self.alternate.digest)
        self.host.library.record(self.entry)
        self.draft = replace(project.draft, content=self.original.data)

    def rows(self):
        return proposals(discover(self.root)["items"], self.host.library.index(), *self.key,
                         self.host.connections.selections()[self.key])

    def test_draft_preserves_both_files(self):
        rows = self.rows()
        proposal = next(r for r in rows if r["path"] == self.original.name)["replacement"]
        self.assertEqual(proposal["path"], self.alternate.name)
        package = package_copy(self.host.connections, *self.key, rows, proposal["revision"])
        with ZipFile(BytesIO(package)) as copy:
            self.assertEqual(copy.read(self.alternate.name), self.alternate.data)
            self.assertEqual(copy.read("ATTRIBUTION.txt"), b"Second credit")
        for asset in (self.original, self.alternate):
            self.assertEqual((self.root / asset.name).read_bytes(), asset.data)
        self.project.sender.assert_not_called()

    def test_only_host_selected_equivalents_and_restore(self):
        source = media_source(self.root, self.draft, self.refs[0])
        with self.assertRaises(ReleasePreparationError):
            self.host.prepare(source)
        allowed = media_source(self.root, self.draft, self.refs[0], (self.refs[1],))
        before = self.host.prepare(allowed)
        self.assertEqual(before.decision.status, "eligible")
        self.assertTrue(before.substituted)
        self.assertEqual(before.release.description, "Second credit")
        self.host.library.record(replace(self.entry, asset_sha256=self.original.digest, attribution="First credit"))
        self.assertEqual(self.host.dispatch(before, allowed, self.project.sender).status, "held")
        self.project.sender.assert_not_called()
        restored = self.host.prepare(allowed)
        self.assertFalse(restored.substituted)
        self.assertEqual(restored.release.description, "First credit")

    def test_freshness_at_handoff(self):
        source = media_source(self.root, self.draft, self.refs[0], (self.refs[1],))
        before = self.host.prepare(source)
        self.assertEqual(before.decision.status, "eligible")
        (self.root / self.alternate.name).write_bytes(self.original.data)
        self.assertEqual(self.host.dispatch(before, source, self.project.sender).status, "held")
        self.project.sender.assert_not_called()

    def test_no_guess_for_unrecognized_content_or_mismatched_format(self):
        (self.root / "unknown.wav").write_bytes(b"unknown")
        (self.root / "image.png").write_bytes(self.original.data)
        rows = {row["path"]: row for row in self.rows()}
        for path in ("unknown.wav", "image.png"):
            self.assertIsNone(rows[path]["replacement"])

    def test_new_file_needs_project_review_even_if_alternate_is_ready(self):
        (self.root / "added.wav").write_bytes(self.alternate.data)
        source = media_source(self.root, self.draft, self.refs[0], (self.refs[1],))
        review = self.host.prepare(source)
        self.assertTrue(review.substituted)
        self.assertIn("PROJECT_GATE", review.decision.reasons)
