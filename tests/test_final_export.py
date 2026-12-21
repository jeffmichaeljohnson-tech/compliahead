"""Synthetic, in-memory checks of the package and exact destination text."""
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap.final_export import verify_final_export
from bootstrap.release_assets import (Asset, AssetOption, EvidenceStatus, ReleasePreparationError,
                                      RightsEvidence, prepare_release)
from bootstrap.release_decision import Release, prepare_delivery


class FinalExportTests(unittest.TestCase):
    def setUp(self):
        self.asset = Asset("café.au", b"fixture")
        self.credit = "Demo audio\nCredit two"
        self.evidence = RightsEvidence(EvidenceStatus.LICENSED, "fixture", frozenset({"video"}), self.credit,
                                       requires_attribution=True, account="demo", destination="youtube_studio",
                                       asset_sha256=self.asset.digest)
        self.primary = AssetOption(self.asset, self.evidence)
        self.draft = Release("sample", "one", "video", "demo", "general", "public", "Intro", "now",
                             self.asset.data, self.evidence.destination)
        self.package = prepare_release(self.primary, "video", account="demo", destination=self.draft.destination)
        self.outgoing = replace(self.draft, description="Intro\n\n" + self.credit, content=self.package.data)

    def test_exact_archive_including_metadata_and_end_record(self):
        self.assertEqual(verify_final_export(self.draft, self.outgoing, self.primary, ()), self.primary)
        data = self.package.data
        # Every byte of the local headers, payloads, directory and end record matters.
        for offset in range(len(data)):
            changed = data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1:]
            with self.subTest(offset=offset), self.assertRaises(ReleasePreparationError):
                verify_final_export(self.draft, replace(self.outgoing, content=changed), self.primary, ())
        for other in (data + b"\0", data[:-1], data + data, b"prefix" + data):
            with self.assertRaises(ReleasePreparationError):
                verify_final_export(self.draft, replace(self.outgoing, content=other), self.primary, ())

    def test_exact_description_with_existing_multiline_credit(self):
        existing = "Intro\r\nDemo audio\r\nCredit two\r\nOther"
        self.assertEqual(verify_final_export(replace(self.draft, description=existing),
                                            replace(self.outgoing, description=existing), self.primary, ()),
                         self.primary)
        for text in ("Intro", self.credit, "Intro\n\n" + self.credit + " extra", "Intro\n\nDEMO AUDIO\nCredit two"):
            with self.subTest(text=text), self.assertRaises(ReleasePreparationError):
                verify_final_export(self.draft, replace(self.outgoing, description=text), self.primary, ())

    def test_valid_bytes_require_current_matching_evidence(self):
        for change in (dict(status=EvidenceStatus.CONFLICT), dict(expires_at=datetime.now(timezone.utc)),
                       dict(account="another"), dict(destination="another"), dict(uses=frozenset({"website"})),
                       dict(asset_sha256="0"*64), dict(attribution=""), dict(reference="")):
            option = replace(self.primary, evidence=replace(self.evidence, **change))
            with self.subTest(change=change), self.assertRaises(ReleasePreparationError):
                verify_final_export(self.draft, self.outgoing, option, ())
        with self.assertRaises(ReleasePreparationError):
            verify_final_export(self.draft, self.outgoing, replace(self.primary, modified=True), ())

    def test_substitute_must_still_be_first_eligible_option(self):
        original = Asset("original.au", b"original")
        draft = replace(self.draft, content=original.data)
        pending = AssetOption(original, RightsEvidence(EvidenceStatus.UNRESOLVED, "pending"))
        self.assertEqual(verify_final_export(draft, self.outgoing, pending, (self.primary,)), self.primary)
        available = AssetOption(original, replace(self.evidence, asset_sha256=original.digest))
        for primary, alternate in ((available, self.primary), (pending, replace(self.primary, is_paid=True)),
                                   (pending, replace(self.primary, material_change=True))):
            with self.assertRaises(ReleasePreparationError):
                verify_final_export(draft, self.outgoing, primary, (alternate,))

    def test_malformed_packager_or_description_never_reaches_policy(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        policy = Mock()
        altered = replace(self.package, data=self.package.data.replace(b"fixture", b"changed"))
        with patch("bootstrap.release_assets.prepare_release", return_value=altered):
            with self.assertRaises(ReleasePreparationError):
                prepare_delivery(root, self.draft, self.primary, (), policy)
        with patch("bootstrap.draft_attribution.AttributionCheck.corrected", return_value="Intro"):
            with self.assertRaises(ReleasePreparationError):
                prepare_delivery(root, self.draft, self.primary, (), policy)
        policy.assert_not_called()
