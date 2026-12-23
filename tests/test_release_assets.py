import sys
import unittest
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.release_assets import (
    ATTRIBUTION_FILENAME,
    Asset,
    AssetOption,
    EvidenceIndex,
    EvidenceStatus,
    ReleasePreparationError,
    RightsEvidence,
    prepare_release,
)
from readiness.launch_fixture import projects


def _contents(data):
    with ZipFile(BytesIO(data)) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


class ReleaseAssetTests(unittest.TestCase):
    def setUp(self):
        self.original = Asset("intro.au", b"Synthetic original")
        self.declaration = RightsEvidence(EvidenceStatus.OWNERSHIP_DECLARED, "fixture declaration")
        self.license = RightsEvidence(EvidenceStatus.LICENSED, "fixture license", frozenset({"video"}))

    def test_fixture_original_is_prepared_without_rewriting_project_file(self):
        with projects() as (launch, directory, _):
            path = directory / launch.primary.photo_name
            primary = AssetOption(Asset(path.name, path.read_bytes()), self.declaration)
            prepared = prepare_release(primary, "website")

            self.assertFalse(prepared.substituted)
            self.assertEqual(_contents(prepared.data), {path.name: launch.primary.photo_bytes})
            self.assertEqual(path.read_bytes(), launch.primary.photo_bytes)
            self.assertEqual(prepared.data, prepare_release(primary, "website").data)
            with self.assertRaises(FrozenInstanceError):
                prepared.data = b"changed"

    def test_fixture_replacement_carries_exact_attribution_and_original_can_be_restored(self):
        with projects() as (launch, directory, _):
            path = directory / launch.replacement_audio.filename
            self.assertEqual(path.read_bytes(), launch.replacement_audio.data)
            attribution = "Audio by Fixture Author\nSynthetic release terms"
            license = replace(
                self.license, reference=launch.replacement_audio.license_id,
                attribution=attribution, requires_attribution=True,
            )
            alternate = AssetOption(Asset(path.name, path.read_bytes()), license)
            primary = AssetOption(self.original, RightsEvidence(EvidenceStatus.UNRESOLVED, ""))
            release = prepare_release(primary, "video", (alternate,))

            self.assertEqual(release.primary, primary)
            self.assertEqual(release.selected, alternate)
            self.assertTrue(release.substituted)
            self.assertEqual(release.primary_unavailable_reason, "unresolved")
            self.assertEqual(_contents(release.data), {
                path.name: launch.replacement_audio.data,
                ATTRIBUTION_FILENAME: attribution.encode("utf-8"),
            })
            self.assertEqual(release.data, prepare_release(primary, "video", (alternate,)).data)
            with self.assertRaisesRegex(ReleasePreparationError, "unresolved"):
                release.restore()

            restored = release.restore(self.declaration)
            self.assertFalse(restored.substituted)
            self.assertEqual(_contents(restored.data), {self.original.name: self.original.data})
            self.assertEqual(path.read_bytes(), launch.replacement_audio.data)
            self.assertTrue(release.substituted)

    def test_evidence_states_and_terms_are_evaluated_independently(self):
        cases = (
            (replace(self.declaration, status=EvidenceStatus.CONFLICT), "video", False, "conflict"),
            (replace(self.declaration, reference=""), "video", False, "evidence_reference_required"),
            (replace(self.declaration, uses=frozenset({"website"})), "video", False, "use_permission_required"),
            (replace(self.license, attribution="Credit"), "website", False, "use_permission_required"),
            (self.license, "video", True, "modification_permission_required"),
            (replace(self.license, requires_attribution=True, attribution=" "), "video", False, "attribution_required"),
        )
        for evidence, use, modified, reason in cases:
            with self.subTest(reason=reason):
                with self.assertRaises(ReleasePreparationError) as raised:
                    prepare_release(AssetOption(self.original, evidence, modified=modified), use)
                self.assertEqual(raised.exception.reasons, (reason,))

        modified = AssetOption(self.original, replace(self.license, allows_modifications=True), modified=True)
        self.assertEqual(prepare_release(modified, "video").selected, modified)

    def test_account_and_expiry_control_selection_and_restoration(self):
        expiry = datetime(2030, 1, 1, tzinfo=timezone(timedelta(hours=2)))
        before = expiry - timedelta(seconds=1)
        evidence = replace(self.license, account="fixture studio", expires_at=expiry)
        primary = AssetOption(self.original, evidence)
        with self.assertRaisesRegex(ReleasePreparationError, "account_permission_required"):
            prepare_release(primary, "video", now=before)
        with self.assertRaisesRegex(ReleasePreparationError, "account_permission_required"):
            prepare_release(primary, "video", account="other studio", now=before)

        selected = prepare_release(primary, "video", account="fixture studio", now=before)
        self.assertEqual(selected.account, "fixture studio")
        self.assertEqual(selected.restore(now=before), selected)
        with self.assertRaisesRegex(ReleasePreparationError, "evidence_expired"):
            selected.restore(now=expiry.astimezone(timezone.utc))

    def test_evidence_for_one_destination_cannot_follow_an_edit_or_different_account(self):
        evidence = replace(self.license, asset_sha256=self.original.digest, account="studio",
                           destination="youtube_studio")
        option = AssetOption(self.original, evidence)
        args = dict(account="studio", destination="youtube_studio")
        selected = prepare_release(option, "video", **args)
        self.assertEqual(selected.restore(), selected)
        for altered in (replace(evidence, account=None), replace(evidence, asset_sha256=None),
                        replace(evidence, account="second"), replace(evidence, destination="tiktok_direct_post")):
            with self.assertRaises(ReleasePreparationError):
                selected.restore(altered)
        with self.assertRaisesRegex(ReleasePreparationError, "asset_changed"):
            prepare_release(replace(option, asset=Asset(self.original.name, b"edit")), "video", **args)
        with self.assertRaisesRegex(ReleasePreparationError, "destination_permission_required"):
            prepare_release(option, "video", account="studio")

    def test_library_reuses_credits_for_renames_and_keeps_conflicts_on_the_original(self):
        args = dict(destination="youtube_studio", account="channel")
        declared = replace(self.declaration, asset_sha256=self.original.digest, **args)
        alternate = Asset("music.au", b"Different sample")
        credited = replace(self.license, asset_sha256=alternate.digest, requires_attribution=True,
                           attribution="Sample creator", **args)
        conflict = RightsEvidence(EvidenceStatus.CONFLICT, "review", asset_sha256=self.original.digest)
        renamed = replace(self.original, name="renamed.au")
        self.assertEqual(EvidenceIndex((declared,)).lookup(renamed, "video", **args).evidence, declared)
        for entries in ((declared, conflict, credited), (credited, conflict, declared)):
            library = EvidenceIndex(entries)
            primary = library.lookup(renamed, "video", **args)
            self.assertEqual(primary.evidence.status, EvidenceStatus.CONFLICT)
            other = library.lookup(alternate, "video", **args)
            prepared = prepare_release(primary, "video", (other,), **args)
            self.assertTrue(prepared.substituted)
            self.assertEqual(_contents(prepared.data)[ATTRIBUTION_FILENAME], b"Sample creator")
            changed = replace(renamed, data=b"new")
            self.assertEqual(library.lookup(changed, "video", **args).evidence.status, EvidenceStatus.UNRESOLVED)
        with self.assertRaises(ValueError):
            EvidenceIndex((self.declaration,))
        with self.assertRaisesRegex(ReleasePreparationError, "conflict"):
            mix = EvidenceIndex((credited, replace(credited, attribution="Other credit")))
            prepare_release(mix.lookup(alternate, "video", **args), "video", **args)

    def test_pending_license_requires_matching_confirmation(self):
        args = dict(destination="youtube_studio", account="channel")
        confirmed = replace(self.license, asset_sha256=self.original.digest, requires_attribution=True,
                            attribution="Sample", **args)
        pending = replace(confirmed, origin="creator", status=EvidenceStatus.UNRESOLVED)
        def option(*entries):
            return EvidenceIndex(entries).lookup(self.original, "video", **args)
        with self.assertRaisesRegex(ReleasePreparationError, "unresolved"):
            prepare_release(option(pending), "video", **args)
        self.assertEqual(option(pending, confirmed).evidence, confirmed)
        self.assertEqual(option(pending, replace(confirmed, attribution="Other")).evidence.status,
                         EvidenceStatus.CONFLICT)

    def test_alternates_follow_supplied_order_and_require_independent_eligibility(self):
        primary = AssetOption(self.original, replace(self.declaration, status=EvidenceStatus.CONFLICT))
        copied = AssetOption(Asset("renamed.au", self.original.data), self.license)
        cleared = AssetOption(Asset("alternate.au", b"Synthetic alternate"), self.license)
        second = AssetOption(Asset("other.au", b"Also independently eligible"), self.license)
        paid = replace(cleared, is_paid=True)
        material = replace(cleared, material_change=True)
        wrong_use = replace(cleared, evidence=replace(self.license, uses=frozenset({"website"})))
        with self.assertRaises(ReleasePreparationError) as raised:
            prepare_release(primary, "video", (copied, paid, material, wrong_use))
        self.assertEqual(raised.exception.reasons, (
            "conflict", "alternate_requires_distinct_asset", "alternate_requires_explicit_selection",
            "alternate_requires_explicit_selection", "use_permission_required",
        ))

        prepared = prepare_release(primary, "video", (copied, paid, material, wrong_use, second, cleared))
        self.assertEqual(prepared.selected, second)

    def test_asset_members_are_regular_flat_entries_with_reserved_attribution_name(self):
        for name in ("", "../asset.au", "nested/asset.au", "folder\\asset.au", "attribution.TXT", "x\0.au"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                Asset(name, b"sample")
        with self.assertRaises(TypeError):
            Asset("asset.au", bytearray(b"sample"))
        with self.assertRaises(ValueError):
            Asset("asset.au", b"")


if __name__ == "__main__":
    unittest.main()
