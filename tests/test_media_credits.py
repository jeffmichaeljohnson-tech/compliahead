"""Exact credit wording from synthetic, destination-bound media evidence."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap.media_credits import compose, prepare_credits
from bootstrap.release_assets import Asset, EvidenceIndex, EvidenceStatus, RightsEvidence, ReleasePreparationError


class CreditCases(unittest.TestCase):
    def setUp(self):
        self.first = Asset("one.wav", b"one")
        self.second = Asset("two.wav", b"two")
        self.third = Asset("three.wav", b"three")
        self.now = datetime(2026, 12, 20, tzinfo=timezone.utc)
        self.entry = RightsEvidence(EvidenceStatus.LICENSED, "example reference", frozenset({"video"}),
                                    "Sample score · take 2\nArrangement A", requires_attribution=True,
                                    asset_sha256=self.first.digest, destination="youtube_studio", account="demo")

    def prepare(self, *records, assets=None):
        return prepare_credits(EvidenceIndex(tuple(records)), assets or (self.first.digest,),
                               destination="youtube_studio", account="demo", route="video", now=self.now)

    def test_preserves_distinct_wording_and_input_order(self):
        second = replace(self.entry, asset_sha256=self.second.digest, attribution="  Audio B  ")
        third = replace(self.entry, asset_sha256=self.third.digest)
        draft = self.prepare(self.entry, third, second, assets=(self.second.digest, self.first.digest, self.third.digest))
        self.assertEqual(draft.credits, (second.attribution, self.entry.attribution))
        text = draft.render("Original")
        self.assertEqual(text, "Original\n\n  Audio B  \n\n" + self.entry.attribution)
        self.assertEqual(draft.render(text), text)
        self.assertEqual(self.first.data, b"one")

    def test_does_not_treat_a_partial_match_as_a_credit(self):
        self.assertEqual(compose("A longer name", ("A",)), "A longer name\n\nA")
        self.assertEqual(compose("Heading\r\nA\r\nFooter", ("A",)), "Heading\r\nA\r\nFooter")
        self.assertEqual(compose("Original", (None, "", " ")), "Original")
        with self.assertRaises(ReleasePreparationError):
            compose("Original", ("sample\u202etext",))

    def test_ownership_and_conflicting_record(self):
        own = replace(self.entry, status=EvidenceStatus.OWNERSHIP_DECLARED, origin="creator")
        conflict = replace(self.entry, status=EvidenceStatus.CONFLICT, account=None)
        self.assertEqual(self.prepare(own).render(), own.attribution)
        self.assertEqual(self.prepare(own, conflict).reasons, ("conflict",))
        self.assertEqual(self.prepare(own, replace(own, attribution="Other")).status, "review")

    def test_missing_permission_never_exports_partial_credit(self):
        pending = replace(self.entry, asset_sha256=self.second.digest, status=EvidenceStatus.UNRESOLVED,
                          origin="creator")
        draft = self.prepare(self.entry, pending, assets=(self.first.digest, self.second.digest))
        self.assertEqual(draft.reasons, ("unresolved",))
        self.assertEqual(draft.credits, ())
        self.assertEqual(draft.unresolved, 1)
        with self.assertRaises(ReleasePreparationError):
            draft.render()
        confirmed = replace(pending, origin="trusted", status=EvidenceStatus.LICENSED)
        self.assertEqual(self.prepare(pending, confirmed, assets=(self.second.digest,)).status, "prepared")

    def test_wrong_scope_expired_or_absent_credit(self):
        for change, expected in ((dict(account="elsewhere"), "unresolved"),
                                 (dict(destination="tiktok_direct_post"), "unresolved"),
                                 (dict(uses=frozenset({"website"})), "unresolved"),
                                 (dict(expires_at=self.now), "evidence_expired"),
                                 (dict(attribution=" "), "attribution_required")):
            self.assertEqual(self.prepare(replace(self.entry, **change)).reasons, (expected,))
        self.assertEqual(self.prepare(replace(self.entry, expires_at=self.now+timedelta(seconds=1))).status,
                         "prepared")

    def test_fingerprint_validation(self):
        for selected in (("bad",), (self.first.digest,)*2, tuple(f"{n:064x}" for n in range(33))):
            with self.assertRaises(ValueError):
                self.prepare(self.entry, assets=selected)
