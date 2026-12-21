"""Correction history belongs to an exact file, account and selection."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot.media_corrections import validate
from bootstrap import correction_drafts as drafts
from bootstrap.release_assets import EvidenceIndex, EvidenceStatus, RightsEvidence


class PlannerTests(unittest.TestCase):
    def setUp(self):
        self.items = [dict(path=k+".wav", digest=k*64, document_review=False,
                           metadata=dict(status="ready", format="wav")) for k in "ab"]
        self.key = ("website", "https://sample.example")
        self.first, self.second = [RightsEvidence(EvidenceStatus.LICENSED, "record", frozenset({"website"}),
            "Sample", requires_attribution=True, destination=self.key[0], account=self.key[1],
            asset_sha256=r["digest"]) for r in self.items]
        self.group = drafts.destination_id(self.key, "one")
        self.item = drafts.asset_id(self.items[0])
        self.initial, _ = self.plan((self.first, self.second))

    def plan(self, records, prior=None, selection="one", **kwargs):
        return drafts.prepare(self.items, EvidenceIndex(records), {self.key:selection},
                              prior or {}, "a"*64, **kwargs)

    def test_new_use_and_changed_account_do_not_inherit(self):
        for selection in ("one","two"):
            history, held = self.plan((self.second,), self.initial, selection)
            key = drafts.destination_id(self.key, selection)
            self.assertFalse(held)
            self.assertEqual(self.item in history[key], selection == "one")
        self.key = ("website", "https://another.example")
        self.assertEqual(self.plan((self.first, self.second), self.initial), ({}, set()))

    def test_boundary_without_prior_record(self):
        now = datetime(2031, 1, 1, tzinfo=timezone.utc)
        records = (replace(self.first, expires_at=now), self.second)
        for delta, expected in ((-1, "original"), (0, "substitute")):
            history, held = self.plan(records, now=now+timedelta(microseconds=delta))
            self.assertFalse(held)
            self.assertEqual(history[self.group][self.item][1], expected)

    def test_document_or_generic_conflict_does_not_create_substitute(self):
        conflict = replace(self.first, account=None, status=EvidenceStatus.CONFLICT)
        for records in ((self.second, conflict), (self.second,)):
            self.items[0]["document_review"] = len(records) == 1
            history, held = self.plan(records, self.initial)
            self.assertEqual(held, {self.item})
            self.assertEqual(history[self.group][self.item][1:], ["review", ""])

    def test_removal_and_changed_bytes_do_not_preserve_prior(self):
        self.items[0]["digest"] = "c"*64
        history, held = self.plan((self.second,), self.initial)
        self.assertNotIn(self.item, history[self.group])
        self.assertFalse(held)
        self.items.clear()
        self.assertEqual(self.plan((self.second,), self.initial), ({}, set()))

    def test_closest_folder_then_name_regardless_of_input_order(self):
        from bootstrap.media_replacements import proposals
        items = [dict(self.items[0], path="project/file.wav")]
        items.extend(dict(self.items[1], path=path) for path in
                     ("a.wav","project/z.wav","project/b.wav","other/b.wav"))
        def replacement(records):
            return proposals(items, EvidenceIndex(records), *self.key, "one")[0]["replacement"]
        self.assertEqual(replacement((self.second,))["path"], "project/b.wav")
        items[0]["path"] = "another/file.wav"
        self.assertEqual(replacement((self.second,))["path"], "a.wav")
        conflict = replace(self.first, status=EvidenceStatus.CONFLICT)
        self.assertIsNone(replacement((self.second, conflict)))

    def test_validation_and_limits(self):
        validate(self.initial)
        for invalid in (None, [], {"name":{}}, {self.group:{self.item:["", "credit", ""]}}):
            with self.assertRaises(ValueError):
                validate(invalid)
        with patch.object(drafts, "LIMIT", 1):
            with self.assertRaises(ValueError):
                self.plan((self.second,), self.initial)
            with self.assertRaises(ValueError):
                validate(self.initial)
