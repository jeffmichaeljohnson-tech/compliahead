import json
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.attribution_library import AttributionLibrary, decode_evidence, encode_evidence
from bootstrap.release_assets import Asset, EvidenceStatus, RightsEvidence


class AttributionLibraryTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.library = AttributionLibrary(self.root)
        self.metadata = self.root / ".nomos42_data"
        self.data = self.metadata / "attribution"
        self.file = self.data / "attribution_library.json"
        self.asset = Asset("sample.png", b"Synthetic media")
        self.record = RightsEvidence(
            EvidenceStatus.LICENSED,
            "Synthetic license reference",
            frozenset({"description", "preview"}),
            attribution="  Synthetic attribution\r\nExact wording\n",
            allows_modifications=True,
            requires_attribution=True,
            account="fixture-channel",
            expires_at=datetime(2030, 1, 1, tzinfo=timezone(timedelta(hours=2))),
            asset_sha256=self.asset.digest,
            destination="youtube_studio",
        )

    def make_metadata(self):
        if os.name == "nt":
            from bootstrap.windows_access import make_directory
            make_directory(self.metadata)
        else:
            self.metadata.mkdir(mode=0o755)
            self.metadata.chmod(0o755)

    def test_round_trip_preserves_exact_credit_and_scope(self):
        self.assertEqual(self.library.index().records, ())
        self.assertFalse(self.metadata.exists())
        self.make_metadata()
        self.library.record(self.record)
        self.library.record(self.record)
        snapshot = AttributionLibrary(self.root).index()
        self.assertEqual(snapshot.records, (self.record,))
        self.assertNotIn(self.asset.data, self.file.read_bytes())
        if os.name == "nt":
            from bootstrap.windows_access import pin, regular
            with pin(self.data, private=True), regular(self.file, os.O_RDONLY) as fd:
                self.assertEqual(os.fstat(fd).st_nlink, 1)
        else:
            self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(self.data.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(self.metadata.stat().st_mode), 0o755)
        permitted = snapshot.lookup(
            replace(self.asset, name="renamed.png"), "description",
            destination="youtube_studio", account="fixture-channel",
        )
        self.assertEqual(permitted.evidence.attribution, self.record.attribution)
        self.assertEqual(permitted.evidence.expires_at, self.record.expires_at)
        for destination, account, use in (
            ("youtube_studio", "other-channel", "description"),
            ("other-destination", "fixture-channel", "description"),
            ("youtube_studio", "fixture-channel", "other-purpose"),
        ):
            self.assertIs(
                snapshot.lookup(self.asset, use, destination=destination, account=account).evidence.status,
                EvidenceStatus.UNRESOLVED,
            )

    def test_withdrawal_requires_exact_record_and_preserves_other_evidence(self):
        changed = replace(self.record, attribution="Revised synthetic attribution")
        other_asset = replace(self.record, asset_sha256="f" * 64)
        for item in (self.record, changed, other_asset):
            self.library.record(item)
        with self.assertRaisesRegex(ValueError, "No matching"):
            self.library.withdraw(replace(self.record, asset_sha256="a" * 64))
        with self.assertRaisesRegex(ValueError, "No matching"):
            self.library.withdraw(replace(self.record, reference="Different reference"))
        self.library.withdraw(self.record)
        with self.assertRaisesRegex(ValueError, "No matching"):
            self.library.withdraw(self.record)
        self.assertEqual(self.library.index().records, (changed, other_asset))

    def test_creator_evidence_does_not_replace_identical_trusted_evidence(self):
        trusted = replace(self.record, status=EvidenceStatus.OWNERSHIP_DECLARED)
        creator = replace(trusted, origin="creator")
        self.library.record(trusted)
        self.library.record(creator)
        self.assertEqual(self.library.index().records, (trusted, creator))
        self.library.withdraw(creator)
        self.assertEqual(self.library.index().records, (trusted,))

    def test_conflicts_stay_visible_when_new_evidence_is_recorded(self):
        conflict = RightsEvidence(
            EvidenceStatus.CONFLICT, "Synthetic conflict", asset_sha256=self.asset.digest,
        )
        declaration = replace(self.record, status=EvidenceStatus.OWNERSHIP_DECLARED)
        self.library.record(conflict)
        self.library.record(declaration)
        selected = self.library.index().lookup(
            self.asset, "description", destination="youtube_studio", account="fixture-channel",
        )
        self.assertEqual(selected.evidence, conflict)

    def test_decoder_requires_exact_fields_and_types(self):
        serialized = json.loads(json.dumps(encode_evidence(self.record)))
        self.assertEqual(decode_evidence(serialized), self.record)
        self.assertEqual(serialized["expires_at"], "2029-12-31T22:00:00+00:00")
        for change in (
            {"extra_field": "synthetic"},
            {"status": "review"},
            {"origin": "creator"},
            {"origin": ["trusted"]},
            {"allows_modifications": 1},
            {"account": ["fixture-channel"]},
            {"uses": ["preview", "preview"]},
            {"uses": ["x"] * 33},
            {"reference": "x" * 2049},
            {"reference": ""},
            {"destination": None},
            {"expires_at": "2030-01-01"},
            {"asset_sha256": None},
            {"attribution": " "},
        ):
            with self.subTest(fields=tuple(change)), self.assertRaises(ValueError):
                decode_evidence({**serialized, **change})
        del serialized["attribution"]
        with self.assertRaises(ValueError):
            decode_evidence(serialized)

    def test_concurrent_writers_preserve_all_distinct_records(self):
        records = tuple(replace(self.record, reference=f"Synthetic reference {i}") for i in range(12))
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda item: AttributionLibrary(self.root).record(item), records))
        self.assertCountEqual(self.library.index().records, records)

    def test_interrupted_replacement_preserves_prior_snapshot(self):
        self.library.record(self.record)
        with patch("bootstrap.attribution_library.os.replace", side_effect=OSError("synthetic write error")):
            with self.assertRaisesRegex(OSError, "synthetic write error"):
                self.library.record(replace(self.record, reference="Revised synthetic reference"))
        self.assertEqual(self.library.index().records, (self.record,))
        self.assertEqual(set(path.name for path in self.data.iterdir()), {
            "attribution_library.json", "attribution_library.lock",
        })

    def test_corrupt_storage_blocks_read_and_further_writes(self):
        self.library.record(self.record)
        corrupt = b'{"records":[],"records":[],"version":1}'
        self.file.write_bytes(corrupt)
        with self.assertRaises(ValueError):
            self.library.index()
        with self.assertRaises(ValueError):
            self.library.record(self.record)
        self.assertEqual(self.file.read_bytes(), corrupt)

    def test_nonregular_and_shared_storage_is_rejected(self):
        self.make_metadata()
        self.data.mkdir(mode=0o755)
        with self.assertRaises(PermissionError):
            self.library.record(self.record)
        if os.name == "nt":
            from bootstrap.windows_access import make_directory
            self.data.rmdir()
            make_directory(self.data)
        else:
            self.data.chmod(0o700)
        self.file.mkdir()
        with self.assertRaises(PermissionError):
            self.library.index()


if __name__ == "__main__":
    unittest.main()
