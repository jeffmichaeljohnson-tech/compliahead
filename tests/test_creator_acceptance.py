"""Check installed demo evidence using synthetic projects and incomplete receipts."""
from io import BytesIO
import json
from pathlib import Path
import sys
import unittest
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from readiness import creator_acceptance, creator_launch, packaged_launch


class AcceptanceTests(unittest.TestCase):
    def test_combined_launch(self):
        with creator_launch._scenario() as scenario:
            _, studio, _, _, _, first, second = scenario
            trial = creator_acceptance.exercise(studio, (first, second), packaged_launch._selection)
            self.assertEqual(trial,dict(standard="balanced",processing="local",drafts=1,reviewed=2,published=False))

    def test_missing_checksums_rejected(self):
        with ZipFile(BytesIO(),"w") as archive:
            archive.writestr("review.json",json.dumps(dict(review_sha256="a"*64,preview_only=True,
                published=False,publishing_authorized=False,outputs=[])))
            archive.writestr("README.txt","Local review")
            archive.writestr("SHA256SUMS","")
            with self.assertRaises(ValueError):
                creator_acceptance.inspect_receipt(archive,"a"*64)
