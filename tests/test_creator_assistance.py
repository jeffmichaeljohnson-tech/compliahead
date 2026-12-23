"""Verify both files in the local demo copy."""
from io import BytesIO
from pathlib import Path
import sys
import unittest
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from readiness import creator_assistance as trial


class AssistanceTrialTests(unittest.TestCase):
    def test_changed_or_extra_members_are_rejected(self):
        candidate = trial.demo._audio()
        correct = {candidate.name: candidate.data, "ATTRIBUTION.txt": trial.demo.CREDIT}
        for change in ({candidate.name:b"changed"}, {"ATTRIBUTION.txt":"other"}, {"extra.txt":"extra"}):
            raw = BytesIO()
            with ZipFile(raw, "w") as archive:
                for name, body in (correct | change).items():
                    archive.writestr(name, body)
            with self.assertRaises(ValueError):
                trial.verify_copy(raw.getvalue(), candidate)
