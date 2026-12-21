"""Check the installed trial observes real plan changes."""
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from readiness import creator_corrections as trial


class TrialTests(unittest.TestCase):
    def test_synthetic_updates_must_change_the_preview(self):
        items = [dict(path=k+".wav", digest=k*64, document_review=False,
                      metadata=dict(status="ready", format="wav")) for k in "ab"]
        with patch.object(trial,"project_media",return_value=dict(status="ready",items=items)):
            self.assertEqual(trial.exercise(Mock()), dict(credit="prepared", substitute="prepared", restored=True))
            with patch.object(trial.drafts, "attach"):
                with self.assertRaises(ValueError):
                    trial.exercise(Mock())

    def test_incomplete_inventory_is_rejected(self):
        with patch.object(trial,"project_media",return_value=dict(status="partial",items=[])):
            with self.assertRaises(ValueError):
                trial.exercise(Mock())
