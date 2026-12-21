"""The installed rehearsal must observe both local preparation and coalescing."""
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from readiness import creator_progress as trial


class ProgressTrialTests(unittest.TestCase):
    def test_unverified_counts_or_repeated_work_are_rejected(self):
        good = dict(state="checked", files=2, prepared=2, pending=0)
        for report, second in ((dict(good, pending=1), "waiting"), (dict(good, prepared=1), "waiting"),
                               (good,"checked")):
            with patch.object(trial.media_progress,"advance",side_effect=["checked",second]), \
                 patch.object(trial.media_progress,"snapshot",return_value=report), \
                 patch.object(trial.demo,"_call",return_value={"media_progress":report}):
                with self.assertRaises(ValueError):
                    trial.exercise(Mock())
