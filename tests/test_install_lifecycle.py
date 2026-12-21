"""Offline lifecycle exercise, scoped to a temporary virtual environment."""
import importlib.util
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from readiness.install_lifecycle import check_lifecycle
from bootstrap.runtime_setup import VERSION


class InstallationLifecycleTests(unittest.TestCase):
    @unittest.skipUnless(importlib.util.find_spec("ensurepip"), "Requires bundled offline pip")
    def test_upgrade_repair_and_remove_only_disposable_runtime(self):
        result = check_lifecycle()
        self.assertEqual(result, dict(version=VERSION, installed=True, studio=True, upgraded_from_fixture=True,
                                      detected_incomplete=True, repaired=True, removed=True, sample_preserved=True))
