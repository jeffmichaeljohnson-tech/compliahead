"""Test the ZIP boundary separately from the developer checkout."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from readiness.launch_inventory import reproduce, ROOT
from readiness.plugin_contract import check_package


class PackageTests(unittest.TestCase):
    def test_real_entry_points(self):
        report = check_package(reproduce(ROOT))
        self.assertEqual(report["package"], "local_candidate")
        self.assertEqual(report["standalone"]["tools"], 0)
        self.assertFalse(report["standalone"]["readiness"])
        self.assertEqual(report["with_local_runtime"]["tools"], 9)
        self.assertTrue(report["with_local_runtime"]["readiness"])
        self.assertTrue(report["standalone_checks_passed"])
        self.assertEqual(report["standalone_hook"]["vsce"], "held")
        self.assertEqual(report["standalone_hook"]["ovsx"], "held")
        self.assertEqual(report["standalone_hook"]["package"], "continue")

    def test_unrecognized_bytes_never_reach_an_entry_point(self):
        with patch("readiness.plugin_contract._run") as run:
            with self.assertRaises(ValueError):
                check_package(reproduce(ROOT) + b"extra")
            run.assert_not_called()
