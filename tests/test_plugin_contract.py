"""Test the ZIP boundary separately from the developer checkout."""
from pathlib import Path
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from readiness.launch_inventory import reproduce, ROOT
from readiness.plugin_contract import check_package


class PackageTests(unittest.TestCase):
    def test_isolated_windows_process_environment(self):
        from readiness.plugin_contract import _run_command
        project = ROOT / "sample"
        system = {"SYSTEMROOT": "system", "WINDIR": "windows"}
        with patch.dict(os.environ, dict(system, USERPROFILE="outside", OTHER="unrelated"), clear=True), \
                patch("readiness.plugin_contract.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = ""
            for connected in (True, False):
                _run_command(["fixture"], project, "", runtime_env=connected)
                expected = dict(system, PATH=os.defpath)
                expected.update(dict.fromkeys(("TMP", "TEMP", "TMPDIR", "HOME", "USERPROFILE"), str(ROOT)))
                if connected:
                    expected["COMPLIAHEAD_WORKSPACE_ROOT"] = str(project)
                self.assertEqual(run.call_args.kwargs["env"], expected)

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
