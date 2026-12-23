"""Local installation contracts with a disposable wheel and no editor accounts."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from readiness.install_contract import HOSTS, check_installations


class InstallTests(unittest.TestCase):
    def test_four_bridges_in_clean_interpreter(self):
        report = check_installations()
        self.assertEqual(set(HOSTS), {"codex", "grok", "cursor", "windsurf"})
        self.assertEqual(set(report), {"available", "missing", "unknown", "outdated", "incomplete"})
        for mode, hosts in report.items():
            self.assertEqual(hosts, dict.fromkeys(HOSTS, 9 if mode == "available" else 0))
