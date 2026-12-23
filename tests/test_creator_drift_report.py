"""Compare synthetic status results without changing any workspace records."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.creator_drift_report import compare


def sample(alerts=(), lease=()):
    return dict(status="DRIFT_DETECTED" if alerts else "CLEAN", alerts=list(alerts),
                active_write_lease=list(lease), seq_no=5, merkle_root="a"*64)


class DriftComparison(unittest.TestCase):
    def run_cli(self, data, expected):
        proc = subprocess.run([sys.executable, "-I", "-B", str(ROOT/"scripts/creator_drift_report.py")],
                              input=data, text=True, capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, expected)
        self.assertNotIn("sample-private", proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertIs(report["release_verified"], False)
        return report

    def test_changed_lease_preserves_all_alerts(self):
        a = "RED_FLAG_FILE_MODIFIED:sample-private"
        old = sample([a, a, "other"], ["dist/previous.zip"])
        new = sample([a, a, "RED_FLAG_ROGUE_FILE:dist/previous.zip",
                      "RED_FLAG_HARDLINK_INJECTION:kit", "unknown:kit", "RED_FLAG_FILE_MODIFIED:kit:sub"], ["kit"])
        result = self.run_cli(json.dumps([old, new]), 1)
        self.assertEqual(result["comparison"], dict(unchanged=2, added=3, newly_visible_after_lease_change=1,
                                                    no_longer_reported=1))
        self.assertEqual(result["current_locations"], dict(in_scope=1, outside_scope=4, unclassified=1))
        self.assertEqual(result["current_count"], 6)

    def test_bad_input_is_unavailable(self):
        for data in ("", "[{},{}]", '[{"a":1,"a":2},{}]', json.dumps([sample(), sample(["bad"])|{"status":"CLEAN"}])):
            self.assertEqual(self.run_cli(data, 2)["status"], "unavailable")
        for change in (dict(seq_no=6), dict(merkle_root="other"), dict(active_write_lease=["*"]),
                       dict(alerts=None), dict(active_write_lease=["../file"])):
            with self.assertRaises(ValueError):
                compare(sample(), sample() | change)

    def test_missing_from_report_does_not_clear_release(self):
        report = self.run_cli(json.dumps([sample(["RED_FLAG_FILE_DELETED:demo"]), sample(lease=["demo"])]), 0)
        self.assertEqual(report["comparison"]["no_longer_reported"], 1)
        self.assertEqual(report["current_count"], 0)
        self.assertTrue(report["lease_changed"])
