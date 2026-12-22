from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.policy_monitor import PolicyMonitor, StaleReview, compare_documents


_DIGEST = "a" * 64
_OTHER_DIGEST = "b" * 64


def example_state() -> dict:
    return {
        "scope": _DIGEST,
        "states": ["CA", "CO"],
        "facts": {"endorsement": None, "california_notice": False, "colorado_opt_out": True},
        "baseline": {"docs/terms.md": _DIGEST},
        "latest": {"docs/terms.md": _OTHER_DIGEST},
        "topics": {"docs/terms.md": ["attribution"]},
        "checked_at": "2026-12-20T06:40:00+00:00",
        "incomplete": False,
    }


class PolicyMonitorTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.monitor = PolicyMonitor(self.root)
        self.metadata = self.root / ".nomos42_data"
        self.folder = self.metadata / "policy-review"
        self.path = self.folder / "state.json"

    def test_round_trip_and_revision(self):
        self.assertIsNone(self.monitor.read())
        self.assertFalse(self.metadata.exists())
        self.metadata.mkdir(mode=0o755)
        self.metadata.chmod(0o755)  # Make the fixture independent of the caller's umask.
        self.assertIsNone(self.monitor.read())
        self.assertFalse(self.folder.exists())
        draft = example_state()
        initial = {**draft, "latest": {}, "topics": {}, "checked_at": None}
        created = self.monitor.write(initial, None)
        self.assertEqual({**initial, "revision": created["revision"]}, self.monitor.read())
        updated = self.monitor.write(draft, created["revision"])
        self.assertEqual({**draft, "revision": updated["revision"]}, self.monitor.read())
        self.assertNotEqual(created["revision"], updated["revision"])
        if os.name == "nt":
            from bootstrap.windows_access import pin, regular
            with pin(self.folder, private=True), regular(self.path, os.O_RDONLY) as fd:
                self.assertEqual(os.fstat(fd).st_nlink, 1)
        else:
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(self.folder.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(self.metadata.stat().st_mode), 0o755)
        with self.assertRaises(StaleReview):
            self.monitor.write(draft, created["revision"])
        self.assertEqual(updated, self.monitor.read())

    def _assert_single_write(self, expected_revision):
        ready = Barrier(2)

        def update(code):
            ready.wait(timeout=5)
            try:
                return PolicyMonitor(self.root).write({**example_state(), "states": [code]}, expected_revision)
            except StaleReview:
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(update, ["CA", "CO"]))
        self.assertEqual([item for item in results if item is not None], [self.monitor.read()])

    def test_concurrent_initialization(self):
        self._assert_single_write(None)

    def test_concurrent_updates(self):
        created = self.monitor.write(example_state(), None)
        self._assert_single_write(created["revision"])

    def test_corruption_is_preserved_and_missing_state_is_an_error(self):
        created = self.monitor.write(example_state(), None)
        self.path.write_bytes(b'{"scope":"a","scope":"b"}')
        with self.assertRaisesRegex(ValueError, "Unreadable policy review state"):
            self.monitor.read()
        with self.assertRaises(ValueError):
            self.monitor.write(example_state(), created["revision"])
        self.assertEqual(self.path.read_bytes(), b'{"scope":"a","scope":"b"}')
        self.path.unlink()
        with self.assertRaisesRegex(ValueError, "state is missing"):
            self.monitor.read()
        with self.assertRaisesRegex(ValueError, "state is missing"):
            self.monitor.write(example_state(), None)
        self.assertFalse(self.path.exists())

    def test_unsafe_permissions_are_rejected(self):
        created = self.monitor.write(example_state(), None)
        if os.name == "nt":
            # Ordinary creation inherits the parent's permissions instead of
            # explicitly protecting the individual object.
            original = self.path.read_bytes()
            self.path.unlink()
            self.path.write_bytes(original)
        else:
            self.path.chmod(0o644)
        with self.assertRaises(PermissionError):
            self.monitor.read()
        with self.assertRaises(PermissionError):
            self.monitor.write(example_state(), created["revision"])
        if os.name == "nt":
            self.path.unlink()
            self.folder.rmdir()
            self.folder.mkdir()
        else:
            self.path.chmod(0o600)
            self.folder.chmod(0o755)
        with self.assertRaises(PermissionError):
            self.monitor.read()

    def test_failed_atomic_replacement_preserves_state(self):
        created = self.monitor.write(example_state(), None)
        with patch("bootstrap.policy_monitor.os.replace", side_effect=OSError("fixture write error")):
            with self.assertRaisesRegex(OSError, "fixture write error"):
                self.monitor.write(example_state(), created["revision"])
        self.assertEqual(self.monitor.read(), created)
        self.assertEqual(list(self.folder.iterdir()), [self.path])

    def test_input_fields_and_paths_are_bounded(self):
        cases = {
            "scope": "raw content",
            "body": "raw content",
            "baseline": {"../terms.md": _DIGEST},
            "latest": {"/privacy.md": _DIGEST},
            "facts": {"endorsement": 0, "california_notice": False, "colorado_opt_out": True},
            "topics": {"docs/privacy.md": ["attribution"]},
            "states": ["ca", "CO"],
            "checked_at": "2026-02-30T00:00:00Z",
        }
        for key, value in cases.items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.monitor.write({**example_state(), key: value}, None)
        with self.assertRaises(ValueError):
            self.monitor.write({**example_state(), "topics": {"docs/terms.md": ["raw content"]}}, None)
        self.assertFalse(self.metadata.exists())

    def test_compare_documents_has_all_events(self):
        baseline = {
            "docs/terms.md": _DIGEST,
            "docs/privacy.md": _DIGEST,
            "policies/platforms/example/subprocessors.json": _OTHER_DIGEST,
        }
        documents = [
            {"path": "docs/terms.md", "sha256": _DIGEST},
            {"path": "docs/privacy.md", "sha256": _OTHER_DIGEST},
            {"path": "another/terms.md", "sha256": _OTHER_DIGEST},
        ]
        results = compare_documents(baseline, documents)
        self.assertEqual([row["event"] for row in results], ["unchanged", "changed", "new", "removed"])
        self.assertEqual(
            (results[-1]["provider"], results[-1]["kind"], results[-1]["sha256"]),
            ("example", "subprocessors", _OTHER_DIGEST),
        )
        self.assertNotIn("event", documents[0])


if __name__ == "__main__":
    unittest.main()
