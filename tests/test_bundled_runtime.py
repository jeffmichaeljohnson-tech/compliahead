"""Offline runtime inventory tests using inert temporary entries."""
from hashlib import sha256
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from readiness.bundled_runtime import FOLDER, INDEX, LIBRARY, PROGRAM, inventory, verify_bundle


class RuntimeInventoryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.data = {p: p.encode() for p in (
            PROGRAM, LIBRARY, "lib/python3.14/os.py", "licenses/LICENSE.cpython.txt",
            "lib/python3.14/venv/__init__.py", "lib/python3.14/ensurepip/__init__.py",
            "lib/python3.14/ensurepip/_bundled/pip.whl")}
        for name, data in self.data.items():
            path = self.root / FOLDER / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(data)
        self.program = self.root / FOLDER / PROGRAM
        self.program.chmod(0o700)
        payload = inventory(self.data)
        self.digest = sha256(payload).hexdigest()
        (self.root / INDEX).write_bytes(payload)

    def test_incomplete_and_ambiguous_names(self):
        for name in ("", "/outside", "../outside", "a/../b", PROGRAM.upper(), "a//b", "a\\b"):
            with self.assertRaises(ValueError):
                inventory(self.data | {name: b"demo"})
        del self.data[LIBRARY]
        with self.assertRaises(ValueError):
            inventory(self.data)

    def test_file_changed_and_missing(self):
        self.assertEqual(verify_bundle(self.root, self.digest), self.program)
        self.program.write_bytes(b"different")
        with self.assertRaises(ValueError):
            verify_bundle(self.root, self.digest)
        self.program.unlink()
        with self.assertRaises(ValueError):
            verify_bundle(self.root, self.digest)

    def test_offline_inventory_checks_payload_without_posix_mode(self):
        self.program.chmod(0o600)
        if os.name == "posix":
            with self.assertRaisesRegex(ValueError, "Incomplete runtime"):
                verify_bundle(self.root, self.digest)
        with patch("readiness.bundled_runtime.os") as platform:
            platform.name = "nt"
            self.assertEqual(verify_bundle(self.root, self.digest), self.program)
            self.program.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "Runtime changed"):
                verify_bundle(self.root, self.digest)
            self.program.unlink()
            with self.assertRaisesRegex(ValueError, "Incomplete runtime"):
                verify_bundle(self.root, self.digest)

    def test_inventory_changed_and_extra_module(self):
        with self.assertRaises(ValueError):
            verify_bundle(self.root, "0" * 64)
        (self.program.parent / "extra.py").write_bytes(b"")
        with self.assertRaises(ValueError):
            verify_bundle(self.root, self.digest)
