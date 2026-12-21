"""Mac creator release dependencies and signing preflight with no release action."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import creator_signing_plan as review
from scripts.build_creator_release import VERSION, assemble, write_repro_zip_entry


@unittest.skipUnless(sys.platform == "darwin", "macOS launcher required")
class SigningPlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = assemble()
        with ZipFile(BytesIO(cls.data)) as kit:
            cls.files = {name: kit.read(name) for name in kit.namelist()}

    def pack(self, files, *, irregular=None):
        buf = BytesIO()
        manifest = dict(version=VERSION, sha256={name: sha256(data).hexdigest()
                        for name, data in files.items() if name != "manifest.json"})
        files = files | {"manifest.json": (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()}
        with ZipFile(buf, "w") as z:
            for name, data in files.items():
                mode = 0o755 if name in (review.MAC_BIN, review.PYTHON) else 0o644
                write_repro_zip_entry(z, name, data, mode=mode)
                if name != irregular:
                    z.getinfo(name).external_attr |= stat.S_IFREG << 16
        return buf.getvalue()

    def test_verified_local_app_never_means_notarized(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        path = root / "sample.zip"
        path.write_bytes(self.data)
        result = review.inspect_kit(path, sha256(self.data).hexdigest())
        self.assertEqual(result["local_signatures"], "verified")
        self.assertEqual(result["signing_steps"], 1)
        self.assertEqual(result["native_targets"][0]["path"], review.APP)
        self.assertFalse(result["submitted"] or result["release_ready"])
        self.assertEqual(result["notarization"], "unverified")
        with patch.object(subprocess, "run") as call, self.assertRaises(ValueError):
            review.inspect_kit(path, "7" * 64)
        call.assert_not_called()
        self.assertEqual(list(root.iterdir()), [path])

    def test_only_signature_checks_and_no_external_actions(self):
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1)) as call:
            with self.assertRaisesRegex(ValueError, "Local signature"):
                review.plan(self.data, VERSION, verify_local=True)
            self.assertEqual(call.call_count, 1)
            self.assertEqual(call.call_args.args[0][:-1],
                             ["/usr/bin/codesign", "--verify", "--strict", "--all-architectures"])

    def test_changed_installer_and_wheel_even_with_new_outer_hashes(self):
        for key in (review.SETUP, next(k for k in self.files if k.endswith(".whl")), review.PORTABLE):
            with self.subTest(key=key), self.assertRaises(ValueError):
                raw = self.pack(self.files | {key: b"changed"})
                review.plan(raw, VERSION)

    def test_names_types_and_versions(self):
        for name in ("../outside", "/tmp/outside", "START-here.txt", "other.py", "a\\b"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                review.plan(self.pack(self.files | {name: b"test"}), VERSION)
        with self.assertRaises(ValueError):
            review.plan(self.pack(self.files, irregular=review.MAC_BIN), VERSION)
        with self.assertRaises(ValueError):
            review.plan(self.data, "0.0.0")

    def test_runtime_changes_require_new_index_then_new_launcher(self):
        from readiness.bundled_runtime import LIBRARY, PROGRAM, inventory
        fake = {p: b"fixture" for p in (
            "licenses/LICENSE.cpython.txt", LIBRARY, "lib/python3.14/os.py",
            "lib/python3.14/venv/__init__.py", "lib/python3.14/ensurepip/__init__.py", "pip.whl")}
        fake[PROGRAM] = b"\xcf\xfa\xed\xfe" + b"fixture"
        for i in range(review.MAX_STEPS):
            fake[f"lib/python3.14/lib-dynload/part{i}.so"] = fake[PROGRAM]
        index = inventory(fake)
        mac = {k:v for k,v in self.files.items() if k != review.PORTABLE}
        mac.update({review.PREFIX + k:v for k,v in fake.items()})
        mac[review.INDEX] = index
        with self.assertRaisesRegex(ValueError, "Rebuild the launcher"):
            review.plan(self.pack(mac), VERSION)
        mac[review.MAC_BIN] += sha256(index).hexdigest().encode()
        report = review.plan(self.pack(mac), VERSION)
        self.assertTrue(report["exceeds_single_plan_limit"])
        self.assertFalse(report["release_ready"])
        self.assertEqual(report["local_signatures"], "unchecked")
        self.assertEqual([r["path"] for r in report["native_targets"][-2:]], [review.PYTHON, review.APP])
        mac[review.PYTHON] += b"new signature"
        with self.assertRaisesRegex(ValueError, "inventory"):
            review.plan(self.pack(mac), VERSION)
