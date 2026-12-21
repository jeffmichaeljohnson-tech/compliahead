"""Exercise creator recovery only in disposable local kit folders."""
from io import BytesIO
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from readiness import installed_launch as setup
from scripts import build_creator_release as kit


class Recovery(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.folder = self.base / "extracted kit"
        self.folder.mkdir()
        self.runtime = self.folder / ".compliahead-runtime"
        self.marker = self.runtime / "creator-kit.json"
        self.record = dict(version=setup.VERSION, wheel="a"*64, installation="b"*64)
        self.enterContext(patch.dict(setup.PAYLOADS, {setup.WHEEL: self.record["wheel"]}))

    def test_foreign_or_incomplete_ownership_never_touches_runtime(self):
        self.runtime.mkdir()
        original = self.runtime / "original"
        original.write_bytes(b"existing")
        with patch.object(setup, "verify"), patch.object(setup, "_run") as run:
            for record in (None, b"{", b"{}", json.dumps(self.record | {"version": "0"}).encode(),
                           json.dumps(self.record | {"wheel": "f"*64}).encode()):
                if record is not None:
                    self.marker.write_bytes(record)
                for repair in (False, True):
                    with self.assertRaises(setup.DifferentKit):
                        setup.install(self.folder, repair)
                self.assertEqual(original.read_bytes(), b"existing")
            run.assert_not_called()
        self.assertFalse(list(self.folder.glob(".compliahead-recovery-*")))

    def test_failed_replacement_restores_previous_installation(self):
        self.runtime.mkdir()
        self.marker.write_text(json.dumps(self.record))
        identity = self.runtime.stat()

        def interrupted(folder, runtime, python, env):
            self.assertFalse(self.marker.exists())
            (runtime / "partial").write_bytes(b"interrupted")
            raise subprocess.TimeoutExpired("offline setup", 180)

        with patch.object(setup, "verify"), patch.object(setup, "_create", interrupted):
            with self.assertRaises(subprocess.TimeoutExpired):
                setup.install(self.folder, True)
        self.assertTrue(os.path.samestat(identity, self.runtime.stat()))
        self.assertEqual(json.loads(self.marker.read_bytes()), self.record)
        partial, = self.folder.glob(".compliahead-recovery-*/incomplete/partial")
        self.assertEqual(partial.read_bytes(), b"interrupted")

    def test_first_run_failure_leaves_final_path_available_for_retry(self):
        with patch.object(setup, "verify"), patch.object(setup, "_create", side_effect=OSError):
            with self.assertRaises(OSError):
                setup.install(self.folder)
        self.assertFalse(self.runtime.exists())
        self.assertEqual(len(list(self.folder.glob(".compliahead-recovery-*/incomplete"))), 1)

    def test_reuse_refuses_another_prefix_before_runtime_check(self):
        self.runtime.mkdir()
        self.marker.write_text(json.dumps(self.record))
        with patch.object(setup, "verify"), patch.object(setup, "_fingerprint", return_value="b"*64), \
                patch.object(setup, "_run", return_value=str(self.base)), patch.object(setup, "_check") as check:
            with self.assertRaises(ValueError):
                setup.install(self.folder)
            check.assert_not_called()

    def test_repair_preserves_a_concurrent_replacement(self):
        self.runtime.mkdir()
        self.marker.write_text(json.dumps(self.record))

        def replaced(folder, runtime, python, env):
            runtime.rename(self.base / "setup")
            runtime.mkdir()
            (runtime / "concurrent").write_bytes(b"untouched")
            raise OSError()

        with patch.object(setup, "verify"), patch.object(setup, "_create", replaced):
            with self.assertRaises(OSError):
                setup.install(self.folder, True)
        self.assertEqual((self.runtime / "concurrent").read_bytes(), b"untouched")
        prior, = self.folder.glob(".compliahead-recovery-*/previous/creator-kit.json")
        self.assertEqual(json.loads(prior.read_bytes()), self.record)

    @unittest.skipUnless(importlib.util.find_spec("ensurepip"), "Offline pip unavailable")
    def test_reuse_and_offline_replacement_after_damage(self):
        with ZipFile(BytesIO(kit.assemble())) as archive:
            archive.extractall(self.folder)
        env = dict(PATH=os.defpath, HOME=str(self.base), TMPDIR=str(self.base))
        for key in ("SYSTEMROOT", "WINDIR"):
            if key in os.environ:
                env[key] = os.environ[key]

        def launch(action, expected=0):
            proc = subprocess.run([sys.executable, "-I", "-B", str(self.folder / "setup_compliahead.py"), action],
                                  cwd=self.base, env=env, capture_output=True, timeout=180)
            self.assertEqual(proc.returncode, expected, proc.stderr[-220:])
            if action == "--demo" and expected == 0:
                self.assertEqual(json.loads(proc.stdout)["rehearsal"]["live_publications"], 0)

        launch("--demo")
        marker = self.marker.stat()
        launch("--demo")
        self.assertTrue(os.path.samestat(marker, self.marker.stat()))
        self.assertFalse(list(self.folder.glob(".compliahead-recovery-*")))
        executable = self.runtime / ("Scripts/compliahead.exe" if os.name == "nt" else "bin/compliahead")
        executable.write_bytes(b"damaged")
        launch("--demo", 2)
        launch("--repair")
        self.assertNotEqual(executable.read_bytes(), b"damaged")
        previous, = self.folder.glob(".compliahead-recovery-*/previous")
        self.assertEqual((previous / executable.relative_to(self.runtime)).read_bytes(), b"damaged")
        self.assertTrue(os.path.samestat(marker, (previous / self.marker.name).stat()))
        launch("--demo")
