"""Run the extracted launcher's noninteractive paths with a disposable home."""
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.build_creator_launcher import MAC_APP, MAC_BIN, PORTABLE
from scripts.build_creator_release import assemble, VERSION


class LauncherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = assemble()

    def test_portable_starter_tracks_installer(self):
        with ZipFile(BytesIO(self.bundle)) as kit:
            code = kit.read(PORTABLE)
            compile(code, PORTABLE, "exec")
            self.assertIn(sha256(kit.read("setup_compliahead.py")).hexdigest().encode(), code)
            self.assertIn(b'"-I", "-B"', code)
            self.assertNotIn(b"shell=True", code)

    @unittest.skipUnless(sys.platform == "darwin", "Requires macOS launch services")
    def test_mac_app_launch_demo_and_changed_installer(self):
        with ZipFile(BytesIO(self.bundle)) as archive:
            info = plistlib.loads(archive.read(MAC_APP + "Info.plist"))
            self.assertEqual(info["CFBundleShortVersionString"], VERSION)
            self.assertEqual(archive.getinfo(MAC_BIN).external_attr >> 16 & 0o777, 0o755)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            env = dict(HOME=str(root), TMPDIR=str(root), PATH=os.defpath, PIP_NO_INDEX="1")
            kit = root / "Creator's kit"
            path = root / "kit.zip"
            path.write_bytes(self.bundle)

            def run(*args, code=0):
                result = subprocess.run(args, cwd=root, env=env, capture_output=True, timeout=150, text=True)
                self.assertEqual(result.returncode, code, result.stderr[:180])
                return result.stdout

            run("/usr/bin/ditto", "-x", "-k", path, kit)
            app = kit / MAC_BIN
            self.assertFalse(any(f.is_symlink() for f in kit.rglob("*")))
            run("/usr/bin/codesign", "--verify", "--strict", (kit / MAC_APP).parent)
            self.assertEqual(set(run("/usr/bin/lipo", "-archs", app).split()), {"arm64", "x86_64"})
            run(app, "--check-kit")
            self.assertFalse((kit / ".compliahead-runtime").exists())
            run(app, "--demo")
            self.assertTrue((kit / ".compliahead-runtime/creator-kit.json").is_file())
            (kit / "setup_compliahead.py").write_bytes(b"changed")
            run(app, "--check-kit", code=2)
            run(app, "--demo", code=2)
