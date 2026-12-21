"""Build selection and native runtime verification with no third-party download."""
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from readiness.bundled_runtime import FOLDER, INDEX, PROGRAM
from scripts import build_creator_runtime as runtime
from scripts.build_creator_launcher import launcher_files, MAC_BIN


class RuntimeBuildTests(unittest.TestCase):
    def test_archive_must_match_before_reading_members(self):
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "sample"
        path.write_bytes(b"demo")
        with patch.object(runtime.tarfile, "open") as reader:
            with self.assertRaises(ValueError):
                runtime.runtime_entries(path)
            with patch.object(runtime, "ARCHIVE_SIZE", path.stat().st_size):
                with self.assertRaises(ValueError):
                    runtime.runtime_entries(path)
            reader.assert_not_called()

    def test_only_runtime_dependencies(self):
        keep = ("os.py", "venv/scripts/posix/activate.csh", "lib-dynload/_ssl.so",
                "ensurepip/_bundled/pip.whl")
        omit = ("config-3.14-darwin/libpython3.14.a", "lib-dynload/_tkinter.abc.so",
                "site-packages/example.py", "test/data.py", "__pycache__/sample.pyc")
        for name in keep + omit:
            self.assertEqual(runtime._selected(runtime.STDLIB + name), name in keep)
        self.assertFalse(runtime._selected("bin/unrelated"))
        self.assertTrue(runtime._selected(PROGRAM))

    @unittest.skipUnless(sys.platform == "darwin", "macOS app required")
    def test_native_checker_requires_the_bundled_interpreter(self):
        import json
        from scripts.build_macos_app_bundle import render_icns, render_icon_png
        home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        setup = b"# fixture"
        (home / "setup_compliahead.py").write_bytes(setup)
        binary = home / FOLDER / PROGRAM
        binary.parent.mkdir(parents=True)
        binary.write_bytes(b"not executed by the kit check")
        binary.chmod(0o700)
        data = json.dumps({PROGRAM: sha256(binary.read_bytes()).hexdigest()}).encode()
        index = home / INDEX
        index.write_bytes(data)
        icon = render_icns(render_icon_png(128), render_icon_png(256))
        files = launcher_files(setup, "23.3.0", icon, sha256(data).hexdigest())
        for name, payload in files.items():
            path = home / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
        app = home / MAC_BIN
        app.chmod(0o700)

        def check(code):
            result = subprocess.run([app, "--check-kit"], env={"HOME":str(home), "PATH":""},
                                    capture_output=True, timeout=12)
            self.assertEqual(result.returncode, code)

        check(0)
        index.write_bytes(b"{}")
        check(2)
        index.write_bytes(data)
        extra = binary.parent / "extra"
        extra.write_bytes(b"extra")
        check(2)
        extra.unlink()
        binary.write_bytes(b"changed")
        check(2)
        binary.unlink()
        check(2)
