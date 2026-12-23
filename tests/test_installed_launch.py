"""Exercise the exact extracted installer with no installed checkout on its search path."""
from io import BytesIO
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import build_creator_release as kit


class InstalledLaunchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = kit.assemble()

    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.folder = self.base / "local kit"
        with ZipFile(BytesIO(self.bundle)) as bundle:
            for name in bundle.namelist():
                self.assertFalse(Path(name).is_absolute() or ".." in Path(name).parts)
                self.assertTrue(name == Path(name).name or name.startswith("Start CompliAhead.app/Contents/"))
            bundle.extractall(self.folder)
        self.env = dict.fromkeys(("HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP"), str(self.base))
        self.env.update(PATH=os.defpath, PIP_CONFIG_FILE=os.devnull, PIP_NO_INDEX="1",
                        PIP_DISABLE_PIP_VERSION_CHECK="1", PIP_NO_CACHE_DIR="1")
        for key in ("SYSTEMROOT", "WINDIR"):
            if key in os.environ:
                self.env[key] = os.environ[key]
        self.venv = self.folder / ".compliahead-runtime"
        self.python = self.venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")

    def command(self, *args, code=0):
        run = subprocess.run(args, cwd=self.base, env=self.env, stdin=subprocess.DEVNULL,
                             capture_output=True, text=True, timeout=180)
        self.assertEqual(run.returncode, code, run.stderr[-180:])
        return run.stdout

    def setup_command(self, *args, code=0):
        return self.command(sys.executable, "-I", "-B", str(self.folder / "setup_compliahead.py"), *args, code=code)

    def test_installer_child_uses_disposable_profile_and_temp(self):
        script = ("import json, os, tempfile; from pathlib import Path; "
                  "print(json.dumps([str(Path.home()), tempfile.gettempdir(), "
                  "os.environ['USERPROFILE'], os.environ['TEMP'], os.environ['TMP']]))")
        paths = json.loads(self.command(sys.executable, "-I", "-B", "-c", script))
        self.assertEqual([Path(p).resolve() for p in paths], [self.base] * 5)

    def test_changed_and_missing_payloads_stop_before_installation(self):
        self.setup_command("--project", str(self.folder), code=2)
        wheel = self.folder / kit.WHEEL
        wheel.rename(self.folder / "other.whl")
        self.setup_command("--demo", code=2)
        wheel.write_bytes(b"changed payload")
        self.setup_command("--repair", code=2)
        self.assertFalse(self.venv.exists())

    @unittest.skipUnless(importlib.util.find_spec("ensurepip"), "Requires offline pip")
    def test_demo_repair_and_all_four_editor_bridges(self):
        report = json.loads(self.setup_command("--demo"))
        self.assertTrue(report["simulation"])
        self.assertEqual((report["video"], report["website"]), ("accepted", "held"))
        self.assertEqual(report["substitution"]["restored"], "launch.wav")
        self.assertTrue(report["substitution"]["originals_unchanged"])
        self.assertEqual(report["substitution"]["video"], "NOT_SELECTED")
        self.assertEqual(report["rehearsal"]["live_publications"], 0)
        self.assertEqual(report["credit_trial"], dict(manual_insertions=2, matching_copies=2,
                                                    repeat_suggestions=0, remaining_holds=0))
        self.assertEqual(report["rehearsal"]["software_changed"], "held")
        self.assertEqual(report["rehearsal"]["revoked_video"], "held")
        self.assertEqual(report["rehearsal"]["restored_website"], "accepted")
        site, = [p for p in self.venv.rglob("site-packages") if (p / "bootstrap/runtime_setup.py").is_file()]
        (site / "bootstrap/final_export.py").rename(self.base / "disabled-component.py")
        self.setup_command("--demo", code=2)
        self.setup_command("--repair")
        self.assertEqual((site / "bootstrap/final_export.py").read_bytes(),
                         (self.base / "disabled-component.py").read_bytes())
        project = self.base / "blank"
        project.mkdir()
        frames = "".join(json.dumps(dict(jsonrpc="2.0", id=i, method=m, params=p)) + "\n"
                         for i, (m, p) in enumerate([("initialize", {}), ("tools/list", {}),
                            ("tools/call", dict(name="compliahead_readiness_status", arguments={}))]))
        for host in kit.HOSTS:
            plugin = self.base / host
            with ZipFile(self.folder / f"compliahead-{host}-plugin-{kit.VERSION}.zip") as archive:
                archive.extract("scripts/run_mcp_bridge.py", plugin)
            result = subprocess.run([str(self.python), "-I", "-B", str(plugin / "scripts/run_mcp_bridge.py")],
                                    env=self.env | {"COMPLIAHEAD_ROOT": str(project)}, input=frames, text=True,
                                    cwd=plugin, capture_output=True, timeout=30)
            self.assertEqual((result.returncode, result.stderr), (0, ""), host)
            hello, tools, status = [json.loads(line)["result"] for line in result.stdout.splitlines()]
            self.assertEqual(hello["serverInfo"]["version"], kit.VERSION)
            self.assertEqual(len(tools["tools"]), 9)
            self.assertEqual(status["structuredContent"]["policy_review"]["runtime"],
                             dict(status="available", version=kit.VERSION))
        self.assertFalse(list(project.iterdir()))

    @unittest.skipUnless(importlib.util.find_spec("ensurepip"), "Requires offline pip")
    def test_upgrade_from_local_baseline_wheel(self):
        from scripts.build_release_distributions import build_pep427_wheel
        baseline = build_pep427_wheel(ROOT, self.base)["wheel_path"]
        self.command(sys.executable, "-I", "-m", "venv", "--copies", str(self.venv))
        for version, path in ((kit.BASE, baseline), (kit.VERSION, self.folder / kit.WHEEL)):
            self.command(self.python, "-I", "-m", "pip", "install", "--no-index", "--no-deps", "--upgrade", path)
            data = json.loads(self.command(self.python, "-I", "-B", "-m", "bootstrap.runtime_setup"))
            self.assertEqual(data, dict(runtime="available", version=version, expected=version))
        self.assertEqual(json.loads(self.command(self.python, "-I", "-B", "-m", "readiness.creator_launch"))["video"],
                         "accepted")
