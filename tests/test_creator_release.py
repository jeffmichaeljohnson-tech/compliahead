"""Inspect assembled, uninstalled local editor packages and runtime."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import build_creator_release as kit


class CreatorReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = kit.assemble()
        with ZipFile(BytesIO(cls.data)) as z:
            cls.payload = {name: z.read(name) for name in z.namelist()}

    def test_repeatable_and_no_replacement_of_other_build(self):
        with TemporaryDirectory() as temp:
            target = Path(temp).resolve() / kit.KIT
            self.assertEqual(kit.build_creator_kit(target.parent)["sha256"], sha256(self.data).hexdigest())
            self.assertEqual(target.read_bytes(), self.data)
            target.write_bytes(b"older build")
            with patch.object(kit, "assemble", return_value=self.data), self.assertRaises(FileExistsError):
                kit.build_creator_kit(target.parent)
            self.assertEqual(target.read_bytes(), b"older build")

    def test_versions_payloads_and_offline_manifest(self):
        manifest = json.loads(self.payload["manifest.json"])
        self.assertEqual(manifest["version"], "23.16.2")
        self.assertEqual(manifest["sha256"], {n: sha256(v).hexdigest() for n, v in self.payload.items()
                                               if n != "manifest.json"})
        self.assertIn("Start CompliAhead.pyw", self.payload)
        self.assertEqual(len(self.payload), 13 if sys.platform == "darwin" else 9)
        for host in kit.HOSTS:
            blob = self.payload[f"compliahead-{host}-plugin-{kit.VERSION}.zip"]
            with ZipFile(BytesIO(blob)) as plugin:
                self.assertNotIn("marketplace.json", plugin.namelist())
                for name in kit.MANIFESTS[host]:
                    self.assertEqual(json.loads(plugin.read(name))["version"], kit.VERSION)
                for path in ([".mcp.json", "mcp.json"] if host == "openai" else [".mcp.json"]):
                    config, = json.loads(plugin.read(path))["mcpServers"].values()
                    self.assertEqual(config["command"], "python3")
                    self.assertNotIn("url", config)
                    self.assertNotIn("PATH", config.get("env", {}))
                    self.assertEqual(config["args"][0], "-I")
                    self.assertIn(config["args"][1].removeprefix("./"), plugin.namelist())
        with ZipFile(BytesIO(self.payload[kit.WHEEL])) as wheel:
            self.assertIn(kit.WHEEL.encode(), wheel.read("apps/command_center/static/index.html"))
            self.assertNotIn("governance/CORE-VALUES-MASTER.md", wheel.namelist())
            self.assertNotIn("governance/CONTINUOUS_IMPROVEMENT_RED_FLAGS_LOG.md", wheel.namelist())
            self.assertEqual(json.loads(wheel.read("governance/AIMS_AND_GDPR_CHARTER.json"))["workspace_root"], ".")

    def test_notice_precedes_setup_in_both_kits(self):
        guides = [self.payload["START-HERE.txt"].decode()]
        if sys.platform == "darwin":
            from readiness.bundled_runtime import INDEX, FOLDER, PROGRAM
            sample = {INDEX: b"{}", FOLDER + "/" + PROGRAM: b"sample"}
            with patch("scripts.build_creator_runtime.runtime_entries", return_value=sample):
                with ZipFile(BytesIO(kit.assemble(mac_runtime="sample"))) as mac:
                    guides.append(mac.read("START-HERE.txt").decode())
            self.assertIn("Python is included", guides[1])
        for guide in guides:
            notice, instructions = guide.split("Extract the complete", 1)
            self.assertIn("Apache-2.0", notice)
            self.assertIn("sections 7 and 8", notice)
            for page in ("privacy", "terms", "security", "support"):
                self.assertEqual(notice.count("https://compliahead.org/" + page), 1)
            self.assertIn("Try demo", instructions)

    def test_verify_final_bridge_declarations(self):
        entries = {n: v for n, v in self.payload.items() if n.endswith((".zip", ".whl"))}
        name = f"compliahead-openai-plugin-{kit.VERSION}.zip"
        with ZipFile(BytesIO(entries[name])) as src:
            original = json.loads(src.read("mcp.json"))["mcpServers"]
            for change in ({"other": next(iter(original.values()))},
                           {**original, "compliahead-remote": {"url": "https://example.invalid/mcp"}},
                           {k: {**v, "env": {"PATH": "/tmp"}} for k, v in original.items()}):
                altered = BytesIO()
                with ZipFile(altered, "w") as dst:
                    for path in src.namelist():
                        data = json.dumps({"mcpServers": change}) if path == "mcp.json" else src.read(path)
                        dst.writestr(path, data)
                with self.subTest(change=change), self.assertRaises(ValueError):
                    kit._check(entries | {name: altered.getvalue()})

    def test_missing_or_mixed_editor_rejected(self):
        entries = {n: v for n, v in self.payload.items() if n.endswith((".zip", ".whl"))}
        name = f"compliahead-openai-plugin-{kit.VERSION}.zip"
        original = entries.pop(name)
        with self.assertRaises(ValueError):
            kit._check(entries)
        altered = BytesIO()
        with ZipFile(BytesIO(original)) as src, ZipFile(altered, "w") as dst:
            for member in src.namelist():
                data = src.read(member)
                if member == "plugin.json":
                    data = data.replace(kit.VERSION.encode(), b"23.0.2")
                dst.writestr(member, data)
        with self.assertRaisesRegex(ValueError, "Editor version"):
            kit._check(entries | {name: altered.getvalue()})
