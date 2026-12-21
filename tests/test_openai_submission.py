"""Exercise final ZIP contents, independent of private editor package hashes."""
from io import BytesIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from readiness.openai_submission import inspect_package, ENTRY, NAME
from scripts import build_openai_submission as builder


class DesktopArchiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blob = builder.assemble()
        with ZipFile(BytesIO(cls.blob)) as z:
            cls.files = {name: z.read(name) for name in z.namelist()}

    def change(self, changes):
        out = BytesIO()
        with ZipFile(out, "w", compression=ZIP_DEFLATED) as z:
            for name, raw in (self.files | changes).items():
                if raw is not None:
                    z.writestr(name, raw)
        return out.getvalue()

    def test_repeatable_portable_package(self):
        self.assertEqual(self.blob, builder.assemble())
        report = inspect_package(self.blob)
        self.assertFalse(report["portal_verified"])
        self.assertFalse(report["submitted"])
        self.assertEqual(report["listing_lengths"], [11, 30])
        self.assertIn(ENTRY, self.files)
        self.assertIn("runtime/bootstrap/media_provenance.py", self.files)
        self.assertNotIn(".app.json", self.files)
        self.assertNotIn("marketplace.json", self.files)
        self.assertNotIn(".codex-plugin/plugin.json", self.files)
        self.assertNotIn("hooks/hooks.json", self.files)
        self.assertTrue(all(str(ROOT).encode() not in raw for raw in self.files.values()))
        self.assertIn("apps", json.loads((ROOT / "platforms/codex_plugin/plugin.json").read_bytes())
                      ["extensions"]["com.openai"])
        self.assertEqual(json.loads(self.files["mcp.json"])["mcpServers"][NAME]["type"], "stdio")

    def test_rejects_reported_screenshots_even_empty(self):
        for value in ([], None, ["example.png"]):
            manifest = json.loads(self.files["plugin.json"])
            manifest["extensions"]["com.openai"]["interface"]["screenshots"] = value
            with self.assertRaisesRegex(ValueError, "screenshots"):
                inspect_package(self.change({"plugin.json": json.dumps(manifest)}))

    def test_listing_and_bindings(self):
        for level, field, value in (("root", "apps", "./.app.json"), ("ext", "apps", "./.app.json"),
                ("ext", "hooks", "./hooks/hooks.json"), ("ui", "shortDescription", "x"*31),
                ("ui", "displayName", "x"*31), ("ui", "supportURL", "mailto:support@example.org"),
                ("ui", "category", "developer-tools"), ("ui", "defaultPrompt", ["hello", " hello "]),
                ("ui", "logo", "../logo.png")):
            with self.subTest(field=field, level=level):
                manifest = json.loads(self.files["plugin.json"])
                ext = manifest["extensions"]["com.openai"]
                {"root": manifest, "ext": ext, "ui": ext["interface"]}[level][field] = value
                with self.assertRaises(ValueError):
                    inspect_package(self.change({"plugin.json": json.dumps(manifest)}))

    def test_hidden_files_unsafe_members_and_missing_runtime(self):
        for name in [".app.json", ".codex-plugin/plugin.json", "runtime/plugin.json", "../other",
                     "runtime/.env", "PLUGIN.JSON", "runtime/governance/CORE-VALUES-MASTER.md",
                     "runtime/bootstrap/user.key", "runtime/bootstrap/../profile.py", "marketplace.json",
                     "assets/logo.png", "mcp.json", "plugin.json"]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                inspect_package(self.change({name: b"{}"}))
        for name in [ENTRY, "runtime/readiness/verifier.py", "runtime/bootstrap/media_provenance.py",
                     "runtime/apps/verification/loopback_http_guard.py", "LICENSE"]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                inspect_package(self.change({name: None}))

    def test_changed_command_or_duplicate_keys(self):
        for raw in (self.files["mcp.json"].replace(b"python3", b"other"),
                    self.files["mcp.json"].replace(b'"-I"', b'"-v"'),
                    self.files["mcp.json"].replace(b'{', b'{"mcpServers":{},', 1)):
            with self.assertRaises(ValueError):
                inspect_package(self.change({"mcp.json": raw}))

    def test_untrusted_zip_never_executed(self):
        with patch("readiness.plugin_contract._run_command") as run:
            for bad in (self.blob + b"extra", self.change({ENTRY: b"pass"}), b"bad"):
                with self.assertRaises(ValueError):
                    builder.verify(bad)
            run.assert_not_called()

    def test_prepare_fresh_folder_only_after_verification(self):
        with TemporaryDirectory() as td:
            folder = Path(td).resolve() / "review"
            with patch.object(builder, "verify", side_effect=ValueError), self.assertRaises(ValueError):
                builder.prepare(folder)
            self.assertFalse(folder.exists())
            folder.mkdir()
            with self.assertRaises(FileExistsError):
                builder.prepare(folder)
            self.assertEqual(list(folder.iterdir()), [])
