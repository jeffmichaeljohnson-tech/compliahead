import sys
from hashlib import sha256
import unittest
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from readiness.launch_inventory import ARCHIVE_SHA256, CANDIDATE_SHA256, ENTRIES, PLUGIN, describe, inventory, reproduce, source_path
from scripts.build_extension_archives import build_openai_plugin_archive


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parents[1]
        self.data = reproduce(self.root)

    def test_pinned_candidate_is_distinct_from_release(self):
        self.assertNotEqual(ARCHIVE_SHA256, CANDIDATE_SHA256)
        self.assertEqual(sha256(self.data).hexdigest(), CANDIDATE_SHA256)
        self.assertEqual(describe(self.data, ROOT)["source_state"], "local_candidate")
        self.assertEqual(tuple(m.path for m in inventory(self.data, self.root)), ENTRIES)

    def test_actual_builder_in_clean_staging_area(self):
        with TemporaryDirectory() as folder:
            stage = Path(folder).resolve()
            for name in ENTRIES:
                source = source_path(name)
                (stage / source).parent.mkdir(parents=True, exist_ok=True)
                (stage / source).write_bytes((ROOT / source).read_bytes())
            (stage / "governance").mkdir()
            (stage / "governance/brand_tokens.json").write_text('{"slug":"fixture","version":"23.16.2"}')
            dist = stage / "dist"
            dist.mkdir()
            original = ZipInfo.__init__

            def windows_default(info, *args, **kwargs):
                original(info, *args, **kwargs)
                info.create_system = 0

            with patch.object(ZipInfo, "__init__", windows_default):
                self.assertEqual(reproduce(stage), self.data)
                built = build_openai_plugin_archive(stage, dist)
            self.assertEqual(Path(built["openai_plugin_zip_path"]).read_bytes(), self.data)
            inventory(self.data, stage)
            (stage / PLUGIN / "extra.txt").write_text("sample")
            with self.assertRaisesRegex(ValueError, "input set"):
                inventory(self.data, stage)

    def test_runtime_is_separate_from_package(self):
        report = describe(self.data, ROOT)
        self.assertEqual(len(report["members"]), 16)
        self.assertEqual(len(report["external_runtime"]["tool_definitions"]), 9)
        self.assertEqual(report["hook_events"]["PreToolUse"], "scripts/hook_runner.py")
        self.assertEqual(report["bridge"]["compliahead-autopilot"], "./scripts/run_mcp_bridge.py")

    def test_candidate_preserves_script_modes_and_source_bytes(self):
        with ZipFile(BytesIO(self.data)) as archive:
            for member in archive.infolist():
                name = member.filename
                with self.subTest(name=name):
                    self.assertEqual(member.create_system, 3)
                    executable = name in ("scripts/run_mcp_bridge.py", "scripts/hook_runner.py")
                    self.assertEqual(member.external_attr >> 16, 0o755 if executable else 0o644)
                    self.assertEqual(archive.read(member), (ROOT / source_path(name)).read_bytes())

    def test_trailing_data(self):
        with self.assertRaisesRegex(ValueError, "digest"):
            inventory(self.data + b"x", self.root)

    def test_unexpected_entry(self):
        out = BytesIO(self.data)
        with ZipFile(out, "a") as archive:
            archive.writestr("extra.txt", b"unexpected")
        with self.assertRaisesRegex(ValueError, "entries"):
            inventory(out.getvalue(), self.root)

    def test_changed_content(self):
        out = BytesIO()
        with ZipFile(BytesIO(self.data)) as src, ZipFile(out, "w") as dst:
            for name in ENTRIES:
                dst.writestr(name, b"{}" if name == "plugin.json" else src.read(name))
        with self.assertRaisesRegex(ValueError, "Source mismatch"):
            inventory(out.getvalue(), self.root)
