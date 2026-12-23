"""Local editor settings in temporary synthetic homes only."""
import json
import os
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap import editor_setup as setup


@unittest.skipUnless(os.name == "posix", "Automatic editor configuration requires POSIX")
class EditorSetupTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.project = self.home / "Sample project"
        self.project.mkdir()
        self.enterContext(patch.object(Path, "home", return_value=self.home))
        self.enterContext(patch.dict(os.environ, {"CODEX_HOME": str(self.home / ".codex")}))
        self.files = {}
        for editor, (directory, name) in setup._FILES.items():
            (self.home / directory).mkdir()
            self.files[editor] = self.home / directory / name
        self.enterContext(patch.object(setup, "_UNDO", {}))

    def choices(self):
        return {r["editor"]: r for r in setup.suggestions(self.project)}

    def apply(self, row):
        return setup.apply_setup(self.project, row["editor"], row["action"], row["revision"])

    def test_metadata_only_no_external_calls(self):
        for folder in (".windsurf", ".grok"):
            (self.home / folder).mkdir()
        with patch.object(setup, "_read", side_effect=AssertionError), \
             patch("subprocess.Popen", side_effect=AssertionError), patch("socket.socket.connect", side_effect=AssertionError):
            rows = self.choices()
        self.assertEqual([r["action"] for r in rows.values()], ["connect", "connect", "manual", "manual"])
        self.assertTrue(all(r["detected"] for r in rows.values()))
        self.assertNotIn(str(self.home), str(rows))
        self.assertTrue(all(not f.exists() for f in self.files.values()))
        with self.assertRaises(ValueError):
            self.apply(rows["grok"])

    def test_create_and_undo_on_unchanged_file(self):
        for editor, target in self.files.items():
            row = self.choices()[editor]
            self.assertEqual(self.apply(row)["status"], "configured")
            data = target.read_text()
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            servers = tomllib.loads(data)["mcp_servers"] if editor == "codex" else json.loads(data)["mcpServers"]
            self.assertEqual(servers, {"compliahead": setup.runtime_setup.connection_settings(self.project, editor)})
            with self.assertRaises(ValueError):
                self.apply(row)
            undo = self.choices()[editor]
            self.assertEqual(undo["action"], "disconnect")
            self.assertEqual(self.apply(undo)["status"], "removed")
            self.assertFalse(target.exists())

    def test_prior_settings_preserved_exactly_with_no_backup(self):
        for editor, raw in (("codex", '# démo\r\nmodel = "other"\n[mcp_servers.sample]\ncommand = "sample"'),
                            ("cursor", '{"other":["é",1], "mcpServers" : {"sample":{"command":"sample"}}}\r\n'),
                            ("cursor", '{"tags": ["one"]}')):
            with self.subTest(editor=editor, raw=raw):
                target = self.files[editor]
                target.write_bytes(raw.encode())
                self.assertEqual(self.apply(self.choices()[editor])["status"], "configured")
                self.assertNotIn("sample", str(setup._UNDO))
                self.assertEqual(list(target.parent.iterdir()), [target])
                self.assertEqual(self.apply(self.choices()[editor])["status"], "removed")
                self.assertEqual(target.read_bytes(), raw.encode())

    def test_stale_preview_and_stale_undo_preserve_edits(self):
        for editor, target in self.files.items():
            row = self.choices()[editor]
            target.write_text("{}" if editor == "cursor" else "")
            with self.assertRaises(ValueError):
                self.apply(row)
            self.apply(self.choices()[editor])
            undo = self.choices()[editor]
            edited = target.read_bytes() + b"\n"
            target.write_bytes(edited)
            with self.assertRaises(ValueError):
                self.apply(undo)
            self.assertEqual(self.apply(self.choices()[editor])["status"], "already_configured")
            self.assertEqual(target.read_bytes(), edited)

    def test_ambiguous_or_unrelated_entries_unchanged(self):
        for editor, raw in (("codex", '[mcp_servers.compliahead]\ncommand = "other"'),
                            ("cursor", '{"mcpServers":{},"mcpServers":{}}'),
                            ("cursor", '{"mcpServers":{"CompliAhead":{}}}'),
                            ("cursor", '{"mcpServers":null}'), ("cursor", '{invalid'),
                            ("codex", 'invalid = ')):
            target = self.files[editor]
            target.write_text(raw)
            with self.assertRaisesRegex(ValueError, "^Refresh editor setup or use manual settings$"):
                self.apply(self.choices()[editor])
            self.assertEqual(target.read_text(), raw)

    def test_unsupported_paths_and_permissions(self):
        target = self.files["cursor"]
        target.mkdir()
        self.assertEqual(self.choices()["cursor"]["action"], "manual")
        with patch.dict(os.environ, {"CODEX_HOME": str(self.project)}):
            self.assertEqual(self.choices()["codex"]["action"], "manual")
        self.files["codex"].write_text("")
        self.files["codex"].chmod(0o666)
        self.assertEqual(self.choices()["codex"]["action"], "manual")
        self.assertTrue(all(r["action"] == "manual" for r in setup.suggestions(self.home)))

    def test_concurrent_edit_before_replacement_is_preserved(self):
        target = self.files["cursor"]
        target.write_text("{}")
        original = self.choices()["cursor"]
        with patch("os.fsync", side_effect=lambda fd: target.write_text('{"updated":true}')):
            with self.assertRaises(ValueError):
                self.apply(original)
        self.assertEqual(target.read_text(), '{"updated":true}')
        self.assertEqual(list(target.parent.iterdir()), [target])

    def test_project_executable_and_changed_project_are_refused(self):
        choice = self.choices()["codex"]
        with patch.object(sys, "executable", str(self.project / "python")):
            (self.project / "python").write_bytes(b"")
            self.assertEqual(self.choices()["codex"]["action"], "manual")
            with self.assertRaises(ValueError):
                self.apply(choice)
        other = self.home / "other"
        other.mkdir()
        with self.assertRaises(ValueError):
            setup.apply_setup(other, "codex", "connect", choice["revision"])
        self.assertFalse(self.files["codex"].exists())
