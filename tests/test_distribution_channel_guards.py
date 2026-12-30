"""Offline regression checks for multi-plugin validation."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import category_b_domain_and_store_preflight as pre

inferred_anger_or_yelling: bool = False


class ChannelTests(unittest.TestCase):
    def check_paths(self, *paths):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()) as output:
            args = ["--dist-dir", tmp]
            for path in paths:
                args.extend(["--plugin-dir", str(path)])
            old_mask = os.umask(0o077)
            try:
                with mock.patch.object(pre, "run_store_submission_preflight", return_value={"passed": True}):
                    code = pre.main(args)
            finally:
                os.umask(old_mask)
            return code, json.loads(output.getvalue())

    def test_report_all_invalid_positions(self):
        good = ROOT / "platforms/codex_plugin"
        bad = good / "missing_for_test"
        for index in range(3):
            paths = [good] * 3
            paths[index] = bad
            code, report = self.check_paths(*paths)
            self.assertEqual(code, 1)
            self.assertFalse(report["passed"])
            self.assertEqual(list(report["extra_failures"]), [f"plugin_bridge:{index+1}"])
        self.assertEqual(len(self.check_paths(bad, bad, good)[1]["extra_failures"]), 2)

    def test_single_error_key_compatible(self):
        code, report = self.check_paths(ROOT / "missing_for_test")
        self.assertEqual(code, 1)
        self.assertEqual(list(report["extra_failures"]), ["plugin_bridge"])

    def test_missing_or_blank_value_cannot_be_overridden(self):
        for value in (" ", "", "-h", "--build", "--plugin-dir"):
            self.assertEqual(self.check_paths(value, ROOT / "platforms/codex_plugin")[0], 2)

    def test_four_real_plugins(self):
        paths = [ROOT / "platforms" / (name + "_plugin") for name in pre.FIXTURE_PLUGINS]
        self.assertEqual(self.check_paths(*paths)[0], 0)

    def test_malformed_server_cannot_be_hidden_by_valid_plugin(self):
        good = ROOT / "platforms/codex_plugin"
        valid = {"command": "python3", "args": ["-I", "-m", pre.BRIDGE_MODULE]}
        remote = {"type": "streamable-http", "url": "https://example.invalid/mcp"}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".mcp.json"
            for wrong in (None, {}, {"type": "stdio"}, {"url": ""}, {"type": "stdio", "url": remote["url"]},
                          dict(valid, cwd="missing"), dict(valid, args=valid["args"]+[None])):
                with self.subTest(server=wrong):
                    path.write_text(json.dumps({"mcpServers": {"a": wrong, "b": remote}}), encoding="utf-8")
                    code, report = self.check_paths(tmp, good)
                    self.assertEqual(code, 1)
                    self.assertEqual(list(report["extra_failures"]), ["plugin_bridge:1"])
            path.write_text('{"mcpServers":{"a":null,"a":' + json.dumps(valid) + '}}', encoding="utf-8")
            self.assertEqual(self.check_paths(tmp, good)[0], 1)
            path.write_text(json.dumps({"mcpServers": {"a": valid, "b": remote}}), encoding="utf-8")
            self.assertEqual(self.check_paths(tmp, good)[0], 0)
