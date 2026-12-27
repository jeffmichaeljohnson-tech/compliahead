"""Wave 3 automated verification suite: OS manifests, MV3 extensions, VS Code, MCP bridges & 7-host config."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.autopilot.service_manifests import _systemd_quote_arg, _validate_workspace_path, render_os_service_manifests  # noqa: E402
from bootstrap.editor_status import HOSTS, MANUAL_MCP_HOSTS  # noqa: E402
from bootstrap.publish_shims import cli_run_publish_shims, exec_shimmed_command, uninstall_publish_shims  # noqa: E402

EXPECTED_VERSION = "23.16.2"


class TestWave3OsServicesAndShims(unittest.TestCase):
    def test_systemd_working_directory_unquoted_and_space_escaped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            odd = Path(td) / "My Project %h"
            odd.mkdir()
            unit = render_os_service_manifests(odd)["linux_systemd_unit"]
            wd_line = next(line for line in unit.splitlines() if line.startswith("WorkingDirectory="))
            self.assertNotIn('WorkingDirectory="', wd_line)
            self.assertNotIn("\\x20", wd_line)
            self.assertIn("My Project %%h", wd_line)
            exec_line = next(line for line in unit.splitlines() if line.startswith("ExecStart="))
            self.assertIn("%%h", exec_line)

    def test_systemd_execstart_handles_single_quotes_and_spaces(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            odd = Path(td) / "Bob's Repo"
            odd.mkdir()
            unit = render_os_service_manifests(odd)["linux_systemd_unit"]
            exec_line = next(line for line in unit.splitlines() if line.startswith("ExecStart="))
            self.assertIn(_systemd_quote_arg(str(odd.resolve())), exec_line)
            self.assertNotIn("'\"'\"'", exec_line)

    def test_windows_task_xml_escapes_special_chars(self) -> None:
        ws = Path('/tmp/Co & "Test" <Repo>')
        xml_txt = render_os_service_manifests(ws)["windows_task_xml"]
        self.assertIn('encoding="UTF-8"', xml_txt)
        root = ET.fromstring(xml_txt)
        ns = {"t": "https://schemas.microsoft.com/windows/2004/02/mit/task"}
        self.assertIsNotNone(root.find(".//t:LogonTrigger", ns))
        self.assertIsNotNone(root.find(".//t:Exec/t:Command", ns))
        args_txt = root.find(".//t:Exec/t:Arguments", ns).text or ""
        self.assertIn('Co & \\"Test\\" <Repo>', args_txt)

    def test_publish_shims_cli_rejects_symlink_shim_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"; ws.mkdir()
            real_dir = Path(td) / "real"; real_dir.mkdir()
            link_dir = Path(td) / "link"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(PermissionError):
                cli_run_publish_shims(["install", "--workspace", str(ws), "--shim-dir", str(link_dir)])

    def test_wave3_refactor_edge_cases(self) -> None:
        self.assertEqual(_systemd_quote_arg(""), '""')
        self.assertEqual(_systemd_quote_arg(";"), '";"')
        with self.assertRaises(ValueError):
            _validate_workspace_path(Path("/tmp/bad\x07dir"))
        if os.name != "nt":
            with self.assertRaises(ValueError):
                _validate_workspace_path(Path("/tmp/trailing\\"))
        with tempfile.TemporaryDirectory() as td:
            real_ws = Path(td) / "real"; real_ws.mkdir()
            link_ws = Path(td) / "link_ws"; link_ws.symlink_to(real_ws)
            with self.assertRaises(PermissionError):
                uninstall_publish_shims(link_ws)
            with self.assertRaises(PermissionError):
                exec_shimmed_command(["npm", "publish"], workspace_root=link_ws, dry_run=True)
            self.assertEqual(cli_run_publish_shims(["status", "--workspace", "/tmp/bad\nws"]), 2)
            old = os.environ.get("COMPLIAHEAD_ROOT")
            os.environ["COMPLIAHEAD_ROOT"] = "   "
            try:
                import io
                from contextlib import redirect_stdout
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli_run_publish_shims(["status"])
                self.assertEqual(rc, 0)
                self.assertTrue(json.loads(buf.getvalue())["shim_dir"].startswith(str(Path(".").resolve())))
            finally:
                if old is None:
                    os.environ.pop("COMPLIAHEAD_ROOT", None)
                else:
                    os.environ["COMPLIAHEAD_ROOT"] = old

    def test_publish_shims_cli_honors_compliahead_root(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            old = os.environ.get("COMPLIAHEAD_ROOT")
            os.environ["COMPLIAHEAD_ROOT"] = td
            try:
                import io
                from contextlib import redirect_stdout
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli_run_publish_shims(["status"])
                self.assertEqual(rc, 0)
                doc = json.loads(buf.getvalue())
                self.assertTrue(doc["shim_dir"].startswith(str(Path(td).resolve())))
            finally:
                if old is None:
                    os.environ.pop("COMPLIAHEAD_ROOT", None)
                else:
                    os.environ["COMPLIAHEAD_ROOT"] = old


class TestWave3EcosystemsAndBridges(unittest.TestCase):
    def test_browser_mv3_manifests_and_popup_csp(self) -> None:
        base = ROOT / "platforms" / "browser_extension"
        for name in ("manifest.json", "manifest.chrome.json", "manifest.firefox.json"):
            doc = json.loads((base / name).read_text(encoding="utf-8"))
            self.assertEqual(doc["manifest_version"], 3, name)
            self.assertEqual(doc["version"], EXPECTED_VERSION, name)
        html = (base / "popup.html").read_text(encoding="utf-8")
        self.assertIn("connect-src 'none'", html)

    def test_vscode_extension_mock_activate_registers_all_commands(self) -> None:
        js = r"""
const Module = require('module');
const path = require('path');
const fs = require('fs');
const registered = [];
let chatParticipant = null;
const noop = () => ({ dispose() {} });
const vscodeStub = {
  commands: { registerCommand: (id) => { registered.push(id); return noop(); } },
  languages: { createDiagnosticCollection: () => ({ clear() {}, set() {}, delete() {}, dispose() {} }) },
  window: {
    createStatusBarItem: () => ({ show() {}, hide() {}, dispose() {}, text: '', tooltip: '', command: '' }),
    registerWebviewViewProvider: () => noop(),
    createOutputChannel: () => ({ appendLine() {}, show() {}, dispose() {} }),
    showInformationMessage: () => Promise.resolve(),
    showWarningMessage: () => Promise.resolve(),
    showErrorMessage: () => Promise.resolve(),
    activeTextEditor: null,
    onDidChangeActiveTextEditor: () => noop(),
  },
  workspace: { workspaceFolders: [], onDidSaveTextDocument: () => noop(), onDidChangeWorkspaceFolders: () => noop(), getConfiguration: () => ({ get: (k, d) => d }) },
  chat: { createChatParticipant: (id) => { chatParticipant = id; return { iconPath: null, dispose() {} }; } },
  StatusBarAlignment: { Right: 2, Left: 1 },
  DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
  Range: class {}, Diagnostic: class {},
  Uri: { file: (p) => ({ fsPath: p }), joinPath: (u, ...r) => ({ fsPath: path.join(u.fsPath, ...r) }), parse: (s) => ({ toString: () => s }) },
  env: { openExternal: () => Promise.resolve(true) },
  MarkdownString: class { constructor(v='') { this.value = v; } },
};
const orig = Module._resolveFilename;
Module._resolveFilename = function(req, parent, isMain, opts) { return req === 'vscode' ? 'vscode' : orig.call(this, req, parent, isMain, opts); };
require.cache['vscode'] = { id: 'vscode', filename: 'vscode', loaded: true, exports: vscodeStub };
const ext = require(path.resolve('platforms/vscode_extension/extension.js'));
ext.activate({ subscriptions: [], extensionUri: vscodeStub.Uri.file(path.resolve('platforms/vscode_extension')) });
const pkg = JSON.parse(fs.readFileSync('platforms/vscode_extension/package.json', 'utf8'));
const expected = pkg.contributes.commands.map(c => c.command);
const missing = expected.filter(c => !registered.includes(c));
console.log(JSON.stringify({ registered: registered.length, expected: expected.length, missing, chatParticipant }));
if (missing.length) process.exit(1);
"""
        proc = subprocess.run(["node", "-e", js], cwd=str(ROOT), capture_output=True, text=True, timeout=15, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        out = json.loads(proc.stdout.strip())
        self.assertEqual(out["missing"], [])
        self.assertEqual(out["chatParticipant"], "compliahead.compliance-gate")
        self.assertEqual(out["registered"], out["expected"])

    def test_expected_version_and_all_four_live_mcp_bridges_and_seven_hosts(self) -> None:
        self.assertEqual(HOSTS, ("codex", "cursor", "grok", "windsurf"))
        self.assertEqual(MANUAL_MCP_HOSTS, ("claude", "vscode", "antigravity"))
        req = "\n".join([
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "w3", "version": "1"}}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        ]) + "\n"
        env = {**os.environ, "COMPLIAHEAD_ROOT": str(ROOT)}
        for host in ("codex_plugin", "cursor_plugin", "grok_plugin", "windsurf_plugin"):
            bridge = ROOT / "platforms" / host / "scripts" / "run_mcp_bridge.py"
            txt = bridge.read_text(encoding="utf-8")
            m = re.search(r'EXPECTED_VERSION\s*=\s*"([^"]+)"', txt)
            self.assertIsNotNone(m, host)
            self.assertEqual(m.group(1), EXPECTED_VERSION, host)
            proc = subprocess.run([sys.executable, "-I", "-B", str(bridge)], input=req, capture_output=True, text=True, timeout=15, env=env, check=False)
            self.assertEqual(proc.returncode, 0, f"{host}: {proc.stderr}")
            by_id = {r["id"]: r for r in (json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()) if "id" in r}
            self.assertEqual(by_id[1]["result"]["serverInfo"]["version"], EXPECTED_VERSION, host)
            self.assertGreaterEqual(len(by_id[2]["result"]["tools"]), 9, host)


if __name__ == "__main__":
    unittest.main()
