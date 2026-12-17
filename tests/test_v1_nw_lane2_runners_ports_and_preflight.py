"""Next-Wave Lane T2: cross-OS Python discovery for the Raycast and VS Code runners, standalone Studio port `8432`
across Raycast, VS Code, Codex and the MCP Apps assets, and the store preflight's AASA `applinks`, `assetlinks.json`
and plugin `.mcp.json` bridge checks. Conformity: NOT CLAIMED. These tests measure repository files and local runs only."""

import ast, io, json, os, re, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [] if str(ROOT) in sys.path else [str(ROOT)]

from bootstrap.brand_sync import verify_brand_surface_alignment  # noqa: E402
from engine.integrity_ledger import IMMUTABLE_PROTECTED_PREFIXES, is_immutable_protected_path  # noqa: E402
from platforms.agent_ecosystems import mcp_studio_assets as assets  # noqa: E402
from platforms.agent_ecosystems.remote_mcp_apps_server import build_android_assetlinks, build_apple_app_site_association  # noqa: E402
from platforms.codex_plugin.scripts.hook_runner import run_hook_event  # noqa: E402
from scripts import category_b_domain_and_store_preflight as pre  # noqa: E402
from scripts.build_release_distributions import build_all_release_distributions  # noqa: E402

inferred_anger_or_yelling: bool = False
NODE = shutil.which("node")
THIS = "tests/test_v1_nw_lane2_runners_ports_and_preflight.py"
RC, VS = ROOT / "platforms/raycast_extension", ROOT / "platforms/vscode_extension"
OWNED = ("platforms/raycast_extension/src/open-compliance-studio.js", "platforms/raycast_extension/package.json",
         "platforms/raycast_extension/src/check-compliance.js", "platforms/vscode_extension/cli_runner.js",
         "platforms/vscode_extension/webview_provider.js", "platforms/codex_plugin/scripts/hook_runner.py",
         "platforms/agent_ecosystems/mcp_studio_assets.py", "scripts/category_b_domain_and_store_preflight.py",
         "tests/test_v1_wave3_lane4_extensions_and_preflight.py", THIS)
LOC = {"scripts/category_b_domain_and_store_preflight.py": 365, "platforms/codex_plugin/scripts/hook_runner.py": 260,
       "tests/test_v1_wave3_lane4_extensions_and_preflight.py": 380, THIS: 380}
TEAM, FP = "ABCDE12345", ":".join(["AB"] * 32)
WIN_ENV = {"LOCALAPPDATA": "C:\\Users\\Dev\\AppData\\Local", "ProgramFiles": "C:\\Program Files"}
WIN_EXPECTED = ([f"C:\\Users\\Dev\\AppData\\Local\\Programs\\Python\\Python{v}\\python.exe" for v in (314, 313, 312, 311)]
                + [f"C:\\Program Files\\Python{v}\\python.exe" for v in (314, 313, 312, 311)]
                + [f"C:\\Python{v}\\python.exe" for v in (314, 313, 312)] + ["python", "python3"])
POSIX_EXPECTED = ["/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3", "python3"]
UNSHIPPED = "PLUGIN_BRIDGE_TARGET_NOT_SHIPPED:compliahead:mcp/compliahead_mcp_server.py"
# Loads a CommonJS file in a fresh `vm` function scope with its own `process.platform` and `process.env`.
LOADER = r"""
const vm = require("vm"), fs = require("fs"), path = require("path"), cp = require("child_process");
const out = (v) => process.stdout.write(JSON.stringify(v) + "\n");
function load(file, platform, env) {
  const fake = { platform, env, getuid: () => (typeof process.getuid === "function" ? process.getuid() : 0), cwd: () => process.cwd() };
  const mod = { exports: {} };
  const params = ["exports", "require", "module", "__filename", "__dirname", "process"];
  const fn = vm.compileFunction(fs.readFileSync(file, "utf8"), params, { filename: file });
  const req = (id) => (id.startsWith(".") ? load(require.resolve(path.resolve(path.dirname(file), id)), platform, env) : require(id));
  fn(mod.exports, req, mod, file, path.dirname(file), fake);
  return mod.exports;
}
"""


def _write_exec(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(path, 0o755)
    return path


def _plugin(tmp: str, args: list, command: str = "python3", ship: tuple[str, ...] = ()) -> Path:
    base = Path(tmp).resolve() / "plugin"
    for rel in ship:
        (base / rel).parent.mkdir(parents=True, exist_ok=True)
        (base / rel).write_text("# shipped\n", encoding="utf-8")
    base.mkdir(exist_ok=True)
    servers = {"compliahead": {"type": "stdio", "command": command, "args": args}, "remote": {"type": "streamable-http", "url": "https://compliahead.org/mcp"}}
    (base / ".mcp.json").write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    return base


class _NodeCase(unittest.TestCase):
    def _node(self, body: str) -> object:
        env = {"PATH": "/usr/bin:/bin", "HOME": tempfile.gettempdir(), **{k: os.environ[k] for k in ("SYSTEMROOT", "SystemRoot", "WINDIR", "COMSPEC") if k in os.environ}}
        proc = subprocess.run([str(NODE), "-e", LOADER + body], capture_output=True, text=True, timeout=30, check=False, env=env)
        if proc.returncode != 0:  # explicit check: a bare `assert` is removed under `python -O`
            raise AssertionError(proc.stderr[-1500:])
        return json.loads(proc.stdout.strip().splitlines()[-1])


@unittest.skipUnless(NODE, "node is required")
class TestCrossOsPythonDiscovery(_NodeCase):
    MODULES = (("raycast", RC / "src/check-compliance.js"), ("vscode", VS / "cli_runner.js"))

    def test_build_python_candidates_is_pure_per_platform(self) -> None:
        cases = [("", "win32", WIN_ENV, WIN_EXPECTED),
                 ("", "win32", {"localappdata": WIN_ENV["LOCALAPPDATA"], "PROGRAMFILES": WIN_ENV["ProgramFiles"]}, WIN_EXPECTED),
                 ("D:\\Py\\python.exe", "win32", {**WIN_ENV, "COMPLIAHEAD_PYTHON": "E:\\x\\python.exe"}, ["D:\\Py\\python.exe", "E:\\x\\python.exe", *WIN_EXPECTED]),
                 ("py -3", "win32", {"LOCALAPPDATA": "relative\\bad", "ProgramFiles": "\\rooted"}, WIN_EXPECTED[8:]),
                 ("/custom/bin/python3", "darwin", {}, ["/custom/bin/python3", *POSIX_EXPECTED]),
                 ("C:\\Python313\\python.exe", "linux", {"NOMOS_PYTHON": "rel/python3"}, POSIX_EXPECTED),
                 ("/usr/bin/python3\u202e", "linux", {}, POSIX_EXPECTED),
                 ("/usr/bin/python3", "linux", {}, ["/usr/bin/python3", *POSIX_EXPECTED[:2], "python3"])]  # configured first, no duplicate
        for label, src in self.MODULES:
            got = self._node(f"const m = load({json.dumps(str(src))}, 'darwin', {{}});"
                             f"out({json.dumps(cases)}.map(([c, p, e]) => m.buildPythonCandidates(c, p, e)));")
            for (cfg, plat, _, want), cands in zip(cases, got):  # type: ignore[arg-type]
                with self.subTest(surface=label, platform=plat, configured=cfg):
                    self.assertEqual(cands, want)
                    self.assertFalse([c for c in cands if c == "py" or c.startswith("py ")])

    def test_track_b_win32_candidates_and_invocation_shape_are_preserved(self) -> None:
        for label, src in self.MODULES:
            with self.subTest(surface=label):
                body = (f"const f = {json.dumps(str(src))};"
                        "out([load(f, 'win32', {LOCALAPPDATA: 'relative\\\\bad'}).win32PythonCandidates(),"
                        " load(f, 'win32', {LOCALAPPDATA: 'C:\\\\Users\\\\Dev\\\\AppData\\\\Local'}).win32PythonCandidates()]);")
                bad, good = self._node(body)  # type: ignore[misc]
                self.assertEqual(len(bad), 6)
                self.assertIn("C:\\Users\\Dev\\AppData\\Local\\Programs\\Python\\Python313\\python.exe", good)

    def test_resolution_order_on_darwin_linux_and_win32(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(os.path.realpath(raw))
            cfg_py, win_py, ws_py = _write_exec(tmp / "cfg/python3"), _write_exec(tmp / "winbin/python.exe"), _write_exec(tmp / "ws/python3")
            for label, src in self.MODULES:
                call = "m.resolvePythonBinary(c, ws)" if label == "vscode" else "m.resolvePython(ws, c)"
                body = (f"const f = {json.dumps(str(src))}, ws = {json.dumps(str(tmp / 'ws'))};"
                        f"const run = (p, c, env) => {{ const m = load(f, p, env); return {call}; }};"
                        f"out([run('darwin', {json.dumps(str(cfg_py))}, {{PATH: ''}}), run('linux', {json.dumps(str(cfg_py))}, {{PATH: ''}}),"
                        f" run('win32', '', {{PATH: {json.dumps(str(win_py.parent))}}}), run('linux', {json.dumps(str(ws_py))}, {{PATH: ''}})]);")
                with self.subTest(surface=label):
                    darwin, linux, win, untrusted = self._node(body)  # type: ignore[misc]
                    self.assertEqual((darwin, linux, win), ("", "", str(win_py)) if sys.platform == "win32" else (str(cfg_py), str(cfg_py), str(win_py)))
                    self.assertNotEqual(untrusted, str(ws_py))  # a binary inside the scanned workspace is never trusted

    def test_installed_cli_runs_with_dash_i_and_without_pythonpath_or_pythonhome(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            py = _write_exec(Path(os.path.realpath(raw)) / "bin/python3")
            env = {"PATH": "/usr/bin:/bin", "HOME": raw, "PYTHONPATH": "/evil", "PYTHONHOME": "/evil", "COMPLIAHEAD_PYTHON": str(py),
                   "LOCALAPPDATA": WIN_ENV["LOCALAPPDATA"], "XDG_DATA_HOME": "/xdg/data"}
            body = (f"const seen = []; cp.execFile = (file, args, opts, cb) => {{ seen.push({{file, args, shell: opts.shell, env: opts.env}}); cb(null, '{{\"status\":\"CLEAN\"}}', ''); }};"
                    f"const env = {json.dumps(env)}, root = {json.dumps(str(ROOT))};"
                    f"(async () => {{ await load({json.dumps(str(VS / 'extension.js'))}, 'darwin', env).runNomosCli(root, ['status'], {json.dumps(str(py))});"
                    f"await load({json.dumps(str(RC / 'src/check-compliance.js'))}, 'darwin', env).execCliJson(root, ['status']); out(seen); }})();")
            for call in self._node(body):  # type: ignore[union-attr]
                with self.subTest(file=call["file"]):
                    self.assertEqual((call["file"], call["args"], call["shell"]), (str(py), ["-I", str(ROOT / "compliahead"), "status"], False))
                    self.assertFalse({"PYTHONPATH", "PYTHONHOME"} & set(call["env"]))
                    self.assertEqual((call["env"]["LOCALAPPDATA"], call["env"]["XDG_DATA_HOME"], call["env"]["PYTHONSAFEPATH"]), (WIN_ENV["LOCALAPPDATA"], "/xdg/data", "1"))


@unittest.skipUnless(NODE, "node is required")
class TestStudioPort8432(_NodeCase):
    def test_raycast_studio_defaults_to_8432_and_reads_the_preference(self) -> None:
        body = (f"const s = load({json.dumps(str(RC / 'src/open-compliance-studio.js'))}, 'darwin', {{}});"
                "const opened = [], api = (port) => ({ getPreferenceValues: () => ({ studioPort: port }), open: async (u) => { opened.push(u); } });"
                "(async () => out({ url: s.STUDIO_DEFAULT_URL, plain: await s.openComplianceStudio({ tab: 'quorum', raycastApi: null }),"
                "  pref: await s.openComplianceStudio({ raycastApi: api(' 9001 ') }), blank: await s.openComplianceStudio({ raycastApi: api('') }),"
                "  v4: await s.openComplianceStudio({ host: '127.0.0.1', port: 8432, raycastApi: api('1') }), opened }))();")
        res = self._node(body)
        self.assertEqual(res["url"], "http://localhost:8432/")  # type: ignore[index]
        self.assertEqual(res["plain"]["studio_url"], "http://localhost:8432/?tab=quorum")  # type: ignore[index]
        self.assertEqual((res["pref"]["studio_url"], res["pref"]["opened_external"]), ("http://localhost:9001/?tab=readiness", True))  # type: ignore[index]
        self.assertEqual(res["blank"]["studio_url"], "http://localhost:8432/?tab=readiness")  # type: ignore[index]
        self.assertEqual(res["opened"], ["http://localhost:9001/?tab=readiness", "http://localhost:8432/?tab=readiness", "http://127.0.0.1:8432/?tab=readiness"])  # type: ignore[index]

    def test_raycast_studio_refuses_non_loopback_hosts_and_bad_ports(self) -> None:
        bad = [["0.0.0.0", "8432"], ["evil.example", "8432"], ["localhost.evil.example", ""], ["[::1]", "8432"], ["LOCALHOST", "8432"],
               ["", "0"], ["", "65536"], ["", "-1"], ["", "80a"], ["", "1e3"], ["", "84 32"], ["", 8432.5], ["", "8432/x"]]
        body = (f"const s = load({json.dumps(str(RC / 'src/open-compliance-studio.js'))}, 'darwin', {{}}), opened = [];"
                "const api = { getPreferenceValues: () => ({}), open: async (u) => { opened.push(u); } };"
                f"(async () => {{ const r = []; for (const [host, port] of {json.dumps(bad)}) r.push(await s.openComplianceStudio({{ host, port, raycastApi: api }})); out({{ r, opened }}); }})();")
        res = self._node(body)
        self.assertEqual(res["opened"], [])  # type: ignore[index]
        for (host, port), r in zip(bad, res["r"]):  # type: ignore[index]
            with self.subTest(host=host, port=port):
                self.assertEqual((r["ok"], r["error"]), (False, "STUDIO_HOST_NOT_LOOPBACK" if host else "INVALID_STUDIO_PORT"))

    def test_raycast_package_preference_and_brand_fields(self) -> None:
        pkg = json.loads((RC / "package.json").read_text(encoding="utf-8"))
        self.assertEqual((pkg["name"], pkg["title"]), ("compliahead", "CompliAhead"))
        self.assertEqual(pkg["description"], "Autonomous AI compliance & gap checker for ISO 42001, EU AI Act, GDPR, NIST AI RMF & C2PA.")
        pref = {p["name"]: p for p in pkg["preferences"]}["studioPort"]
        self.assertEqual((pref["type"], pref["default"], pref["required"]), ("textfield", "8432", False))
        rep = verify_brand_surface_alignment(ROOT)
        self.assertEqual((rep["aligned"], rep.get("mismatches", [])), (True, []))

    def test_vscode_open_studio_message_opens_8432(self) -> None:
        body = (f"const {{ CompliAheadStudioViewProvider: P, STUDIO_STANDALONE_URL }} = load({json.dumps(str(VS / 'webview_provider.js'))}, 'darwin', {{}});"
                "const opened = [], api = { env: { openExternal: async (u) => { opened.push(u); } }, Uri: { parse: (s) => s, file: (s) => s }, workspace: { isTrusted: true } };"
                f"let handler = null; const view = {{ webview: {{ cspSource: 'x', asWebviewUri: (u) => u, postMessage() {{}}, onDidReceiveMessage(fn) {{ handler = fn; }} }} }};"
                f"new P({json.dumps(str(VS))}, () => '', api, () => '', null, () => true).resolveWebviewView(view);"
                "(async () => { await handler({ type: 'openStudio' }); out({ opened, STUDIO_STANDALONE_URL }); })();")
        self.assertEqual(self._node(body), {"opened": ["http://localhost:8432/"], "STUDIO_STANDALONE_URL": "http://localhost:8432/"})

    def test_codex_onboarding_mcp_assets_and_studio_server_share_8432(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp).resolve()
            for rel in ("governance/CORE-VALUES-MASTER.md", "governance/AIMS_AND_GDPR_CHARTER.json", "governance/brand_tokens.json", "standards/domain_rules.json"):
                (ws / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / rel, ws / rel)
            code, res = run_hook_event("session-start", {}, workspace_root=ws)
        self.assertEqual((code, res["onboarding_url"]), (0, "http://localhost:8432/onboarding"))
        self.assertEqual(assets.STUDIO_URL, "http://localhost:8432/")
        quest = next(t for t in assets.get_mcp_apps_tools_spec("ui://studio") if t["name"] == "start_compliance_questionnaire")
        self.assertIn(" at http://localhost:8432/, ", quest["description"])
        cli = (ROOT / "bootstrap/cli_main.py").read_text(encoding="utf-8")
        self.assertEqual(re.search(r's_ui\.add_argument\("--port", type=int, default=(\d+)\)', cli).group(1), "8432")  # type: ignore[union-attr]
        transport = (ROOT / "apps/command_center/http_transport.py").read_text(encoding="utf-8")
        self.assertIn('"/onboarding": ("index.html"', transport)  # the Codex onboarding URL is a served route
        for rel in OWNED[:7]:
            with self.subTest(path=rel):
                self.assertNotIn("8430", (ROOT / rel).read_text(encoding="utf-8"))


class TestAppleApplinksAndAndroidAssetlinks(unittest.TestCase):
    IDS = ("org.compliahead.mobile", "org.compliahead.mobile.watchkitapp")

    def test_builder_output_with_applinks_verifies_clean(self) -> None:
        doc = build_apple_app_site_association(TEAM, self.IDS[0], extra_bundle_ids=self.IDS[1:], include_applinks=True)
        self.assertEqual(pre.verify_apple_app_site_association(doc, TEAM, self.IDS), [])
        plain = build_apple_app_site_association(TEAM)
        self.assertEqual(pre.verify_apple_app_site_association(plain, TEAM, self.IDS[:1], require_applinks=False), [])
        self.assertEqual(pre.verify_apple_app_site_association(plain, TEAM, self.IDS[:1]), [f"AASA_APPLINKS_MISSING_APP_ID:{TEAM}.{self.IDS[0]}"])

    def test_bad_team_id_is_refused(self) -> None:
        doc = build_apple_app_site_association(TEAM, include_applinks=True)
        for bad in ("abcde12345", "ABCDE1234", "0000000000", "ABCDE12345\n", 12345):
            with self.subTest(team=bad):
                self.assertEqual(pre.verify_apple_app_site_association(doc, bad, self.IDS[:1]), ["AASA_TEAM_ID_INVALID"])  # type: ignore[arg-type]
        other = build_apple_app_site_association("ZYXWV98765", include_applinks=True)
        out = pre.verify_apple_app_site_association(other, TEAM, self.IDS[:1])
        self.assertIn("AASA_APP_ID_WRONG_TEAM:ZYXWV98765.org.compliahead.mobile", out)
        self.assertIn(f"AASA_WEBCREDENTIALS_MISSING:{TEAM}.org.compliahead.mobile", out)
        self.assertIn(f"AASA_APPLINKS_MISSING_APP_ID:{TEAM}.org.compliahead.mobile", out)

    def test_missing_or_excluded_verify_component_is_flagged(self) -> None:
        app = f"{TEAM}.{self.IDS[0]}"
        for comps, ok in (([{"/": "/other/*"}], False), ([], False), ([{"/": "/verify/*", "exclude": True}, {"/": "*"}], False),
                          ([{"#": "x"}, {"/": "/verify/*"}], True), ([{"/": "*"}], True), ([{"/": "/verify/"}, {"/": "/verify/?pprove"}], True),
                          ("bad", False), ([{"/": "/verify/approve"}], False), (["junk", 7, {"/": "/verify/*"}], True),
                          ([{"/": "/verify/[a]pprove"}, {"/": "/verify/"}], False), ([{"/": "/verify/*", "#": "nope"}], False),
                          ([{"/": "/verify/*", "?": {"t": "*"}}], False), ([{"exclude": True, "#": "x"}, {"/": "/verify/*"}], False)):
            doc = {"webcredentials": {"apps": [app]}, "applinks": {"details": [{"appIDs": [app], "components": comps}]}}
            with self.subTest(components=comps):
                self.assertEqual(pre.verify_apple_app_site_association(doc, TEAM, self.IDS[:1]), [] if ok else [f"AASA_APPLINKS_VERIFY_NOT_COVERED:{app}"])

    def test_assetlinks_fingerprints_for_wear_os_package(self) -> None:
        fp2 = ":".join(["CD"] * 32)
        self.assertEqual(pre.ANDROID_PACKAGE, "org.compliahead.watch")
        self.assertEqual(pre.verify_android_assetlinks(build_android_assetlinks(f"{FP},{fp2}"), f"{fp2.lower()},{FP}"), [])
        self.assertEqual(pre.verify_android_assetlinks(build_android_assetlinks(FP), fp2), [f"ASSETLINKS_FINGERPRINT_MISSING:{fp2}"])
        other = build_android_assetlinks(FP, "org.example.other")
        self.assertEqual(pre.verify_android_assetlinks(other, FP)[:1], ["ASSETLINKS_NO_HANDLE_ALL_URLS_STATEMENT:org.compliahead.watch"])
        tampered = build_android_assetlinks(FP)
        tampered[0]["target"]["sha256_cert_fingerprints"].append(":".join(["00"] * 32))
        tampered[0]["relation"] = ["delegate_permission/common.get_login_creds"]
        out = pre.verify_android_assetlinks(tampered, FP)
        self.assertEqual(out, ["ASSETLINKS_NO_HANDLE_ALL_URLS_STATEMENT:org.compliahead.watch", "ASSETLINKS_FINGERPRINT_INVALID:" + ":".join(["00"] * 32),
                               f"ASSETLINKS_FINGERPRINT_MISSING:{FP}"])
        split = build_android_assetlinks(fp2) + [{**tampered[0], "relation": ["delegate_permission/common.get_login_creds"]}]
        self.assertIn(f"ASSETLINKS_FINGERPRINT_MISSING:{FP}", pre.verify_android_assetlinks(split, FP))  # listed, but not for `handle_all_urls`
        self.assertIn("ASSETLINKS_NO_EXPECTED_FINGERPRINT", pre.verify_android_assetlinks(build_android_assetlinks(FP), ""))
        self.assertIn("ASSETLINKS_FINGERPRINT_INVALID:AB", pre.verify_android_assetlinks(build_android_assetlinks(FP), "AB"))


class TestPluginBridgePaths(unittest.TestCase):
    def test_unshipped_server_script_is_refused_and_shipped_or_module_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(pre.check_plugin_bridge_paths(_plugin(tmp, ["-I", "mcp/compliahead_mcp_server.py"])), [UNSHIPPED])
        cases = ((["-I", "mcp/compliahead_mcp_server.py"], "python3", ("mcp/compliahead_mcp_server.py",), []),
                 (["-I", "-m", "compliahead_mcp.compliahead_mcp_server"], "python3", (), []),
                 (["-I", "${CLAUDE_PLUGIN_ROOT}/scripts/run.py"], "/usr/bin/python3", ("scripts/run.py",), []),
                 (["-I", "-m", "mcp.server"], "python3", (), ["PLUGIN_BRIDGE_UNKNOWN_MODULE:compliahead"]),
                 (["-I", "-m"], "python3", (), ["PLUGIN_BRIDGE_UNKNOWN_MODULE:compliahead"]),
                 (["-I", "../outside.py"], "python3", (), ["PLUGIN_BRIDGE_TARGET_NOT_SHIPPED:compliahead:../outside.py"]),
                 (["-I", "/abs/server.py"], "python3", (), ["PLUGIN_BRIDGE_TARGET_NOT_SHIPPED:compliahead:/abs/server.py"]),
                 (["-c", "import x", "run.py"], "python3", ("run.py",), ["PLUGIN_BRIDGE_TARGET_NOT_SHIPPED:compliahead:"]),  # `run.py` is argv[1]
                 (["-I"], "python3", (), ["PLUGIN_BRIDGE_TARGET_NOT_SHIPPED:compliahead:"]),
                 (["server.js"], "node", ("server.js",), ["PLUGIN_BRIDGE_COMMAND_NOT_PYTHON:compliahead"]),
                 (["-I", "gone.py", "-m", "compliahead_mcp.compliahead_mcp_server"], "python3", (), ["PLUGIN_BRIDGE_TARGET_NOT_SHIPPED:compliahead:gone.py"]),
                 (["-Im", "compliahead_mcp.compliahead_mcp_server"], "python3", (), []), (["-X", "dev", "-W", "x.py", "run.py"], "python3", ("run.py",), []),
                 (["-I", "--", "run.py"], "python3", ("run.py",), []), (["-I", "${HOME}/run.py"], "python3", ("run.py",), ["PLUGIN_BRIDGE_TARGET_NOT_SHIPPED:compliahead:${HOME}/run.py"]))
        for args, command, ship, want in cases:
            with self.subTest(args=args, command=command), tempfile.TemporaryDirectory() as tmp:
                self.assertEqual(pre.check_plugin_bridge_paths(_plugin(tmp, args, command, ship)), want)
        with tempfile.TemporaryDirectory() as tmp:  # a server `cwd` moves the relative script out of view, so it cannot be proved
            plugin = _plugin(tmp, ["-I", "run.py"], "python3", ("run.py",))
            cfg = json.loads((plugin / ".mcp.json").read_text(encoding="utf-8"))
            cfg["mcpServers"]["compliahead"]["cwd"] = "/elsewhere"
            (plugin / ".mcp.json").write_text(json.dumps(cfg), encoding="utf-8")
            self.assertEqual(pre.check_plugin_bridge_paths(plugin), ["PLUGIN_BRIDGE_TARGET_NOT_SHIPPED:compliahead:run.py"])

    def test_missing_symlinked_and_malformed_configs_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            self.assertEqual(pre.check_plugin_bridge_paths(base), ["PLUGIN_MCP_JSON_MISSING_SYMLINKED_OR_EMPTY"])
            for text in ("[]", "{not json", json.dumps({"mcpServers": {}}), json.dumps({"mcpServers": []})):
                (base / ".mcp.json").write_text(text, encoding="utf-8")
                self.assertEqual(pre.check_plugin_bridge_paths(base), ["PLUGIN_MCP_JSON_MISSING_SYMLINKED_OR_EMPTY"], text)
            plugin = _plugin(tmp, ["-I", "server.py"])
            (base / "real_server.py").write_text("# outside the plugin\n", encoding="utf-8")
            (plugin / "server.py").symlink_to(base / "real_server.py")  # temporary directory only, never the repository
            self.assertEqual(pre.check_plugin_bridge_paths(plugin), ["PLUGIN_BRIDGE_TARGET_NOT_SHIPPED:compliahead:server.py"])

    def test_repository_plugins_hold_before_and_after_the_entrypoint_switch(self) -> None:
        self.assertEqual(pre.check_plugin_bridge_paths(ROOT / "platforms/codex_plugin"), [])
        for plugin in ("cursor_plugin", "grok_plugin", "windsurf_plugin"):
            args = json.loads((ROOT / "platforms" / plugin / ".mcp.json").read_text(encoding="utf-8"))["mcpServers"]["compliahead"]["args"]
            shipped = (ROOT / "platforms" / plugin / "mcp/compliahead_mcp_server.py").is_file()
            with self.subTest(plugin=plugin, args=args):  # pre-merge: `-I mcp/...` unshipped is refused; post-merge `-m` passes
                want = [UNSHIPPED] if args == ["-I", "mcp/compliahead_mcp_server.py"] and not shipped else []
                self.assertEqual(pre.check_plugin_bridge_paths(ROOT / "platforms" / plugin), want)


class TestPreflightCli(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.dist = Path(cls._tmp.name).resolve() / "dist"
        build_all_release_distributions(ROOT, output_dir=cls.dist)

    def _main(self, *extra: str) -> tuple[int, dict]:
        with mock.patch.object(sys, "stdout", io.StringIO()) as out:
            code = pre.main(["--workspace", str(ROOT), "--dist-dir", str(self.dist), *extra])
        return code, json.loads(out.getvalue())

    def test_include_applinks_writes_default_bundle_ids_and_verifies(self) -> None:
        code, rep = self._main("--apple-team-id", TEAM, "--include-applinks", "--android-cert-sha256", FP)
        self.assertEqual((code, rep["passed"], rep["extra_failures"], rep["failures"]), (0, True, {}, {}))
        aasa = json.loads((self.dist / "well-known/apple-app-site-association").read_text(encoding="utf-8"))
        apps = [f"{TEAM}.org.compliahead.mobile", f"{TEAM}.org.compliahead.mobile.watchkitapp"]
        self.assertEqual(aasa, {"webcredentials": {"apps": apps}, "applinks": {"details": [{"appIDs": apps, "components": [{"/": "/verify/*"}]}]}})
        self.assertEqual(pre.DEFAULT_APPLE_BUNDLE_IDS, ",".join(a.split(".", 1)[1] for a in apps))
        links = json.loads((self.dist / "well-known/assetlinks.json").read_text(encoding="utf-8"))
        self.assertEqual(links[0]["target"]["package_name"], "org.compliahead.watch")

    def test_bundle_ids_override_and_legacy_output_without_applinks(self) -> None:
        self.assertEqual(self._main("--apple-team-id", TEAM, "--include-applinks", "--apple-bundle-ids", "org.compliahead.mobile")[0], 0)
        aasa = json.loads((self.dist / "well-known/apple-app-site-association").read_text(encoding="utf-8"))
        self.assertEqual(aasa["applinks"]["details"][0]["appIDs"], [f"{TEAM}.org.compliahead.mobile"])
        self.assertEqual(self._main("--apple-team-id", TEAM)[0], 0)
        aasa = json.loads((self.dist / "well-known/apple-app-site-association").read_text(encoding="utf-8"))
        self.assertEqual(aasa, {"webcredentials": {"apps": [f"{TEAM}.org.compliahead.mobile"]}})

    def test_bad_inputs_exit_2_and_plugin_dir_failures_exit_1(self) -> None:
        for argv, needle in ((["--apple-team-id", "abc", "--include-applinks"], "APPLE_TEAM_ID"), (["--include-applinks"], "REQUIRE_APPLE_TEAM_ID"),
                             (["--apple-bundle-ids", "org.compliahead.mobile"], "REQUIRE_APPLE_TEAM_ID"),
                             (["--apple-team-id", TEAM, "--apple-bundle-ids", "bad id"], "APPLE_BUNDLE_ID_INVALID"),
                             (["--apple-team-id", TEAM, "--apple-bundle-ids", ","], "APPLE_BUNDLE_ID_INVALID"), (["--include-applink"], "UNKNOWN_ARGUMENT")):
            with self.subTest(argv=argv):
                code, rep = self._main(*argv)
                self.assertEqual(code, 2)
                self.assertIn(needle, rep["error"])
        with tempfile.TemporaryDirectory() as tmp:
            code, rep = self._main("--plugin-dir", str(_plugin(tmp, ["-I", "mcp/compliahead_mcp_server.py"])))
        self.assertEqual((code, rep["passed"], rep["extra_failures"], rep["failures"]), (1, False, {"plugin_bridge": [UNSHIPPED]}, {}))
        (self.dist / "well-known/assetlinks.json").unlink(missing_ok=True)  # temporary build directory only
        with mock.patch.object(pre, "verify_android_assetlinks", return_value=["ASSETLINKS_PROBE"]):
            code, rep = self._main("--android-cert-sha256", FP)
        self.assertEqual((code, rep["extra_failures"], "assetlinks" in rep["written"]), (1, {"assetlinks": ["ASSETLINKS_PROBE"]}, False))
        self.assertFalse((self.dist / "well-known/assetlinks.json").exists())  # a doc failing its own re-check is never written


class TestOwnedScopeHygiene(unittest.TestCase):
    def test_owned_files_are_regular_unprotected_and_within_caps(self) -> None:
        for rel in OWNED:
            path = ROOT / rel
            with self.subTest(path=rel):
                self.assertIs(is_immutable_protected_path(rel, IMMUTABLE_PROTECTED_PREFIXES), False)
                self.assertTrue(path.is_file() and not path.is_symlink() and os.lstat(path).st_nlink == 1)
                text = path.read_text(encoding="utf-8")
                self.assertLessEqual(len(text.splitlines()), LOC.get(rel, 10_000))
                if rel.endswith(".py"):
                    self.assertIn("inferred_anger_or_yelling: bool = False", text)
                if not rel.startswith("tests/"):  # both suites quote these words in their own scanner regex
                    self.assertIsNone(re.search(r"\b(?:convictions|kill_switch|master_slave|abort_child|nuke_database)\b", text))

    def test_preflight_keeps_check_mcpb_and_main_only_umask(self) -> None:
        tree = ast.parse((ROOT / "scripts/category_b_domain_and_store_preflight.py").read_text(encoding="utf-8"))
        funcs = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
        self.assertTrue({"_check_mcpb", "check_plugin_bridge_paths", "run_preflight", "verify_apple_app_site_association", "verify_android_assetlinks", "main"} <= set(funcs))
        umask = lambda nodes: [c for n in nodes for c in ast.walk(n) if isinstance(c, ast.Call) and getattr(c.func, "attr", "") == "umask"]  # noqa: E731
        self.assertEqual((len(umask([funcs["main"]])), umask([n for n in tree.body if n is not funcs["main"]])), (1, []))


if __name__ == "__main__":
    unittest.main()
