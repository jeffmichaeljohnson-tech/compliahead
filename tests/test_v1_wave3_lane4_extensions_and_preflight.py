"""Wave 3 Lane 4: public `compliahead` MCP entrypoint and tool names, `compliahead`-only console script, MV3 `icon32.png`,
`.vsixmanifest` Marketplace assets, Raycast Store readiness and the store preflight checks that guard them."""

import ast, configparser, importlib.util, io, json, os, re, shutil, subprocess, sys, tempfile, tomllib, unittest, zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [] if str(ROOT) in sys.path else [str(ROOT)]

from bootstrap.brand_loader import load_brand_tokens  # noqa: E402
from bootstrap.brand_sync import verify_brand_surface_alignment  # noqa: E402
from engine import agent_config_scanner as acs  # noqa: E402
from engine.integrity_ledger import IMMUTABLE_PROTECTED_PREFIXES, is_immutable_protected_path  # noqa: E402
from mcp import compliahead_mcp_server as pub, nomos_mcp_server as impl  # noqa: E402
from platforms.agent_ecosystems import rest_openapi_gateway as gateway  # noqa: E402
from platforms.browser_extension.build_manifests import ICON_SIZES, render_deterministic_shield_png, verify_manifest_parity  # noqa: E402
from platforms.codex_plugin.scripts import run_mcp_bridge as bridge  # noqa: E402
from scripts import category_b_domain_and_store_preflight as pre  # noqa: E402
from scripts.build_extension_archives import (  # noqa: E402
    build_browser_mv3_archives, cursor_mcp_install_deeplink, decode_cursor_mcp_install_deeplink, mv3_manifest_icon_rels)
from scripts.build_release_distributions import _console_scripts_text, build_all_release_distributions  # noqa: E402

inferred_anger_or_yelling: bool = False
PY = sys.executable
ENTRY, BRIDGE = "mcp/compliahead_mcp_server.py", "scripts/run_mcp_bridge.py"
THIS = "tests/test_v1_wave3_lane4_extensions_and_preflight.py"
LEGACY_TOOLS = ("status", "scan_content", "export_evidence", "list_pending_tickets", "spool_stepup")
PLAINTEXT_RE = re.compile(r"\bhttp:/{2}(?!(?:localhost|127\.0\.0\.1|\[::1\])[:/])", re.IGNORECASE)
DYNAMIC_EVAL_NAMES = frozenset({"ev" + "al", "ex" + "ec"})
OWNED_GROUPS: dict[str, str] = {
    "": "gemini-extension.json manifest.json mcp/compliahead_mcp_server.py mcp/nomos_mcp_server.py pyproject.toml",
    "platforms/": "agent_ecosystems/rest_openapi_gateway.py codex_plugin/scripts/run_mcp_bridge.py cursor_plugin/.mcp.json cursor_plugin/README.md "
                  "cursor_plugin/deeplink.json grok_plugin/.mcp.json grok_plugin/README.md mcp_registry/registry_submission.server.json "
                  "mcp_registry/server.json mcp_registry/smithery.yaml raycast_extension/.eslintrc.json raycast_extension/CHANGELOG.md raycast_extension/package.json "
                  "vscode_extension/CHANGELOG.md vscode_extension/package.json windsurf_plugin/.mcp.json windsurf_plugin/README.md "
                  "windsurf_plugin/workflows/compliance-check.md",
    "platforms/browser_extension/": "STORE_SUBMISSION_NOTES.md build_manifests.py icons/icon32.png manifest.chrome.json manifest.firefox.json manifest.json",
    "scripts/": "build_extension_archives.py build_release_distributions.py category_b_domain_and_store_preflight.py",
    "tests/": "test_nomos42_suite.py test_phase12_extensions_native_brand_and_oracles.py test_phase13_holistic_adversarial_and_refactors.py "
              "test_v1_lane3_stores_ci_and_edge.py test_v1_wave2_lane3_catb_stores_and_windsurf.py test_v1_wave3_lane4_extensions_and_preflight.py",
}
OWNED: tuple[str, ...] = tuple(prefix + name for prefix, names in OWNED_GROUPS.items() for name in names.split())
LOC = {ENTRY: 45, "scripts/build_extension_archives.py": 350, "scripts/build_release_distributions.py": 340, "scripts/category_b_domain_and_store_preflight.py": 365}
CT_BARE = f'<Types xmlns="{pre.OPC_CT_NS}"/>'
_json = lambda p: json.loads(Path(p).read_text(encoding="utf-8"))  # noqa: E731


def _workspace(tmp: str) -> Path:
    ws = Path(tmp).resolve()
    for rel in ("governance/CORE-VALUES-MASTER.md", "governance/AIMS_AND_GDPR_CHARTER.json", "standards/domain_rules.json"):
        (ws / rel).parent.mkdir(parents=True, exist_ok=True)
        (ws / rel).write_bytes((ROOT / rel).read_bytes())
    return ws


def _call(name: str, ws: Path, args: dict | None = None) -> dict:
    return pub.handle_jsonrpc_request({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": name, "arguments": args or {}}}, ws)


def _run(argv: list[str], lines: list[dict], env: dict | None = None) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory() as cwd:
        return subprocess.run([PY, "-I", *argv], input="".join(json.dumps(x) + "\n" for x in lines), capture_output=True,
                              text=True, timeout=120, cwd=cwd, env={**os.environ, **(env or {})}, check=False)


def _stdio(argv: list[str], lines: list[dict], *, env: dict | None = None) -> list[dict]:
    proc = _run(argv, lines, env)
    if proc.returncode != 0:  # explicit check: a bare `assert` is removed under `python -O`
        raise AssertionError(proc.stderr[-800:])
    return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]


def _console_names(entry_points_text: str) -> list[str]:
    (parser := configparser.ConfigParser(strict=True)).read_string(entry_points_text)
    return list(parser["console_scripts"])


def _mem_zip(entries: dict[str, bytes]) -> zipfile.ZipFile:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return zipfile.ZipFile(io.BytesIO(buf.getvalue()))


class TestPublicMcpEntrypoint(unittest.TestCase):
    def test_initialize_reports_brand_slug_and_store_title(self) -> None:
        tokens = load_brand_tokens(ROOT)
        info = pub.handle_jsonrpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})["result"]["serverInfo"]
        self.assertEqual((info["name"], info["title"], info["version"]), ("compliahead", tokens["store_title"], "23.17.1"))
        self.assertNotIn("nomos", json.dumps(info).casefold())
        with tempfile.TemporaryDirectory() as tmp:  # a scanned workspace's own brand tokens must not rename the server
            ws = _workspace(tmp)
            (ws / "governance/brand_tokens.json").write_text(json.dumps({"slug": "spoofed", "store_title": "Spoofed"}), encoding="utf-8")
            spoof = pub.handle_jsonrpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"}, ws)["result"]["serverInfo"]
        self.assertEqual((spoof["name"], spoof["title"]), ("compliahead", tokens["store_title"]))

    def test_tools_list_advertises_only_compliahead_names(self) -> None:
        names = [t["name"] for t in pub.handle_jsonrpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]]
        v1_tools = (*LEGACY_TOOLS, "autopilot_binder", "verify_binder", "brand_sync_check", "readiness_status")  # 6 -> 9 (W5 lane 3)
        self.assertEqual((len(names), sorted(names)), (9, sorted(f"compliahead_{n}" for n in v1_tools)))

    def test_tools_call_accepts_new_names_and_silent_legacy_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = _workspace(tmp)
            new, old = _call("compliahead_status", ws), _call("nomos_status", ws)
            for resp in (new, old):
                self.assertFalse(resp["result"]["isError"])
            self.assertEqual(json.loads(new["result"]["content"][0]["text"]).keys(), json.loads(old["result"]["content"][0]["text"]).keys())
            for short in ("scan_content", "list_pending_tickets"):
                args = {"content_text": "Plain release notes."} if short == "scan_content" else {}
                for prefix in ("compliahead_", "nomos_"):
                    with self.subTest(tool=prefix + short):
                        self.assertFalse(_call(prefix + short, ws, args)["result"]["isError"])
            spooled = json.loads(_call("compliahead_spool_stepup", ws, {"action_summary": "Deploy"})["result"]["content"][0]["text"])
            self.assertEqual(spooled["status"], "SPOOLED")
            self.assertIn("Unknown MCP tool", _call("compliahead_missing", ws)["error"]["message"])

    def test_entrypoint_reexports_the_single_implementation(self) -> None:
        for name in ("MAX_STDIO_LINE_BYTES", "MCP_TOOLS_SPEC", "handle_jsonrpc_request", "iter_bounded_stdio_lines"):
            self.assertIs(getattr(pub, name), getattr(impl, name), name)
        self.assertTrue(callable(pub.main))
        text = (ROOT / ENTRY).read_text(encoding="utf-8")
        tree = ast.parse(text)
        self.assertTrue(text.startswith("#!/usr/bin/env python3\n") and "inferred_anger_or_yelling: bool = False" in text)
        self.assertIn('while sys.path and sys.path[0] in ("", "."):', text)
        mains = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main"]
        umask = lambda nodes: any(isinstance(c, ast.Call) and getattr(c.func, "attr", "") == "umask" for n in nodes for c in ast.walk(n))  # noqa: E731
        self.assertEqual((umask(mains), umask([n for n in tree.body if n not in mains])), (True, False))
        with tempfile.TemporaryDirectory() as tmp:  # an unknown folder name fails loudly instead of guessing a package
            (stray := Path(tmp) / "elsewhere" / "compliahead_mcp_server.py").parent.mkdir()
            stray.write_bytes((ROOT / ENTRY).read_bytes())
            proc = _run([str(stray)], [])
        self.assertTrue(proc.returncode != 0 and "COMPLIAHEAD_MCP_UNKNOWN_LAYOUT:elsewhere" in proc.stderr)

    def test_stdio_process_outside_repo_and_codex_bridge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = _workspace(tmp)
            with mock.patch.dict(os.environ, {"COMPLIAHEAD_ROOT": "", "COMPLIAHEAD_WORKSPACE_ROOT": tmp, "NOMOS_WORKSPACE_ROOT": str(ROOT / "governance")}):
                self.assertEqual(impl._resolve_active_workspace(), ws)  # COMPLIAHEAD_WORKSPACE_ROOT wins over the legacy name
            reqs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "compliahead_status", "arguments": {}}}]
            env = {"COMPLIAHEAD_WORKSPACE_ROOT": str(ws), "COMPLIAHEAD_ROOT": ""}
            for script in (ROOT / ENTRY, ROOT / "platforms/codex_plugin/scripts/run_mcp_bridge.py"):
                with self.subTest(script=script.name):
                    init, status = _stdio([str(script)], reqs, env=env)
                    self.assertEqual(init["result"]["serverInfo"]["name"], "compliahead")
                    self.assertFalse(status["result"]["isError"])
            self.assertTrue((ws / ".nomos42_data").is_dir())

    def test_rest_gateway_does_not_add_a_second_spool_tool(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gw = gateway.DualModeOpenApiMcpGateway(_workspace(tmp), bearer_token="lane4-token")
            names = [t["name"] for t in gw.dispatch_stdio_mcp({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]]
        self.assertEqual([n for n in names if n.endswith("_spool_stepup")], ["compliahead_spool_stepup"])
        self.assertEqual((gateway._MCP_PACKAGE, gateway._MCP_MODULE), ("mcp", "compliahead_mcp_server"))
        self.assertIs(gateway.handle_jsonrpc_request, pub.handle_jsonrpc_request)

    def test_bridge_and_gateway_pick_a_package_by_our_server_file_never_by_its_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:  # `sdk` stands in for the unrelated `mcp` SDK: same name, none of our files
            sdk, ours, legacy = (Path(tmp) / d for d in ("sdk", "ours", "legacy"))
            for d, files in ((sdk, ()), (ours, ("compliahead_mcp_server.py", "nomos_mcp_server.py")), (legacy, ("nomos_mcp_server.py",))):
                d.mkdir(), [(d / f).touch() for f in files]
            spec = lambda d: mock.Mock(submodule_search_locations=[str(d)])  # noqa: E731
            with mock.patch.object(importlib.util, "find_spec", side_effect={"mcp": spec(sdk), "compliahead_mcp": spec(ours)}.get):
                self.assertEqual(bridge._locate_server_module(), "compliahead_mcp.compliahead_mcp_server")
                self.assertEqual(gateway.locate_compliahead_mcp(), ("compliahead_mcp", "compliahead_mcp_server"))
            with mock.patch.object(importlib.util, "find_spec", side_effect={"compliahead_mcp": spec(legacy)}.get):
                self.assertEqual((bridge._locate_server_module(), gateway.locate_compliahead_mcp()[1]), ("compliahead_mcp.nomos_mcp_server", "nomos_mcp_server"))
            with mock.patch.object(importlib.util, "find_spec", side_effect={"mcp": spec(sdk)}.get):
                self.assertIsNone(bridge._locate_server_module())
                self.assertRaisesRegex(ModuleNotFoundError, "COMPLIAHEAD_MCP_SERVER_NOT_FOUND", gateway.locate_compliahead_mcp)


class TestPublicManifestsPointAtCompliaheadEntrypoint(unittest.TestCase):
    def test_bundle_gemini_and_registry_manifests(self) -> None:
        man = _json(ROOT / "manifest.json")
        self.assertEqual((man["server"]["entry_point"], man["server"]["mcp_config"]["args"]), (ENTRY, ["-I", "${__dirname}/" + ENTRY]))
        self.assertEqual(_json(ROOT / "gemini-extension.json")["mcpServers"]["compliahead"]["args"], ["-I", "${extensionPath}/" + ENTRY])
        srv = _json(ROOT / "platforms/mcp_registry/server.json")
        self.assertEqual(srv["transports"][0]["args"], ["-I", "-m", "compliahead_mcp.compliahead_mcp_server"])
        for doc in (srv, _json(ROOT / "platforms/mcp_registry/registry_submission.server.json")):
            self.assertEqual(doc["packages"][0]["runtimeArguments"][2]["value"], "compliahead_mcp.compliahead_mcp_server")
        smithery = (ROOT / "platforms/mcp_registry/smithery.yaml").read_text(encoding="utf-8")
        self.assertEqual((smithery.count('- "compliahead_mcp.compliahead_mcp_server"'), smithery.count("nomos_mcp_server")), (2, 0))
        self.assertIn('repository: "https://github.com/jeffmichaeljohnson-tech/compliahead"\n', smithery)

    def test_plugin_mcp_configs_readmes_workflow_and_deeplink(self) -> None:
        for plugin in ("cursor_plugin", "grok_plugin", "windsurf_plugin"):
            with self.subTest(plugin=plugin):
                path = ROOT / "platforms" / plugin / ".mcp.json"
                self.assertEqual(_json(path)["mcpServers"]["compliahead"]["args"], ["-I", BRIDGE])  # FD-06b: the portable bridge
                self.assertEqual(acs.scan_mcp_and_hook_config_commands(path.read_text(encoding="utf-8"), f"platforms/{plugin}/.mcp.json"), [])
                readme = (ROOT / "platforms" / plugin / "README.md").read_text(encoding="utf-8")
                self.assertTrue((ROOT / "platforms" / plugin / BRIDGE).is_file() and f"python3 -I {BRIDGE}" in readme and "nomos_mcp_server" not in readme)
        flow = (ROOT / "platforms/windsurf_plugin/workflows/compliance-check.md").read_text(encoding="utf-8")
        self.assertTrue("`compliahead_scan_content`" in flow and "nomos_scan_content" not in flow)
        for as_path in ("platforms/windsurf_plugin/workflows/compliance-check.md", ".windsurf/workflows/compliance-check.md"):
            self.assertEqual(acs.scan_agent_instruction_file(flow, as_path), [])
        doc = _json(ROOT / "platforms/cursor_plugin/deeplink.json")
        self.assertEqual(doc["stdio_config"]["args"], ["-I", ENTRY])
        for link, name, cfg in (("deeplink", "compliahead", "config"), ("stdio_deeplink", "compliahead-local", "stdio_config"), ("deeplink_stdio", "compliahead", "config_stdio")):
            with self.subTest(link=link):
                self.assertEqual(doc[link], cursor_mcp_install_deeplink(name, doc[cfg]))
                self.assertEqual(decode_cursor_mcp_install_deeplink(doc[link]), (name, doc[cfg]))

    def test_pyproject_and_entry_points_register_only_compliahead(self) -> None:
        scripts = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["scripts"]
        self.assertEqual(scripts, {"compliahead": "bootstrap.cli_main:main"})
        self.assertEqual(_console_names(_console_scripts_text("compliahead")), ["compliahead"])
        rep = verify_brand_surface_alignment(ROOT)  # brand surfaces stay aligned after the entrypoint rename
        self.assertEqual((rep["aligned"], rep["checked_count"], rep.get("mismatches", [])), (True, 21, []))


class TestBrowserVscodeAndRaycastSources(unittest.TestCase):
    def test_mv3_icons_include_32_in_icons_and_action(self) -> None:
        self.assertEqual(ICON_SIZES, (16, 32, 48, 128))
        self.assertTrue(verify_manifest_parity()["parity_verified"])
        icon32 = ROOT / "platforms/browser_extension/icons/icon32.png"
        self.assertEqual(icon32.read_bytes(), render_deterministic_shield_png(32))
        self.assertEqual(pre.png_dimensions(icon32.read_bytes()), (32, 32, 8, 6))
        expected = {str(s): f"icons/icon{s}.png" for s in ICON_SIZES}
        notes = (ROOT / "platforms/browser_extension/STORE_SUBMISSION_NOTES.md").read_text(encoding="utf-8")
        for name in ("manifest.chrome.json", "manifest.firefox.json", "manifest.json"):
            mv3 = _json(ROOT / "platforms/browser_extension" / name)
            self.assertEqual((mv3["icons"], mv3["action"]["default_icon"]), (expected, expected), name)
            self.assertIn(mv3["content_security_policy"]["extension_pages"].split(";")[0], notes)
        self.assertTrue("icons/icon32.png" in notes and "Conformity: NOT CLAIMED" in notes and "zero telemetry" in notes)

    def test_vscode_and_raycast_package_metadata(self) -> None:
        vs = _json(ROOT / "platforms/vscode_extension/package.json")
        self.assertEqual(vs["galleryBanner"], {"color": "#0F2433", "theme": "dark"})
        cmds = {c["command"] for c in vs["contributes"]["commands"]}
        self.assertTrue({"nomos42.checkPublishReadiness", "nomos42.launchQuestionnaire"} <= cmds)
        self.assertIn("Content.Changelog", (ROOT / "platforms/vscode_extension/CHANGELOG.md").read_text(encoding="utf-8"))
        rc = _json(ROOT / "platforms/raycast_extension/package.json")
        self.assertEqual({c.get("icon") for c in rc["commands"]}, {"command-icon.png"})
        self.assertTrue((ROOT / "platforms/raycast_extension/assets/command-icon.png").is_file())
        pins = {**rc["dependencies"], **rc["devDependencies"]}  # exact pins; `@raycast/api` 1.80.0 peers are @types/node 20.8.10, @types/react 18.3.3
        self.assertTrue(all(re.fullmatch(r"\d+\.\d+\.\d+", v) for v in pins.values()) and len(rc["devDependencies"]) >= 6)
        self.assertEqual((pins["@raycast/api"], pins["@types/node"], pins["@types/react"]), ("1.80.0", "20.8.10", "18.3.3"))
        self.assertEqual((rc["scripts"]["lint"], _json(ROOT / "platforms/raycast_extension/.eslintrc.json")), ("ray lint", {"root": True, "extends": ["@raycast"]}))
        self.assertIn("{PR_MERGE_DATE}", (ROOT / "platforms/raycast_extension/CHANGELOG.md").read_text(encoding="utf-8"))


class TestReleaseBuildAndStorePreflight(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.dist = Path(cls._tmp.name).resolve() / "dist"
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.rep = build_all_release_distributions(ROOT, output_dir=cls.dist)

    def test_build_and_preflight_pass_for_all_13_archives(self) -> None:
        self.assertEqual((self.rep["status"], self.rep["zero_symlinks_verified"]), ("RELEASE_DISTRIBUTIONS_BUILT", True))
        rep = pre.run_store_submission_preflight(ROOT, self.dist)
        self.assertEqual((rep["passed"], rep["archives_expected"], rep["failures"]), (True, 13, {}))
        with mock.patch.object(sys, "stdout", io.StringIO()) as out:
            self.assertEqual(pre.main(["--workspace", str(ROOT), "--dist-dir", str(self.dist)]), 0)
        self.assertTrue(json.loads(out.getvalue())["passed"])

    def test_wheel_ships_entrypoint_and_only_compliahead_console_script(self) -> None:
        with zipfile.ZipFile(self.rep["wheel"]["wheel_path"]) as zf:
            names = zf.namelist()
            entry_points = zf.read("compliahead-23.17.1.dist-info/entry_points.txt").decode("utf-8")
        self.assertIn("compliahead_mcp/compliahead_mcp_server.py", names)
        self.assertFalse([n for n in names if n.startswith("mcp/")])
        self.assertEqual(_console_names(entry_points), ["compliahead"])  # so `nomos` is not registered

    def test_wheel_installed_module_serves_initialize(self) -> None:
        with tempfile.TemporaryDirectory() as site, zipfile.ZipFile(self.rep["wheel"]["wheel_path"]) as zf:
            zf.extractall(site)
            code = f"import runpy, sys; sys.path.insert(0, {site!r}); runpy.run_module('compliahead_mcp.compliahead_mcp_server', run_name='__main__')"
            (resp,) = _stdio(["-c", code], [{"jsonrpc": "2.0", "id": 1, "method": "initialize"}], env={"COMPLIAHEAD_ROOT": ""})
        self.assertEqual(resp["result"]["serverInfo"]["name"], "compliahead")

    def test_vsix_manifest_lists_marketplace_assets(self) -> None:
        with zipfile.ZipFile(self.rep["ide_and_raycast"]["vscode_vsix_path"]) as zf:
            xml = zf.read("extension.vsixmanifest").decode("utf-8")
            content_types = zf.read("[Content_Types].xml").decode("utf-8")
            self.assertEqual(pre._check_vsix_opc(zf, content_types), [])
        self.assertTrue(all(f'Type="{asset}"' in xml for asset in pre.VSIX_REQUIRED_ASSETS))
        self.assertTrue("<Icon>extension/icon.png</Icon>" in xml and "<License>extension/LICENSE</License>" in xml)
        self.assertIn('Branding.Color" Value="#0F2433"', xml)

    def test_mv3_archives_bundle_all_four_icons(self) -> None:
        for key in ("chrome_zip_path", "firefox_zip_path"):
            with zipfile.ZipFile(self.rep["browser_mv3"][key]) as zf:
                self.assertTrue({f"icons/icon{s}.png" for s in ICON_SIZES} <= set(zf.namelist()), key)
                self.assertEqual(pre._check_mv3(zf), [])


class TestPreflightNegativeCases(unittest.TestCase):
    def test_vsix_opc_flags_missing_assets_metadata_namespaces_and_malformed_xml(self) -> None:
        bare = f'<?xml version="1.0"?><PackageManifest xmlns="{pre.VSIX_NS}"><Metadata/><Assets/></PackageManifest>'.encode()
        out = pre._check_vsix_opc(_mem_zip({"extension.vsixmanifest": bare, "extension/LICENSE": b"x"}), CT_BARE)
        self.assertEqual(len([o for o in out if o.startswith("VSIX_ASSET_MISSING")]), 5)
        self.assertTrue({"VSIX_METADATA_ICON_NOT_BUNDLED:", "VSIX_METADATA_LICENSE_NOT_BUNDLED:", "VSIX_CONTENT_TYPES_MISSING_LICENSE_OVERRIDE"} <= set(out))
        self.assertFalse([o for o in out if "NAMESPACE" in o])
        tls_ns = bare.replace(b'xmlns="http:', b'xmlns="https:')  # a look-alike namespace is a different XML name
        for manifest, ct, flag in ((tls_ns, CT_BARE, "VSIX_MANIFEST_NAMESPACE_MISMATCH:"), (bare, "<Types", "VSIX_CONTENT_TYPES_NAMESPACE_MISMATCH"),
                                   (bare, "", "VSIX_CONTENT_TYPES_NAMESPACE_MISMATCH"), (b"<PackageManifest", CT_BARE, "VSIX_MANIFEST_NOT_WELL_FORMED_XML")):
            with self.subTest(flag=flag, ct=ct):
                self.assertTrue([o for o in pre._check_vsix_opc(_mem_zip({"extension.vsixmanifest": manifest}), ct) if o.startswith(flag)])
        self.assertEqual(pre._check_vsix_opc(_mem_zip({"x": b""}), ""), ["VSIX_MANIFEST_MISSING"])

    def test_vsix_icon_smaller_than_128_is_flagged(self) -> None:
        assets = "".join(f'<Asset Type="{t}" Path="extension/{p}"/>' for t, p in zip(pre.VSIX_REQUIRED_ASSETS, ("package.json", "icon.png", "README.md", "CHANGELOG.md", "LICENSE")))
        man = f'<PackageManifest xmlns="{pre.VSIX_NS}"><Metadata><License>extension/LICENSE</License><Icon>extension/icon.png</Icon></Metadata><Assets>{assets}</Assets></PackageManifest>'
        files = {f"extension/{p}": b"x" for p in ("package.json", "README.md", "CHANGELOG.md", "LICENSE")}
        zf = _mem_zip({"extension.vsixmanifest": man.encode(), "extension/icon.png": render_deterministic_shield_png(32), **files})
        ct = CT_BARE.replace("/>", '><Override PartName="/extension/LICENSE" ContentType="text/plain"/></Types>')
        self.assertEqual(pre._check_vsix_opc(zf, ct), ["VSIX_ICON_NOT_SQUARE_PNG_128_PLUS:32x32"])

    def test_mv3_flags_missing_and_wrongly_sized_icons(self) -> None:
        icons = {"16": "icons/icon16.png", "32": "icons/icon32.png", "48": "icons/icon48.png"}
        man = {"manifest_version": 3, "icons": icons, "action": {"default_icon": icons},
               "content_security_policy": {"extension_pages": "connect-src 'none'"}}
        files = {f"icons/icon{s}.png": render_deterministic_shield_png(16 if s == 32 else s) for s in (16, 32, 48)}
        out = pre._check_mv3(_mem_zip({"manifest.json": json.dumps(man).encode(), **files}))
        expected = [line for label in ("icons", "action.default_icon")
                    for line in (f"MV3_ICON_WRONG_SIZE:{label}:32:icons/icon32.png", f"MV3_ICON_MISSING:{label}:128")]
        self.assertEqual(sorted(out), sorted(expected))

    def test_raycast_tolerates_missing_commands_and_flags_unbundled_command_icon(self) -> None:
        icon = render_deterministic_shield_png(512)
        check = lambda pkg: pre._check_raycast(_mem_zip({"package.json": json.dumps({"license": "MIT", **pkg}).encode(), "assets/command-icon.png": icon}), True)  # noqa: E731
        self.assertEqual(check({}), [])
        self.assertEqual(check({"commands": [{"name": "check-compliance", "icon": "absent.png"}]}), ["RAYCAST_COMMAND_ICON_NOT_BUNDLED:check-compliance:absent.png"])
        themed = {"commands": [{"name": "c", "icon": {"light": "command-icon.png", "dark": "dark.png"}}]}
        self.assertEqual(check(themed), ["RAYCAST_COMMAND_ICON_NOT_BUNDLED:c:dark.png"])

    def test_vsix_missing_container_is_reported_alongside_other_failures(self) -> None:
        out = pre._check_vsix(_mem_zip({"[Content_Types].xml": b"<Types/>", "extension/package.json": b"{}"}))
        self.assertTrue({"VSIX_CONTENT_TYPES_MISSING_SVG", "VSIX_NO_ACTIVITYBAR_CONTAINER", "VSIX_MANIFEST_MISSING"} <= set(out))

    def test_mv3_builder_ships_manifest_icons_and_refuses_a_missing_one(self) -> None:
        man = {"icons": {"16": "icons/a.png"}, "action": {"default_icon": {"32": "icons/b.png", "16": "icons/a.png"}}}
        self.assertEqual(mv3_manifest_icon_rels(man), ["icons/a.png", "icons/b.png"])
        self.assertEqual(mv3_manifest_icon_rels({"action": "popup.html"}), [])
        with tempfile.TemporaryDirectory() as tmp:
            ws, ext = Path(tmp).resolve(), Path(tmp).resolve() / "platforms/browser_extension"
            shutil.copytree(ROOT / "platforms/browser_extension", ext, ignore=shutil.ignore_patterns("__pycache__"))
            (ws / "governance").mkdir(), (ws / "dist").mkdir()
            shutil.copyfile(ROOT / "governance/brand_tokens.json", ws / "governance/brand_tokens.json")
            build_browser_mv3_archives(ws, ws / "dist")
            chrome = json.loads((ext / "manifest.chrome.json").read_text(encoding="utf-8"))
            chrome["action"]["default_icon"]["64"] = "icons/icon64.png"
            (ext / "manifest.chrome.json").write_text(json.dumps(chrome), encoding="utf-8")
            with self.assertRaisesRegex(FileNotFoundError, "icons/icon64.png"):
                build_browser_mv3_archives(ws, ws / "dist")


class TestOwnedScopeHygiene(unittest.TestCase):
    def test_38_owned_paths_are_unprotected_regular_files(self) -> None:
        self.assertEqual(len(OWNED), 38)  # 37 from the brief plus the Raycast `.eslintrc.json` the user approved
        for rel in OWNED:
            path = ROOT / rel
            with self.subTest(path=rel):
                self.assertIs(is_immutable_protected_path(rel, IMMUTABLE_PROTECTED_PREFIXES), False)
                self.assertTrue(path.is_file() and not path.is_symlink() and os.lstat(path).st_nlink == 1)
                self.assertNotIn(path.name.casefold(), ("skill.md", "hooks.json"))
                text = "" if rel.endswith(".png") else path.read_text(encoding="utf-8")
                self.assertIsNone(PLAINTEXT_RE.search(text))
                if rel.startswith("tests/") and rel != THIS:
                    continue  # existing suites quote these words as scanner fixtures and predate the LOC cap
                if rel != THIS:
                    self.assertIsNone(re.search(r"\b(?:convictions|kill_switch|master_slave|abort_child|nuke_database)\b", text))
                if rel.endswith(".py"):
                    self.assertLessEqual(len(text.splitlines()), LOC.get(rel, 380))
                    calls = {n.func.id for n in ast.walk(ast.parse(text)) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
                    self.assertEqual(calls & DYNAMIC_EVAL_NAMES, set())
        tree = ast.parse((ROOT / "scripts/category_b_domain_and_store_preflight.py").read_text(encoding="utf-8"))
        main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
        self.assertTrue(any(isinstance(c, ast.Call) and getattr(c.func, "attr", "") == "umask" for c in ast.walk(main)))


if __name__ == "__main__":
    unittest.main()
