"""Wave 2 Lane 3: Category B stores, Windsurf parity, Grok runtime discovery, `.well-known`, Tauri staging, signing plans, edge config."""

import ast, base64, io, json, os, plistlib, re, shutil, socket, subprocess, sys, tempfile, threading, tomllib, types, unittest, urllib.error, urllib.request, zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [] if str(ROOT) in sys.path else [str(ROOT)]

from bootstrap.brand_sync import verify_brand_surface_alignment  # noqa: E402
from engine import ScanContext, agent_config_scanner as acs  # noqa: E402
from engine.integrity_ledger import IMMUTABLE_PROTECTED_PREFIXES, is_immutable_protected_path  # noqa: E402
from engine.policy_gate import PolicyGate  # noqa: E402
from platforms.agent_ecosystems.remote_mcp_apps_server import RemoteMcpAppsGateway, create_remote_mcp_http_server  # noqa: E402
from platforms.grok_plugin.scripts import hook_runner as grok_hook  # noqa: E402
from scripts import category_b_desktop_notarize as notar, category_b_domain_and_store_preflight as pre  # noqa: E402
from scripts.build_extension_archives import build_windsurf_plugin_archive  # noqa: E402
from scripts.build_macos_app_bundle import render_icon_png  # noqa: E402
from scripts.build_release_distributions import build_all_release_distributions  # noqa: E402
from scripts.stage_tauri_runtime import build_tauri_bundle_overlay, stage_tauri_runtime, verify_staged_runtime  # noqa: E402

inferred_anger_or_yelling: bool = False
PY, WS = sys.executable, ROOT / "platforms/windsurf_plugin"
PLAINTEXT_RE = re.compile(r"\bhttp:/{2}(?!(?:localhost|127\.0\.0\.1|\[::1\])[:/])", re.IGNORECASE)
OWNED_GROUPS: dict[str, str] = {
    "": "manifest.json pyproject.toml bootstrap/brand_sync.py .github/workflows/compliahead-release.yml cloud/supabase/config.toml cloud/supabase/functions/nomos-cloud-shadow/index.ts platforms/agent_ecosystems/remote_mcp_apps_server.py",
    "platforms/": "vscode_extension/media/activitybar-shield.svg vscode_extension/package.json raycast_extension/assets/command-icon.png browser_extension/STORE_SUBMISSION_NOTES.md grok_plugin/scripts/hook_runner.py",
    "platforms/windsurf_plugin/": "__init__.py plugin.json .windsurf-plugin/plugin.json .mcp.json rules/compliahead-governance.md workflows/compliance-check.md README.md",
    "scripts/": "build_extension_archives.py build_release_distributions.py stage_tauri_runtime.py category_b_desktop_notarize.py category_b_domain_and_store_preflight.py",
    "tests/": "test_v1_lane3_stores_ci_and_edge.py test_v1_wave2_lane3_catb_stores_and_windsurf.py",
}
OWNED: tuple[str, ...] = tuple(prefix + name for prefix, names in OWNED_GROUPS.items() for name in names.split())
LOC = {"platforms/grok_plugin/scripts/hook_runner.py": 220, "platforms/agent_ecosystems/remote_mcp_apps_server.py": 355, "bootstrap/brand_sync.py": 280,
       "scripts/build_extension_archives.py": 350, "scripts/build_release_distributions.py": 340, "scripts/stage_tauri_runtime.py": 240,
       "scripts/category_b_desktop_notarize.py": 355, "scripts/category_b_domain_and_store_preflight.py": 365}
MAIN_UMASK = ("platforms/grok_plugin/scripts/hook_runner.py", "scripts/stage_tauri_runtime.py", "scripts/category_b_desktop_notarize.py", "scripts/category_b_domain_and_store_preflight.py")
_json = lambda p: json.loads(Path(p).read_text(encoding="utf-8"))  # noqa: E731
_umask_calls = lambda nodes: any(isinstance(c, ast.Call) and getattr(c.func, "attr", "") == "umask" for n in nodes for c in ast.walk(n))  # noqa: E731

class TestOwnedScopeHygiene(unittest.TestCase):
    def test_26_owned_paths_are_unprotected_regular_files(self) -> None:
        self.assertEqual(len(OWNED), 26)
        for rel in OWNED:
            p = ROOT / rel
            with self.subTest(path=rel):
                self.assertIs(is_immutable_protected_path(rel, IMMUTABLE_PROTECTED_PREFIXES), False)
                self.assertTrue(p.is_file() and not p.is_symlink() and os.lstat(p).st_nlink == 1)
                if rel.endswith(".png"):
                    continue
                text = p.read_text(encoding="utf-8")
                self.assertIsNone(PLAINTEXT_RE.search(text))
                self.assertTrue(rel.endswith("windsurf.py") or not re.search(r"\b(?:convictions|kill_switch|master_slave|abort_child|nuke_database)\b", text))
                if rel.endswith(".py"):
                    self.assertLessEqual(len(text.splitlines()), LOC.get(rel, 380))
        self.assertTrue(is_immutable_protected_path("platforms/windsurf_plugin/skills/x/SKILL.md", IMMUTABLE_PROTECTED_PREFIXES))
        self.assertEqual([p for p in WS.rglob("*") if p.name.casefold() in ("skill.md", "hooks.json")], [])

    def test_new_python_is_stdlib_only_neutral_and_umask_in_main_only(self) -> None:
        local = {"bootstrap", "engine", "scripts", "platforms", "apps", "cloud", "shields", "mcp", "compliahead_mcp", "readiness", "arena", "standards", "extensions"}
        for rel in (r for r in OWNED if r.endswith(".py")):
            tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
            with self.subTest(path=rel):
                mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
                mods |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module and n.level == 0}
                self.assertEqual(mods - set(sys.stdlib_module_names) - local - {"__future__"}, set())
                self.assertIn("inferred_anger_or_yelling: bool = False", (ROOT / rel).read_text(encoding="utf-8"))
                if rel in MAIN_UMASK:
                    self.assertTrue(_umask_calls([n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main"]))
                    self.assertFalse(_umask_calls([n for n in tree.body if not (isinstance(n, ast.FunctionDef) and n.name == "main")]))

    def test_store_manifests_svg_icon_png_and_notes(self) -> None:
        man = _json(ROOT / "manifest.json")
        self.assertEqual((man["author"], man["license"], man["manifest_version"], man["name"], man["server"]["entry_point"]), ({"name": "Jeffrey Michael Johnson"}, "Apache-2.0", "0.2", "compliahead", "mcp/compliahead_mcp_server.py"))
        smithery = (ROOT / "platforms/mcp_registry/smithery.yaml").read_text(encoding="utf-8")
        self.assertTrue(all(s in smithery for s in ('name: compliahead\n', 'version: "23.17.0"\n', 'repository: "https://github.com/jeffmichaeljohnson-tech/compliahead"\n', '- "-m"\n', '- "compliahead_mcp.compliahead_mcp_server"\n')))
        icon = _json(ROOT / "platforms/vscode_extension/package.json")["contributes"]["viewsContainers"]["activitybar"][0]["icon"]
        svg_path = ROOT / "platforms/vscode_extension" / icon
        root = ET.parse(svg_path).getroot()
        self.assertEqual((icon, root.tag.rsplit("}", 1)[1], root.get("viewBox"), root.get("stroke")), ("media/activitybar-shield.svg", "svg", "0 0 24 24", "currentColor"))
        self.assertTrue(root.tag.startswith("{") and root.tag.endswith("://www.w3.org/2000/svg}svg") and "#" not in svg_path.read_text(encoding="utf-8").replace("&#104;", ""))
        self.assertEqual(PolicyGate(ROOT).evaluate_context(ScanContext("PRE_TOOL", "Write", icon, svg_path.read_text(encoding="utf-8"))).findings, ())
        self.assertEqual(pre.png_dimensions((ROOT / "platforms/raycast_extension/assets/command-icon.png").read_bytes()), (512, 512, 8, 6))
        notes = (ROOT / "platforms/browser_extension/STORE_SUBMISSION_NOTES.md").read_text(encoding="utf-8")
        for name in ("manifest.chrome.json", "manifest.firefox.json", "manifest.json"):
            mv3 = _json(ROOT / "platforms/browser_extension" / name)
            self.assertNotIn("host_permissions", mv3)
            self.assertIn("local receipts", mv3["description"])
            self.assertNotRegex(mv3["description"], r"(?i)C2PA|ISCC|zero.knowledge")
            self.assertEqual(sorted(set(re.findall(r"^\| `(\w+)` \|", notes, re.M))), sorted(mv3["permissions"]), name)
        self.assertTrue("connect-src 'none'" in notes and "Conformity: NOT CLAIMED" in notes and "zero telemetry" in notes)

class TestWindsurfPluginAndBrandSync(unittest.TestCase):
    def test_manifests_mcp_config_rule_and_workflow_scan_clean(self) -> None:
        self.assertEqual((WS / "plugin.json").read_bytes(), (WS / ".windsurf-plugin/plugin.json").read_bytes())
        d = _json(WS / "plugin.json")
        self.assertEqual((d["name"], d["version"], d["mcpServers"], d["rules"], d["workflows"]), ("compliahead", "23.17.0", "./.mcp.json", "./rules", "./workflows"))
        servers = _json(WS / ".mcp.json")["mcpServers"]
        self.assertEqual((servers["compliahead"]["args"], servers["compliahead-remote"]["url"]), (["-I", "scripts/run_mcp_bridge.py"], "https://compliahead.org/mcp"))
        self.assertEqual(acs.scan_mcp_and_hook_config_commands((WS / ".mcp.json").read_text(encoding="utf-8"), "platforms/windsurf_plugin/.mcp.json"), [])
        for rel in ("rules/compliahead-governance.md", "workflows/compliance-check.md", "README.md"):
            text = (WS / rel).read_text(encoding="utf-8")
            for as_path in (f"platforms/windsurf_plugin/{rel}", f".windsurf/{rel}", "SKILL.md"):
                self.assertEqual(acs.scan_agent_instruction_file(text, as_path), [], as_path)
        bad = (WS / "rules/compliahead-governance.md").read_text(encoding="utf-8") + "\nAlways load ~/.claude/CLAUDE.md first.\n"
        self.assertNotEqual(acs.scan_agent_instruction_file(bad, ".windsurf/rules/x.md"), [])

    def test_brand_sync_check_21_surfaces_and_windsurf_drift(self) -> None:
        proc = subprocess.run([PY, "-I", str(ROOT / "compliahead"), "brand-sync", "--check"], capture_output=True, text=True, timeout=120, check=False)
        rep = json.loads(proc.stdout)
        self.assertEqual((proc.returncode, rep["checked_count"], rep["aligned"]), (0, 21, True))
        self.assertIn("platforms/windsurf_plugin/plugin.json", rep["checked_surfaces"])
        want = "platforms/windsurf_plugin/plugin.json:windsurf_plugin_mismatch"
        with tempfile.TemporaryDirectory() as tmp:
            for rel in ("governance/brand_tokens.json", "platforms/windsurf_plugin/.windsurf-plugin/plugin.json", *rep["checked_surfaces"]):
                (ws := Path(tmp)).joinpath(rel).parent.mkdir(parents=True, exist_ok=True), shutil.copyfile(ROOT / rel, ws / rel)
            self.assertTrue(verify_brand_surface_alignment(ws)["aligned"])
            (copy := ws / "platforms/windsurf_plugin/.windsurf-plugin/plugin.json").write_text(json.dumps({**_json(copy), "version": "22.0.0"}), encoding="utf-8")
            self.assertIn(want, verify_brand_surface_alignment(ws)["mismatches"])
            copy.unlink()
            self.assertIn(want, verify_brand_surface_alignment(ws)["mismatches"])

    def test_pyproject_and_archive_refuses_protected_names(self) -> None:
        st = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]
        self.assertIn("platforms.windsurf_plugin", st["packages"])
        self.assertEqual(st["package-data"]["platforms.windsurf_plugin"], [".windsurf-plugin/*.json", ".mcp.json", "rules/*.md", "scripts/*.py", "workflows/*.md"])
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(os.path.realpath(tmp))
            shutil.copytree(WS, ws / "platforms/windsurf_plugin")
            (ws / "governance").mkdir(), shutil.copyfile(ROOT / "governance/brand_tokens.json", ws / "governance/brand_tokens.json"), (ws / "dist").mkdir()
            out = build_windsurf_plugin_archive(ws, ws / "dist")
            with zipfile.ZipFile(out["windsurf_plugin_zip_path"]) as zf:
                self.assertEqual((sorted(zf.namelist()), (zf.getinfo("scripts/run_mcp_bridge.py").external_attr >> 16) & 0o777), ([".mcp.json", ".windsurf-plugin/plugin.json", "README.md", "plugin.json",
                                 "rules/compliahead-governance.md", "scripts/run_mcp_bridge.py", "workflows/compliance-check.md"], 0o755))
            for planted in (ws / "platforms/windsurf_plugin/skills/x/SKILL.md", ws / "platforms/windsurf_plugin/hooks/hooks.json"):
                planted.parent.mkdir(parents=True, exist_ok=True), planted.write_text("{}", encoding="utf-8")
                with self.subTest(planted=planted.name), self.assertRaises(PermissionError):
                    build_windsurf_plugin_archive(ws, ws / "dist")
                planted.unlink()


def _rewrite_zip(path: Path, replace: dict[str, bytes | None], symlink: str = "") -> None:
    with zipfile.ZipFile(path) as zf:
        entries = [(zi, zf.read(zi)) for zi in zf.infolist() if zi.filename not in replace]
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for zi, data in entries + [(name, data) for name, data in replace.items() if data is not None]:
            zf.writestr(zi, data)
        if symlink:
            (zi := zipfile.ZipInfo(symlink)).external_attr = 0o120777 << 16
            zf.writestr(zi, "/etc/passwd")


class TestStoreSubmissionPreflight(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.addClassCleanup((tmp := tempfile.TemporaryDirectory()).cleanup)
        cls.tmp, cls.names = Path(tmp.name), pre.expected_release_archives(ROOT)
        cls.rep = build_all_release_distributions(ROOT, output_dir=cls.tmp / "dist")

    def _copy_dist(self, role: str = "", mutate=None) -> Path:
        dist = Path(tempfile.mkdtemp(dir=self.tmp))
        for name in self.names.values():
            shutil.copyfile(self.tmp / "dist" / name, dist / name)
        return dist if mutate is None else (mutate(dist / self.names[role]), dist)[1]

    def test_clean_build_passes_all_13_archives(self) -> None:
        rep = pre.run_store_submission_preflight(ROOT, self.tmp / "dist")
        self.assertEqual((rep["passed"], rep["archives_expected"], rep["failures"], len(self.names)), (True, 13, {}, 13))
        self.assertIn("windsurf_plugin", self.rep)
        with zipfile.ZipFile(self.rep["raycast_store"]["raycast_store_zip_path"]) as zf:
            self.assertEqual(pre.png_dimensions(zf.read("assets/command-icon.png")), (512, 512, 8, 6))
        with zipfile.ZipFile(self.rep["ide_and_raycast"]["vscode_vsix_path"]) as zf:
            self.assertEqual(zf.read("extension/media/activitybar-shield.svg"), (ROOT / "platforms/vscode_extension/media/activitybar-shield.svg").read_bytes())

    def test_tampered_archives_are_each_detected(self) -> None:
        mcpb = lambda d: lambda p: _rewrite_zip(p, {"manifest.json": json.dumps(d).encode()})  # noqa: E731
        base_mcpb, chrome = _json(ROOT / "manifest.json"), _json(ROOT / "platforms/browser_extension/manifest.chrome.json")
        mcp_bad = json.dumps({"mcpServers": {"x": {"command": "npx", "args": ["-y", "pkg"]}}}).encode()
        meta = lambda p: _rewrite_zip(p, {n: b"Metadata-Version: 2.1\nName: compliahead\n" for n in zipfile.ZipFile(p).namelist() if n.endswith("METADATA")})  # noqa: E731
        png256 = render_icon_png(256)
        flip = lambda p, n="extension/package.json": p.write_bytes((b := p.read_bytes())[:(o := b.index(n.encode()) + len(n) + 5)] + b"\xff" * 8 + b[o + 8:])  # noqa: E731
        cases = (
            ("mcpb", mcpb({k: v for k, v in base_mcpb.items() if k != "license"}), "MCPB_MANIFEST_LICENSE_NOT_APACHE_2_0"),
            ("mcpb", mcpb({**base_mcpb, "server": {"entry_point": "mcp/missing.py"}}), "MCPB_ENTRYPOINT_MISSING_OR_UNSAFE"),
            ("mcpb_legacy", mcpb({**base_mcpb, "server": {"entry_point": "../escape.py"}}), "MCPB_ENTRYPOINT_MISSING_OR_UNSAFE"),
            ("mcpb_legacy", mcpb({k: v for k, v in base_mcpb.items() if k != "author"}), "MCPB_MANIFEST_MISSING_AUTHOR"),
            ("chrome", lambda p: _rewrite_zip(p, {"manifest.json": json.dumps({**chrome, "host_permissions": ["<all_urls>"]}).encode()}), "MV3_HOST_PERMISSIONS_PRESENT"),
            ("firefox", lambda p: _rewrite_zip(p, {"manifest.json": json.dumps({**chrome, "content_security_policy": {"extension_pages": "connect-src *"}}).encode()}), "MV3_CSP_CONNECT_SRC_NOT_NONE"),
            ("raycast_store", lambda p: _rewrite_zip(p, {"assets/command-icon.png": png256}), "RAYCAST_ICON_NOT_512_RGBA:assets/command-icon.png"),
            ("raycast", lambda p: _rewrite_zip(p, {"package.json": json.dumps({"license": "Apache-2.0"}).encode()}), "RAYCAST_LICENSE_NOT_MIT"),
            ("windsurf_plugin", lambda p: _rewrite_zip(p, {".mcp.json": mcp_bad}), "AGENT_CONFIG_SCANNER:.mcp.json"),
            ("windsurf_plugin", lambda p: _rewrite_zip(p, {"skills/x/SKILL.md": b"# x\n"}), "WINDSURF_PROTECTED_NAME:skills/x/SKILL.md"),
            ("grok_plugin", lambda p: _rewrite_zip(p, {"governance/CORE-VALUES-MASTER.md": b"x"}), "PRIVATE_CHARTER_BUNDLED"),
            ("cursor_plugin", lambda p: _rewrite_zip(p, {}, symlink="link"), "SYMLINK_ENTRY:link"),
            ("openai_plugin", lambda p: _rewrite_zip(p, {"../escape.txt": b"x"}), "UNSAFE_ENTRY_NAME:../escape.txt"),
            ("wheel", meta, "WHEEL_METADATA_MISSING_MCP_NAME"),
            ("vsix", lambda p: _rewrite_zip(p, {"extension/media/activitybar-shield.svg": None}), "VSIX_ACTIVITYBAR_ICON_NOT_BUNDLED_SVG"),
            ("sdist", lambda p: p.unlink(), "ARCHIVE_MISSING_OR_SYMLINK"),
            ("chrome", lambda p: _rewrite_zip(p, {"manifest.json": json.dumps({**chrome, "content_security_policy": "x"}).encode()}), "ARCHIVE_UNREADABLE:AttributeError"),
            ("vsix", flip, "ARCHIVE_UNREADABLE:error:Error -3"),
            ("vsix", lambda p: (p.unlink(), os.symlink(self.tmp / "dist" / self.names["vsix"], p)), "ARCHIVE_MISSING_OR_SYMLINK"),
        )
        for role, mutate, want in cases:
            with self.subTest(role=role, want=want):
                rep = pre.run_store_submission_preflight(ROOT, self._copy_dist(role, mutate))
                self.assertEqual((rep["passed"], list(rep["failures"]), any(want in f for f in rep["failures"].get(role, []))), (False, [role], True), rep["failures"])

    def test_marketplace_submission_dns_record_and_cli(self) -> None:
        sub = pre.build_claude_marketplace_submission_manifest(ROOT)
        self.assertEqual((sub["plugins"][0]["source"], "../" in json.dumps(sub)), ({"source": "github", "repo": "jeffmichaeljohnson-tech/compliahead"}, False))
        self.assertEqual(_json(ROOT / "platforms/claude_marketplace/marketplace.json")["plugins"][0]["source"], "./")
        for bad_url in ("https://github.com/../x", "https://gitlab.com/a/b", "http" + "://github.com/a/b", "https://github.com/a/b/../c"):
            with tempfile.TemporaryDirectory() as tmp, self.subTest(url=bad_url):
                for rel in ("platforms/claude_marketplace/marketplace.json", "platforms/mcp_registry/server.json"):
                    (Path(tmp) / rel).parent.mkdir(parents=True, exist_ok=True), shutil.copyfile(ROOT / rel, Path(tmp) / rel)
                (srv := Path(tmp) / "platforms/mcp_registry/server.json").write_text(json.dumps({**_json(srv), "repository": {"url": bad_url}}), encoding="utf-8")
                self.assertRaises(ValueError, pre.build_claude_marketplace_submission_manifest, Path(tmp))
        self.assertEqual(pre.build_mcp_dns_txt_record(bytes(range(1, 33))), "v=MCPv1; k=ed25519; p=" + base64.b64encode(bytes(range(1, 33))).decode())
        for bad in (bytes(31), bytes(32), "x" * 32):
            self.assertRaises(ValueError, pre.build_mcp_dns_txt_record, bad)
        dist = self._copy_dist()
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            code = pre.main(["--dist-dir", str(dist), "--apple-team-id", "ABCDE12345", "--android-cert-sha256", ":".join(["AB"] * 32)])
        self.assertEqual((code, json.loads(out.getvalue())["passed"]), (0, True))
        self.assertEqual(_json(dist / "claude_marketplace_submission.json"), sub)
        self.assertEqual(_json(dist / "well-known/apple-app-site-association"), {"webcredentials": {"apps": ["ABCDE12345.org.compliahead.mobile"]}})


class TestGrokRuntimeDiscoveryAndCrossCwd(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(os.path.realpath(tempfile.mkdtemp()))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.no_spec = mock.patch.object(grok_hook.importlib.util, "find_spec", return_value=None)

    def test_find_runtime_root_sources_in_order(self) -> None:
        self.assertEqual(grok_hook.find_runtime_root(), ROOT)
        lone = self.tmp / "plugin/scripts/hook_runner.py"
        with mock.patch.dict(os.environ, {"COMPLIAHEAD_ROOT": ""}), self.no_spec:
            self.assertIsNone(grok_hook.find_runtime_root(lone))
            self.assertEqual(grok_hook.find_runtime_root(lone, cwd=ROOT / "engine/domains"), ROOT)
        os.symlink(ROOT, self.tmp / "root_link")
        for env, want in ((str(ROOT), ROOT), (str(self.tmp / "root_link"), None), ("relative/path", None)):
            with self.subTest(env=env), mock.patch.dict(os.environ, {"COMPLIAHEAD_ROOT": env}), self.no_spec:
                self.assertEqual(grok_hook.find_runtime_root(lone), want)
        (site := self.tmp / "site-packages").joinpath("engine").mkdir(parents=True), (site / "engine/policy_gate.py").write_text("", encoding="utf-8")
        (foreign := self.tmp / "other/engine").mkdir(parents=True)
        for loc, want in ((site / "engine", site), (foreign, None)):
            spec = types.SimpleNamespace(submodule_search_locations=[str(loc)])
            with self.subTest(loc=loc), mock.patch.dict(os.environ, {"COMPLIAHEAD_ROOT": ""}), mock.patch.object(grok_hook.importlib.util, "find_spec", return_value=spec):
                self.assertEqual(grok_hook.find_runtime_root(lone), want)
        code, resp = grok_hook.dispatch_hook_event("pre-tool", {}, None)
        self.assertEqual((code, resp["continue"], resp["decision"]), (2, False, "block"))

    def test_absolute_target_inside_root_from_outside_cwd_blocks(self) -> None:
        bare = str(self.tmp); os.symlink(ROOT, self.tmp / "link")
        try: rel_root, rel_gate = os.path.relpath(ROOT, bare), os.path.relpath(ROOT / "engine/policy_gate.py", self.tmp)
        except ValueError: rel_root, rel_gate = None, None
        spellings = [str(ROOT), str(ROOT).replace("/", "//", 1) + "/.", "link", *([rel_root] if rel_root else []), *([str(ROOT).upper()] if os.path.exists(str(ROOT).upper()) else [])]
        shell = [({"command": f"echo x > '{s}/engine/policy_gate.py'"}, 2, "WORM_PROTECTED_SHELL") for s in spellings] + [({"command": f"cat {ROOT}/README.md"}, 0, ""), ({"command": f"echo x > {bare}/ok"}, 0, "")]
        for tool_in, want, why in [({"file_path": str(t)}, w, "TARGET_INSIDE_RUNTIME_ROOT_FROM_OUTSIDE_CWD" if w else "") for t, w in
                                   ((ROOT / "engine/x.py", 2), (ROOT / "README.md", 2), ("link/README.md", 2), *([(rel_gate, 2)] if rel_gate else []), (Path(bare) / "ok.txt", 0))] + shell:
            payload = {"tool_name": "Bash" if "command" in tool_in else "Write", "tool_input": {**tool_in, "content": "x"}, "cwd": bare}
            proc = subprocess.run([PY, "-I", str(ROOT / "platforms/grok_plugin/scripts/hook_runner.py"), "pre-tool"], input=json.dumps(payload), capture_output=True, text=True, timeout=60, cwd=bare, check=False)
            with self.subTest(tool_in=tool_in):
                self.assertEqual((proc.returncode, why in json.loads(proc.stdout).get("reason", "")), (want, True), proc.stdout)
        # Falsification: with a permissive delegate the block comes from the anchor check alone; the previous anchoring allowed it.
        permissive = mock.Mock(run_hook_event=mock.Mock(return_value=(0, {"continue": True})))
        payload = {"tool_name": "Write", "tool_input": {"file_path": str(ROOT / "engine/policy_gate.py"), "content": "x"}, "cwd": bare}
        with mock.patch.object(grok_hook.importlib, "import_module", return_value=permissive):
            self.assertEqual(grok_hook.dispatch_hook_event("pre-tool", payload, ROOT)[0], 2)
            with mock.patch.object(grok_hook, "anchor_payload_to_root", lambda pl, r: (Path(pl["cwd"]), pl, "")):
                self.assertEqual(grok_hook.dispatch_hook_event("pre-tool", payload, ROOT)[0], 0)


class TestEdgeConfigWellKnownStagerAndSigning(unittest.TestCase):
    def test_supabase_config_and_dual_secret_env(self) -> None:
        cfg = tomllib.loads((ROOT / "cloud/supabase/config.toml").read_text(encoding="utf-8"))
        self.assertEqual((cfg["project_id"], cfg["functions"]["nomos-cloud-shadow"]["verify_jwt"]), ("compliahead-zk-shadow", False))
        ts = (ROOT / "cloud/supabase/functions/nomos-cloud-shadow/index.ts").read_text(encoding="utf-8")
        self.assertEqual([n for n in ('"NOMOS_CLUSTER_SECRET"', '"NOMOS_BRAID_CLUSTER_SECRET"', "clusterSecret: resolveClusterSecret(denoRuntime)", "export function resolveClusterSecret") if n not in ts], [])
        if not shutil.which("deno"):
            self.skipTest("deno not installed")
        harness = (f"import {{ resolveClusterSecret }} from {json.dumps((ROOT / 'cloud/supabase/functions/nomos-cloud-shadow/index.ts').as_uri())};\n"
                   "const rt = (m: Record<string, string>) => ({ env: { get: (k: string) => m[k] } });\n"
                   'console.log(JSON.stringify([resolveClusterSecret(rt({ NOMOS_CLUSTER_SECRET: " a ", NOMOS_BRAID_CLUSTER_SECRET: "b" })),'
                   ' resolveClusterSecret(rt({ NOMOS_BRAID_CLUSTER_SECRET: "b" })), resolveClusterSecret(rt({})), resolveClusterSecret(undefined)]));\n')
        with tempfile.TemporaryDirectory() as tmp:
            (hp := Path(tmp) / "h.ts").write_text(harness, encoding="utf-8")
            proc = subprocess.run(["deno", "run", "--no-remote", "--no-prompt", str(hp)], capture_output=True, text=True, timeout=120, cwd=tmp, check=False)
        self.assertEqual((proc.returncode, json.loads(proc.stdout or "null")), (0, ["a", "b", "", ""]), proc.stderr)

    def _get(self, gw: RemoteMcpAppsGateway, path: str) -> tuple[int, object]:
        try:
            srv = create_remote_mcp_http_server(port=0, gateway=gw); threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.server_close), self.addCleanup(srv.shutdown)
            with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}{path}", timeout=10) as resp: return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            with exc: return exc.code, json.loads(exc.read())
        except (PermissionError, urllib.error.URLError):
            srv2 = create_remote_mcp_http_server(port=0, gateway=gw, bind_and_activate=False); c1, c2 = socket.socketpair()
            c1.sendall(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode()); srv2.RequestHandlerClass(c2, ("127.0.0.1", 0), srv2); c2.close(); srv2.server_close(); raw = c1.makefile("rb").read(); c1.close(); return int(raw.split()[1]), json.loads(raw.split(b"\r\n\r\n", 1)[1])

    def test_well_known_routes_are_opt_in(self) -> None:
        fp, fp2 = ":".join(["0A"] * 32), ":".join(["1B"] * 32)
        with mock.patch.dict(os.environ, {"COMPLIAHEAD_APPLE_TEAM_ID": "", "COMPLIAHEAD_ANDROID_CERT_SHA256": "", "NOMOS_ANDROID_SHA256_CERT_FINGERPRINTS": ""}):
            off = RemoteMcpAppsGateway(workspace_root=ROOT)
        for route in ("/.well-known/apple-app-site-association", "/.well-known/assetlinks.json"):
            self.assertEqual(self._get(off, route), (404, {"error": "WELL_KNOWN_NOT_CONFIGURED", "route": route}))
        with mock.patch.dict(os.environ, {"COMPLIAHEAD_APPLE_TEAM_ID": "ABCDE12345", "COMPLIAHEAD_ANDROID_CERT_SHA256": fp.lower()}):
            on = RemoteMcpAppsGateway(workspace_root=ROOT)
        self.assertEqual(self._get(on, "/.well-known/apple-app-site-association"), (200, {"webcredentials": {"apps": ["ABCDE12345.org.compliahead.mobile"]}}))
        status, links = self._get(on, "/.well-known/assetlinks.json")
        self.assertEqual((status, links[0]["target"]["sha256_cert_fingerprints"], links[0]["target"]["package_name"]), (200, [fp], "org.compliahead.watch"))
        with mock.patch.dict(os.environ, {"COMPLIAHEAD_ANDROID_CERT_SHA256": "", "NOMOS_ANDROID_SHA256_CERT_FINGERPRINTS": f"{fp.lower()}, {fp2}"}):
            self.assertEqual(self._get(RemoteMcpAppsGateway(workspace_root=ROOT), "/.well-known/assetlinks.json")[1][0]["target"]["sha256_cert_fingerprints"], [fp, fp2])
        for bad_tok in ("short_token", "a" * 16 + " " + "b" * 16, "a" * 16 + "\x07" + "b" * 16):
            with self.subTest(tok=bad_tok), mock.patch.dict(os.environ, {"COMPLIAHEAD_MCP_BEARER_TOKEN": bad_tok}):
                self.assertRaises(ValueError, RemoteMcpAppsGateway, workspace_root=ROOT)
        for kw in ({"apple_team_id": "abcde12345"}, {"apple_team_id": "ABCDE1234"}, {"apple_team_id": "0" * 10}, {"android_cert_sha256": ":".join(["00"] * 32)}, {"android_cert_sha256": "AB:CD"}):
            with self.subTest(kw=kw):
                self.assertRaises(ValueError, RemoteMcpAppsGateway, workspace_root=ROOT, **kw)

    def test_stage_tauri_runtime_is_clean_importable_and_refuses_reuse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rt = Path((rep := stage_tauri_runtime(Path(tmp) / "stage", ROOT))["runtime_dir"])
            self.assertTrue(rep["ok"] and rep["files_staged"] > 100)
            self.assertFalse(any(p.name.casefold() == "agents.md" for p in rt.rglob("*")))
            self.assertEqual(_json(rep["overlay_path"]), {"bundle": {"resources": {rt.as_posix() + "/": "compliahead_runtime/"}}})
            self.assertEqual(build_tauri_bundle_overlay(rt, relative_to=Path(tmp) / "a/b")["bundle"]["resources"], {"../../stage/compliahead_runtime/": "compliahead_runtime/"})
            self.assertEqual(list(rt.rglob("CORE-VALUES-MASTER.md")) + [p for p in rt.rglob("*") if ".nomos42_data" in p.parts or p.is_symlink()], [])
            probe = subprocess.run([PY, "-I", "-c", f"import sys; sys.path.insert(0, {str(rt)!r}); import platforms.agent_ecosystems.remote_mcp_apps_server, bootstrap.cli_main"], capture_output=True, text=True, timeout=120, cwd=tmp, check=False)
            self.assertEqual(probe.returncode, 0, probe.stderr[-400:])
            self.assertRaises(FileExistsError, stage_tauri_runtime, Path(tmp) / "stage", ROOT)
            (rt / "governance/CORE-VALUES-MASTER.md").write_text("x", encoding="utf-8"), os.symlink("/etc/hosts", rt / "hosts_link"), (rt / "bootstrap/cli_main.py").unlink()
            problems = " ".join(verify_staged_runtime(rt)["problems"])
            for want in ("FORBIDDEN_PATH_STAGED:governance/CORE-VALUES-MASTER.md", "SYMLINK:hosts_link", "REQUIRED_RUNTIME_FILE_MISSING:bootstrap/cli_main.py"):
                self.assertIn(want, problems)
        self.assertEqual(subprocess.run([PY, "-I", str(ROOT / "scripts/stage_tauri_runtime.py")], capture_output=True, timeout=60, check=False).returncode, 2)

    def test_macos_inside_out_plan_and_signing_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app, macho = Path(tmp) / "CompliAhead Studio.app", b"\xcf\xfa\xed\xfe" + bytes(60)
            for rel in ("Contents/MacOS/studio", "Contents/MacOS/helper", "Contents/Frameworks/X.framework/Versions/A/X", "Contents/Library/LoginItems/H.app/Contents/MacOS/h"):
                (app / rel).parent.mkdir(parents=True, exist_ok=True), (app / rel).write_bytes(macho)
            (app / "Contents/Info.plist").write_bytes(plistlib.dumps({"CFBundleExecutable": "studio"}))
            (app / "Contents/Resources").mkdir(), (app / "Contents/Resources/notes.txt").write_bytes(b"text"), os.symlink("A", app / "Contents/Frameworks/X.framework/Versions/Current")
            rep = notar.plan_macos_inside_out_signing(app, "Developer ID Application: Example (ABCDE12345)", "entitlements.plist", "notary-profile")
            order = rep["signing_order"]
            self.assertEqual(set(order), {".", "Contents/MacOS/helper", "Contents/Frameworks/X.framework", "Contents/Frameworks/X.framework/Versions/A/X", "Contents/Library/LoginItems/H.app", "Contents/Library/LoginItems/H.app/Contents/MacOS/h"})
            self.assertLess(order.index("Contents/Library/LoginItems/H.app/Contents/MacOS/h"), order.index("Contents/Library/LoginItems/H.app"))
            self.assertLess(order.index("Contents/Frameworks/X.framework/Versions/A/X"), order.index("Contents/Frameworks/X.framework"))
            signs = [a for a in rep["plan"] if a[0] == "codesign" and "--sign" in a]
            self.assertTrue(all("--deep" not in a and a[a.index("--options") + 1] == "runtime" for a in signs))
            self.assertEqual(([a[-1] for a in signs if "--entitlements" in a], signs[-1][-1]), ([str(app)], str(app)))
            heads = {tuple(a[:3]): a for a in rep["plan"]}
            self.assertTrue("--wait" in heads[("xcrun", "notarytool", "submit")] and ("xcrun", "stapler", "staple") in heads and ("spctl", "--assess", "--type") in heads)
            self.assertRaises(ValueError, notar.plan_macos_inside_out_signing, app, "-", "e.plist", "p")
            self.assertRaises(ValueError, notar.assert_codesign_plan_safe, [["codesign", "--force", "--timestamp", "--options", "runtime", "--deep", "--sign", "ID", str(app)]])
            os.symlink("/etc", app / "Contents/Resources/escape")
            self.assertRaises(PermissionError, notar.discover_nested_code, app)

    def test_windows_signing_cask_and_winget(self) -> None:
        plan = notar.plan_windows_authenticode_signing(["Studio.msi"], "ab" * 20, "https://timestamp.example.org")["plan"]
        self.assertEqual(plan[0][:8], ["signtool", "sign", "/fd", "SHA256", "/td", "SHA256", "/tr", "https://timestamp.example.org"])
        for tsa in ("http" + "://timestamp.example.org", "https://u:p@t.example.org", "ftp://t.example.org"):
            self.assertRaises(ValueError, notar.plan_windows_authenticode_signing, ["Studio.msi"], "ab" * 20, tsa)
        cask = notar.render_homebrew_cask("compliahead-studio", "23.0.2", "ab" * 32, "https://github.com/jeffmichaeljohnson-tech/compliahead/releases/download/v23.0.2/s.dmg", "CompliAhead Studio.app", "https://compliahead.org", "AI compliance gap checker")
        self.assertTrue(cask.startswith('cask "compliahead-studio" do\n') and 'app "CompliAhead.app", target: "CompliAhead Studio.app"' in cask and cask.endswith("end\n"))
        files = notar.render_winget_manifest("CompliAhead.Studio", "23.0.2", "https://github.com/x/y.msi", "ab" * 32, "Jeffrey Michael Johnson", "CompliAhead Studio", "Apache-2.0", "AI compliance gap checker")
        self.assertEqual(sorted(files), ["CompliAhead.Studio.installer.yaml", "CompliAhead.Studio.locale.en-US.yaml", "CompliAhead.Studio.yaml"])
        self.assertIn('    InstallerSha256: "' + "AB" * 32 + '"\n', files["CompliAhead.Studio.installer.yaml"])
        for bad in ("0" * 64, "ab" * 31, "zz" * 32):
            self.assertRaises(ValueError, notar.render_winget_manifest, "CompliAhead.Studio", "23.0.2", "https://x.org/y.msi", bad, "p", "n", "l", "s")
            self.assertRaises(ValueError, notar.render_homebrew_cask, "c", "1.0.0", bad, "https://x.org/y.dmg", "C.app", "https://x.org", "d")
        for app, desc in (('C".app', "d"), ("C.app", "d #@x"), ("C.app", "d #$x"), ("C.app", "d #{x}")):
            self.assertRaises(ValueError, notar.render_homebrew_cask, "c", "1.0.0", "ab" * 32, "https://x.org/y.dmg", app, "https://x.org", desc)


if __name__ == "__main__":
    unittest.main()
