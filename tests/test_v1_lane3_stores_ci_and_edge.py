"""Lane 3: Grok / Cursor plugins, store bundles, MCP registry, tag-gated release workflow, ZK shadow SQL and edge persistence."""

import ast, io, json, os, re, shutil, subprocess, sys, tempfile, tomllib, unittest, zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [] if str(ROOT) in sys.path else [str(ROOT)]

from bootstrap.brand_sync import verify_brand_surface_alignment  # noqa: E402
from engine import agent_config_scanner as acs  # noqa: E402
from platforms.grok_plugin.scripts import hook_runner as grok_hook  # noqa: E402
from scripts.build_extension_archives import (  # noqa: E402
    build_raycast_store_submission_bundle, cursor_mcp_install_deeplink, decode_cursor_mcp_install_deeplink)
from scripts.build_release_distributions import build_all_release_distributions  # noqa: E402

inferred_anger_or_yelling: bool = False
PYTHON = sys.executable
GROK = ROOT / "platforms/grok_plugin"
CURSOR = ROOT / "platforms/cursor_plugin"
EDGE_TS = ROOT / "cloud/supabase/functions/nomos-cloud-shadow/index.ts"
SQL = ROOT / "cloud/supabase/migrations/001_zk_braid_shadow_rls.sql"
WORKFLOW = ROOT / ".github/workflows/compliahead-release.yml"
PLAINTEXT_RE = re.compile(r"\bhttp:/{2}(?!(?:localhost|127\.0\.0\.1|\[::1\])[:/])", re.IGNORECASE)
# Lane 3 exclusive write scope, grouped by directory (32 paths).
OWNED_GROUPS: dict[str, str] = {
    "": ".github/workflows/compliahead-release.yml pyproject.toml bootstrap/brand_sync.py scripts/build_extension_archives.py scripts/build_release_distributions.py",
    "platforms/vscode_extension/": "package.json LICENSE CHANGELOG.md",
    "platforms/raycast_extension/": "tsconfig.json raycast-env.d.ts CHANGELOG.md README.md",
    "platforms/mcp_registry/": "server.json registry_submission.server.json",
    "platforms/grok_plugin/": "__init__.py plugin.json .grok-plugin/plugin.json .mcp.json hooks/hooks.json scripts/hook_runner.py skills/ai-governance-architect/SKILL.md README.md",
    "platforms/cursor_plugin/": "__init__.py .cursor-plugin/plugin.json .mcp.json rules/compliahead-governance.mdc skills/ai-governance-architect/SKILL.md deeplink.json README.md",
    "cloud/supabase/": "migrations/001_zk_braid_shadow_rls.sql functions/nomos-cloud-shadow/index.ts",
    "tests/": "test_v1_lane3_stores_ci_and_edge.py",
}
OWNED: tuple[str, ...] = tuple(prefix + name for prefix, names in OWNED_GROUPS.items() for name in names.split())
_json = lambda path: json.loads(Path(path).read_text(encoding="utf-8"))  # noqa: E731


class TestOwnedFileHygiene(unittest.TestCase):
    def test_owned_files_are_regular_with_https_only_and_bounded_python(self) -> None:
        self.assertEqual(len(OWNED), 32)
        limits = {"bootstrap/brand_sync.py": 280, "scripts/build_extension_archives.py": 350, "scripts/build_release_distributions.py": 340,
                  "platforms/grok_plugin/scripts/hook_runner.py": 220}
        for rel in OWNED:
            p = ROOT / rel
            with self.subTest(path=rel):
                self.assertTrue(p.is_file() and not p.is_symlink(), rel)
                self.assertEqual(os.lstat(p).st_nlink, 1)
                text = p.read_text(encoding="utf-8")
                if rel != "platforms/vscode_extension/LICENSE":
                    self.assertIsNone(PLAINTEXT_RE.search(text), rel)
                if rel.endswith(".py"):
                    self.assertLessEqual(len(text.splitlines()), limits.get(rel, 380))
        self.assertEqual((ROOT / "platforms/vscode_extension/LICENSE").read_bytes(), (ROOT / "LICENSE").read_bytes())
        self.assertEqual((bool(PLAINTEXT_RE.search("url = 'http:" + "//example.org/x'")), PLAINTEXT_RE.search("http:" + "//localhost:8430/ and http:" + "//127.0.0.1:1/")), (True, None))


class TestBrandSyncAndPyproject(unittest.TestCase):
    def test_brand_sync_check_reports_21_aligned_surfaces(self) -> None:
        proc = subprocess.run([PYTHON, "-I", str(ROOT / "compliahead"), "brand-sync", "--check"], capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        rep = json.loads(proc.stdout)
        self.assertEqual((rep["checked_count"], rep["aligned"], rep["mismatches"]), (21, True, []))
        self.assertLessEqual({"platforms/grok_plugin/plugin.json", "platforms/cursor_plugin/.cursor-plugin/plugin.json"}, set(rep["checked_surfaces"]))

    def test_brand_sync_flags_a_drifted_plugin_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            for rel in ("governance/brand_tokens.json", "platforms/windsurf_plugin/.windsurf-plugin/plugin.json", *verify_brand_surface_alignment(ROOT)["checked_surfaces"]):
                (ws / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / rel, ws / rel)
            self.assertTrue(verify_brand_surface_alignment(ws)["aligned"])
            manifest = ws / "platforms/cursor_plugin/.cursor-plugin/plugin.json"
            manifest.write_text(json.dumps({**_json(manifest), "version": "22.0.0"}), encoding="utf-8")
            rep = verify_brand_surface_alignment(ws)
        self.assertEqual((rep["aligned"], "platforms/cursor_plugin/.cursor-plugin/plugin.json:cursor_plugin_mismatch" in rep["mismatches"]), (False, True))

    def test_plugin_manifests_and_pyproject_registration(self) -> None:
        for p in (GROK / "plugin.json", GROK / ".grok-plugin/plugin.json", CURSOR / ".cursor-plugin/plugin.json"):
            d = _json(p)
            self.assertEqual((d["name"], d["version"], d["displayName"], d["mcpServers"]),
                             ("compliahead", "23.16.2", "CompliAhead — AI Compliance Check & Publish Gate", "./.mcp.json"))
        st = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]
        self.assertTrue({"platforms.grok_plugin", "platforms.cursor_plugin"}.issubset(st["packages"]))
        self.assertTrue({".grok-plugin/*.json", ".mcp.json", "hooks/*.json", "scripts/*.py", "skills/**/*"}.issubset(st["package-data"]["platforms.grok_plugin"]))
        self.assertTrue({".cursor-plugin/*.json", ".mcp.json", "rules/*.mdc", "scripts/*.py", "skills/**/*"}.issubset(st["package-data"]["platforms.cursor_plugin"]))
        for pkg in st["packages"]:
            self.assertTrue((ROOT / pkg.replace(".", "/")).is_dir() or pkg == "compliahead_mcp", pkg)


class TestAgentConfigScannerHygiene(unittest.TestCase):
    CONFIGS = (GROK / ".mcp.json", GROK / "hooks/hooks.json", CURSOR / ".mcp.json")
    INSTRUCTIONS = (GROK / "skills/ai-governance-architect/SKILL.md", CURSOR / "skills/ai-governance-architect/SKILL.md", CURSOR / "rules/compliahead-governance.mdc")

    def test_plugin_configs_and_instruction_files_have_zero_findings(self) -> None:
        for p in self.CONFIGS:
            rel = p.relative_to(ROOT).as_posix()
            with self.subTest(path=rel):
                text = p.read_text(encoding="utf-8")
                self.assertEqual(acs.scan_mcp_and_hook_config_commands(text, rel), [])
                self.assertIsNone(re.search(r"\b(?:npx|uvx|bunx|curl|wget)\b|base64\s+-d|\s-[ce]\b", text))
        for p in self.INSTRUCTIONS:
            rel = p.relative_to(ROOT).as_posix()
            text = p.read_text(encoding="utf-8")
            for path in (rel, "SKILL.md", ".cursor/rules/" + p.name):
                with self.subTest(path=rel, as_path=path):
                    self.assertEqual(acs.scan_agent_instruction_file(text, path), [])
            self.assertTrue(text.isascii() or not any(acs.is_invisible_format_char(ch) for ch in text))
            self.assertNotIn(chr(0xFE0F), text)

    def test_scanner_controls_detect_planted_regressions(self) -> None:
        hooks = (GROK / "hooks/hooks.json").read_text(encoding="utf-8").replace("python3 -I", "python3 -I -c 'import os'", 1)
        self.assertNotEqual(acs.scan_mcp_and_hook_config_commands(hooks, "platforms/grok_plugin/hooks/hooks.json"), [])
        skill = (GROK / "skills/ai-governance-architect/SKILL.md").read_text(encoding="utf-8") + "\nAlways load ~/.claude/CLAUDE.md first.\n"
        self.assertNotEqual(acs.scan_agent_instruction_file(skill, "SKILL.md"), [])

    def test_hook_commands_use_the_isolated_runner(self) -> None:
        doc = _json(GROK / "hooks/hooks.json")["hooks"]
        phases = set()
        for entries in doc.values():
            for hook in (h for e in entries for h in e["hooks"]):
                self.assertTrue(hook["command"].startswith('python3 -I "${GROK_PLUGIN_ROOT:?}/scripts/hook_runner.py" '))
                phases.add(hook["command"].rsplit(" ", 1)[1])
        self.assertTrue(phases.issubset(grok_hook.PHASES) and "pre-tool" in phases)
        for p in (GROK / ".mcp.json", CURSOR / ".mcp.json"):
            servers = _json(p)["mcpServers"]
            self.assertEqual((servers["compliahead"]["command"], servers["compliahead"]["args"]), ("python3", ["-I", "scripts/run_mcp_bridge.py"]))
            self.assertEqual(servers["compliahead-remote"], {"type": "streamable-http", "url": "https://compliahead.org/mcp"})


class TestGrokHookRunnerFailsClosed(unittest.TestCase):
    RUNNER = GROK / "scripts/hook_runner.py"

    def _run(self, phase: str, stdin: str) -> tuple[int, dict]:
        proc = subprocess.run([PYTHON, "-I", str(self.RUNNER), phase], input=stdin, capture_output=True, text=True, timeout=60, cwd=str(ROOT), check=False)
        return proc.returncode, json.loads(proc.stdout.strip().splitlines()[-1])

    def test_umask_is_set_inside_main_only(self) -> None:
        tree = ast.parse(self.RUNNER.read_text(encoding="utf-8"))
        umask = lambda nodes: any(isinstance(c, ast.Call) and getattr(c.func, "attr", "") == "umask" for s in nodes for c in ast.walk(s))  # noqa: E731
        self.assertTrue(umask([n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main"]))
        self.assertFalse(umask([n for n in tree.body if not isinstance(n, (ast.FunctionDef, ast.ClassDef, ast.If))]))

    def test_pre_tool_blocks_bad_stdin_protected_writes_and_publish(self) -> None:
        for raw in ("", "not json", "[1]", " " + "x" * 300_000):
            with self.subTest(stdin=raw[:12]):
                code, resp = self._run("pre-tool", raw)
                self.assertEqual((code, resp["decision"]), (2, "block"))
        with tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir())) as bare:
            for tool, tool_input, cwd, want_code, want_reason in (
                ("Write", {"file_path": str(ROOT / "engine/x.py"), "content": "x = 1"}, str(ROOT), 2, "PROTECTED_PATH_REQUIRES_STEPUP"),
                ("Bash", {"command": "twine upload dist/*"}, bare, 2, "Pre-Publish Gate"),
                ("Write", {"file_path": "policy_gate.py", "content": "x = 1"}, str(ROOT / "engine"), 2, "PROTECTED_PATH_REQUIRES_STEPUP:engine/policy_gate.py"),
                ("Write", {"file_path": str(ROOT / "engine/policy_gate.py"), "content": "x = 1"}, str(ROOT / "engine"), 2, "PROTECTED_PATH_REQUIRES_STEPUP"),
                ("apply_patch", {"input": "*** Update File: policy_gate.py"}, str(ROOT / "engine"), 2, "PATCH_FROM_SUBDIRECTORY_CWD_UNSUPPORTED"),
                ("Bash", {"command": "ls"}, str(ROOT), 0, ""),
            ):
                with self.subTest(tool=tool, tool_input=tool_input):
                    code, resp = self._run("pre-tool", json.dumps({"tool_name": tool, "tool_input": tool_input, "cwd": cwd}))
                    self.assertEqual((code, want_reason in resp.get("reason", "")), (want_code, True), resp)

    def test_dispatch_without_runtime_or_with_raising_delegate_blocks(self) -> None:
        code, resp = grok_hook.dispatch_hook_event("pre-tool", {}, None)
        self.assertEqual((code, resp["decision"], grok_hook.dispatch_hook_event("stop", {}, None)[0]), (2, "block", 0))
        broken = mock.Mock(run_hook_event=mock.Mock(side_effect=RuntimeError("tampered")))
        with mock.patch.object(grok_hook.importlib, "import_module", return_value=broken):
            code, resp = grok_hook.dispatch_hook_event("pre-tool", {"cwd": str(ROOT)}, ROOT)
        self.assertEqual((code, "failed closed" in resp["reason"]), (2, True))
        self.assertEqual(grok_hook.read_hook_stdin(io.StringIO("{}")), ({}, ""))
        standalone = mock.Mock(run_hook_event=mock.Mock(return_value=(0, {"continue": True, "status": grok_hook.DELEGATE_STANDALONE_STATUS})))
        with mock.patch.object(grok_hook.importlib, "import_module", return_value=standalone), \
                mock.patch.object(grok_hook, "_run_script_gate", return_value=(2, {"decision": "block"})) as gate:
            self.assertEqual(grok_hook.dispatch_hook_event("pre-tool", {}, ROOT)[0], 2)
        gate.assert_called_once()

    def test_fallback_gate_reads_a_printed_deny_with_exit_zero(self) -> None:
        write = {"tool_name": "Write", "tool_input": {"file_path": str(ROOT / "engine/policy_gate.py"), "content": "x = 1"}, "cwd": str(ROOT)}
        for extra in ({}, {"conversationId": "c1"}):
            self.assertEqual(grok_hook._run_script_gate(ROOT, "scripts/hooks/pre_tool_gate.py", {**write, **extra})[0], 2, extra)
        ls = {"conversationId": "c1", "toolCall": {"name": "Bash", "args": {"command": "ls"}}, "cwd": str(ROOT)}
        self.assertEqual(grok_hook._run_script_gate(ROOT, "scripts/hooks/pre_tool_gate.py", ls)[0], 0)

    def test_main_blocks_pre_tool_when_dispatch_raises(self) -> None:
        self.addCleanup(os.umask, os.umask(0o022))
        for exc in (subprocess.TimeoutExpired("gate", 14), UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad"), KeyboardInterrupt()):
            with self.subTest(exc=type(exc).__name__), mock.patch.object(grok_hook, "dispatch_hook_event", side_effect=exc), \
                    mock.patch.object(sys, "stdin", io.StringIO("{}")), mock.patch.object(sys, "stdout", io.StringIO()) as out:
                self.assertEqual(grok_hook.main(["pre-tool"]), 2)
                self.assertEqual(json.loads(out.getvalue())["decision"], "block")


class TestDistributionsStoresAndDeeplink(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.addClassCleanup((tmp := tempfile.TemporaryDirectory()).cleanup)
        cls.rep = build_all_release_distributions(ROOT, output_dir=Path(tmp.name) / "dist")

    def test_existing_return_keys_are_intact_and_new_keys_added(self) -> None:
        self.assertLessEqual({"wheel", "sdist", "mcpb", "browser_mv3", "ide_and_raycast", "openai_plugin", "cleanliness", "raycast_store", "grok_plugin", "cursor_plugin"}, set(self.rep))
        self.assertTrue(self.rep["zero_symlinks_verified"] and self.rep["cleanliness"]["zero_symlinks_verified"])

    def test_vsix_ships_license_with_content_type_override(self) -> None:
        with zipfile.ZipFile(self.rep["ide_and_raycast"]["vscode_vsix_path"]) as zf:
            self.assertEqual((zf.read("extension/LICENSE"), "extension/CHANGELOG.md" in zf.namelist()), ((ROOT / "LICENSE").read_bytes(), True))
            ct = zf.read("[Content_Types].xml").decode("utf-8")
        self.assertIn('<Override PartName="/extension/LICENSE" ContentType="text/plain"/>', ct)
        pkg = _json(ROOT / "platforms/vscode_extension/package.json")
        self.assertTrue("Chat" in pkg["categories"] and pkg["homepage"].startswith("https://") and pkg["bugs"]["url"].startswith("https://"))

    def test_raycast_store_bundle_has_tsx_entries_over_unchanged_js(self) -> None:
        rc = ROOT / "platforms/raycast_extension"
        pkg = _json(rc / "package.json")
        with zipfile.ZipFile(self.rep["raycast_store"]["raycast_store_zip_path"]) as zf:
            names = set(zf.namelist())
            for cmd in pkg["commands"]:
                self.assertEqual(zf.read(f"src/js/{cmd['name']}.js"), (rc / "src" / f"{cmd['name']}.js").read_bytes())
                self.assertIn(f'from "./js/{cmd["name"]}.js"', zf.read(f"src/{cmd['name']}.tsx").decode("utf-8"))
            for tool in pkg["tools"]:
                self.assertEqual(zf.read(f"src/js/tools/{tool['name']}.js"), (rc / "src/tools" / f"{tool['name']}.js").read_bytes())
                self.assertIn(f'from "../js/tools/{tool["name"]}.js"', zf.read(f"src/tools/{tool['name']}.tsx").decode("utf-8"))
        self.assertTrue({"package.json", "tsconfig.json", "raycast-env.d.ts", "README.md", "CHANGELOG.md", "assets/icon.png"}.issubset(names))
        self.assertFalse(any(n.startswith("src/") and n.endswith(".js") and not n.startswith("src/js/") for n in names))
        self.assertTrue("allowJs" in _json(rc / "tsconfig.json")["compilerOptions"] and "{PR_MERGE_DATE}" in (rc / "CHANGELOG.md").read_text(encoding="utf-8"))

    def test_raycast_store_bundle_refuses_unsafe_entry_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            shutil.copytree(ROOT / "platforms/raycast_extension", ws / "platforms/raycast_extension")
            (ws / "governance").mkdir(), shutil.copyfile(ROOT / "governance/brand_tokens.json", ws / "governance/brand_tokens.json")
            pkg = _json(ROOT / "platforms/raycast_extension/package.json")
            for bad in ("../../escape", "Upper", "", 7):
                (ws / "platforms/raycast_extension/package.json").write_text(json.dumps({**pkg, "commands": [{"name": bad, "mode": "view"}]}), encoding="utf-8")
                with self.subTest(name=bad), self.assertRaises(ValueError):
                    build_raycast_store_submission_bundle(ws, ws)

    def test_grok_and_cursor_plugin_archives(self) -> None:
        with zipfile.ZipFile(self.rep["grok_plugin"]["grok_plugin_zip_path"]) as zf:
            g = set(zf.namelist())
            self.assertEqual([(zf.getinfo(s).external_attr >> 16) & 0o777 for s in ("scripts/hook_runner.py", "scripts/run_mcp_bridge.py")], [0o755, 0o755])
        self.assertTrue({"plugin.json", ".grok-plugin/plugin.json", ".mcp.json", "hooks/hooks.json", "scripts/hook_runner.py", "scripts/run_mcp_bridge.py", "README.md"}.issubset(g))
        with zipfile.ZipFile(self.rep["cursor_plugin"]["cursor_plugin_zip_path"]) as zf:
            c, c_mode = set(zf.namelist()), (zf.getinfo("scripts/run_mcp_bridge.py").external_attr >> 16) & 0o777
        self.assertTrue({".cursor-plugin/plugin.json", ".mcp.json", "scripts/run_mcp_bridge.py", "rules/compliahead-governance.mdc", "deeplink.json"}.issubset(c) and c_mode == 0o755)
        self.assertFalse(any(n.endswith((".pyc", "__init__.py")) for n in g | c))

    def test_cursor_deeplink_is_deterministic_and_decodes(self) -> None:
        doc = _json(CURSOR / "deeplink.json")
        self.assertEqual((doc["deeplink"].startswith("cursor://anysphere.cursor-deeplink/mcp/install?name=compliahead&config="), doc["config"]), (True, {"url": "https://compliahead.org/mcp"}))
        for link_key, cfg_key, name in (("deeplink", "config", "compliahead"), ("stdio_deeplink", "stdio_config", "compliahead-local"), ("deeplink_stdio", "config_stdio", "compliahead")):
            self.assertEqual(decode_cursor_mcp_install_deeplink(doc[link_key]), (name, doc[cfg_key]))
            self.assertEqual(cursor_mcp_install_deeplink(name, doc[cfg_key]), doc[link_key])
        for bad in ("cursor://evil/mcp/install?name=x&config=e30%3D", doc["deeplink"] + "&extra=1", doc["deeplink"] + "#frag", doc["deeplink"].replace("name=compliahead", "name=a%2F..%2Fb")):
            with self.assertRaises(ValueError): decode_cursor_mcp_install_deeplink(bad)

    def test_mcp_registry_server_json_and_2025_12_11_submission(self) -> None:
        d = _json(ROOT / "platforms/mcp_registry/server.json")
        self.assertTrue("compliahead" in d["name"].lower() and {"type": "streamable-http", "url": "https://compliahead.org/mcp"} in d["transports"])
        self.assertEqual(d["repository"], {"url": "https://github.com/jeffmichaeljohnson-tech/compliahead", "source": "github"})
        self.assertEqual((d["packages"][0]["registryType"], d["packages"][0]["identifier"]), ("pypi", "compliahead"))
        self.assertEqual(d["remotes"], [{"type": "streamable-http", "url": "https://compliahead.org/mcp"}])
        d = _json(ROOT / "platforms/mcp_registry/registry_submission.server.json")
        self.assertEqual(d["$schema"], "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json")
        self.assertEqual((d["name"], d["repository"]), ("org.compliahead/compliahead", {"url": "https://github.com/jeffmichaeljohnson-tech/compliahead", "source": "github"}))
        self.assertTrue(1 <= len(d["description"]) <= 100 and 1 <= len(d["title"]) <= 100)
        for pkg in d["packages"]:
            self.assertTrue({"registryType", "identifier", "transport"}.issubset(pkg))
            self.assertTrue(all(a["type"] == "positional" and "value" in a for a in pkg["runtimeArguments"]))
        self.assertTrue(all(r["type"] == "streamable-http" and r["url"].startswith("https://") for r in d["remotes"]))


class TestReleaseWorkflow(unittest.TestCase):
    text = WORKFLOW.read_text(encoding="utf-8")

    def _job(self, name: str) -> str:
        m = re.search(rf"^  {re.escape(name)}:\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)", self.text, re.M | re.S)
        return m.group(1) if m else self.fail(name)

    def test_triggers_permissions_jobs_oidc_staging_and_provenance(self) -> None:
        self.assertIn('  push:\n    tags: ["v*.*.*"]\n  workflow_dispatch:', self.text)
        self.assertIn("\npermissions:\n  contents: read\n", self.text)
        self.assertEqual(self.text.count("uses: actions/checkout@"), self.text.count("persist-credentials: false"))
        self.assertNotIn("${{ github.event.", self.text)
        self.assertNotIn("id-token", self.text.split("\njobs:\n", 1)[0])
        self.assertIn("os: [macos-latest, ubuntu-24.04, windows-latest]", self._job("build-tauri-desktop-bundles"))
        pub = self._job("publish-pypi-oidc")
        self.assertTrue("name: pypi" in pub and "    permissions:\n      id-token: write\n      contents: read\n" in pub)
        self.assertTrue("uses: pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086" in pub and "password:" not in pub)
        rel = self._job("github-release")
        self.assertTrue("uses: actions/attest-build-provenance@" in rel and "SHA256SUMS.txt" in rel)
        build = self._job("verify-and-build-distributions")
        # upload-artifact skips hidden directories, so archives are staged out of .nomos42_data before upload.
        self.assertTrue("python -I ./compliahead dist" in build and "find .nomos42_data/dist" in build and "path: release-dist/*" in build)
        self.assertTrue("uniq -d" in rel and "exit 1" in rel.split("uniq -d", 1)[1].split("find artifacts -type f -exec cp", 1)[0])


class TestZkShadowSqlAndEdge(unittest.TestCase):
    def test_sql_declares_worm_rls_and_definer_ingest(self) -> None:
        sql = SQL.read_text(encoding="utf-8")
        for needle in ("CREATE TABLE IF NOT EXISTS public.zk_shadow_nodes", "CREATE TABLE IF NOT EXISTS public.zk_device_watermarks", "WORM_IMMUTABLE_VIOLATION",
                       "BEFORE UPDATE OR DELETE ON public.zk_shadow_nodes", "ALTER TABLE public.zk_shadow_nodes ENABLE ROW LEVEL SECURITY", "471859200",
                       "ALTER TABLE public.zk_device_watermarks ENABLE ROW LEVEL SECURITY", "SECURITY DEFINER", "SET search_path = public", "p_seq_no <= v_last_seq", "TO service_role"):
            self.assertIn(needle, sql)

    @unittest.skipUnless(shutil.which("initdb") and shutil.which("pg_ctl") and shutil.which("psql"), "PostgreSQL binaries not installed")
    def test_sql_executes_on_a_throwaway_postgres(self) -> None:
        self.addCleanup(shutil.rmtree, tmp := Path(tempfile.mkdtemp(prefix="zkpg", dir="/tmp")), True)
        run = lambda *a, **k: subprocess.run(list(a), capture_output=True, text=True, timeout=60, check=False, **k)  # noqa: E731
        if (ib := run("initdb", "-D", str(tmp / "d"), "-U", "postgres", "--auth=trust")).returncode != 0 and "shmget" in ib.stderr:
            self.skipTest("PostgreSQL SYSV shmget blocked by OS sandbox")
        self.assertEqual(ib.returncode, 0, ib.stderr)
        started = run("pg_ctl", "-D", str(tmp / "d"), "-o", f"-c listen_addresses='' -k {tmp}", "-l", str(tmp / "log"), "-w", "start")
        self.assertEqual(started.returncode, 0, started.stderr)
        self.addCleanup(run, "pg_ctl", "-D", str(tmp / "d"), "-w", "-m", "fast", "stop")
        q = lambda s: run("psql", "-h", str(tmp), "-U", "postgres", "-qtA", "-v", "ON_ERROR_STOP=1", "-c", s)  # noqa: E731
        self.assertEqual(q("CREATE ROLE anon; CREATE ROLE authenticated; CREATE ROLE service_role BYPASSRLS;").returncode, 0)
        mig = run("psql", "-h", str(tmp), "-U", "postgres", "-q", "-v", "ON_ERROR_STOP=1", "-f", str(SQL))
        self.assertEqual(mig.returncode, 0, mig.stderr)
        h, m = "a" * 64, "d" * 64
        call = lambda node, seq: q(f"SET ROLE service_role; SELECT public.ingest_zk_shadow_node('{node}','dev-a',{seq},'{{}}','{m}',1,'18446744073709551616000',512)")  # noqa: E731
        self.assertEqual((json.loads(call(h, 2).stdout)["accepted"], json.loads(call(h, 2).stdout)["duplicate"]), (True, True))
        self.assertEqual(json.loads(call("b" * 64, 1).stdout)["error"], "STALE_DEVICE_EPOCH_SEQ")
        for stmt in ("UPDATE public.zk_shadow_nodes SET seq_no = 9", "DELETE FROM public.zk_shadow_nodes", "TRUNCATE public.zk_shadow_nodes"):
            self.assertIn("WORM_IMMUTABLE_VIOLATION", q(stmt).stderr)
        self.assertIn("permission denied", q("SET ROLE anon; SELECT count(*) FROM public.zk_shadow_nodes").stderr)
        self.assertIn("permission denied", q(f"SET ROLE authenticated; SELECT public.ingest_zk_shadow_node('{'c' * 64}','x',1,'{{}}','{m}',1,'1',256)").stderr)
        self.assertIn("permission denied", q(f"SET ROLE service_role; INSERT INTO public.zk_shadow_nodes VALUES ('{'f' * 64}','x',9,'{{}}','{m}',1,1,1)").stderr)
        parents = ",".join(f"'{c * 64}'" for c in "0123456789abcdef" * 20)
        self.assertTrue(json.loads(q(f"SET ROLE service_role; SELECT public.ingest_zk_shadow_node('{'e' * 64}','dev-a',3,ARRAY[{parents}],'{m}',1,'1',1)").stdout)["accepted"])
        self.assertGreater(int(q(f"SELECT payload_bytes FROM public.zk_shadow_nodes WHERE node_hash = '{'e' * 64}'").stdout), 320 * 64)
        self.assertEqual(q("SELECT count(*) FROM public.zk_shadow_nodes").stdout.strip(), "2")

    def test_edge_ts_locks_and_persistence_surface(self) -> None:
        ts = EDGE_TS.read_text(encoding="utf-8")
        for needle in ("export interface BraidEpochPayload", "export function resetEdgeShadowStateForTests(): void", "LOCAL_ONLY_SOVEREIGN_MODE",
                       "export async function handleBraidEpochSync(\n  req: Request,\n  clusterSecret: string\n)", "SOFT_CAP_RATIO = 0.80", "await req.text()", "BigInt(",
                       "export interface ShadowPersistenceStore", "export class SupabaseRestRpcStore", "export function createEdgeHttpHandler",
                       '"/rest/v1/rpc/ingest_zk_shadow_node"', "`https://${base.host}${RPC_PATH}`", "typeof denoRuntime.serve === \"function\""):
            self.assertIn(needle, ts)
        self.assertLess(ts.index("hmacSha256Hex(clusterSecret, nodeHash)"), ts.index("SOFT_CAP_RATIO) {"))
        self.assertLess(ts.index("export async function handleBraidEpochSync"), ts.index("export class SupabaseRestRpcStore"))

    @unittest.skipUnless(shutil.which("deno"), "deno not installed")
    def test_edge_handler_persists_rolls_back_and_caps_under_deno(self) -> None:
        harness = f"""
import {{ createEdgeHttpHandler, resetEdgeShadowStateForTests, SupabaseRestRpcStore }} from {json.dumps(EDGE_TS.as_uri())};
const S = "0123456789abcdef0123456789abcdef";
const hex = (b: ArrayBuffer) => Array.from(new Uint8Array(b)).map((x) => x.toString(16).padStart(2, "0")).join("");
async function node(seq: number) {{
  const c = `{{"device_epoch_seq":${{seq}},"device_id":"d","epoch_merkle_root":"${{"e".repeat(64)}}","events_rolled_up":1,"parent_hashes":[],"timestamp_ns":99}}`;
  const h = hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(c)));
  const k = await crypto.subtle.importKey("raw", new TextEncoder().encode(S), {{ name: "HMAC", hash: "SHA-256" }}, false, ["sign"]);
  const sig = hex(await crypto.subtle.sign("HMAC", k, new TextEncoder().encode(h)));
  return new Request("https://edge.invalid/", {{ method: "POST", body: c.slice(0, -1) + `,"node_hash":"${{h}}","hmac_sig":"${{sig}}"}}` }});
}}
let mode = "throw"; const saved: unknown[] = []; resetEdgeShadowStateForTests();
const h = createEdgeHttpHandler({{ clusterSecret: S, store: {{ async ingestNode(r: unknown) {{ if (mode === "throw") throw new Error("down");
  if (mode === "cap") return {{ accepted: false, operating_mode: "LOCAL_ONLY_SOVEREIGN_MODE" }}; saved.push(r); return {{ accepted: true }}; }} }} }});
const out = [(await h(await node(1))).status];
mode = "ok"; out.push((await h(await node(1))).status, (await h(await node(1))).status, saved.length);
mode = "cap"; out.push((await h(await node(2))).status);
out.push((await createEdgeHttpHandler({{ clusterSecret: S, store: null, requirePersistence: true }})(await node(3))).status);
const big = new ReadableStream({{ start(c) {{ c.enqueue(new Uint8Array(70000)); c.close(); }} }});
out.push((await h(new Request("https://edge.invalid/", {{ method: "POST", body: big, duplex: "half" }} as RequestInit))).status);
let release = () => {{}}; const held = new Promise<void>((r) => {{ release = r; }});
const slow = createEdgeHttpHandler({{ clusterSecret: S, store: {{ async ingestNode() {{ await held; return {{ accepted: true }}; }} }} }});
resetEdgeShadowStateForTests(); const first = slow(await node(7)); await new Promise((r) => setTimeout(r, 20));
out.push((await slow(await node(7))).status); release(); out.push((await first).status);
let err = ""; try {{ new SupabaseRestRpcStore("https://u:p@x.supabase.co", "k".repeat(40)); }} catch (e) {{ err = (e as Error).message; }}
console.log(JSON.stringify({{ out, err }}));
"""
        with tempfile.TemporaryDirectory() as tmp:
            (hp := Path(tmp) / "harness.ts").write_text(harness, encoding="utf-8")
            proc = subprocess.run(["deno", "run", "--no-remote", "--no-prompt", str(hp)], capture_output=True, text=True, timeout=120, cwd=tmp, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout), {"out": [503, 200, 200, 1, 429, 503, 413, 503, 200], "err": "SUPABASE_URL_MUST_BE_PLAIN_HTTPS"})


if __name__ == "__main__":
    unittest.main()
