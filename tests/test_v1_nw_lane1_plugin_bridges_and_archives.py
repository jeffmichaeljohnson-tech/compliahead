"""Next-wave Lane 1: portable stdio MCP bridges for the Grok, Cursor and Windsurf plugins, the Cursor `-I -m` deeplink and deterministic
plugin archives, proven from archives unpacked outside the repository (installed wheel, no runtime, symlinked or hardlinked checkouts)."""

import ast, hashlib, importlib.util, json, os, re, shutil, stat, subprocess, sys, tempfile, tomllib, unittest, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [] if str(ROOT) in sys.path else [str(ROOT)]

from engine import agent_config_scanner as acs  # noqa: E402
from engine.integrity_ledger import IMMUTABLE_PROTECTED_PREFIXES, is_immutable_protected_path  # noqa: E402
from mcp.nomos_mcp_server import MCP_TOOLS_SPEC  # noqa: E402
from scripts import category_b_domain_and_store_preflight as pre  # noqa: E402
from scripts.build_extension_archives import (  # noqa: E402
    build_cursor_plugin_archive, build_grok_plugin_archive, build_windsurf_plugin_archive, cursor_mcp_install_deeplink, decode_cursor_mcp_install_deeplink)
from scripts.build_release_distributions import build_all_release_distributions  # noqa: E402

inferred_anger_or_yelling: bool = False
PY = sys.executable
PLUGINS: dict[str, str] = {"grok": "grok_plugin", "cursor": "cursor_plugin", "windsurf": "windsurf_plugin"}
BUILDERS = {"grok": build_grok_plugin_archive, "cursor": build_cursor_plugin_archive, "windsurf": build_windsurf_plugin_archive}
BRIDGE = "scripts/run_mcp_bridge.py"
CODEX_BRIDGE = "platforms/codex_plugin/scripts/run_mcp_bridge.py"
WHEEL_MODULE = "compliahead_mcp.compliahead_mcp_server"
TOOL_NAMES = [t["name"] for t in MCP_TOOLS_SPEC]
STUDIO_URL = "http://localhost:8432/"
WS_KEYS = ("COMPLIAHEAD_WORKSPACE_ROOT", "COMPLIAHEAD_ROOT", "NOMOS_WORKSPACE_ROOT")
PLAINTEXT_RE = re.compile(r"\bhttp:/{2}(?!(?:localhost|127\.0\.0\.1|\[::1\])[:/])", re.IGNORECASE)
REQUESTS = "".join(json.dumps(r) + "\n" for r in (
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "lane1", "version": "1"}}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
))
SERVER_PARTS = ("mcp", "compliahead_mcp_server.py")
# Stand-in checkout server: names its checkout, echoes argv and exits with the last argument when it is a number.
MARKER_SERVER = ("import sys\nfrom pathlib import Path\n"
                 "sys.stdout.write(' '.join(['CHECKOUT_SERVER_RAN', Path(__file__).resolve().parents[1].name, *sys.argv[1:]]) + '\\n')\n"
                 "raise SystemExit(int(sys.argv[-1]) if sys.argv[-1].isdigit() else 0)\n")
OWNED_GROUPS: dict[str, str] = {
    "platforms/": "grok_plugin/scripts/run_mcp_bridge.py cursor_plugin/scripts/run_mcp_bridge.py windsurf_plugin/scripts/run_mcp_bridge.py "
                  "codex_plugin/scripts/run_mcp_bridge.py grok_plugin/.mcp.json cursor_plugin/.mcp.json windsurf_plugin/.mcp.json "
                  "cursor_plugin/deeplink.json grok_plugin/README.md cursor_plugin/README.md windsurf_plugin/README.md",
    "": "pyproject.toml scripts/build_extension_archives.py",
    "tests/": "test_v1_lane3_stores_ci_and_edge.py test_v1_wave2_lane3_catb_stores_and_windsurf.py test_v1_nw_lane1_plugin_bridges_and_archives.py",
}
OWNED: tuple[str, ...] = tuple(prefix + name for prefix, names in OWNED_GROUPS.items() for name in names.split())
LOC = {"scripts/build_extension_archives.py": 350, **{f"platforms/{d}/{BRIDGE}": 145 for d in (*PLUGINS.values(), "codex_plugin")}}
_json = lambda p: json.loads(Path(p).read_text(encoding="utf-8"))  # noqa: E731


def _umask_calls(nodes: list[ast.stmt]) -> int:
    return sum(isinstance(c, ast.Call) and getattr(c.func, "attr", "") == "umask" for n in nodes for c in ast.walk(n))


def _unpack(zip_path: Path, dest: Path) -> Path:
    """Extract regular entries only, keeping each entry's permission bits; refuses absolute, `..` and symlink entries."""
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            parts = info.filename.split("/")
            if info.filename.startswith("/") or ".." in parts or stat.S_ISLNK(info.external_attr >> 16):
                raise ValueError(f"unsafe archive entry: {info.filename}")
            if info.is_dir():
                continue
            target = dest.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(zf.read(info))
            os.chmod(target, ((info.external_attr >> 16) & 0o777) or 0o644)
    return dest


def _env(extra: dict[str, str] | None = None, path_prefix: Path | None = None) -> dict[str, str]:
    """Inherited environment without any workspace or Python path variable, plus `.mcp.json`'s own `env`."""
    env = {k: v for k, v in os.environ.items() if k not in (*WS_KEYS, "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP")}
    env.update({"PYTHONSAFEPATH": "1", "PYTHONNOUSERSITE": "1"})
    if path_prefix is not None:
        env["PATH"] = f"{path_prefix}{os.pathsep}{env.get('PATH', '')}"
    return {**env, **(extra or {})}


def _run(cmd: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, input=REQUESTS, capture_output=True, text=True, timeout=120, cwd=cwd, env=env, check=False)


class TestOwnedFilesAndBridgeSources(unittest.TestCase):
    def test_owned_files_are_regular_bounded_and_unprotected(self) -> None:
        self.assertEqual(len(OWNED), 16)
        for rel in OWNED:
            p = ROOT / rel
            with self.subTest(path=rel):
                self.assertIs(is_immutable_protected_path(rel, IMMUTABLE_PROTECTED_PREFIXES), False)
                self.assertTrue(p.is_file() and not p.is_symlink() and os.lstat(p).st_nlink == 1)
                text = p.read_text(encoding="utf-8")
                self.assertIsNone(PLAINTEXT_RE.search(text))
                self.assertTrue(rel.startswith("tests/") or not re.search(r"\b(?:convictions|kill_switch|master_slave|abort_child|nuke_database)\b", text))
                if rel.endswith(".py"):
                    self.assertLessEqual(len(text.splitlines()), LOC.get(rel, 380))

    def test_bridges_are_stdlib_only_neutral_755_and_umask_in_main_only(self) -> None:
        for rel in [f"platforms/{d}/{BRIDGE}" for d in PLUGINS.values()] + [CODEX_BRIDGE, "scripts/build_extension_archives.py"]:
            tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
            mains = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main"]
            with self.subTest(path=rel):
                self.assertEqual(_umask_calls([n for n in tree.body if n not in mains]), 0)
                self.assertEqual(_umask_calls(mains), 0 if rel.startswith("scripts/") else 1)
                flags = [n for n in tree.body if isinstance(n, ast.AnnAssign) and getattr(n.target, "id", "") == "inferred_anger_or_yelling"]
                self.assertEqual([ast.literal_eval(n.value) for n in flags], [False])
                if rel.startswith("platforms/"):
                    mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
                    mods |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
                    self.assertLessEqual(mods, set(sys.stdlib_module_names) | {"__future__"})
        for d in (*PLUGINS.values(), "codex_plugin"):
            if sys.platform != "win32": self.assertEqual(stat.S_IMODE(os.lstat(ROOT / "platforms" / d / BRIDGE).st_mode), 0o755, d)
        texts = {k: (ROOT / "platforms" / d / BRIDGE).read_text(encoding="utf-8") for k, d in PLUGINS.items()}
        bodies = {k: re.sub(r"(?:grok|cursor|windsurf)_plugin", "P", t).split('"""', 2)[2] for k, t in texts.items()}
        self.assertEqual(len(set(bodies.values())), 1)
        codex = (ROOT / CODEX_BRIDGE).read_text(encoding="utf-8")
        self.assertEqual((codex.count("--port 8432"), codex.count("8430")), (1, 0))


class TestConfigsDeeplinkReadmesAndPackaging(unittest.TestCase):
    def test_plugin_mcp_configs_use_the_bridge_and_scan_clean(self) -> None:
        for d in PLUGINS.values():
            rel = f"platforms/{d}/.mcp.json"
            text = (ROOT / rel).read_text(encoding="utf-8")
            servers = json.loads(text)["mcpServers"]
            with self.subTest(path=rel):
                self.assertEqual((servers["compliahead"]["command"], servers["compliahead"]["args"]), ("python3", ["-I", BRIDGE]))
                self.assertEqual(servers["compliahead-remote"], {"type": "streamable-http", "url": "https://compliahead.org/mcp"})
                self.assertEqual(acs.scan_mcp_and_hook_config_commands(text, rel), [])
                planted = text.replace(f'"{BRIDGE}"', '"-c", "import os"')  # control: the scanner can fail on this file
                self.assertNotEqual(acs.scan_mcp_and_hook_config_commands(planted, rel), [])

    def test_cursor_deeplink_is_deterministic_and_decodes(self) -> None:
        doc = _json(ROOT / "platforms/cursor_plugin/deeplink.json")
        self.assertEqual((doc["name"], doc["version"]), ("compliahead", "23.16.2"))
        self.assertEqual(doc["config_stdio"], {"command": "python3", "args": ["-I", "-m", WHEEL_MODULE]})
        self.assertEqual(doc["deeplink_stdio"], cursor_mcp_install_deeplink("compliahead", doc["config_stdio"]))
        self.assertEqual(doc["deeplink"], cursor_mcp_install_deeplink("compliahead", doc["config"]))
        self.assertEqual(decode_cursor_mcp_install_deeplink(doc["deeplink"]), ("compliahead", {"url": "https://compliahead.org/mcp"}))
        self.assertEqual(decode_cursor_mcp_install_deeplink(doc["deeplink_stdio"]), ("compliahead", doc["config_stdio"]))
        with self.assertRaises(ValueError):
            decode_cursor_mcp_install_deeplink(doc["deeplink_stdio"] + "&extra=1")

    def test_pyproject_package_data_and_readmes(self) -> None:
        data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]["package-data"]
        for d in PLUGINS.values():
            readme = (ROOT / "platforms" / d / "README.md").read_text(encoding="utf-8")
            with self.subTest(plugin=d):
                self.assertIn("scripts/*.py", data[f"platforms.{d}"])
                for needle in (f"python3 -I {BRIDGE}", f"-I -m {WHEEL_MODULE}", "compliahead ui --port 8432", STUDIO_URL):
                    self.assertIn(needle, readme)
                self.assertNotIn("nomos_mcp_server", readme)
                self.assertEqual(acs.scan_agent_instruction_file(readme, f"platforms/{d}/README.md"), [])


class TestArchivesAndStandaloneBridges(unittest.TestCase):
    """One build outside the repo: all release archives, the wheel unpacked into a copied venv and the three plugins unpacked bare."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.addClassCleanup((tmp := tempfile.TemporaryDirectory()).cleanup)
        cls.tmp = Path(os.path.realpath(tmp.name))
        if ROOT == cls.tmp or ROOT in cls.tmp.parents:
            raise RuntimeError("build directory must be outside the repository")
        cls.rep = build_all_release_distributions(ROOT, output_dir=cls.tmp / "dist")
        cls.plugin_dirs = {k: _unpack(Path(cls.rep[d][f"{d}_zip_path"]), cls.tmp / "unpacked" / k) for k, d in PLUGINS.items()}
        venv = cls.tmp / "venv"
        subprocess.run([PY, "-I", "-m", "venv", "--without-pip", "--copies", str(venv)], check=True, capture_output=True, timeout=180)
        cls.site = sorted(venv.rglob("site-packages"))[0]
        _unpack(Path(cls.rep["wheel"]["wheel_path"]), cls.site)
        cls.venv_bin = next(p for p in (venv / "bin", venv / "Scripts") if p.is_dir())
        cls.venv_py = str(next(p for p in (cls.venv_bin / "python3", cls.venv_bin / "python.exe") if p.is_file()))
        cls.scan_ws = cls.tmp / "scan_workspace"
        cls.scan_ws.mkdir()

    def _assert_serves(self, proc: subprocess.CompletedProcess) -> None:
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        out = {d.get("id"): d for d in (json.loads(line) for line in proc.stdout.splitlines() if line.strip())}
        self.assertEqual(sorted(out), [1, 2])
        self.assertEqual(out[1]["result"]["serverInfo"]["name"], "compliahead")
        names = [t["name"] for t in out[2]["result"]["tools"]]
        self.assertEqual(names, TOOL_NAMES)
        self.assertTrue(names and all(n.startswith("compliahead_") for n in names))

    def _assert_refused(self, proc: subprocess.CompletedProcess, code: str) -> dict:
        self.assertEqual((proc.returncode, proc.stdout), (2, ""), proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        lines = proc.stderr.splitlines()
        self.assertEqual(len(lines), 1, proc.stderr)
        doc = json.loads(lines[0])
        self.assertEqual((doc["status"], doc["error"], doc["studio_url"]), ("REFUSED", code, STUDIO_URL))
        self.assertEqual([o for o in doc["options"] if "compliahead ui --port 8432" in o and STUDIO_URL in o], [doc["options"][1]])
        self.assertTrue(Path(doc["interpreter"]).is_absolute())
        return doc

    def _checkout(self, name: str, server: str | None = None) -> Path:
        (root := self.tmp / name / "mcp").mkdir(parents=True)
        if server is not None:
            (root / "compliahead_mcp_server.py").write_text(server, encoding="utf-8")
        return root.parent

    def test_archives_ship_the_bridge_755_and_rebuild_byte_identical(self) -> None:
        again = self.tmp / "dist_again"
        again.mkdir()
        for k, d in PLUGINS.items():
            zip_path = Path(self.rep[d][f"{d}_zip_path"])
            with zipfile.ZipFile(zip_path) as zf, self.subTest(plugin=k):
                self.assertEqual((zf.getinfo(BRIDGE).external_attr >> 16) & 0o777, 0o755)
                self.assertEqual(zf.read(BRIDGE), (ROOT / "platforms" / d / BRIDGE).read_bytes())
                self.assertFalse(any(n.endswith((".pyc", "__init__.py")) or "/__pycache__/" in n for n in zf.namelist()))
            rebuilt = BUILDERS[k](ROOT, again)[f"{d}_zip_sha256"]
            self.assertEqual(rebuilt, hashlib.sha256(zip_path.read_bytes()).hexdigest())
        with zipfile.ZipFile(self.rep["wheel"]["wheel_path"]) as zf:
            names = set(zf.namelist())
        self.assertLessEqual({"compliahead_mcp/compliahead_mcp_server.py", *(f"platforms/{d}/{BRIDGE}" for d in PLUGINS.values())}, names)
        rep = pre.run_store_submission_preflight(ROOT, self.tmp / "dist")
        self.assertEqual((rep["passed"], rep["failures"]), (True, {}))

    def test_archive_builders_refuse_a_plugin_without_the_bridge(self) -> None:
        for k, d in PLUGINS.items():
            ws = self.tmp / f"ws_missing_{k}"
            shutil.copytree(ROOT / "platforms" / d, ws / "platforms" / d, ignore=shutil.ignore_patterns("__pycache__"))
            (ws / "governance").mkdir()
            shutil.copyfile(ROOT / "governance/brand_tokens.json", ws / "governance/brand_tokens.json")
            (ws / "dist").mkdir()
            self.assertIn(f"{d}_zip_path", BUILDERS[k](ws, ws / "dist"))  # control: the intact copy builds
            (ws / "platforms" / d / BRIDGE).unlink()
            with self.subTest(plugin=k), self.assertRaisesRegex(FileNotFoundError, re.escape(BRIDGE)):
                BUILDERS[k](ws, ws / "dist")

    def test_unpacked_plugins_serve_initialize_and_tools_list_from_the_installed_wheel(self) -> None:
        self.assertEqual([p for root_dir in (self.tmp / "dist", self.tmp / "unpacked", self.scan_ws) for p in root_dir.rglob("*") if p.is_symlink()], [])
        for k, plugin_dir in self.plugin_dirs.items():
            cfg = _json(plugin_dir / ".mcp.json")["mcpServers"]["compliahead"]
            exe = shutil.which(cfg["command"], path=str(self.venv_bin)) or self.venv_py
            with self.subTest(plugin=k):
                self.assertEqual([p for p in plugin_dir.rglob("*") if p.name in ("compliahead_mcp_server.py", "nomos_mcp_server.py")], [])
                if sys.platform != "win32": self.assertEqual(stat.S_IMODE(os.lstat(plugin_dir / BRIDGE).st_mode), 0o755)
                env = _env({**cfg["env"], "COMPLIAHEAD_WORKSPACE_ROOT": str(self.scan_ws)}, path_prefix=self.venv_bin)
                self._assert_serves(_run([exe, *cfg["args"]], plugin_dir, env))
                self._assert_serves(_run([exe, BRIDGE], plugin_dir, env))  # started without -I: re-runs itself isolated
                installed = self.site / "platforms" / PLUGINS[k] / BRIDGE  # the copy the wheel itself installs
                self._assert_serves(_run([self.venv_py, "-I", str(installed)], self.scan_ws, env))
        stdio = _json(self.plugin_dirs["cursor"] / "deeplink.json")["config_stdio"]  # the command the Cursor deeplink installs
        exe = shutil.which(stdio["command"], path=str(self.venv_bin)) or self.venv_py
        self._assert_serves(_run([str(exe), *stdio["args"]], self.scan_ws, _env(path_prefix=self.venv_bin)))

    def test_without_checkout_or_wheel_the_bridge_refuses_deterministically(self) -> None:
        if importlib.util.find_spec("compliahead_mcp") is not None:
            self.skipTest("a compliahead wheel is installed for this interpreter; the no-runtime case cannot be produced")
        for k, plugin_dir in self.plugin_dirs.items():
            cfg = _json(plugin_dir / ".mcp.json")["mcpServers"]["compliahead"]
            with self.subTest(plugin=k):
                first = _run([PY, *cfg["args"]], plugin_dir, _env(cfg["env"]))
                doc = self._assert_refused(first, "COMPLIAHEAD_RUNTIME_NOT_FOUND")
                self.assertEqual(doc["bridge"], f"platforms/{PLUGINS[k]}/{BRIDGE}")
                self.assertEqual(_run([PY, *cfg["args"]], plugin_dir, _env(cfg["env"])).stderr, first.stderr)
                # Started without -I, a wheel on PYTHONPATH is visible to the bridge but not to its -I server: still refused cleanly.
                self._assert_refused(_run([PY, BRIDGE], plugin_dir, _env({**cfg["env"], "PYTHONPATH": str(self.site)})), "COMPLIAHEAD_RUNTIME_NOT_FOUND")

    def test_workspace_checkout_runs_and_symlinked_or_hardlinked_checkouts_are_refused(self) -> None:
        good, other = self._checkout("checkout_good", MARKER_SERVER), self._checkout("checkout_other", MARKER_SERVER)
        bridge = str(self.plugin_dirs["windsurf"] / BRIDGE)
        w_key, r_key = "COMPLIAHEAD_WORKSPACE_ROOT", "COMPLIAHEAD_ROOT"
        # Controls: a regular checkout runs, argv and the exit code pass through, and COMPLIAHEAD_ROOT wins, as in the server.
        for env, want in (({w_key: good}, "checkout_good"), ({r_key: good}, "checkout_good"), ({r_key: other, w_key: good}, "checkout_other")):
            for flags in (["-I"], []):
                proc = subprocess.run([PY, *flags, bridge, "--probe", "7"], capture_output=True, text=True, timeout=60,
                                      env=_env({k: str(v) for k, v in env.items()}), check=False)
                self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (7, f"CHECKOUT_SERVER_RAN {want} --probe 7\n", ""), (env, flags))
        if os.name == "posix":  # the server replaces the bridge process: same PID, so client signals reach the server directly
            pid_ws = self._checkout("checkout_pid", "import os\nprint(os.getpid())\n")
            for flags in (["-I"], []):
                child = subprocess.Popen([PY, *flags, bridge], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, env=_env({w_key: str(pid_ws)}))
                self.assertEqual(int(child.communicate(timeout=60)[0]), child.pid, flags)
        (link_root := self.tmp / "checkout_link").symlink_to(good, target_is_directory=True)
        (self.tmp / "checkout_mcp_link").mkdir()
        (self.tmp / "checkout_mcp_link/mcp").symlink_to(good / "mcp", target_is_directory=True)
        (link_file := self._checkout("checkout_file_link")).joinpath(*SERVER_PARTS).symlink_to(good.joinpath(*SERVER_PARTS))
        (src := self.tmp / "hardlink_source.py").write_text(MARKER_SERVER, encoding="utf-8")
        os.link(src, (hard := self._checkout("checkout_hardlink")).joinpath(*SERVER_PARTS))
        cases = [({w_key: link_root}, f"WORKSPACE_ROOT_IS_SYMLINK:{w_key}"), ({r_key: link_root}, f"WORKSPACE_ROOT_IS_SYMLINK:{r_key}"),
                 ({w_key: link_root / "mcp" / ".."}, f"WORKSPACE_ROOT_IS_SYMLINK:{w_key}"),  # `..` cannot hide a symlinked root
                 ({r_key: good, w_key: link_root}, f"WORKSPACE_ROOT_IS_SYMLINK:{w_key}"),  # a symlink in any set variable is refused
                 ({w_key: self.tmp / "checkout_mcp_link"}, "WORKSPACE_CHECKOUT_SYMLINK"),
                 ({w_key: link_file}, "WORKSPACE_SERVER_NOT_REGULAR_FILE"), ({r_key: hard}, "WORKSPACE_SERVER_NOT_REGULAR_FILE")]
        for env, code in cases:
            for py in (PY, self.venv_py):  # refused with and without an installed wheel
                with self.subTest(env=env, python=py):
                    proc = _run([py, "-I", bridge], self.scan_ws, _env({k: str(v) for k, v in env.items()}))
                    self._assert_refused(proc, code)
                    self.assertNotIn("CHECKOUT_SERVER_RAN", proc.stdout + proc.stderr)

    def test_repository_checkout_bridges_serve_from_their_own_repo(self) -> None:
        for k, d in PLUGINS.items():
            with self.subTest(plugin=k):
                self._assert_serves(_run([PY, "-I", str(ROOT / "platforms" / d / BRIDGE)], self.scan_ws, _env({"COMPLIAHEAD_WORKSPACE_ROOT": str(self.scan_ws)})))


if __name__ == "__main__":
    unittest.main()
