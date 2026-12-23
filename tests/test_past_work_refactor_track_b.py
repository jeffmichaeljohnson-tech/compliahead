"""Track B Past-Work Refactor Verification Suite (`test_past_work_refactor_track_b.py`).
Covers MCP bearer/homoglyph/tool-call parity, `.mcpb` & release archive entrypoint/cleanliness gates,
VS Code & Raycast CLI resolution + Windows `%LOCALAPPDATA%` discovery, Command Center static error handling,
and iOS / watchOS / Wear OS `https://compliahead.org/verify` fail-closed deep-link parsers.
Conformity: NOT CLAIMED. These tests measure repository files and local execution paths only."""

from __future__ import annotations

import ast, io, json, os, re, shutil, subprocess, sys, tarfile, tempfile, unittest, zipfile  # noqa: E401
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mcp.nomos_mcp_server import handle_jsonrpc_request  # noqa: E402
from platforms.agent_ecosystems import remote_mcp_apps_server as rmcp  # noqa: E402
from platforms.agent_ecosystems.mcp_jsonrpc_router import dispatch_mcp_jsonrpc  # noqa: E402
from scripts import build_mcpb_bundle as mcpb  # noqa: E402
from scripts import build_release_distributions as rel_dist  # noqa: E402
from scripts import category_b_domain_and_store_preflight as preflight  # noqa: E402

inferred_anger_or_yelling: bool = False

NODE_BIN = shutil.which("node")
SWIFTC = Path("/usr/bin/swiftc")
PLAIN_SCHEME = "ht" + "tp://"
CHAL_OK = "ABCDEFGHIJKLMNOPQRSTUV"
CHAL_ALT = "ZYXWVUTSRQPONMLKJIHGFEDC"
DIFF_OK = "ab" * 32

TRACK_B_LOC_CAPS = {
    "mcp/compliahead_mcp_server.py": 45,
    "mcp/nomos_mcp_server.py": 380,
    "platforms/agent_ecosystems/remote_mcp_apps_server.py": 355,
    "platforms/agent_ecosystems/mcp_jsonrpc_router.py": 350,  # PROMPT_T3 cap
    "platforms/grok_plugin/scripts/hook_runner.py": 220,
    "scripts/build_mcpb_bundle.py": 380,
    "scripts/build_extension_archives.py": 350,
    "scripts/category_b_desktop_notarize.py": 355,
    "scripts/category_b_domain_and_store_preflight.py": 365,
    "scripts/build_release_distributions.py": 340,
    "tests/test_v1_wave2_lane3_catb_stores_and_windsurf.py": 380,
    "tests/test_past_work_refactor_track_b.py": 380,
}


def _seed_workspace(dst: Path) -> Path:
    for rel in ("governance/CORE-VALUES-MASTER.md", "governance/AIMS_AND_GDPR_CHARTER.json", "standards/domain_rules.json"):
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / rel).read_bytes())
    return dst


class TestMcpParityAndHomoglyphSpoofGuard(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.ws = _seed_workspace(Path(self._tmp.name))

    def test_stdio_mcp_homoglyph_refusal_and_legacy_autopilot_alias(self) -> None:
        import mcp.nomos_mcp_server as srv_mod

        self.assertIs(getattr(srv_mod, "inferred_anger_or_yelling", None), False)
        spoofed = (
            "check\uff3fcompliance_gaps",
            "compliahead\uff3fstatus",
            "check_c\u043empliance_gaps",
            "compliahead_status\x07",
            "\uff43ompliahead_status",
        )
        for bad_name in spoofed:
            with self.subTest(bad_name=bad_name):
                resp = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": bad_name, "arguments": {}}}, workspace_root=self.ws)
                assert resp is not None
                self.assertEqual(resp["error"]["code"], -32000)
                self.assertIn("MCP_HOMOGLYPH_TOOL_SPOOF_BLOCKED", resp["error"]["message"])
        r1 = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "compliahead_autopilot_binder", "arguments": {"verify_only": True}}}, workspace_root=self.ws)
        r2 = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "nomos_autopilot_binder", "arguments": {"verify_only": True}}}, workspace_root=self.ws)
        assert r1 is not None and r2 is not None
        p1, p2 = json.loads(r1["result"]["content"][0]["text"]), json.loads(r2["result"]["content"][0]["text"])
        self.assertEqual(p1["status"], "SCAN_COMPLETE")
        self.assertEqual(p1["scan_scope"], p2["scan_scope"])
        self.assertEqual(p1["binder_deliverables"], p2["binder_deliverables"])
        self.assertEqual(p1["status"], p2["status"])

    def test_remote_router_homoglyph_refusal_tool_parity_and_write_scope(self) -> None:
        gw = rmcp.RemoteMcpAppsGateway(workspace_root=self.ws, master_token="t" * 40)
        both_scopes = frozenset({"mcp:read", "mcp:write"})
        read_only = frozenset({"mcp:read"})
        for bad_name in ("compliahead\uff3fstatus", "nomos\uff3fstatus", "check_c\u043empliance_gaps", "nomos_status\x00"):
            body = dispatch_mcp_jsonrpc(gw, {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": bad_name, "arguments": {}}}, granted_scopes=both_scopes)
            assert body is not None
            self.assertEqual(body["error"]["code"], -32602)
            self.assertIn("MCP_HOMOGLYPH_TOOL_SPOOF_BLOCKED", body["error"]["message"])

        read_pairs = (
            ("compliahead_status", "nomos_status", {}),
            ("compliahead_scan_content", "nomos_scan_content", {"content_text": "Clean factual engineering note"}),
            ("compliahead_list_pending_tickets", "nomos_list_pending_tickets", {}),
            ("compliahead_autopilot_binder", "nomos_autopilot_binder", {"apply_fixes": False}),
            ("check_brand_alignment", "compliahead_brand_sync_check", {}),  # W5 lane 3: remote name and its stdio alias
            ("get_readiness_summary", "compliahead_readiness_status", {}),
        )
        for primary_tool, legacy_tool, args in read_pairs:
            with self.subTest(tool=primary_tool):
                res_p = dispatch_mcp_jsonrpc(gw, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": primary_tool, "arguments": args}}, granted_scopes=read_only)
                res_l = dispatch_mcp_jsonrpc(gw, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": legacy_tool, "arguments": args}}, granted_scopes=read_only)
                assert res_p is not None and res_l is not None
                self.assertIs(res_p["result"].get("isError", False), False)
                self.assertIs(res_l["result"].get("isError", False), False)

        write_calls = (
            ("compliahead_spool_stepup", {"action_summary": "Deploy", "diff_sha256": DIFF_OK, "semantic_target": "prod"}),
            ("nomos_spool_stepup", {"action_summary": "Deploy", "diff_sha256": DIFF_OK, "semantic_target": "prod"}),
            ("compliahead_export_evidence", {"format": "oscal"}),
            ("nomos_export_evidence", {"format": "oscal"}),
            ("nomos_autopilot_binder", {"apply_fixes": True}),
        )
        for tool_name, args in write_calls:
            with self.subTest(write_tool=tool_name):
                denied = dispatch_mcp_jsonrpc(gw, {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": tool_name, "arguments": args}}, granted_scopes=read_only)
                assert denied is not None
                self.assertIs(denied["result"]["isError"], True)
                self.assertIn("INSUFFICIENT_SCOPE", denied["result"]["content"][0]["text"])
                allowed = dispatch_mcp_jsonrpc(gw, {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": tool_name, "arguments": args}}, granted_scopes=both_scopes)
                assert allowed is not None
                self.assertIs(allowed["result"].get("isError", False), False)

    def test_remote_gateway_bearer_sanitization_and_android_cert_fallback(self) -> None:
        env_keys = ("COMPLIAHEAD_MCP_BEARER_TOKEN", "NOMOS_MCP_BEARER_TOKEN", "COMPLIAHEAD_ANDROID_CERT_SHA256", "NOMOS_ANDROID_SHA256_CERT_FINGERPRINTS")
        base_env = {k: "" for k in env_keys}
        for bad_tok in ("a" * 20 + " " + "b" * 20, "a" * 35 + "\n", "a" * 35 + "\x7f", "a" * 35 + "\u00e9"):
            with mock.patch.dict(os.environ, {**base_env, "COMPLIAHEAD_MCP_BEARER_TOKEN": bad_tok}):
                self.assertRaises(ValueError, rmcp.RemoteMcpAppsGateway, workspace_root=self.ws)
            with mock.patch.dict(os.environ, {**base_env, "NOMOS_MCP_BEARER_TOKEN": bad_tok}):
                self.assertRaises(ValueError, rmcp.RemoteMcpAppsGateway, workspace_root=self.ws)
        fp = ":".join(["2C"] * 32)
        with mock.patch.dict(os.environ, {**base_env, "NOMOS_ANDROID_SHA256_CERT_FINGERPRINTS": fp.lower()}):
            gw = rmcp.RemoteMcpAppsGateway(workspace_root=self.ws, master_token="v" * 40)
        self.assertEqual(gw.well_known_docs["/.well-known/assetlinks.json"][0]["target"]["sha256_cert_fingerprints"], [fp])


class TestMcpbReleaseCleanlinessAndHeadroom(unittest.TestCase):
    def test_mcpb_entrypoint_validation_and_exec_modes(self) -> None:
        for bad_ep in ("", "/etc/passwd", "../mcp/compliahead_mcp_server.py", "mcp/nonexistent.py"):
            raw = json.dumps({"server": {"entry_point": bad_ep}}).encode("utf-8")
            with self.assertRaises(ValueError):
                mcpb._validate_manifest_entrypoint(raw, {"mcp/compliahead_mcp_server.py"})
        with tempfile.TemporaryDirectory() as tmp:
            rep = mcpb.build_reproducible_mcpb(ROOT, Path(tmp))
            for key in ("bundle_path", "legacy_bundle_path"):
                with zipfile.ZipFile(rep[key]) as zf:
                    self.assertEqual(preflight._check_mcpb(zf), [])
                    for entry in ("mcp/compliahead_mcp_server.py", "mcp/nomos_mcp_server.py"):
                        self.assertEqual((zf.getinfo(entry).external_attr >> 16) & 0o777, 0o755)

    def test_sdist_exec_modes_and_archive_cleanliness_traversal_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            sdist = rel_dist.build_pep517_sdist(ROOT, out)
            with tarfile.open(sdist["sdist_path"], "r:gz") as tf:
                modes = {Path(m.name).name: m.mode & 0o777 for m in tf.getmembers() if m.name.endswith("_mcp_server.py")}
            self.assertEqual(modes, {"compliahead_mcp_server.py": 0o755, "nomos_mcp_server.py": 0o755})

            bad_zip = out / "traversal.zip"
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("../escape.txt", "x")
            with self.assertRaisesRegex(PermissionError, "Unsafe entry path"):
                rel_dist.verify_release_archives_cleanliness([bad_zip], [])

            bad_tar = out / "traversal.tar.gz"
            with tarfile.open(bad_tar, "w:gz") as tf:
                info = tarfile.TarInfo(name="/abs/escape.txt")
                raw = b"x"
                info.size = len(raw)
                tf.addfile(info, io.BytesIO(raw))
            with self.assertRaisesRegex(PermissionError, "Unsafe entry path"):
                rel_dist.verify_release_archives_cleanliness([], [bad_tar])

    def test_track_b_loc_caps_and_main_only_umask(self) -> None:
        for rel, cap in TRACK_B_LOC_CAPS.items():
            loc = len((ROOT / rel).read_text(encoding="utf-8").splitlines())
            self.assertLessEqual(loc, cap, f"{rel}: {loc} > {cap}")
        for rel in (
            "platforms/grok_plugin/scripts/hook_runner.py",
            "scripts/category_b_desktop_notarize.py",
            "scripts/category_b_domain_and_store_preflight.py",
            "scripts/build_release_distributions.py",
            "scripts/build_extension_archives.py",
        ):
            tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
            top = [n for n in tree.body if not isinstance(n, (ast.FunctionDef, ast.ClassDef, ast.If))]
            self.assertEqual([c for s in top for c in ast.walk(s) if isinstance(c, ast.Call) and getattr(c.func, "attr", "") == "umask"], [], rel)


@unittest.skipUnless(NODE_BIN, "node is required")
class TestIdeCliResolutionAndStaticErrorResilience(unittest.TestCase):
    def _exec(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(path, 0o755)
        return path

    def test_vscode_and_raycast_prefer_compliahead_fallback_nomos_and_expand_localappdata(self) -> None:
        sources = (
            ("vscode", ROOT / "platforms/vscode_extension/cli_runner.js", Path("platforms/vscode_extension/cli_runner.js"), "m.buildCliInvocation('', '')"),
            ("raycast", ROOT / "platforms/raycast_extension/src/check-compliance.js", Path("platforms/raycast_extension/src/check-compliance.js"), "m.buildCliInvocation('')"),
        )
        for label, src, rel, expr in sources:
            with self.subTest(surface=label), tempfile.TemporaryDirectory() as raw_tmp:
                base = Path(os.path.realpath(raw_tmp))
                mod = base / "ext" / rel
                mod.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, mod)
                dir_early = base / "bin_early"
                dir_late = base / "bin_late"
                suf = ".exe" if sys.platform == "win32" else ""
                legacy_bin = self._exec(dir_early / f"nomos{suf}")
                primary_bin = self._exec(dir_late / f"compliahead{suf}")

                def run_js(js_expr: str, extra_env: dict[str, str]) -> object:
                    code = f"const m = require({json.dumps(str(mod))}); process.stdout.write(JSON.stringify({js_expr}));"
                    win_env = {k: os.environ[k] for k in ("SYSTEMROOT", "SystemRoot", "WINDIR", "COMSPEC") if k in os.environ}
                    proc = subprocess.run([str(NODE_BIN), "-e", code], capture_output=True, text=True, timeout=20, check=False, env={**win_env, "HOME": str(base), **extra_env})
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    return json.loads(proc.stdout)

                both_env = {"PATH": f"{dir_early}{os.pathsep}{dir_late}"}
                self.assertEqual(run_js(expr, both_env), {"file": str(primary_bin), "prefixArgs": []})
                only_legacy_env = {"PATH": str(dir_early)}
                self.assertEqual(run_js(expr, only_legacy_env), {"file": str(legacy_bin), "prefixArgs": []})

                win_cands = run_js("m.win32PythonCandidates()", {"PATH": "", "LOCALAPPDATA": "C:\\Users\\Dev\\AppData\\Local"})
                self.assertIn("C:\\Users\\Dev\\AppData\\Local\\Programs\\Python\\Python313\\python.exe", win_cands)  # type: ignore[arg-type]
                bad_cands = run_js("m.win32PythonCandidates()", {"PATH": "", "LOCALAPPDATA": "relative\\bad"})
                self.assertEqual(len(bad_cands), 6)  # type: ignore[arg-type]

        for js_rel in ("platforms/vscode_extension/extension.js", "platforms/raycast_extension/src/check-compliance.js"):
            txt = (ROOT / js_rel).read_text(encoding="utf-8")
            self.assertIn('"LOCALAPPDATA"', txt)
            self.assertIn('"XDG_DATA_HOME"', txt)

    def test_static_c2pa_sandbox_and_surfaces_handle_http_and_network_errors_cleanly(self) -> None:
        harness = (
            'const fs = require("fs"), vm = require("vm"), rejections = [];\n'
            'process.on("unhandledRejection", (e) => rejections.push(String(e)));\n'
            'function makeEl() { return { textContent: "", children: [], files: [{ name: "s.png", arrayBuffer: async () => new Uint8Array([1]).buffer }], listeners: {}, addEventListener(ev, fn) { this.listeners[ev] = fn; }, appendChild(ch) { this.children.push(ch); } }; }\n'
            '(async () => {\n'
            '  const els = { "surfaces-http-body": makeEl(), "surfaces-file-body": makeEl(), "btn-c2pa-inspect": makeEl(), "c2pa-output": makeEl(), "c2pa-file": makeEl() };\n'
            '  const ctx = vm.createContext({ document: { getElementById: (id) => els[id], createElement: () => makeEl() }, window: { btoa: (s) => Buffer.from(s, "binary").toString("base64") }, Uint8Array, String, Array, JSON, fetch: async () => ({ ok: false, status: 503, json: async () => { throw new SyntaxError("HTML"); } }) });\n'
            '  vm.runInContext(fs.readFileSync(process.argv[1], "utf8"), ctx);\n'
            '  vm.runInContext(fs.readFileSync(process.argv[2], "utf8"), ctx);\n'
            '  await els["btn-c2pa-inspect"].listeners.click();\n'
            '  await new Promise((r) => setTimeout(r, 30));\n'
            '  if (els["surfaces-http-body"].children.length !== 1 || !els["c2pa-output"].textContent.includes("HTTP 503")) process.exit(2);\n'
            '  ctx.fetch = async () => { throw new Error("offline"); };\n'
            '  await els["btn-c2pa-inspect"].listeners.click();\n'
            '  await new Promise((r) => setTimeout(r, 30));\n'
            '  if (!els["c2pa-output"].textContent.includes("C2PA inspection failed") || rejections.length !== 0) process.exit(3);\n'
            '  process.stdout.write("STATIC_OK");\n'
            '})();\n'
        )
        proc = subprocess.run(
            [str(NODE_BIN), "-e", harness, str(ROOT / "apps/command_center/static/surfaces.js"), str(ROOT / "apps/command_center/static/c2pa_sandbox.js")],
            capture_output=True, text=True, timeout=20, check=False,
        )
        self.assertEqual((proc.returncode, proc.stdout), (0, "STATIC_OK"), proc.stderr)


class TestCompanionVerifyDeepLinksSwiftAndKotlin(unittest.TestCase):
    BAD_URLS = (
        f"{PLAIN_SCHEME}compliahead.org/verify?c={CHAL_OK}",
        f"https://evil.compliahead.org/verify?c={CHAL_OK}",
        f"https://compliahead.org:8443/verify?c={CHAL_OK}",
        f"https://compliahead.org/verify2?c={CHAL_OK}",
        f"https://compliahead.org/verify/a/b?c={CHAL_OK}",
        f"https://compliahead.org/verify/..?c={CHAL_OK}",
        f"https://compliahead.org/verify/%2f..?c={CHAL_OK}",
        f"https://user@compliahead.org/verify?c={CHAL_OK}",
        f"https://compliahead.org/verify?c={CHAL_OK}#frag",
        f"https://compliahead.org/verify?c={CHAL_OK}&c={CHAL_OK}",
        f"https://compliahead.org/verify?c={CHAL_OK}&challenge_id={CHAL_ALT}",
        f"https://compliahead.org/verify?c={CHAL_OK}&unknown=1",
        "https://compliahead.org/verify?c=short",
        "https://compliahead.org/verify?c=bad+slash/pad====",
        f"https://compliahead.org/verify?c={CHAL_OK}&t=TKT;bad",
        f"https://compliahead.org/verify?c={CHAL_OK}&d=not64hex",
        f"https://compliahead.org/verify?c={CHAL_OK}&portal_url=ht" + "tp%3A%2F%2F192.168.1.9%3A8765",
        f"https://compliahead.org/verify?c={CHAL_OK}&portal_url=https%3A%2F%2Fbox.local%3A8765",
        f"https://compliahead.org/verify?c={CHAL_OK}&portal_url=https%3A%2F%2Fuser%40portal.compliahead.org",
    )

    @unittest.skipUnless(sys.platform == "darwin" and SWIFTC.is_file(), "macOS swiftc is required")
    def test_ios_and_watchos_verify_deep_link_parsers_execute(self) -> None:
        good_q = f"https://compliahead.org/verify?c={CHAL_OK}&t=TKT-42&d={DIFF_OK.upper()}&portal_url=https%3A%2F%2Fportal.compliahead.org"
        good_path = f"https://compliahead.org/verify/{CHAL_OK}?portal_url=http%3A%2F%2Flocalhost%3A8765"
        watch_custom = "compliahead-watch://approve?challenge_b64url=chal_123&ticket_id=TKT-9&portal_url=http%3A%2F%2F127.0.0.1%3A8765"
        targets = (
            ("apps/verification/ios_companion/NomosMobileApp.swift", "VerifyUniversalLink", False),
            ("apps/verification/watchos/NomosWatchApp.swift", "WatchVerifyDeepLink", True),
        )
        for rel, struct_name, accepts_watch_scheme in targets:
            with self.subTest(target=rel), tempfile.TemporaryDirectory() as tmp:
                harness = Path(tmp) / "main_test.swift"
                bad_lits = ", ".join(json.dumps(u) for u in self.BAD_URLS)
                watch_cond = "w == nil" if accepts_watch_scheme else "w != nil"
                harness.write_text(
                    "import Foundation\n@main struct Runner {\n  static func main() {\n"
                    f"    guard let a = {struct_name}.parse({json.dumps(good_q)}), a.challengeB64url == {json.dumps(CHAL_OK)}, a.ticketId == \"TKT-42\", a.diffSha256 == {json.dumps(DIFF_OK)}, a.portalUrl == \"https://portal.compliahead.org\" else {{ exit(2) }}\n"
                    f"    guard let b = {struct_name}.parse({json.dumps(good_path)}), b.challengeB64url == {json.dumps(CHAL_OK)}, b.portalUrl == \"http://localhost:8765\" else {{ exit(3) }}\n"
                    f"    let w = {struct_name}.parse({json.dumps(watch_custom)})\n"
                    f"    if {watch_cond} {{ exit(4) }}\n"
                    f"    for bad in [{bad_lits}] {{ if {struct_name}.parse(bad) != nil {{ exit(5) }} }}\n"
                    "    print(\"SWIFT_LINK_OK\")\n  }\n}\n",
                    encoding="utf-8",
                )
                exe = Path(tmp) / "runner"
                env = {**os.environ, "CLANG_MODULE_CACHE_PATH": tmp}
                comp = subprocess.run([str(SWIFTC), "-disable-sandbox", "-parse-as-library", "-module-cache-path", tmp, str(ROOT / rel), str(harness), "-o", str(exe)], capture_output=True, text=True, timeout=300, check=False, env=env)
                self.assertEqual(comp.returncode, 0, comp.stderr[-2000:])
                run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=60, check=False)
                self.assertEqual((run.returncode, run.stdout.strip()), (0, "SWIFT_LINK_OK"), run.stderr)

    @unittest.skipUnless(shutil.which("kotlinc") and shutil.which("java"), "kotlinc and java are required")
    def test_wearos_verify_deep_link_parser_executes_on_jvm(self) -> None:
        kt_text = (ROOT / "apps/verification/wearos/NomosWatchApprovalActivity.kt").read_text(encoding="utf-8")
        self.assertIn("override fun onNewIntent(", kt_text)
        obj = re.search(r"^object CompanionDeepLink \{.*?^\}\n", kt_text, re.S | re.M)
        self.assertIsNotNone(obj, "object CompanionDeepLink missing from NomosWatchApprovalActivity.kt")
        good_q = f"https://compliahead.org/verify?c={CHAL_OK}&t=TKT-42&d={DIFF_OK.upper()}&portal_url=https%3A%2F%2Fportal.compliahead.org"
        good_path = f"https://compliahead.org/verify/{CHAL_OK}?portal_url=http%3A%2F%2Flocalhost%3A8765"
        bad_lits = ", ".join(json.dumps(u) for u in self.BAD_URLS)
        src_code = (
            "import java.net.URI\nimport java.net.URLDecoder\nimport java.util.Base64\n"
            + obj.group(0)  # type: ignore[union-attr]
            + "fun main() {\n"
            + f"    val a = CompanionDeepLink.parseVerifyUri({json.dumps(good_q)}) ?: error(\"good_q\")\n"
            + f"    check(a.challengeB64url == {json.dumps(CHAL_OK)} && a.ticketId == \"TKT-42\" && a.diffSha256 == {json.dumps(DIFF_OK)} && a.portalUrl == \"https://portal.compliahead.org\")\n"
            + f"    val b = CompanionDeepLink.parseVerifyUri({json.dumps(good_path)}) ?: error(\"good_path\")\n"
            + f"    check(b.challengeB64url == {json.dumps(CHAL_OK)} && b.portalUrl == \"http://localhost:8765\")\n"
            + f"    for (bad in listOf({bad_lits})) {{ check(CompanionDeepLink.parseVerifyUri(bad) == null) {{ \"Accepted: $bad\" }} }}\n"
            + "    println(\"KOTLIN_LINK_OK\")\n}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            src, jar = Path(tmp) / "deeplink.kt", Path(tmp) / "deeplink.jar"
            src.write_text(src_code, encoding="utf-8")
            build = subprocess.run([shutil.which("kotlinc") or "kotlinc", str(src), "-include-runtime", "-d", str(jar)], capture_output=True, text=True, timeout=600, check=False, cwd=tmp)
            self.assertEqual(build.returncode, 0, build.stderr[-2000:])
            run = subprocess.run([shutil.which("java") or "java", "-jar", str(jar)], capture_output=True, text=True, timeout=120, check=False, cwd=tmp)
        self.assertEqual((run.returncode, run.stdout.strip()), (0, "KOTLIN_LINK_OK"), run.stderr)


if __name__ == "__main__":
    unittest.main()
