#!/usr/bin/env python3
"""
Phase 12 & 12.1 Behavioral + Adversarial Verification Suite (`tests/test_phase12_extensions_native_brand_and_oracles.py`).

Covers:
- `REQ-39`: VS Code Sidebar WebviewViewProvider (CSP nonce, Workspace Trust, `scope: machine`), `@compliance` Chat Participant, `.vsix` OPC archive, and Raycast commands/AI tools.
- `REQ-40`: Chrome/Firefox MV3 Popup (`popup.html/css/js`, `activeTab`, scoped 9-studio matches, Firefox 140 `data_collection_permissions`), deterministic `16/48/128` PNG icons, zero-inline Telegram Mini-App + `/v1/telegram-ticket` & `/v1/telegram-approve`, and Gemini/Claude discovery manifests.
- `REQ-41`: Native `/usr/bin/swiftc` macOS `CompliAheadVerifier.app` bundle compilation, `--self-test-json` CryptoKit P-256 verification, symlink/traversal rejection, and companion alignment.
- `REQ-42`: Single-file brand sync & rebrand dry-run engine (`bootstrap/brand_sync.py`), cross-OS CI workflow, and 7 isolated positive/negative acceptance oracles.
"""

from __future__ import annotations

import contextlib, hashlib, hmac, io, json, shutil, subprocess, sys, tempfile, time, unittest, unittest.mock, urllib.parse, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.desktop_shell.deep_link_router import parse_and_validate_deep_link  # noqa: E402
from bootstrap.brand_sync import cli_run_brand_sync, derive_brand_token_preview, verify_brand_surface_alignment  # noqa: E402
from platforms.agent_ecosystems.rest_openapi_gateway import DualModeOpenApiMcpGateway  # noqa: E402
from platforms.browser_extension.build_manifests import verify_manifest_parity  # noqa: E402
from readiness.verify_genesis import verify_genesis_completeness  # noqa: E402
from scripts.build_macos_app_bundle import build_macos_info_plist, build_macos_verifier_app_bundle  # noqa: E402
from scripts.build_release_distributions import build_ide_and_raycast_archives  # noqa: E402
from standards.acceptance_oracles.oracle_runner import run_all_acceptance_oracles  # noqa: E402


class TestPhase12ExtensionsNativeBrandAndOracles(unittest.TestCase):
    def test_01_vscode_webview_chat_participant_raycast_tools_and_vsix_packaging(self) -> None:
        vs_pkg = json.loads((ROOT / "platforms/vscode_extension/package.json").read_text(encoding="utf-8"))
        self.assertEqual(vs_pkg["icon"], "icon.png")
        self.assertEqual(
            vs_pkg["contributes"]["configuration"]["properties"]["compliahead.pythonPath"]["scope"],
            "machine",
        )
        self.assertEqual(vs_pkg["capabilities"]["untrustedWorkspaces"]["supported"], "limited")
        self.assertTrue((ROOT / "platforms/vscode_extension/icon.png").read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))

        views = vs_pkg["contributes"]["views"]["compliahead-explorer"]
        self.assertEqual(views[0]["id"], "compliahead.studioView")
        self.assertEqual(views[0]["type"], "webview")

        chat_p = vs_pkg["contributes"]["chatParticipants"][0]
        self.assertEqual(chat_p["id"], "compliahead.compliance-gate")
        chat_cmds = {c["name"] for c in chat_p["commands"]}
        self.assertTrue({"gaps", "check", "trademark"}.issubset(chat_cmds))

        rc_pkg = json.loads((ROOT / "platforms/raycast_extension/package.json").read_text(encoding="utf-8"))
        cmd_modes = {c["name"]: c["mode"] for c in rc_pkg["commands"]}
        self.assertEqual(cmd_modes["check-compliance"], "view")
        self.assertEqual(cmd_modes["open-compliance-studio"], "no-view")
        for cmd in rc_pkg["commands"]:
            cmd_js = ROOT / "platforms/raycast_extension/src" / f"{cmd['name']}.js"
            self.assertTrue(cmd_js.is_file(), f"Missing Raycast command file: {cmd_js}")
        for tool in rc_pkg["tools"]:
            tool_js = ROOT / "platforms/raycast_extension/src/tools" / f"{tool['name']}.js"
            self.assertTrue(tool_js.is_file(), f"Missing Raycast AI tool file: {tool_js}")
        self.assertTrue((ROOT / "platforms/raycast_extension/assets/icon.png").read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))

        node_bin = shutil.which("node")
        if node_bin:
            js_root = json.dumps(str(ROOT))
            vs_harness = (
                "const vs = require('./extension.js');"
                f"const prov = new vs.CompliAheadStudioViewProvider('.', () => {js_root}, null);"
                "const html = prov.renderWebviewMarkup({cspSource: 'vscode-webview://test'});"
                "if (!html.includes('vscode-webview://test') || !html.includes(\"script-src 'nonce-\")) process.exit(3);"
                "if (vs.isSafeString('Bad\\u202eName', 80)) process.exit(4);"
                "(async () => {"
                "  let md = '';"
                "  const res = await vs.handleComplianceChatRequest({command: 'check', prompt: ''}, {}, {markdown: (s) => { md += s; }}, {}, '', '', false);"
                "  if (res.metadata.ok !== false) process.exit(5);"
                "  console.log('VS_OK');"
                "})();"
            )
            p_vs = subprocess.run([node_bin, "-e", vs_harness], cwd=str(ROOT / "platforms/vscode_extension"), capture_output=True, text=True, timeout=20, check=False)
            self.assertEqual(p_vs.returncode, 0, p_vs.stderr)

            rc_harness = (
                "const vetTool = require('./src/tools/vet-brand-name.js');"
                "const checkMod = require('./src/check-compliance.js');"
                "const openCmd = require('./src/open-compliance-studio.js');"
                "(async () => {"
                f"  const ws = {js_root};"
                "  if (typeof checkMod.default !== 'function') process.exit(2);"
                "  const esc = await checkMod.runComplianceScan('../../etc/passwd', ws);"
                "  const bad = await vetTool.vetBrandNameTool({candidateName: 'Nomos', workspaceRoot: ws});"
                "  const good = await vetTool.vetBrandNameTool({candidateName: 'ZephyrQuill', workspaceRoot: ws});"
                "  const bidi = await vetTool.vetBrandNameTool({candidateName: 'Bad\\u202eName', workspaceRoot: ws});"
                "  const studio = await openCmd.openComplianceStudio({tab: 'quorum'});"
                "  console.log(JSON.stringify({escErr: esc.error, badCleared: bad.cleared, badConflicts: bad.conflicts.length, goodCleared: good.cleared, bidiErr: bidi.error, deepLink: studio.deep_link, studioUrl: studio.studio_url}));"
                "})();"
            )
            p_rc = subprocess.run([node_bin, "-e", rc_harness], cwd=str(ROOT / "platforms/raycast_extension"), capture_output=True, text=True, timeout=20, check=False)
            self.assertEqual(p_rc.returncode, 0, p_rc.stderr)
            js_res = json.loads(p_rc.stdout.strip().splitlines()[-1])
            self.assertEqual(js_res["escErr"], "TARGET_ESCAPES_WORKSPACE_ROOT")
            self.assertFalse(js_res["badCleared"])
            self.assertGreater(js_res["badConflicts"], 0)
            self.assertTrue(js_res["goodCleared"])
            self.assertEqual(js_res["bidiErr"], "INVALID_CANDIDATE_BRAND_NAME")
            self.assertEqual(js_res["deepLink"], "compliahead://studio?tab=quorum")
            self.assertIn("?tab=quorum", js_res["studioUrl"])

        with tempfile.TemporaryDirectory() as tmp:
            ide_out = build_ide_and_raycast_archives(ROOT, Path(tmp))
            with zipfile.ZipFile(ide_out["vscode_vsix_path"], "r") as zf:
                names = set(zf.namelist())
                self.assertIn("[Content_Types].xml", names)
                self.assertIn("extension.vsixmanifest", names)
                self.assertIn("extension/webview/studio.html", names)
                self.assertIn("extension/README.md", names)
                self.assertIn('Extension="md"', zf.read("[Content_Types].xml").decode("utf-8"))
            with zipfile.ZipFile(ide_out["raycast_zip_path"], "r") as zf:
                rc_names = set(zf.namelist())
                self.assertIn("src/tools/vet-brand-name.js", rc_names)
                self.assertIn("assets/icon.png", rc_names)

    def test_02_mv3_popup_icons_zero_inline_telegram_end_to_end_and_discovery_manifests(self) -> None:
        parity = verify_manifest_parity()
        self.assertTrue(parity["parity_verified"], parity)

        cr_manifest = json.loads((ROOT / "platforms/browser_extension/manifest.chrome.json").read_text(encoding="utf-8"))
        ff_manifest = json.loads((ROOT / "platforms/browser_extension/manifest.firefox.json").read_text(encoding="utf-8"))
        self.assertEqual(cr_manifest["action"]["default_popup"], "popup.html")
        self.assertIn("activeTab", cr_manifest["permissions"])
        self.assertNotIn("https://*/*", cr_manifest["content_scripts"][0]["matches"])
        self.assertEqual(len(cr_manifest["content_scripts"][0]["matches"]), 18)
        self.assertEqual(ff_manifest["browser_specific_settings"]["gecko"]["strict_min_version"], "140.0")
        self.assertEqual(
            ff_manifest["browser_specific_settings"]["gecko"]["data_collection_permissions"],
            {"required": ["none"]},
        )

        node_bin = shutil.which("node")
        if node_bin:
            popup_check = (
                "const p = require('../browser_extension/popup.js');"
                "if (p.classifyTabDisplayLabel('') !== 'Protected / Restricted Tab') process.exit(2);"
                "if (p.classifyTabDisplayLabel('chrome://extensions') !== 'Protected / Restricted Tab') process.exit(3);"
                "if (p.classifyTabDisplayLabel('https://app.runwayml.com/gen') !== 'runwayml.com') process.exit(4);"
                "console.log('POPUP_OK');"
            )
            p_pop = subprocess.run([node_bin, "-e", popup_check], cwd=str(ROOT / "platforms/vscode_extension"), capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(p_pop.returncode, 0, p_pop.stderr)

        banned_sink = "inner" + "HTML"
        banned_inline = "unsafe-" + "inline"
        banned_style_prop = "." + "style" + "."
        for rel in (
            "platforms/browser_extension/popup.html",
            "platforms/browser_extension/popup.js",
            "platforms/vscode_extension/webview/studio.html",
            "platforms/vscode_extension/webview/studio.js",
            "platforms/agent_ecosystems/telegram_mini_app.html",
            "platforms/agent_ecosystems/telegram_mini_app.js",
        ):
            txt = (ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn(banned_sink, txt, rel)
            self.assertNotIn(banned_inline, txt, rel)
            self.assertNotIn(banned_style_prop, txt, rel)

        # End-to-end Telegram Mini-App authoritative ticket + CSRF + diff_sha256 + dwell verification
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            for rel in ("governance/CORE-VALUES-MASTER.md", "governance/AIMS_AND_GDPR_CHARTER.json", "standards/domain_rules.json"):
                dst = ws / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / rel, dst)
            bot_tok = "111222:TELEGRAM_TEST_SECRET"
            gw = DualModeOpenApiMcpGateway(ws, bearer_token="b-tok", telegram_bot_token=bot_tok)
            tkt = gw.ledger.spool_stepup_ticket("Deploy release", "b" * 64, "deploy-prod")
            c_meta, meta = gw.dispatch_rest_request("GET", f"/v1/telegram-ticket?ticket_id={tkt}", auth_header="Bearer b-tok")
            self.assertEqual(c_meta, 200)
            self.assertEqual(meta["diff_sha256"], "b" * 64)

            # Reject missing CSRF
            c_nocsrf, _ = gw.dispatch_rest_request("POST", "/v1/telegram-approve", body_bytes=b"{}")
            self.assertEqual(c_nocsrf, 403)

            # Simulate >=1.6s server-side review dwell and valid Telegram WebAppData HMAC
            gw._ticket_opened_monotonic[tkt] -= 1.7
            now_ep = int(time.time())
            fields = {"auth_date": str(now_ep), "query_id": "Q1", "user": '{"id":7}'}
            check_s = "\n".join(f"{k}={fields[k]}" for k in sorted(fields))
            skey = hmac.new(b"WebAppData", bot_tok.encode("utf-8"), hashlib.sha256).digest()
            init_q = urllib.parse.urlencode({**fields, "hash": hmac.new(skey, check_s.encode("utf-8"), hashlib.sha256).hexdigest()})

            # Reject spoofed diff_sha256
            c_spoof, _ = gw.dispatch_rest_request(
                "POST",
                "/v1/telegram-approve",
                csrf_header=meta["csrf_token"],
                body_bytes=json.dumps({"ticket_id": tkt, "diff_sha256": "c" * 64, "typed_token": "deploy-prod", "dwell_ms": 1700, "init_data": init_q}).encode("utf-8"),
            )
            self.assertEqual(c_spoof, 409)

            # Valid authoritative approval succeeds
            with unittest.mock.patch("engine.stepup_review._now_ns", side_effect=lambda: time.time_ns() + 2_000_000_000):
                c_ok, ok_body = gw.dispatch_rest_request(
                    "POST",
                    "/v1/telegram-approve",
                    csrf_header=meta["csrf_token"],
                    body_bytes=json.dumps({"ticket_id": tkt, "diff_sha256": "b" * 64, "typed_token": "deploy-prod", "dwell_ms": 1700, "init_data": init_q}).encode("utf-8"),
                )
            self.assertEqual(c_ok, 200, ok_body)
            self.assertEqual(ok_body["status"], "APPROVED")

        gem = json.loads((ROOT / "gemini-extension.json").read_text(encoding="utf-8"))
        self.assertEqual(gem["name"], "compliahead")
        self.assertIn("${extensionPath}/mcp/compliahead_mcp_server.py", gem["mcpServers"]["compliahead"]["args"])
        self.assertEqual(gem["mcpServers"]["compliahead"]["env"]["PYTHONSAFEPATH"], "1")

        claude_mkt = json.loads((ROOT / "platforms/claude_marketplace/marketplace.json").read_text(encoding="utf-8"))
        self.assertEqual(claude_mkt["plugins"][0]["name"], "compliahead")
        # Claude Code rejects sources containing "..": "./" is the plugin at the marketplace root (`.claude-plugin/` holds a copy).
        self.assertEqual(claude_mkt["plugins"][0]["source"], "./")

    def test_03_native_macos_swiftc_app_bundle_and_cryptokit_selftest(self) -> None:
        with self.assertRaises(ValueError):
            build_macos_info_plist({"codename": "../../Evil", "slug": "compliahead", "version": "23.0.0"})

        with tempfile.TemporaryDirectory() as tmp:
            res = build_macos_verifier_app_bundle(Path(tmp), compile_binary=(sys.platform == "darwin"))
            bundle_dir = Path(res["bundle_path"])
            self.assertTrue((bundle_dir / "Contents" / "Info.plist").is_file())
            self.assertTrue((bundle_dir / "Contents" / "PkgInfo").is_file())
            self.assertTrue(res["zero_symlinks_verified"])
            self.assertFalse(Path("/tmp/compliahead_swift_cache").exists())
            if sys.platform == "darwin" and Path("/usr/bin/swiftc").is_file():
                self.assertTrue(res["binary_compiled"])
                self.assertEqual(len(res["executable_sha256"]), 64)
                self.assertTrue(res["selftest"].get("cryptokit_p256_ready"))

        wear_kt = (ROOT / "apps/verification/wearos/NomosWatchApprovalActivity.kt").read_text(encoding="utf-8")
        self.assertIn("package org.compliahead.watch", wear_kt)
        watch_sw = (ROOT / "apps/verification/watchos/NomosWatchApp.swift").read_text(encoding="utf-8")
        self.assertIn("currentDwellMilliseconds()", watch_sw)
        self.assertNotIn("dwellMs: 1850.0", watch_sw)

    def test_04_brand_sync_alignment_rebrand_dry_run_ci_and_acceptance_oracles(self) -> None:
        gen = verify_genesis_completeness(ROOT)
        self.assertTrue(gen["genesis_complete"], gen)

        alignment = verify_brand_surface_alignment(ROOT)
        self.assertTrue(alignment["aligned"], alignment)
        self.assertGreaterEqual(alignment["checked_count"], 13)

        conflict_preview = derive_brand_token_preview("Nomos")
        self.assertFalse(conflict_preview["trademark_cleared"])
        self.assertFalse(conflict_preview["ready_for_single_file_cutover"])

        clean_preview = derive_brand_token_preview("ZephyrQuill")
        self.assertTrue(clean_preview["trademark_cleared"])
        self.assertEqual(clean_preview["derived_brand_tokens"]["url_scheme"], "zephyrquill")
        self.assertEqual(clean_preview["derived_brand_tokens"]["cli_primary"], "zephyrquill")
        self.assertEqual(clean_preview["derived_brand_tokens"]["firefox_gecko_id"], "extension@zephyrquill.org")

        # Adversarial candidate rejections: Bidi, path traversal, digit-leading URI scheme, empty dry-run
        for bad_cand in ("Zephyr\u202eQuill", "../../ZephyrQuill", "99Guard", "<script>App", ""):
            with self.assertRaises(ValueError, msg=bad_cand):
                derive_brand_token_preview(bad_cand)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli_run_brand_sync(["--dry-run", ""]), 2)

        # Deep-link router rejects C1 control characters (0x9b CSI)
        with self.assertRaises(ValueError):
            parse_and_validate_deep_link("compliahead://trademark?candidate=Test\u009bName")

        ci_txt = (ROOT / ".github/workflows/compliahead-ci.yml").read_text(encoding="utf-8")
        self.assertIn("contents: read", ci_txt)
        self.assertIn("persist-credentials: false", ci_txt)
        self.assertIn("clean-room-verify", ci_txt)

        # Oracles must pass 7/7 AND leave zero .nomos42_data residue in an uninitialized directory
        with tempfile.TemporaryDirectory() as clean_ws_str:
            clean_ws = Path(clean_ws_str)
            for rel in (
                "governance/AIMS_AND_GDPR_CHARTER.json",
                "governance/CORE-VALUES-MASTER.md",
                "governance/templates",
                "standards/domain_rules.json",
            ):
                src = ROOT / rel
                dst = clean_ws / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                if src.is_dir():
                    shutil.copytree(src, dst)
                elif src.is_file():
                    shutil.copyfile(src, dst)
            ora = run_all_acceptance_oracles(clean_ws)
            self.assertTrue(ora["all_passed"], ora)
            self.assertFalse((clean_ws / ".nomos42_data").exists())
            self.assertEqual(ora["oracles_executed"], 12)
            self.assertEqual(ora["positive_assertions"], 12)
            self.assertEqual(ora["negative_falsifications"], 12)


if __name__ == "__main__":
    unittest.main()
