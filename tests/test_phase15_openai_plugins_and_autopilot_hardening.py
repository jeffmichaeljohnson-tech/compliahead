"""
Phase 15 Verification Suite (`tests/test_phase15_openai_plugins_and_autopilot_hardening.py`).

Tests 100% of OpenAI Agent Plugins 1.0 (`developers.openai.com/plugins`) specification alignment
and Dual-Opus adversarial concurrency/escaping/wheel-mode remediations:
1. Agent Plugins 1.0 root `plugin.json`, `mcp.json`, `.app.json`, `hooks/hooks.json`, `marketplace.json`,
   crisp PNG assets, portable `run_mcp_bridge.py`, and zero-prompt `hook_runner.py`.
2. Mandatory boolean MCP tool safety annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`,
   `idempotentHint`) + `_meta.ui.resourceUri` + `_meta.securitySchemes` across both stdio and HTTP MCP.
3. `GET /.well-known/openai-apps-challenge`, `GET /oauth/authorize` (`302 Found` redirect + `600`-char
   OpenAI `state` preservation up to `2048` chars), OpenAI callback URIs, and `Authorization: Basic`
   `client_id` extraction on `POST /oauth/token`.
4. Concurrent `build_full_audit_binder()` + `build_auditor_pack_zip_bytes()` race-freedom (skipping
   `.tmp` dotfiles), `os_service.py` control-char rejection & wheel-mode fallback, worker deregistration,
   `brand-sync` alignment across 18 surfaces, and deterministic `compliahead-openai-plugin-23.17.0.zip`.
5. `GET /v1/openapi.json` returns an OpenAPI 3.1 `paths` object (a dict keyed by route), matching the GPT Action YAML.
6. Wave 5 Lane 3 adversarial pass: JSON/YAML OpenAPI parity, binder signer pinning (a real openssl P-256 signature), the
   binder-path symlink race, hostile REST/remote input answered with 4xx, deeply nested JSON on the REST and stdio servers,
   and all nine tools on both MCP surfaces.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.autopilot.binder_organizer import (  # noqa: E402
    AutopilotOrganizer,
    deregister_background_worker,
    get_or_create_background_worker,
)
from apps.autopilot.os_service import persist_autopilot_state, render_os_service_manifests  # noqa: E402
from bootstrap.authority_signer import generate_private_pem, public_point_from_pem, sign_with_pem  # noqa: E402
from bootstrap.brand_sync import verify_brand_surface_alignment  # noqa: E402
from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from engine.p256_verify import p256_key_id  # noqa: E402
from mcp.nomos_mcp_server import MCP_TOOLS_SPEC, handle_jsonrpc_request  # noqa: E402
from platforms.agent_ecosystems.mcp_oauth_pkce import (  # noqa: E402
    MAX_STATE_LEN,
    TRUSTED_REDIRECT_URIS,
    extract_basic_auth_client_id,
)
from platforms.agent_ecosystems.mcp_jsonrpc_router import dispatch_mcp_jsonrpc  # noqa: E402
from platforms.agent_ecosystems.mcp_studio_assets import (  # noqa: E402
    BINDER_INPUT_SCHEMA,
    EXPORT_FORMATS,
    OPENAI_APPS_CHALLENGE_TOKEN,
    PRIVACY_NOTICE_TEXT,
    STUDIO_CSP,
    STUDIO_HTML,
    build_openapi_v1_spec,
    get_mcp_apps_tools_spec,
    public_discovery_document,
    read_confined_json_bytes,
    readiness_summary,
    verify_binder_payload,
)
from platforms.agent_ecosystems.rest_openapi_gateway import DualModeOpenApiMcpGateway  # noqa: E402
from platforms.agent_ecosystems.remote_mcp_apps_server import (  # noqa: E402
    RemoteMcpAppsGateway,
    create_remote_mcp_http_server,
)
from platforms.codex_plugin.scripts.hook_runner import run_hook_event  # noqa: E402
from scripts.build_extension_archives import build_openai_plugin_archive  # noqa: E402

inferred_anger_or_yelling: bool = False


def _make_pkce_pair() -> tuple[str, str]:
    verifier = "v" * 64
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    return verifier, challenge


class _MockSocket:
    def __init__(self, raw_request: bytes) -> None:
        self._rfile = io.BytesIO(raw_request)
        self._wfile = io.BytesIO()

    def makefile(self, mode: str, *args: object, **kwargs: object) -> io.BytesIO:
        return self._rfile if "r" in mode else self._wfile

    def sendall(self, data: bytes) -> None:
        self._wfile.write(data)

    def close(self) -> None:
        return None


def _dispatch_http(
    server: object, method: str, path: str, body: bytes = b"", headers: dict[str, str] | None = None
) -> tuple[int, dict[str, str], bytes]:
    hdrs = {"Host": "127.0.0.1:8431", **(headers or {})}
    if body:
        hdrs["Content-Length"] = str(len(body))
        hdrs.setdefault("Content-Type", "application/json")
    lines = [f"{method} {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in hdrs.items()]
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body
    sock = _MockSocket(raw)
    server.RequestHandlerClass(sock, ("127.0.0.1", 55421), server)  # type: ignore[attr-defined]
    head, _, resp_body = sock._wfile.getvalue().partition(b"\r\n\r\n")
    head_lines = head.decode("iso-8859-1").splitlines()
    status_code = int(head_lines[0].split()[1])
    out_hdrs: dict[str, str] = {}
    for hl in head_lines[1:]:
        if ":" in hl:
            hk, hv = hl.split(":", 1)
            out_hdrs[hk.strip().lower()] = hv.strip()
    return status_code, out_hdrs, resp_body


class TestPhase15OpenAIPluginsAndAutopilotHardening(unittest.TestCase):
    def _create_sandbox_ws(self, tmp_dir: str) -> Path:
        ws = Path(tmp_dir).resolve()
        for rel in (
            "governance/CORE-VALUES-MASTER.md",
            "governance/AIMS_AND_GDPR_CHARTER.json",
            "governance/brand_tokens.json",
            "standards/domain_rules.json",
        ):
            src = ROOT / rel
            if src.is_file():
                dst = ws / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
        (ws / "index.html").write_text('<html><body><img src="hero.png"><button></button></body></html>\n', encoding="utf-8")
        return ws

    def test_01_agent_plugins_1_0_manifests_png_assets_and_lifecycle_hooks(self) -> None:
        plugin_dir = ROOT / "platforms" / "codex_plugin"
        p_json = json.loads((plugin_dir / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(p_json["$schema"], "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json")
        self.assertEqual(p_json["name"], "compliahead-autopilot")
        self.assertEqual(p_json["skills"], "./skills/")
        self.assertEqual(p_json["mcpServers"], "./mcp.json")

        oai_ext = p_json["extensions"]["com.openai"]
        self.assertEqual(oai_ext["apps"], "./.app.json")
        self.assertEqual(oai_ext["hooks"], "./hooks/hooks.json")
        iface = oai_ext["interface"]
        self.assertEqual(iface["brandColor"], "#1D5CFF")
        self.assertLessEqual(len(iface["defaultPrompt"]), 3)

        for key in ("composerIcon", "composerIconDark", "logo"):
            rel_asset = iface[key].lstrip("./")
            asset_path = plugin_dir / rel_asset
            self.assertTrue(asset_path.is_file() and not asset_path.is_symlink(), f"Missing PNG asset: {asset_path}")
            self.assertTrue(asset_path.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))

        mkt = json.loads((plugin_dir / "marketplace.json").read_text(encoding="utf-8"))
        self.assertEqual(mkt["plugins"][0]["policy"]["authentication"], "ON_INSTALL")
        self.assertEqual(mkt["plugins"][0]["policy"]["installation"], "AVAILABLE")

        hooks = json.loads((plugin_dir / "hooks" / "hooks.json").read_text(encoding="utf-8"))
        for ev in ("SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop"):
            self.assertIn(ev, hooks)

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp).resolve()
            organizer = AutopilotOrganizer.from_saved_state(ws)
            code0, start_res = run_hook_event("session-start", {}, workspace_root=ws)
            self.assertEqual(code0, 0)
            self.assertTrue(start_res["continue"])
            self.assertEqual(start_res["status"], "WAITING_FOR_SCAN")
            self.assertEqual(start_res["binder_items_ready"], 0)
            self.assertFalse(organizer.summary_path.exists())

            organizer.build_full_audit_binder()
            with mock.patch.object(AutopilotOrganizer, "build_full_audit_binder", side_effect=AssertionError):
                code0, start_res = run_hook_event("session-start", {}, workspace_root=ws)
            self.assertEqual(code0, 0)
            self.assertEqual(start_res["status"], "SCAN_COMPLETE")
            self.assertEqual(start_res["binder_items_ready"], 5)

            # Unverified git push is automatically blocked by PreToolUse hook!
            code_blk, blk_res = run_hook_event(
                "pre-tool",
                {"tool_input": {"command": "git push origin main"}},
                workspace_root=ws,
            )
            self.assertEqual(code_blk, 2)
            self.assertFalse(blk_res["continue"])
            self.assertEqual(blk_res["decision"], "block")

    def test_codex_hook_sync_requires_saved_opt_in_and_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp).resolve()
            (ws / "selected").mkdir()
            state = {"installed": False, "watch_scope": "workspace_only", "cpu_mode": "balanced",
                     "onboarding_profile": {"selected_folders": ["selected"], "regions": ["eu"]}}
            for event in ("post-tool", "stop"):
                for candidate in (state, {**state, "installed": True, "onboarding_profile": {}}):
                    persist_autopilot_state(ws, candidate)
                    with mock.patch.object(AutopilotOrganizer, "build_full_audit_binder", side_effect=AssertionError):
                        code, response = run_hook_event(event, {}, workspace_root=ws)
                    self.assertEqual(code, 0)
                    self.assertFalse(response["binder_synced"])
            persist_autopilot_state(ws, {**state, "installed": True})
            code, response = run_hook_event("post-tool", {}, workspace_root=ws)
            self.assertEqual(code, 0)
            self.assertTrue(response["binder_synced"])
            summary = AutopilotOrganizer.from_saved_state(ws).cached_summary()
            self.assertEqual(summary["status"], "PARTIAL")
            self.assertEqual(summary["scan_scope"]["selected_folders"], ["selected/"])
            self.assertEqual(summary["regions"], ["eu"])

    def test_codex_hook_applies_publish_gate_to_file_tool_command_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp).resolve()
            for key in ("command", "CommandLine", "cmd", "Cmd"):
                with self.subTest(key=key), mock.patch("bootstrap.publish_gate.evaluate_project_publish_readiness") as evaluate:
                    evaluate.return_value = {"allowed": False, "is_publishing_command": True, "blocking_reasons": ["SYNTHETIC_PUBLISH_GATE"]}
                    payload = {"tool_name": "write_file", "tool_input": {"path": "example.txt", key: ["git", "push"]}}
                    code, response = run_hook_event("pre-tool", payload, workspace_root=ws)
                    evaluate.assert_called_once_with(ws, command_line="git push")
                    self.assertEqual(code, 2)
                    self.assertIn("SYNTHETIC_PUBLISH_GATE", response["reason"])

    def test_codex_standalone_hook_checks_wrapped_publish_surfaces(self) -> None:
        with mock.patch("platforms.codex_plugin.scripts.hook_runner.importlib.import_module", side_effect=ModuleNotFoundError):
            for command in ("env python3 -m social-upload", "bash -lc 'tiktok-uploader'", "pnpm exec git -C . push",
                            "npx twine upload", "docker buildx build --push .", "git status", "echo ready"):
                with self.subTest(command=command):
                    code, response = run_hook_event("pre-tool", {"tool_input": {"Cmd": command}})
                    self.assertEqual(code, 0 if command in ("git status", "echo ready") else 2)
                    self.assertEqual(response["continue"], code == 0)

    def test_02_mandatory_mcp_safety_annotations_and_autopilot_binder_tool(self) -> None:
        ui_uri = "ui://compliahead/compliance-studio"
        http_tools = get_mcp_apps_tools_spec(ui_uri)
        self.assertEqual(len(http_tools), 9)
        self.assertEqual(len(MCP_TOOLS_SPEC), 9)

        for spec_group in (http_tools, MCP_TOOLS_SPEC):
            for tool in spec_group:
                ann = tool.get("annotations", {})
                for req_hint in ("readOnlyHint", "destructiveHint", "openWorldHint", "idempotentHint"):
                    self.assertIn(req_hint, ann, f"Missing {req_hint} on {tool['name']}")
                    self.assertIsInstance(ann[req_hint], bool)
                self.assertFalse(ann["destructiveHint"])
                self.assertFalse(ann["openWorldHint"])

        for tool in http_tools:
            self.assertIn("securitySchemes", tool.get("_meta", {}))

        with tempfile.TemporaryDirectory() as tmp:
            ws = self._create_sandbox_ws(tmp)
            stdio_resp = handle_jsonrpc_request(
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "compliahead_autopilot_binder", "arguments": {"refresh": True}}},
                ws,
            )
            assert stdio_resp is not None
            binder_data = json.loads(stdio_resp["result"]["content"][0]["text"])
            self.assertEqual(binder_data["status"], "SCAN_COMPLETE")
            self.assertEqual(binder_data["scan_scope"]["mode"], "all_files")
            self.assertEqual(binder_data["total_count"], 0)
            self.assertIsNone(binder_data["completion_percent"])
            self.assertEqual(len(binder_data["binder_deliverables"]), 5)

            gw = RemoteMcpAppsGateway(workspace_root=ws)
            http_resp = gw.dispatch_mcp_jsonrpc(
                {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "compliahead_autopilot_binder", "arguments": {"apply_fixes": True}}}
            )
            assert http_resp is not None
            fix_data = json.loads(http_resp["result"]["content"][0]["text"])
            self.assertEqual(fix_data["applied_count"], 4)

    def test_03_openai_challenge_get_oauth_authorize_long_state_and_basic_auth(self) -> None:
        self.assertGreaterEqual(MAX_STATE_LEN, 2048)
        self.assertIn("https://chatgpt.com/aip/callback", TRUSTED_REDIRECT_URIS)
        self.assertIn("https://chat.openai.com/aip/callback", TRUSTED_REDIRECT_URIS)

        b64_hdr = "Basic " + base64.b64encode(b"client_abc%2B1:super_secret").decode("ascii")
        self.assertEqual(extract_basic_auth_client_id(b64_hdr), "client_abc+1")

        tmp_ws = tempfile.TemporaryDirectory()  # a temp workspace keeps `.nomos42_data` out of the repository
        self.addCleanup(tmp_ws.cleanup)
        gw = RemoteMcpAppsGateway(workspace_root=self._create_sandbox_ws(tmp_ws.name), require_auth=False)
        srv = create_remote_mcp_http_server(host="127.0.0.1", port=8431, gateway=gw, bind_and_activate=False)
        try:
            sc_chal, _, b_chal = _dispatch_http(srv, "GET", "/.well-known/openai-apps-challenge")
            self.assertEqual(sc_chal, 200)
            self.assertEqual(b_chal.decode("utf-8"), OPENAI_APPS_CHALLENGE_TOKEN)

            sc_disc, _, b_disc = _dispatch_http(srv, "GET", "/.well-known/oauth-protected-resource")
            self.assertEqual(sc_disc, 200)
            disc = json.loads(b_disc.decode("utf-8"))
            self.assertIn("authorization_servers", disc)
            self.assertIn("https://chatgpt.com/aip/callback", disc["redirect_uris_supported"])

            # Register OpenAI connector client and run GET /oauth/authorize with a 600-char state
            reg_body = json.dumps({"client_name": "OpenAI ChatGPT", "redirect_uris": ["https://chatgpt.com/aip/callback"]}).encode("utf-8")
            sc_reg, _, b_reg = _dispatch_http(
                srv,
                "POST",
                "/oauth/register",
                body=reg_body,
                headers={"Origin": "http://127.0.0.1:8431", "Content-Type": "application/json"},
            )
            self.assertEqual(sc_reg, 201)
            reg_data = json.loads(b_reg.decode("utf-8"))
            cid = reg_data["client_id"]
            csec = reg_data["client_secret"]

            verifier, challenge = _make_pkce_pair()
            long_state = "oai_state_" + ("S" * 590)
            self.assertEqual(len(long_state), 600)
            q_auth = urllib.parse.urlencode(
                {
                    "response_type": "code",
                    "client_id": cid,
                    "redirect_uri": "https://chatgpt.com/aip/callback",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": long_state,
                }
            )
            sc_auth, h_auth, _ = _dispatch_http(srv, "GET", f"/oauth/authorize?{q_auth}")
            self.assertEqual(sc_auth, 302)
            loc = h_auth.get("location", "")
            self.assertTrue(loc.startswith("https://chatgpt.com/aip/callback?"))
            loc_qs = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
            self.assertEqual(loc_qs["state"][0], long_state)
            auth_code = loc_qs["code"][0]

            # Exchange token using HTTP Basic auth (client_id omitted from form body per RFC 6749 §2.3.1)
            basic_val = "Basic " + base64.b64encode(f"{cid}:{csec}".encode("utf-8")).decode("ascii")
            form_body = urllib.parse.urlencode(
                {
                    "grant_type": "authorization_code",
                    "code": auth_code,
                    "code_verifier": verifier,
                    "redirect_uri": "https://chatgpt.com/aip/callback",
                }
            ).encode("utf-8")
            sc_tok, _, b_tok = _dispatch_http(
                srv,
                "POST",
                "/oauth/token",
                body=form_body,
                headers={
                    "Origin": "http://127.0.0.1:8431",
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Authorization": basic_val,
                },
            )
            self.assertEqual(sc_tok, 200)
            tok_data = json.loads(b_tok.decode("utf-8"))
            self.assertTrue(tok_data["access_token"].startswith("ca_tok_"))
        finally:
            srv.server_close()

    def test_04_concurrent_binder_zip_safety_os_service_hardening_and_plugin_archive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = self._create_sandbox_ws(tmp)
            org = AutopilotOrganizer(ws, cpu_mode="all_cores")
            org.build_full_audit_binder()

            # Plant simulated transient atomic-write dotfiles (`.tmp.*`) and verify ZIP skips them cleanly
            (org.binder_dir / ".01_AI_SYSTEM.tmp.999").write_text("partial", encoding="utf-8")
            (org.fixes_dir / ".FIX.tmp.999").write_text("partial", encoding="utf-8")

            errors: list[Exception] = []

            def _writer() -> None:
                for _ in range(3):
                    try:
                        org.build_full_audit_binder()
                    except Exception as exc:  # noqa: BLE001
                        errors.append(exc)

            def _zipper() -> None:
                for _ in range(4):
                    try:
                        zb = org.build_auditor_pack_zip_bytes()
                        with zipfile.ZipFile(Path(ws / "check.zip"), "w") as _:
                            pass
                        self.assertGreater(len(zb), 500)
                    except Exception as exc:  # noqa: BLE001
                        errors.append(exc)

            t1 = threading.Thread(target=_writer, daemon=True)
            t2 = threading.Thread(target=_zipper, daemon=True)
            t1.start()
            t2.start()
            t1.join(timeout=15)
            t2.join(timeout=15)
            self.assertFalse(t1.is_alive() or t2.is_alive())  # a thread still running after the timeout would hide its errors
            self.assertEqual(errors, [])

            # Verify wheel/module-mode fallback and control-character path rejection
            mod_manifests = render_os_service_manifests(ws, force_module_mode=True)
            self.assertIn("-m bootstrap.cli_main", mod_manifests["linux_systemd_unit"])
            self.assertIn(f"WorkingDirectory={str(ws.resolve()).replace('%', '%%')}", mod_manifests["linux_systemd_unit"])
            self.assertNotIn('WorkingDirectory="', mod_manifests["linux_systemd_unit"])
            with self.assertRaises(ValueError):
                render_os_service_manifests(Path("/tmp/bad\nnewline"))

            # Verify worker registry eviction
            w = get_or_create_background_worker(ws, auto_start=True)
            self.assertTrue(w.is_running())
            self.assertTrue(deregister_background_worker(ws))
            self.assertFalse(w.is_running())
            self.assertFalse(deregister_background_worker(ws))

            # Verify OpenAI Plugin `.zip` archive build & brand alignment
            dist_out = ws / "dist_out"
            dist_out.mkdir(parents=True, exist_ok=True)
            rep = build_openai_plugin_archive(ROOT, dist_out)
            zp = Path(rep["openai_plugin_zip_path"])
            self.assertTrue(zp.is_file())
            if sys.platform != "win32": self.assertEqual(os.stat(zp).st_mode & 0o777, 0o600)
            with zipfile.ZipFile(zp, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("plugin.json", names)
                self.assertIn("mcp.json", names)
                self.assertIn(".app.json", names)
                self.assertIn("hooks/hooks.json", names)
                self.assertIn("assets/logo.png", names)

        alignment = verify_brand_surface_alignment(ROOT)
        self.assertTrue(alignment["aligned"], f"Brand mismatches: {alignment['mismatches']}")
        self.assertGreaterEqual(alignment["checked_count"], 18)

    def test_05_openapi_json_paths_is_an_object_keyed_by_route(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gw = DualModeOpenApiMcpGateway(workspace_root=self._create_sandbox_ws(tmp), bearer_token="b" * 40)
            code, spec = gw.dispatch_rest_request("GET", "/v1/openapi.json")
        self.assertEqual((code, spec["openapi"], spec["info"]["version"]), (200, "3.1.0", "23.17.0"))
        self.assertIsInstance(spec["paths"], dict)
        expected = {
            "/v1/health": ("get", "getGatewayHealth"), "/v1/openapi.json": ("get", "getOpenApiDocument"),
            "/v1/compliance-check": ("post", "runComplianceCheck"), "/v1/audit-trail": ("get", "getAuditTrail"),
            "/v1/brand-sync": ("get", "getBrandSyncStatus"), "/v1/readiness-status": ("get", "getReadinessStatus"),
            "/v1/verify-binder": ("post", "verifyComplianceBinder"),
        }
        yaml_text = (ROOT / "platforms/agent_ecosystems/openapi_gpt_action.yaml").read_text(encoding="utf-8")
        self.assertTrue(yaml_text.startswith("openapi: 3.1.0\n") and "  version: 23.17.0\n" in yaml_text)
        for route, (method, op_id) in expected.items():
            with self.subTest(route=route):
                op = spec["paths"][route][method]
                self.assertEqual(op["operationId"], op_id)
                self.assertTrue({"operationId", "summary", "security", "responses"} <= set(op))
                self.assertIn("200", op["responses"])
                self.assertEqual(op["security"], [] if route in ("/v1/health", "/v1/openapi.json") else [{"BearerAuth": []}])
                self.assertIn(f"  {route}:\n    {method}:\n      operationId: {op_id}\n", yaml_text)
        self.assertEqual(spec["components"]["securitySchemes"]["BearerAuth"], {"type": "http", "scheme": "bearer"})
        all_ops = {op["operationId"] for methods in spec["paths"].values() for op in methods.values()}
        self.assertEqual(all_ops, {line.split(":", 1)[1].strip() for line in yaml_text.splitlines() if line.strip().startswith("operationId:")})


G_XY = ("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
W5_TOKEN = "w5-lane3-adversarial-bearer-0123456789"


def _yaml_operations(text: str) -> dict[tuple[str, str], tuple[str, tuple[str, ...], bool, bool | None]]:
    """(path, method) -> (operationId, response codes, has requestBody, x-openai-isConsequential), read from the YAML's fixed indentation."""
    ops: dict[tuple[str, str], dict] = {}
    path, key = "", ("", "")
    for line in text.split("\npaths:\n", 1)[1].splitlines():
        if m := re.fullmatch(r"  (/\S+):", line):
            path = m.group(1)
        elif m := re.fullmatch(r"    (get|post):", line):
            key = (path, m.group(1))
            ops[key] = {"op": "", "codes": [], "body": False, "consequential": None}
        elif m := re.fullmatch(r"      operationId: (\w+)", line):
            ops[key]["op"] = m.group(1)
        elif m := re.fullmatch(r'        "(\d{3})":', line):
            ops[key]["codes"].append(m.group(1))
        elif line == "      requestBody:":
            ops[key]["body"] = True
        elif m := re.fullmatch(r"      x-openai-isConsequential: (true|false)", line):
            ops[key]["consequential"] = m.group(1) == "true"
    return {k: (v["op"], tuple(sorted(v["codes"])), v["body"], v["consequential"]) for k, v in ops.items()}


def _seed_ws(tmp: str) -> Path:
    ws = Path(tmp).resolve()
    for rel in ("governance/CORE-VALUES-MASTER.md", "governance/AIMS_AND_GDPR_CHARTER.json", "governance/brand_tokens.json",
                "standards/domain_rules.json", "governance/REQUIREMENTS_LOCK.json", "platforms/mcp_registry/server.json"):
        (ws / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, ws / rel)
    (ws / "README.md").write_text("# w5 lane 3\n", encoding="utf-8")
    return ws


def _binder_doc(zip_bytes: bytes) -> dict:
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        return {"entries": {i.filename: base64.b64encode(zf.read(i)).decode("ascii") for i in zf.infolist() if not i.is_dir()}}


class TestW5Lane3AdversarialHardening(unittest.TestCase):
    def test_w5_01_openapi_json_and_yaml_describe_the_same_operations(self) -> None:
        spec = build_openapi_v1_spec()
        yaml_text = (ROOT / "platforms/agent_ecosystems/openapi_gpt_action.yaml").read_text(encoding="utf-8")
        json_ops = {(p, m): (op["operationId"], tuple(sorted(op["responses"])), "requestBody" in op, op.get("x-openai-isConsequential"))
                    for p, methods in spec["paths"].items() for m, op in methods.items()}
        self.assertEqual(len(json_ops), 11)
        self.assertEqual(_yaml_operations(yaml_text), json_ops)
        self.assertIs(json_ops[("/v1/stepup", "post")][3], True)  # the only consequential operation
        server = spec["servers"][0]
        self.assertIn(f"servers:\n  - url: {server['url']}\n    description: {server['description']}\n", yaml_text)
        for name, schema in spec["components"]["schemas"].items():
            self.assertIn(f"    {name}:\n      type: object\n", yaml_text)
            for field, prop in schema["properties"].items():
                default = f"          default: {prop['default']}\n" if prop.get("default") not in (None, "") else ""
                self.assertIn(f"        {field}:\n          type: {prop['type']}\n{default}", yaml_text, f"{name}.{field}")
        self.assertIn(f"            enum: [{', '.join(EXPORT_FORMATS)}]\n            default: oscal\n", yaml_text)
        self.assertEqual(spec, build_openapi_v1_spec())
        spec["components"]["schemas"]["VerifyBinderRequest"]["properties"].clear()  # a caller's change must not reach the next document
        self.assertTrue(build_openapi_v1_spec()["components"]["schemas"]["VerifyBinderRequest"]["properties"])
        tools = {t["name"]: t for t in get_mcp_apps_tools_spec("ui://x")}  # the tool table shares annotation and schema dicts internally
        self.addCleanup(BINDER_INPUT_SCHEMA["properties"].pop, "injected", None)
        tools["check_compliance_gaps"]["annotations"]["readOnlyHint"] = "changed"
        tools["verify_compliance_binder"]["inputSchema"]["properties"]["injected"] = {}
        self.assertIs(tools["run_compliance_check"]["annotations"]["readOnlyHint"], True)  # no dict is shared between tools of one result
        fresh = {t["name"]: t for t in get_mcp_apps_tools_spec("ui://x")}
        self.assertEqual(set(fresh["verify_compliance_binder"]["inputSchema"]["properties"]), {"binder_path", "binder_json", "expected_key_id", "authority_pub_path"})
        self.assertNotIn("injected", BINDER_INPUT_SCHEMA["properties"])
        with tempfile.TemporaryDirectory() as tmp:
            gw = DualModeOpenApiMcpGateway(workspace_root=_seed_ws(tmp), bearer_token=W5_TOKEN)
            for fmt in EXPORT_FORMATS:
                with self.subTest(fmt=fmt):
                    self.assertEqual(gw.dispatch_rest_request("GET", f"/v1/export?format={fmt}", auth_header=f"Bearer {W5_TOKEN}")[0], 200)
            self.assertEqual(gw.dispatch_rest_request("GET", "/v1/export?format=nope", auth_header=f"Bearer {W5_TOKEN}")[0], 400)

    def test_w5_02_signed_binder_authenticates_only_against_the_pinned_key(self) -> None:
        with tempfile.TemporaryDirectory() as src_tmp, tempfile.TemporaryDirectory() as aud_tmp:
            src, aud = _seed_ws(src_tmp), Path(aud_tmp).resolve()
            PersistentWormLedgerFIM(src).create_checkpoint()
            qx, qy = public_point_from_pem(src, pem := generate_private_pem(src))
            pub = {"alg": "ES256", "qx": qx, "qy": qy, "key_id": p256_key_id(qx, qy)}
            org = AutopilotOrganizer(src)
            org.build_full_audit_binder()
            binder = _binder_doc(org.build_auditor_pack_zip_bytes(authority_signer=(dict(pub), lambda m: sign_with_pem(src, pem, m))))
            g_pub = {"alg": "ES256", "qx": G_XY[0], "qy": G_XY[1], "key_id": p256_key_id(*G_XY)}
            off_curve = {**g_pub, "qy": "0" * 63 + "1", "key_id": p256_key_id(G_XY[0], "0" * 63 + "1")}
            for name, doc in (("signer.json", pub), ("g.json", g_pub), ("off.json", off_curve)):
                (aud / name).write_text(json.dumps(doc), encoding="utf-8")

            def check(**extra: str) -> tuple:
                r = verify_binder_payload(aud, {"binder_json": binder, **extra})
                return r["ok"], r["verified"], r["authenticated"], r["pinned_key_source"], r["errors"], r["warnings"]

            self.assertEqual(check(), (True, True, False, None, [], ["ORIGIN_NOT_AUTHENTICATED:SIGNED_BY_UNPINNED_KEY"]))
            self.assertEqual(check(expected_key_id=pub["key_id"]), (True, True, True, "expected_key_id", [], []))
            self.assertEqual(check(authority_pub_path="signer.json"), (True, True, True, "authority_pub_path", [], []))
            other = check(expected_key_id=g_pub["key_id"])
            self.assertEqual((other[:4], other[5]), ((True, False, False, "expected_key_id"), []))
            self.assertIn("MANIFEST_SIGNATURE:SIGNER_DOES_NOT_MATCH_PINNED_KEY", other[4])
            self.assertEqual(check(authority_pub_path="off.json")[4], ["AUTHORITY_PUB_INVALID"])
            self.assertFalse((aud / ".nomos42_data").exists())
            anchors = aud / ".nomos42_data" / "anchors"  # enroll G in the temp auditor workspace
            anchors.mkdir(parents=True)
            (anchors / "fim_authority_pub.json").write_text(json.dumps(g_pub), encoding="utf-8")
            enrolled = check()
            self.assertEqual(enrolled[:4], (True, False, False, "enrolled"))
            self.assertIn("MANIFEST_SIGNATURE:SIGNER_DOES_NOT_MATCH_PINNED_KEY", enrolled[4])
            self.assertEqual(check(authority_pub_path="signer.json")[4], ["AUTHORITY_PUB_CONFLICTS_WITH_ENROLLED_KEY"])  # no re-pinning
            self.assertEqual(check(authority_pub_path="g.json")[:4], (True, False, False, "authority_pub_path"))
            ready = readiness_summary(aud)
            self.assertEqual((ready["authority_key_enrolled"], ready["authority_pub_published"]), (True, False))

    def test_w5_03_binder_path_open_refuses_a_symlink_swapped_in_after_the_realpath_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp).resolve()
            (ws / "real").mkdir()
            (ws / "real" / "b.json").write_text("{}", encoding="utf-8")
            os.symlink(ws / "real", ws / "swapped")  # temp workspace only
            os.symlink(ws / "real" / "b.json", ws / "final.json")
            with mock.patch.object(os.path, "realpath", side_effect=lambda p, *a, **k: os.fspath(p)):  # the check now sees no symlink
                self.assertEqual(os.path.realpath(ws / "swapped"), str(ws / "swapped"))  # control: the race is simulated
                self.assertEqual(read_confined_json_bytes(ws, "real/b.json", max_bytes=64), b"{}")  # control: a plain path still opens
                for rel, codes in (("swapped/b.json", {"PATH_COMPONENT_NOT_A_DIRECTORY", "PATH_SYMLINK_REJECTED"}), ("final.json", {"PATH_SYMLINK_REJECTED"})):
                    with self.subTest(rel=rel), self.assertRaises(ValueError) as ctx:
                        read_confined_json_bytes(ws, rel, max_bytes=64)
                    self.assertIn(str(ctx.exception), codes)

    def test_w5_04_rest_gateway_answers_hostile_bodies_and_headers_with_4xx(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gw = DualModeOpenApiMcpGateway(workspace_root=_seed_ws(tmp), bearer_token=W5_TOKEN)
            deep = b"[" * 400_000 + b"]" * 400_000  # json.loads itself raises RecursionError (~100k levels parse on Python 3.15)
            in_field = lambda n: ('{"content_text":%s,"action_summary":%s}' % (("[" * n + "]" * n,) * 2)).encode("utf-8")  # noqa: E731
            for route in ("/v1/scan", "/v1/compliance-check", "/v1/stepup", "/v1/verify-binder"):
                with self.subTest(route=route):
                    def post(body: bytes, auth: str = f"Bearer {W5_TOKEN}", route: str = route) -> tuple[int, dict]:
                        return gw.dispatch_rest_request("POST", route, auth_header=auth, body_bytes=body, content_type="application/json")

                    self.assertEqual(post(deep), (400, {"error": "INVALID_JSON_PAYLOAD"}))
                    self.assertEqual(post(in_field(120_000))[0], 400)  # parses, then `str()` in the scan and step-up handlers used to overflow
                    self.assertEqual(post(in_field(64)), (400, {"error": "JSON_NESTING_TOO_DEEP"}))  # 65 levels with the outer object
                    self.assertEqual(post(b"{}", "Bearer töken")[0], 401)  # a non-ASCII token used to escape as TypeError
            control = '{"content_text":"x","metadata":{"a":%s}}' % ("[" * 62 + "]" * 62)  # exactly 64 levels
            self.assertEqual(gw.dispatch_rest_request("POST", "/v1/scan", auth_header=f"Bearer {W5_TOKEN}", body_bytes=control.encode("utf-8"))[0], 200)
            self.assertEqual(gw.ledger.list_pending_tickets(), [])  # no refused step-up body spooled a ticket
            self.assertEqual(gw.dispatch_rest_request("POST", "/v1/telegram-approve", csrf_header="çsrf", body_bytes=b"{}")[0], 403)
            srv = gw.create_loopback_http_server(port=0, bind_and_activate=False)
            self.addCleanup(srv.server_close)
            hdr = {"Authorization": f"Bearer {W5_TOKEN}", "Content-Type": "application/json"}
            for bad in ("+5", "1_0", "9" * 5000, " -1", "0x10"):
                with self.subTest(content_length=bad[:8]):
                    self.assertEqual(_dispatch_http(srv, "POST", "/v1/scan", headers={**hdr, "Content-Length": bad})[0], 400)
            big = b" " * 300_000  # above the 256 KiB anonymous cap, below the 1 MiB verify-binder cap
            for auth in ({}, {"Authorization": "Bearer wrong"}):
                self.assertEqual(_dispatch_http(srv, "POST", "/v1/verify-binder", big, {"Content-Type": "application/json", **auth})[0], 413)
            self.assertEqual(_dispatch_http(srv, "POST", "/v1/verify-binder", big, hdr)[0], 400)  # control: a valid token lifts the cap

    def test_w5_05_remote_server_refuses_non_ascii_oauth_input_and_bearer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gw = RemoteMcpAppsGateway(workspace_root=_seed_ws(tmp), require_auth=True, master_token=W5_TOKEN)
            srv = create_remote_mcp_http_server(gateway=gw, bind_and_activate=False)
            self.addCleanup(srv.server_close)
            reg = {"redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirecté"], "client_name": "w5"}
            code, _, body = _dispatch_http(srv, "POST", "/oauth/register", json.dumps(reg).encode("utf-8"))
            self.assertEqual((code, json.loads(body)["error"]), (400, "invalid_client_metadata"))
            code, _, body = _dispatch_http(srv, "GET", "/oauth/authorize?response_type=code&client_id=%C3%A9")
            self.assertEqual((code, json.loads(body)["error_description"]), (400, "OAUTH_PARAMETER_MUST_BE_ASCII"))
            rpc = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode("utf-8")
            self.assertEqual(_dispatch_http(srv, "POST", "/mcp", rpc, {"Authorization": "Bearer töken"})[0], 401)
            self.assertEqual(_dispatch_http(srv, "POST", "/mcp", rpc, {"Authorization": f"Bearer {W5_TOKEN}"})[0], 200)  # control

    def test_w5_06_all_nine_tools_run_on_both_mcp_surfaces(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = _seed_ws(tmp)
            PersistentWormLedgerFIM(ws).create_checkpoint()
            org = AutopilotOrganizer(ws)
            org.build_full_audit_binder()
            binder = _binder_doc(org.build_auditor_pack_zip_bytes())
            stdio_args = {
                "compliahead_status": {}, "compliahead_scan_content": {"content_text": "Release notes."}, "compliahead_export_evidence": {"format": "oscal"},
                "compliahead_list_pending_tickets": {}, "compliahead_spool_stepup": {"action_summary": "w5 check", "diff_sha256": "0" * 64, "semantic_target": "docs"},
                "compliahead_autopilot_binder": {}, "compliahead_verify_binder": {"binder_json": binder}, "compliahead_brand_sync_check": {},
                "compliahead_readiness_status": {},
            }
            remote_args = {
                "check_compliance_gaps": {}, "run_compliance_check": {"content_text": "Release notes."}, "start_compliance_questionnaire": {},
                "vet_brand_trademark_ipa": {"candidate_name": "Lumenfold"}, "verify_publish_readiness": {"target_command": "git status"},
                "compliahead_autopilot_binder": {}, "verify_compliance_binder": {"binder_json": binder}, "check_brand_alignment": {}, "get_readiness_summary": {},
            }
            self.assertEqual(list(stdio_args), [t["name"] for t in MCP_TOOLS_SPEC])
            self.assertEqual(list(remote_args), [t["name"] for t in get_mcp_apps_tools_spec("ui://compliahead/compliance-studio")])
            results = {}
            for name, args in stdio_args.items():
                res = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}, ws)["result"]
                results[name] = json.loads(res["content"][0]["text"])
                self.assertIs(res["isError"], False, name)
            listed = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "compliahead_list_pending_tickets", "arguments": {}}}, ws)
            pending = json.loads(listed["result"]["content"][0]["text"])["pending_tickets"]
            gw = RemoteMcpAppsGateway(workspace_root=ws)
            for name, args in remote_args.items():
                res = dispatch_mcp_jsonrpc(gw, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name, "arguments": args}})["result"]
                results[name] = json.loads(res["content"][0]["text"])
                self.assertIs(res["isError"], False, name)
        self.assertEqual((results["compliahead_verify_binder"]["verified"], results["verify_compliance_binder"]["verified"]), (True, True))
        self.assertIn(results["compliahead_spool_stepup"]["ticket_id"], [t["ticket_id"] for t in pending])
        self.assertEqual(results["get_readiness_summary"], results["compliahead_readiness_status"])

    def test_w5_07_studio_shows_no_static_results_and_privacy_names_every_outbound_feature(self) -> None:
        script = re.search(r"<script>(.*?)</script>", STUDIO_HTML, re.S).group(1)
        style = re.search(r"<style>(.*?)</style>", STUDIO_HTML, re.S).group(1)
        for body, directive in ((script, "script-src"), (style, "style-src")):  # the CSP must pin the bytes actually served
            digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii")
            self.assertIn(f"{directive} 'self' 'sha256-{digest}'", STUDIO_CSP)
        self.assertIn("This page runs no checks", script)
        self.assertIn("Conformity: NOT CLAIMED", script)
        self.assertIsNone(re.search(r"verified|Active|drift alerts", STUDIO_HTML))  # the page used to show a fixed "verified" result
        self.assertIn('<a class="lock-uri" href="compliahead://bootstrap">', STUDIO_HTML)
        for phrase in ("RFC 3161 timestamping", "trademark docket lookups", "statutory update feeds", "companion relay client", "Telegram user ID",
                       "no telemetry", "Conformity: NOT CLAIMED"):
            self.assertIn(phrase, PRIVACY_NOTICE_TEXT)
        self.assertEqual(public_discovery_document("/legal/privacy"), ("text/plain; charset=utf-8", PRIVACY_NOTICE_TEXT.encode("utf-8")))
        self.assertIsNone(public_discovery_document("/v1/brand-sync"))

    def test_w5_08_stdio_server_answers_after_a_deeply_nested_line_and_refuses_non_scalar_ids(self) -> None:
        for bad_id in (True, {"a": [1]}, [1], 1.5):
            with self.subTest(bad_id=bad_id):
                self.assertEqual(handle_jsonrpc_request({"jsonrpc": "2.0", "id": bad_id, "method": "ping"})["error"]["code"], -32600)
        deep = "[" * 300_000 + "]" * 300_000  # 600 KB, under the 1 MiB line cap; json.loads raises RecursionError on it
        lines = (deep, json.dumps({"jsonrpc": "2.0", "id": [[1]], "method": "ping"}), json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping"}))
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run([sys.executable, "-I", str(ROOT / "mcp/nomos_mcp_server.py")], input=("\n".join(lines) + "\n").encode("utf-8"),
                                  capture_output=True, timeout=120, env={"COMPLIAHEAD_ROOT": tmp, "PATH": "/usr/bin:/bin"}, cwd=tmp)
        replies = [json.loads(x) for x in proc.stdout.decode("utf-8").splitlines()]
        self.assertEqual((proc.returncode, [(r["id"], r.get("error", {}).get("code")) for r in replies]), (0, [(None, -32700), (None, -32600), (7, None)]))


if __name__ == "__main__":
    unittest.main()
