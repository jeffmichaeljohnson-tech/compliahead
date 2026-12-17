#!/opt/homebrew/bin/python3 -I
"""
Phase 10.2 Adversarial Regression Suite (Lane B):
Covers RFC 7636/9728 OAuth 2.0 PKCE S256 downgrade prevention, redirect_uri/client_id binding,
token TTL & bounded FIFO eviction, hash-pinned MCP Studio CSP, compound/camelCase & zero-width
homoglyph brand clearance, MV3 manifest parity, and extension argument-injection hardening.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from platforms.agent_ecosystems.mcp_oauth_pkce import (
    CODE_TTL_SEC,
    MAX_TOKENS,
    TOKEN_TTL_SEC,
    OAuthPkceManager,
    is_allowed_redirect_uri,
)
from platforms.agent_ecosystems.remote_mcp_apps_server import (
    STUDIO_CSP,
    STUDIO_HTML,
    RemoteMcpAppsGateway,
    create_remote_mcp_http_server,
)
from platforms.browser_extension.build_manifests import verify_manifest_parity
from shields.brand_clearance import (
    detect_confusable_homoglyphs,
    evaluate_brand_trademark_clearance,
    expand_brand_tokens,
)


class _MockSocket:
    def __init__(self, raw_request: bytes) -> None:
        self._rfile = io.BytesIO(raw_request)
        self.wfile = io.BytesIO()

    def makefile(self, mode: str, *args: object, **kwargs: object) -> io.BytesIO:
        return self._rfile if "r" in mode else self.wfile

    def sendall(self, data: bytes) -> None:
        self.wfile.write(data)


def _send_raw_http(
    srv: object,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
) -> tuple[int, dict[str, str], bytes]:
    hdrs = {"Host": "127.0.0.1:8431", **(headers or {})}
    if body and "Content-Length" not in hdrs:
        hdrs["Content-Length"] = str(len(body))
    lines = [f"{method} {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in hdrs.items()]
    raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1") + body
    sock = _MockSocket(raw_req)
    srv.RequestHandlerClass(sock, ("127.0.0.1", 55100), srv)  # type: ignore[attr-defined]
    raw_resp = sock.wfile.getvalue()
    head_bytes, _, body_bytes = raw_resp.partition(b"\r\n\r\n")
    resp_lines = head_bytes.decode("iso-8859-1").split("\r\n")
    status_code = int(resp_lines[0].split(" ", 2)[1])
    resp_hdrs = {
        k.strip().lower(): v.strip()
        for line in resp_lines[1:]
        if ":" in line
        for k, v in [line.split(":", 1)]
    }
    return status_code, resp_hdrs, body_bytes


def _pkce_pair(seed: str = "adversarial-pkce-s256-verifier-string-with-43-plus-chars") -> tuple[str, str]:
    chal = base64.urlsafe_b64encode(hashlib.sha256(seed.encode("ascii")).digest()).decode("ascii").rstrip("=")
    return seed, chal


class TestPhase10McpAndShieldsAdversarial(unittest.TestCase):
    def test_01_oauth_pkce_s256_downgrade_redirect_uri_binding_and_ttl_caps(self) -> None:
        mgr = OAuthPkceManager(now=1000.0)
        verifier, challenge = _pkce_pair()

        # Reject evil / non-HTTPS / userinfo / fragment redirect URIs
        for bad_uri in (
            "https://evil.example/callback",
            "http://evil.example/callback",
            "javascript:alert(1)",
            "https://claude.ai/api/auth/callback#frag",
            "https://claude.ai@evil.example/cb",
        ):
            self.assertFalse(is_allowed_redirect_uri(bad_uri), f"Accepted unsafe redirect_uri: {bad_uri}")
            with self.assertRaises(ValueError):
                mgr.issue_auth_code("client_pub", bad_uri, challenge, now=1000.0)

        with self.assertRaises(ValueError):
            mgr.register_client({"redirect_uris": ["http://remote.example/cb"]}, now=1000.0)

        # Reject PKCE plain/empty downgrade or short challenge
        for bad_method in ("plain", "", "none", "MD5"):
            with self.assertRaises(ValueError):
                mgr.issue_auth_code("client_pub", "https://claude.ai/api/auth/callback", challenge, bad_method, now=1000.0)
        with self.assertRaises(ValueError):
            mgr.issue_auth_code("client_pub", "https://claude.ai/api/auth/callback", "short_challenge", "S256", now=1000.0)

        # Enforce client_id & redirect_uri binding + single-use replay rejection
        client = mgr.register_client({"redirect_uris": ["https://claude.ai/api/auth/callback"]}, now=1000.0)
        c1 = mgr.issue_auth_code(client["client_id"], "https://claude.ai/api/auth/callback", challenge, now=1000.0)["code"]
        sc_wrong_client, _ = mgr.exchange_token(c1, verifier, client_id="other_client", now=1001.0)
        self.assertEqual(sc_wrong_client, 400)

        c2 = mgr.issue_auth_code(client["client_id"], "https://claude.ai/api/auth/callback", challenge, now=1000.0)["code"]
        sc_wrong_uri, _ = mgr.exchange_token(c2, verifier, redirect_uri="http://127.0.0.1:9999/cb", now=1001.0)
        self.assertEqual(sc_wrong_uri, 400)

        c3 = mgr.issue_auth_code(client["client_id"], "https://claude.ai/api/auth/callback", challenge, now=1000.0)["code"]
        sc_exp_code, _ = mgr.exchange_token(c3, verifier, now=1000.0 + CODE_TTL_SEC + 1.0)
        self.assertEqual(sc_exp_code, 400)

        c4 = mgr.issue_auth_code(client["client_id"], "https://claude.ai/api/auth/callback", challenge, now=1000.0)["code"]
        sc_ok, tok_res = mgr.exchange_token(
            c4, verifier, client_id=client["client_id"], redirect_uri="https://claude.ai/api/auth/callback", now=1010.0
        )
        self.assertEqual(sc_ok, 200)
        sc_replay, _ = mgr.exchange_token(c4, verifier, now=1011.0)
        self.assertEqual(sc_replay, 400)

        # Verify TTL expiration & MAX_TOKENS cap
        tok = tok_res["access_token"]
        self.assertTrue(mgr.verify_bearer_header(f"Bearer {tok}", now=1020.0))
        self.assertFalse(mgr.verify_bearer_header(f"Bearer {tok}", now=1010.0 + TOKEN_TTL_SEC + 1.0))

        for idx in range(MAX_TOKENS + 20):
            v_i, ch_i = _pkce_pair(f"verifier-cap-iteration-{idx:04d}-padding-to-exceed-43-characters")
            cd_i = mgr.issue_auth_code(client["client_id"], "https://claude.ai/api/auth/callback", ch_i, now=2000.0)["code"]
            mgr.exchange_token(cd_i, v_i, now=2000.0)
        self.assertLessEqual(len(mgr.valid_access_tokens), MAX_TOKENS)

    def test_02_remote_mcp_http_bearer_enforcement_malformed_json_and_hash_csp(self) -> None:
        self.assertNotIn("unsafe-inline", STUDIO_CSP)
        self.assertIn("'sha256-", STUDIO_CSP)
        self.assertNotIn("inner" + "HTML", STUDIO_HTML)

        gw = RemoteMcpAppsGateway(workspace_root=ROOT, require_auth=True)
        srv = create_remote_mcp_http_server(host="127.0.0.1", port=8431, gateway=gw, bind_and_activate=False)
        self.addCleanup(srv.server_close)

        # Unauthenticated POST /mcp must return 401 with RFC 9728 WWW-Authenticate resource_metadata
        sc_401, hdr_401, _ = _send_raw_http(
            srv,
            "POST",
            "/mcp",
            headers={"Content-Type": "application/json"},
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
        )
        self.assertEqual(sc_401, 401)
        self.assertIn("/.well-known/oauth-protected-resource", hdr_401.get("www-authenticate", ""))

        # Malformed JSON returns 400 JSON-RPC -32700 without crashing server
        sc_400, _, body_400 = _send_raw_http(
            srv,
            "POST",
            "/mcp",
            headers={"Content-Type": "application/json"},
            body=b"{malformed",
        )
        self.assertEqual(sc_400, 400)
        self.assertEqual(json.loads(body_400)["error"]["code"], -32700)

        # Non-dict JSON returns 400 JSON-RPC -32600
        sc_arr, _, body_arr = _send_raw_http(
            srv,
            "POST",
            "/mcp",
            headers={"Content-Type": "application/json"},
            body=b"[1, 2]",
        )
        self.assertEqual(sc_arr, 400)
        self.assertEqual(json.loads(body_arr)["error"]["code"], -32600)

        # GET /studio serves hash-pinned CSP with zero unsafe-inline
        sc_ui, hdr_ui, _ = _send_raw_http(srv, "GET", "/studio")
        self.assertEqual(sc_ui, 200)
        self.assertEqual(hdr_ui.get("content-security-policy"), STUDIO_CSP)

        # Authorized request with master_token succeeds
        sc_ok, _, body_ok = _send_raw_http(
            srv,
            "POST",
            "/mcp",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {gw.master_token}",
            },
            body=b'{"jsonrpc":"2.0","id":9,"method":"ping"}',
        )
        self.assertEqual(sc_ok, 200)
        self.assertEqual(json.loads(body_ok)["id"], 9)

    def test_03_compound_camelcase_affix_and_zero_width_brand_clearance(self) -> None:
        # Zero-width characters must be flagged as confusable homoglyphs and caught
        zw = detect_confusable_homoglyphs("Cl\u200baude")
        self.assertTrue(zw["is_confusable_homoglyph"])
        self.assertEqual(zw["ascii_skeleton"], "Claude")

        self.assertIn("Nomos", expand_brand_tokens("NomosStudio"))
        self.assertIn("Claude", expand_brand_tokens("MyClaudeBot"))

        adversarial_brands = (
            "NomosStudio", "MyClaudeBot", "OpenAIHelper", "VantaCompliance", "DrataCloud",
            "NormAiPro", "nomosstudio", "myclaudebot", "openaihelper", "vantacompliance",
            "Cl\u200baude", "N\u200bomos", "Cl\u0430ude", "OneTrustHub", "PerplexityPro",
        )
        for bad in adversarial_brands:
            verdict = evaluate_brand_trademark_clearance({"package.json": json.dumps({"name": bad})})
            self.assertFalse(verdict["cleared"], f"Adversarial brand evaded clearance: {bad!r}")

        benign_brands = (
            "CompliAhead", "compliahead", "CompliAheadStudio", "BastionCompliance",
            "OpenLedger", "ZephyrCloud", "TrustAnchor", "VeritasAuditPro",
        )
        for good in benign_brands:
            verdict = evaluate_brand_trademark_clearance({"package.json": json.dumps({"name": good})})
            self.assertTrue(verdict["cleared"], f"False positive on benign brand: {good!r} -> {verdict['findings']}")

    def test_04_manifest_parity_and_js_extension_hardening(self) -> None:
        parity = verify_manifest_parity()
        self.assertTrue(parity["parity_verified"], f"Extension manifest drift: {parity}")

        vscode_js = (ROOT / "platforms/vscode_extension/extension.js").read_text(encoding="utf-8")
        self.assertIn("shell: false", vscode_js)
        self.assertNotIn("sendText(", vscode_js)
        self.assertIn('"--"', vscode_js)

        raycast_js = (ROOT / "platforms/raycast_extension/src/check-compliance.js").read_text(encoding="utf-8")
        self.assertIn("shell: false", raycast_js)
        self.assertIn('"--"', raycast_js)

        # Verify Node.js runtime behavior of service_worker.js sanitizer in isolated temp dir
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp_dir = Path(tmp_str)
            (tmp_dir / "package.json").write_text('{"type":"commonjs"}', encoding="utf-8")
            shutil.copy2(ROOT / "platforms/browser_extension/service_worker.js", tmp_dir / "service_worker.js")
            node_probe = subprocess.run(
                [
                    "node",
                    "-e",
                    (
                        "const sw = require('./service_worker.js');"
                        "sw.recordShadowProvenanceReceipt({event_type:'<script>',studio_domain:'evil/path',sha256_hex:'not-hex',byte_length:-50})"
                        ".then(r => { if (r.event_type !== 'WEB_MEDIA_CAPTURE' || r.studio_domain !== 'unknown' || r.sha256_hex !== '' || r.byte_length !== 0) process.exit(1); });"
                    ),
                ],
                cwd=str(tmp_dir),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(node_probe.returncode, 0, node_probe.stderr)


if __name__ == "__main__":
    unittest.main()
