"""Wave 1A / 1C / 1E regression tests: OAuth security, MCP sessions/batching, Telegram bridge, trademark honesty & manifests."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from platforms.agent_ecosystems.mcp_oauth_http import consent_csrf_token, resolve_token_client_auth  # noqa: E402
from platforms.agent_ecosystems.remote_mcp_apps_server import RemoteMcpAppsGateway, create_remote_mcp_http_server  # noqa: E402
from shields.brand_clearance import evaluate_brand_trademark_clearance, load_local_protected_marks  # noqa: E402


def _pkce_pair() -> tuple[str, str]:
    verifier = "a" * 43
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    return verifier, challenge


def _dispatch(srv: object, method: str, path: str, body: bytes = b"", headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
    hdrs = {"Host": "127.0.0.1:8431", **(headers or {})}
    if body:
        hdrs.setdefault("Content-Length", str(len(body)))
    raw_req = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    buf = io.BytesIO()
    handler = srv.RequestHandlerClass.__new__(srv.RequestHandlerClass)  # type: ignore[attr-defined]
    handler.server = srv
    handler.rfile = io.BytesIO(raw_req.encode("latin-1") + body)
    handler.wfile = buf
    handler.client_address = ("127.0.0.1", 55000)
    handler.request_version = "HTTP/1.1"
    handler.close_connection = True
    handler.raw_requestline = handler.rfile.readline()
    handler.parse_request()
    getattr(handler, f"do_{method}")()
    raw_resp = buf.getvalue()
    head, _, resp_body = raw_resp.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    out_hdrs: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            out_hdrs[k.strip().lower()] = v.strip()
    return status, out_hdrs, resp_body


def _seed_ws(dst: Path) -> Path:
    for rel in ("governance/CORE-VALUES-MASTER.md", "governance/AIMS_AND_GDPR_CHARTER.json", "standards/domain_rules.json"):
        t = dst / rel
        t.parent.mkdir(parents=True, exist_ok=True)
        t.write_bytes((ROOT / rel).read_bytes())
    return dst


class TestWave1AOAuthSessionBatchAndTelegram(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.ws = _seed_ws(Path(self._tmp.name))
        self.master = "M" * 40
        self.gw = RemoteMcpAppsGateway(workspace_root=self.ws, require_auth=True, master_token=self.master)
        self.srv = create_remote_mcp_http_server(host="127.0.0.1", port=8431, gateway=self.gw, bind_and_activate=False)
        self.addCleanup(self.srv.server_close)

    def _mint_read_token(self) -> str:
        verifier, challenge = _pkce_pair()
        code = self.gw.issue_auth_code("client_public", "http://127.0.0.1:9000/cb", challenge, "S256", "st", scope="mcp:read")["code"]
        sc, tok = self.gw.exchange_token(code, verifier, client_id="client_public", redirect_uri="http://127.0.0.1:9000/cb")
        self.assertEqual(sc, 200)
        return str(tok["access_token"])

    def test_oauth_read_token_cannot_approve_or_mint_write_codes(self) -> None:
        read_tok = self._mint_read_token()
        _, challenge = _pkce_pair()
        q = urllib.parse.urlencode({
            "response_type": "code", "client_id": "client_public", "redirect_uri": "http://127.0.0.1:9000/cb",
            "code_challenge": challenge, "code_challenge_method": "S256", "state": "s1", "scope": "mcp:read mcp:write",
        })
        sc_get_r, _, _ = _dispatch(self.srv, "GET", f"/oauth/authorize?{q}", headers={"Authorization": f"Bearer {read_tok}"})
        self.assertEqual(sc_get_r, 200)  # renders consent page instead of 302 auto-approving

        sc_get_m, hdr_m, _ = _dispatch(self.srv, "GET", f"/oauth/authorize?{q}", headers={"Authorization": f"Bearer {self.master}"})
        self.assertEqual(sc_get_m, 302)
        self.assertIn("code=", hdr_m.get("location", ""))

        params = {"client_id": "client_public", "redirect_uri": "http://127.0.0.1:9000/cb", "code_challenge": challenge, "code_challenge_method": "S256", "state": "s1", "scope": "mcp:read mcp:write"}
        csrf = consent_csrf_token(self.gw.secret_key, params)
        form_r = urllib.parse.urlencode({**params, "csrf_token": csrf, "owner_token": read_tok}).encode("utf-8")
        sc_post_r, _, _ = _dispatch(self.srv, "POST", "/oauth/authorize", body=form_r, headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": "http://127.0.0.1:8431"})
        self.assertEqual(sc_post_r, 401)

        form_m = urllib.parse.urlencode({**params, "csrf_token": csrf, "owner_token": self.master}).encode("utf-8")
        sc_post_m, _, _ = _dispatch(self.srv, "POST", "/oauth/authorize", body=form_m, headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": "http://127.0.0.1:8431"})
        self.assertEqual(sc_post_m, 302)

        json_body = json.dumps(params).encode("utf-8")
        sc_ic_r, _, _ = _dispatch(self.srv, "POST", "/oauth/issue-code", body=json_body, headers={"Content-Type": "application/json", "Authorization": f"Bearer {read_tok}"})
        self.assertEqual(sc_ic_r, 401)
        sc_ic_m, _, b_m = _dispatch(self.srv, "POST", "/oauth/issue-code", body=json_body, headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.master}"})
        self.assertEqual(sc_ic_m, 200)
        self.assertIn("code", json.loads(b_m.decode("utf-8")))

    def test_oauth_strict_params_basic_auth_and_resource_metadata(self) -> None:
        _, _, b_disc = _dispatch(self.srv, "GET", "/.well-known/oauth-protected-resource")
        self.assertEqual(json.loads(b_disc.decode("utf-8"))["resource"], "http://127.0.0.1:8431/mcp")

        _, challenge = _pkce_pair()
        q_no_rt = urllib.parse.urlencode({"client_id": "client_public", "redirect_uri": "http://127.0.0.1:9000/cb", "code_challenge": challenge, "code_challenge_method": "S256"})
        self.assertEqual(_dispatch(self.srv, "GET", f"/oauth/authorize?{q_no_rt}")[0], 400)

        q_no_ccm = urllib.parse.urlencode({"response_type": "code", "client_id": "client_public", "redirect_uri": "http://127.0.0.1:9000/cb", "code_challenge": challenge})
        self.assertEqual(_dispatch(self.srv, "GET", f"/oauth/authorize?{q_no_ccm}", headers={"Authorization": f"Bearer {self.master}"})[0], 400)

        bad_json = json.dumps({"client_id": ["bad"], "redirect_uri": "http://127.0.0.1:9000/cb", "code_challenge": challenge, "code_challenge_method": "S256"}).encode("utf-8")
        self.assertEqual(_dispatch(self.srv, "POST", "/oauth/issue-code", body=bad_json, headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.master}"})[0], 400)

        b64_empty = base64.b64encode(b":secret").decode("ascii")
        cid, sec, err = resolve_token_client_auth(f"Basic {b64_empty}", {"client_id": "client_public"})
        self.assertEqual((cid, sec), ("", None))
        self.assertIn("client_id required", err)

    def test_mcp_atomic_auth_sessions_batching_and_telegram_routes(self) -> None:
        import time
        tok = self._mint_read_token()
        with mock.patch("time.time", return_value=time.time() + 7200):
            sc_exp, _, _ = _dispatch(self.srv, "POST", "/mcp", body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8"), headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"})
            self.assertEqual(sc_exp, 401)

        init_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).encode("utf-8")
        sc_init, hdr_init, _ = _dispatch(self.srv, "POST", "/mcp", body=init_body, headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.master}"})
        self.assertEqual(sc_init, 200)
        sid = hdr_init.get("mcp-session-id", "")
        self.assertTrue(sid.startswith("mcp_sess_"))

        batch = json.dumps([{"jsonrpc": "2.0", "id": 2, "method": "ping"}, {"jsonrpc": "2.0", "id": 3, "method": "ping"}]).encode("utf-8")
        sc_b, _, b_b = _dispatch(self.srv, "POST", "/mcp", body=batch, headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.master}", "Mcp-Session-Id": sid})
        self.assertEqual(sc_b, 200)
        self.assertEqual(len(json.loads(b_b.decode("utf-8"))), 2)

        self.assertEqual(_dispatch(self.srv, "POST", "/mcp", body=b"[]", headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.master}"})[0], 400)
        notif_batch = json.dumps([{"jsonrpc": "2.0", "method": "notifications/initialized"}]).encode("utf-8")
        self.assertEqual(_dispatch(self.srv, "POST", "/mcp", body=notif_batch, headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.master}"})[0], 202)

        self.assertEqual(_dispatch(self.srv, "DELETE", "/mcp", headers={"Authorization": f"Bearer {self.master}", "Mcp-Session-Id": sid})[0], 204)
        self.assertEqual(_dispatch(self.srv, "POST", "/mcp", body=b'{"jsonrpc":"2.0","id":4,"method":"ping"}', headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.master}", "Mcp-Session-Id": sid})[0], 404)

        sc_tg_html, _, b_tg_html = _dispatch(self.srv, "GET", "/telegram_mini_app.html")
        self.assertEqual(sc_tg_html, 200)
        self.assertIn(b"telegram_mini_app.js", b_tg_html)
        self.assertEqual(_dispatch(self.srv, "GET", "/v1/telegram-ticket?ticket_id=TKT-MISSING")[0], 401)
        self.assertEqual(_dispatch(self.srv, "GET", "/v1/telegram-ticket?ticket_id=TKT-MISSING", headers={"Authorization": f"Bearer {self.master}"})[0], 404)

        sc_cl, _, _ = _dispatch(self.srv, "POST", "/mcp", body=b"{}", headers={"Content-Type": "application/json", "Content-Length": "9" * 5000})
        self.assertEqual(sc_cl, 400)
        deep = (("[" * 100) + ("]" * 100)).encode("utf-8")
        sc_dp, _, _ = _dispatch(self.srv, "POST", "/mcp", body=deep, headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.master}"})
        self.assertEqual(sc_dp, 400)


class TestWave1CTrademarkAndWave1EManifests(unittest.TestCase):
    def test_local_corpus_loading_and_legal_clearance_field(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            corpus = ws / ".nomos42_data" / "trademarks" / "local_corpus.json"
            corpus.parent.mkdir(parents=True)
            corpus.write_text(json.dumps({"marks": ["Zylorax"]}), encoding="utf-8")
            (ws / "package.json").write_text(json.dumps({"name": "Zylorax"}), encoding="utf-8")
            self.assertEqual(load_local_protected_marks(ws), ("Zylorax",))
            res = evaluate_brand_trademark_clearance(ws)
            self.assertEqual(res["legal_clearance"], "NOT_PERFORMED")
            self.assertFalse(res["cleared"])
            ws_sym = Path(td) / "sym_ws"
            (ws_sym / ".nomos42_data").mkdir(parents=True)
            (ws_sym / ".nomos42_data" / "trademarks").symlink_to(corpus.parent)
            self.assertEqual(load_local_protected_marks(ws_sym), ())

    def test_honest_trademark_ui_and_offline_docket_ids(self) -> None:
        html = (ROOT / "apps/command_center/static/index.html").read_text(encoding="utf-8")
        js = (ROOT / "apps/command_center/static/app.js").read_text(encoding="utf-8")
        self.assertNotIn("USPTO &amp; MRA", html)
        self.assertNotIn("TRADEMARK CLEARED", js)
        for dom_id in ("offline-docket-panel", "docket-registry", "docket-source-url", "docket-payload", "btn-screen-docket-offline", "docket-screen-results"):
            self.assertIn(dom_id, html)
        self.assertIn("/api/trademark-docket/screen-offline", js)

    def test_manifests_and_protected_stepup_dry_run(self) -> None:
        codex = json.loads((ROOT / "platforms/codex_plugin/plugin.json").read_text(encoding="utf-8"))
        ray = json.loads((ROOT / "platforms/raycast_extension/package.json").read_text(encoding="utf-8"))
        pyproj = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("optional read-only GitHub PR checks", codex["description"])
        self.assertEqual(ray["version"], "23.17.1")
        self.assertIn("Development Status :: 4 - Beta", pyproj)
        self.assertIn("Programming Language :: Python :: 3.14", pyproj)
        self.assertIn("Programming Language :: Python :: 3.15", pyproj)
        proc = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "scripts/apply_wave1_protected_stepup.py"), "--dry-run"], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(json.loads(proc.stdout)["applied"])


if __name__ == "__main__":
    unittest.main()
