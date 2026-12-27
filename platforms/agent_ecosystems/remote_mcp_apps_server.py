"""
CompliAhead Remote Streamable-HTTP MCP Apps Server (remote_mcp_apps_server.py).

Implements MCP 2025-03-26 Streamable-HTTP (POST/GET /mcp, 202 Accepted notifications), OpenAI Apps SDK &
Agent Plugins 1.0 (chatgpt.com/apps + /.well-known/openai-apps-challenge), Anthropic Claude MCP Apps,
RFC 8414/9728 OAuth 2.1 Discovery & PKCE (S256) with GET/POST /oauth/authorize (zero-inline owner-consent
page when auth is required), RFC 7591 DCR, confidential-client secret verification, and /zk/envelope.
Opt-in read-only `/.well-known/apple-app-site-association` and `/.well-known/assetlinks.json` are served only when
`COMPLIAHEAD_APPLE_TEAM_ID` / `COMPLIAHEAD_ANDROID_CERT_SHA256` (fallback `NOMOS_ANDROID_SHA256_CERT_FINGERPRINTS`,
or the matching constructor arguments) are set; otherwise 404. AASA extras: `COMPLIAHEAD_APPLE_BUNDLE_IDS` and
`COMPLIAHEAD_APPLE_APPLINKS=1`. Owner token: `COMPLIAHEAD_MCP_BEARER_TOKEN`, then `NOMOS_MCP_BEARER_TOKEN`, then random.
Routing: `mcp_jsonrpc_router.py`; OAuth helpers: `mcp_oauth_http.py`. Public discovery routes (`mcp_studio_assets.py`):
`/v1/openapi.json`, `/assets/logo.png`, `/legal/privacy`. Non-ASCII OAuth parameters and redirect URIs get 400.
"""

from __future__ import annotations

import hmac, http.server, json, os, secrets, sys, urllib.parse
from pathlib import Path
from typing import Any, Sequence

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.verification.loopback_http_guard import BoundedThreadingHTTPServer, LoopbackHttpSecurityGuard  # noqa: E402
from bootstrap.brand_loader import load_brand_tokens  # noqa: E402
from bootstrap.cli_main import resolve_cli_workspace_root  # noqa: E402
from cloud.zk_local_bridge import ZeroKnowledgeBlindRelay  # noqa: E402
from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from engine.policy_gate import PolicyGate  # noqa: E402
from platforms.agent_ecosystems.mcp_http_handler_base import DUP_GUARDED_HEADERS, GuardedJsonHandlerBase  # noqa: E402,F401
from platforms.agent_ecosystems.mcp_jsonrpc_router import dispatch_mcp_jsonrpc, validate_jsonrpc_envelope  # noqa: E402,F401
from platforms.agent_ecosystems.mcp_oauth_http import (  # noqa: E402,F401
    ANDROID_CERT_SHA256_RE, ANDROID_PACKAGE, ANDROID_PACKAGE_RE, APPLE_BUNDLE_ID_RE, APPLE_TEAM_ID_RE, ASSETLINKS_RELATIONS,
    IOS_BUNDLE_ID, McpSessionRegistry, apple_aasa_options_from_env, build_android_assetlinks,
    build_apple_app_site_association, build_code_redirect_location, build_consent_csp, consent_csrf_token,
    extract_oauth_params, handle_mcp_batch_or_single, handle_zk_register_session, is_subresource_request, render_consent_page,
    require_oauth_str, resolve_token_client_auth, validate_public_base_url,
)
from platforms.agent_ecosystems.mcp_telegram_bridge import handle_telegram_get, handle_telegram_post  # noqa: E402
from platforms.agent_ecosystems.mcp_oauth_pkce import (  # noqa: E402,F401
    MAX_CLIENTS, MAX_CODES, MAX_TOKENS, OAuthPkceManager, extract_basic_auth_client_id, is_allowed_redirect_uri,
)
from platforms.agent_ecosystems.mcp_studio_assets import (  # noqa: E402,F401
    API_CSP, OPENAI_APPS_CHALLENGE_TOKEN, STUDIO_CSP, STUDIO_HTML, STUDIO_URL, public_discovery_document,
)

inferred_anger_or_yelling: bool = False

_HOST_ONLY = LoopbackHttpSecurityGuard.extract_host_only
MIN_ENV_BEARER_TOKEN_CHARS = 32  # env-sourced owner tokens only; an explicit constructor argument is the caller's choice


def _all_ascii(*values: object) -> bool:
    """OAuth parameters and redirect URIs are ASCII; `hmac.compare_digest` raises `TypeError` on non-ASCII `str` input."""
    return all(v.isascii() for v in values if isinstance(v, str))


def _resolve_env_bearer_token() -> str:
    for key in ("COMPLIAHEAD_MCP_BEARER_TOKEN", "NOMOS_MCP_BEARER_TOKEN"):
        raw = os.environ.get(key, "")
        if not raw or (raw.isascii() and all(c == " " for c in raw)):
            continue
        if len(raw) < MIN_ENV_BEARER_TOKEN_CHARS:
            raise ValueError(f"MCP_BEARER_TOKEN_ENV_SHORTER_THAN_{MIN_ENV_BEARER_TOKEN_CHARS}_CHARS")
        if not raw.isascii() or not all(0x21 <= ord(c) <= 0x7E for c in raw):
            raise ValueError("MCP_BEARER_TOKEN_ENV_CONTAINS_WHITESPACE_OR_CONTROL_CHARS")
        return raw
    return ""


class RemoteMcpAppsGateway:
    """Streamable-HTTP MCP 2025-03-26 + RFC 8414/9728 OAuth 2.1 PKCE + Zero-Knowledge E2EE Gateway."""

    MAX_TOKENS, MAX_CLIENTS, MAX_CODES = MAX_TOKENS, MAX_CLIENTS, MAX_CODES

    def __init__(
        self, workspace_root: Path | None = None, *, allow_remote_hosts: bool = False,
        require_auth: bool = False, master_token: str | None = None,
        public_base_url: str | None = None, allowed_hosts: Sequence[str] | None = None,
        apple_team_id: str | None = None, android_cert_sha256: str | None = None,
    ) -> None:
        self.workspace_root = Path(workspace_root or resolve_cli_workspace_root()).resolve()
        self.tokens = load_brand_tokens(self.workspace_root)
        self.ledger = PersistentWormLedgerFIM(self.workspace_root)
        self.gate = PolicyGate(self.workspace_root, self.ledger)
        self.allow_remote_hosts, self.require_auth = bool(allow_remote_hosts), bool(require_auth or allow_remote_hosts)
        self.public_base_url = validate_public_base_url(public_base_url) if public_base_url else ""
        hosts = {_HOST_ONLY(h) for h in (allowed_hosts or ())} | ({_HOST_ONLY(urllib.parse.urlsplit(self.public_base_url).netloc)} if self.public_base_url else set())
        hosts.discard("")
        self.allowed_hosts: frozenset[str] = frozenset(hosts)
        if self.allow_remote_hosts and not self.allowed_hosts:
            raise ValueError("--allow-remote requires --public-base-url or at least one --allowed-host")
        if self.allow_remote_hosts and not self.public_base_url:
            self.public_base_url = f"https://{sorted(self.allowed_hosts)[0]}"
        self.trusted_origins = frozenset({self.public_base_url} | {f"https://{h}" for h in self.allowed_hosts}) if self.allow_remote_hosts else frozenset()
        resolved_token = master_token or _resolve_env_bearer_token() or None
        self.secret_key, self.oauth, self.sessions = secrets.token_bytes(32), OAuthPkceManager(master_token=resolved_token), McpSessionRegistry()
        self.master_token, self.registered_clients = self.oauth.master_token, self.oauth.registered_clients
        self.auth_codes, self.valid_access_tokens, self.zk_relay = self.oauth.auth_codes, self.oauth.valid_access_tokens, ZeroKnowledgeBlindRelay()
        team = (os.environ.get("COMPLIAHEAD_APPLE_TEAM_ID", "") if apple_team_id is None else apple_team_id).strip()
        env_cert = os.environ.get("COMPLIAHEAD_ANDROID_CERT_SHA256", "").strip() or os.environ.get("NOMOS_ANDROID_SHA256_CERT_FINGERPRINTS", "").strip()
        cert = env_cert if android_cert_sha256 is None else android_cert_sha256.strip()
        # Built once at start-up: a malformed or all-zero placeholder ID raises here instead of being served.
        self.well_known_docs: dict[str, Any] = {}
        if team:
            primary, extras, applinks = apple_aasa_options_from_env()
            self.well_known_docs["/.well-known/apple-app-site-association"] = build_apple_app_site_association(
                team, primary, extra_bundle_ids=extras, include_applinks=applinks)
        if cert:
            self.well_known_docs["/.well-known/assetlinks.json"] = build_android_assetlinks(cert)

    def get_oauth_discovery(self, base_url: str) -> dict[str, Any]:
        return self.oauth.get_discovery_metadata(base_url, f"{base_url.rstrip('/')}/mcp")

    def register_client(self, payload: dict[str, Any], *, now: float | None = None) -> dict[str, Any]:
        if isinstance(payload, dict) and isinstance(payload.get("redirect_uris"), list) and not _all_ascii(*payload["redirect_uris"]):
            raise ValueError("REDIRECT_URI_MUST_BE_ASCII")
        return self.oauth.register_client(payload, now=now)

    def issue_auth_code(self, client_id: str, redirect_uri: str, code_challenge: str, code_challenge_method: str = "S256", state: str = "", *, scope: str = "", now: float | None = None) -> dict[str, Any]:
        if not _all_ascii(client_id, redirect_uri, code_challenge, code_challenge_method, state, scope):
            raise ValueError("OAUTH_PARAMETER_MUST_BE_ASCII")
        return self.oauth.issue_auth_code(client_id, redirect_uri, code_challenge, code_challenge_method, state, scope=scope, now=now)

    def exchange_token(self, code: str, code_verifier: str, *, client_id: str = "", redirect_uri: str = "", require_client_binding: bool = False, client_secret: str | None = None, require_client_auth: bool = False, grant_type: str = "", now: float | None = None) -> tuple[int, dict[str, Any]]:
        if not _all_ascii(code, code_verifier, client_id, redirect_uri, client_secret, grant_type):
            return 400, {"error": "invalid_request", "error_description": "OAUTH_PARAMETER_MUST_BE_ASCII"}
        return self.oauth.exchange_token(code, code_verifier, client_id=client_id, redirect_uri=redirect_uri, require_client_binding=require_client_binding, client_secret=client_secret, require_client_auth=require_client_auth, grant_type=grant_type, now=now)

    def verify_auth_header(self, auth_header: str, *, now: float | None = None) -> bool:
        return auth_header.isascii() and self.oauth.verify_bearer_header(auth_header, now=now)

    def verify_owner_header(self, auth_header: str) -> bool:
        return isinstance(auth_header, str) and auth_header.isascii() and self.oauth.verify_owner_header(auth_header)

    def authenticate_bearer(self, auth_header: str, *, now: float | None = None) -> tuple[bool, frozenset[str] | None]:
        if not (self.allow_remote_hosts or self.require_auth):
            return True, None
        scopes = self.oauth.get_bearer_scopes(auth_header, now=now) if isinstance(auth_header, str) and auth_header.isascii() else None
        return (scopes is not None), scopes

    def issue_code_from_params(self, params: dict[str, str]) -> str:
        res = self.issue_auth_code(params.get("client_id") or "client_public", params.get("redirect_uri", ""), params.get("code_challenge", ""), params.get("code_challenge_method", ""), params.get("state", ""), scope=params.get("scope", ""))
        return build_code_redirect_location(params.get("redirect_uri", ""), res)

    def dispatch_mcp_jsonrpc(self, req: Any, *, granted_scopes: frozenset[str] | None = None) -> dict[str, Any] | None:
        """Handle MCP 2025-03-26 Streamable-HTTP JSON-RPC 2.0 requests (delegates to `mcp_jsonrpc_router`)."""
        return dispatch_mcp_jsonrpc(self, req, granted_scopes=granted_scopes)


def create_remote_mcp_http_server(
    host: str = "127.0.0.1", port: int = 8431, gateway: RemoteMcpAppsGateway | None = None, bind_and_activate: bool = True
) -> http.server.HTTPServer:
    """Create Streamable-HTTP MCP + OAuth 2.1 + OpenAI Challenge + Zero-Knowledge Relay server."""
    gw = gateway or RemoteMcpAppsGateway()

    class _Handler(GuardedJsonHandlerBase):
        def _base_url(self) -> str:
            if gw.allow_remote_hosts:
                return gw.public_base_url
            bound_port = self.server.server_address[1] if hasattr(self.server, "server_address") else port
            return f"http://localhost:{bound_port}" if _HOST_ONLY(str(self.headers.get("Host", "") or "")) == "localhost" else f"http://127.0.0.1:{bound_port}"

        def _enforce_mcp_bearer_if_required(self, base_url: str) -> bool:
            if not (gw.allow_remote_hosts or gw.require_auth) or gw.verify_auth_header(self._auth_header()):
                return True
            www_auth = f'Bearer resource_metadata="{base_url}/.well-known/oauth-protected-resource"'
            self._send_json(401, {"error": "unauthorized", "error_description": "Valid OAuth 2.0 Bearer token required"}, extra={"WWW-Authenticate": www_auth})
            return False

        def _enforce_zk_write(self, base_url: str) -> bool:
            ok, scopes = gw.authenticate_bearer(self._auth_header())
            if not ok:
                self._send_json(401, {"error": "unauthorized", "error_description": "Valid OAuth 2.0 Bearer token required"}, extra={"WWW-Authenticate": f'Bearer resource_metadata="{base_url}/.well-known/oauth-protected-resource"'})
            elif scopes is not None and "mcp:write" not in scopes:
                self._send_json(403, {"error": "insufficient_scope", "error_description": "mcp:write scope required"})
            return ok and (scopes is None or "mcp:write" in scopes)

        def _get_authorize(self, query: str) -> None:
            if is_subresource_request(dict(self.headers)):
                return self._send_json(403, {"error": "OAUTH_AUTHORIZE_SUBRESOURCE_BLOCKED"})
            qs = urllib.parse.parse_qs(query, keep_blank_values=True)
            if (qs.get("response_type") or [""])[0] != "code":
                return self._send_json(400, {"error": "unsupported_response_type"})
            params = extract_oauth_params(qs)
            try:
                if not _all_ascii(*params.values()):
                    raise ValueError("OAUTH_PARAMETER_MUST_BE_ASCII")
                if not gw.require_auth or gw.verify_owner_header(self._auth_header()):
                    return self._send_data(302, "text/plain; charset=utf-8", b"", extra={"Location": gw.issue_code_from_params(params)})
                gw.oauth.validate_authorization_request(params["client_id"] or "client_public", params["redirect_uri"], params["code_challenge"], params["code_challenge_method"], params["state"], scope=params["scope"])
            except ValueError as exc:
                return self._send_json(400, {"error": "invalid_request", "error_description": str(exc)})
            body = render_consent_page(params, consent_csrf_token(gw.secret_key, params)).encode("utf-8")
            self._send_data(200, "text/html; charset=utf-8", body, csp=build_consent_csp(params["redirect_uri"]))

        def _post_authorize_form(self, payload: dict[str, str]) -> None:
            params = extract_oauth_params(payload)
            if not hmac.compare_digest(str(payload.get("csrf_token", "")).encode("utf-8", "surrogatepass"), consent_csrf_token(gw.secret_key, params).encode("utf-8")):
                self._send_json(403, {"error": "CONSENT_CSRF_TOKEN_MISMATCH"})
            elif not gw.verify_owner_header(f"Bearer {payload.get('owner_token', '')}"):
                self._send_json(401, {"error": "unauthorized", "error_description": "Valid owner token required"})
            else:
                try:
                    self._send_data(302, "text/plain; charset=utf-8", b"", extra={"Location": gw.issue_code_from_params(params)})
                except ValueError as exc:
                    self._send_json(400, {"error": "invalid_request", "error_description": str(exc)})

        def _get_zk_envelope(self, query: str) -> None:
            sid = str((urllib.parse.parse_qs(query).get("session_id") or [""])[0]).strip()
            if not sid:
                return self._send_json(400, {"error": "missing_session_id"})
            try:
                env = gw.zk_relay.poll_encrypted_envelope(sid)
            except ValueError as exc:
                return self._send_json(400, {"error": "invalid_session_id", "error_description": str(exc)})
            self._send_json(404, {"status": "EMPTY", "session_id": sid, "envelope": None}) if env is None else self._send_json(200, {**env, "envelope": env, "status": "READY"})

        def do_GET(self) -> None:  # noqa: N802
            if not self._check_security(b""):
                return
            parsed = urllib.parse.urlparse(self.path)
            route, base_url = parsed.path.rstrip("/") or "/", self._base_url()
            if route in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-authorization-server"):
                self._send_json(200, gw.get_oauth_discovery(base_url))
            elif route == "/.well-known/openai-apps-challenge":
                tok = os.environ.get("COMPLIAHEAD_OPENAI_APPS_CHALLENGE", OPENAI_APPS_CHALLENGE_TOKEN).strip()
                self._send_data(200, "text/plain; charset=utf-8", tok.encode("utf-8"), csp=API_CSP)
            elif route in ("/.well-known/apple-app-site-association", "/.well-known/assetlinks.json"):
                doc = gw.well_known_docs.get(route)
                self._send_json(404, {"error": "WELL_KNOWN_NOT_CONFIGURED", "route": route}) if doc is None else self._send_data(200, "application/json", json.dumps(doc, sort_keys=True).encode("utf-8"), csp=API_CSP)
            elif route == "/oauth/authorize":
                self._get_authorize(parsed.query)
            elif route == "/mcp":
                if not self._enforce_mcp_bearer_if_required(base_url):
                    return
                if "text/event-stream" in str(self.headers.get("Accept", "") or "").lower():
                    return self._send_json(405, {"error": "SSE_STREAM_NOT_OFFERED"}, extra={"Allow": "POST"})
                self._send_json(200, {"status": "READY", "protocolVersion": "2025-03-26", "server": "CompliAhead"})
            elif route == "/zk/envelope":
                if self._enforce_mcp_bearer_if_required(base_url):
                    self._get_zk_envelope(parsed.query)
            elif route in ("/", "/ui", "/studio"):
                self._send_data(200, "text/html; charset=utf-8", STUDIO_HTML.encode("utf-8"), csp=STUDIO_CSP)
            elif handle_telegram_get(self, gw, route, self.path):
                return
            elif (doc := public_discovery_document(route)) is not None:
                self._send_data(200, doc[0], doc[1], csp=API_CSP)
            else:
                self._send_json(404, {"error": f"NOT_FOUND:{route}"})

        def do_DELETE(self) -> None:  # noqa: N802
            if not self._check_security(b""):
                return
            if urllib.parse.urlparse(self.path).path.rstrip("/") != "/mcp":
                return self._send_json(404, {"error": "NOT_FOUND"})
            if not self._enforce_mcp_bearer_if_required(self._base_url()):
                return
            sid = str(self.headers.get("Mcp-Session-Id", "") or "").strip()
            self._send_data(204, "text/plain; charset=utf-8", b"") if gw.sessions.delete(sid) else self._send_json(404, {"error": "MCP_SESSION_NOT_FOUND"})

        def do_POST(self) -> None:  # noqa: N802
            raw = self._read_body()
            if raw is None or not self._check_security(raw):
                return
            route = urllib.parse.urlparse(self.path).path.rstrip("/") or "/"
            if handle_telegram_post(self, gw, route, raw):
                return
            ctype = str(self.headers.get("Content-Type", "") or "").split(";", 1)[0].strip().lower()
            is_form = ctype == "application/x-www-form-urlencoded" and route in ("/oauth/token", "/oauth/authorize")
            payload = self._parse_post_payload(raw, is_form, allow_list=(route == "/mcp"))
            if payload is None:
                return
            base_url = self._base_url()
            if route == "/oauth/register":
                try:
                    self._send_json(201, gw.register_client(payload))
                except ValueError as exc:
                    self._send_json(400, {"error": "invalid_client_metadata", "error_description": str(exc)})
            elif route == "/oauth/authorize" and is_form:
                self._post_authorize_form(payload)
            elif route in ("/oauth/issue-code", "/oauth/authorize"):
                if (gw.allow_remote_hosts or gw.require_auth) and not gw.verify_owner_header(self._auth_header()):
                    return self._send_json(401, {"error": "unauthorized", "error_description": "Valid owner token required"})
                try:
                    code_res = gw.issue_auth_code(require_oauth_str(payload, "client_id", default="client_public"), require_oauth_str(payload, "redirect_uri", required=True), require_oauth_str(payload, "code_challenge", required=True), require_oauth_str(payload, "code_challenge_method", required=True), require_oauth_str(payload, "state"), scope=require_oauth_str(payload, "scope"))
                    self._send_json(200, code_res)
                except ValueError as exc:
                    self._send_json(400, {"error": "invalid_request", "error_description": str(exc)})
            elif route == "/oauth/token":
                cid, secret, auth_err = resolve_token_client_auth(self._auth_header(), payload)
                if auth_err:
                    return self._send_json(400, {"error": "invalid_request", "error_description": auth_err})
                try:
                    sc, tok_res = gw.exchange_token(require_oauth_str(payload, "code"), require_oauth_str(payload, "code_verifier"), client_id=cid, redirect_uri=require_oauth_str(payload, "redirect_uri"), require_client_binding=True, client_secret=secret, require_client_auth=True, grant_type=require_oauth_str(payload, "grant_type"))
                    self._send_json(sc, tok_res, extra={"WWW-Authenticate": 'Basic realm="oauth"'} if sc == 401 else None)
                except ValueError as exc:
                    self._send_json(400, {"error": "invalid_request", "error_description": str(exc)})
            elif route == "/zk/register-session":
                if self._enforce_zk_write(base_url): self._send_json(*handle_zk_register_session(gw, payload, str(self.headers.get("X-ZK-Write-Token", "") or "")))
            elif route == "/zk/envelope":
                if self._enforce_zk_write(base_url):
                    try: self._send_json(200, gw.zk_relay.push_encrypted_envelope(payload, write_token=str(self.headers.get("X-ZK-Write-Token", "") or "")))
                    except PermissionError as exc: self._send_json(403, {"error": "forbidden_zk_envelope", "error_description": str(exc)})
                    except ValueError as exc: self._send_json(400, {"error": "invalid_zk_envelope", "error_description": str(exc)})
            elif route == "/mcp":
                ok, scopes = gw.authenticate_bearer(self._auth_header())
                if not ok:
                    return self._send_json(401, {"error": "unauthorized", "error_description": "Valid OAuth 2.0 Bearer token required"}, extra={"WWW-Authenticate": f'Bearer resource_metadata="{base_url}/.well-known/oauth-protected-resource"'})
                sid = str(self.headers.get("Mcp-Session-Id", "") or "").strip()
                if sid and not gw.sessions.exists(sid):
                    return self._send_json(404, {"error": "MCP_SESSION_NOT_FOUND"})
                sc, resp, is_init = handle_mcp_batch_or_single(gw, payload, scopes)
                extra = {"Mcp-Session-Id": gw.sessions.create()} if is_init and not sid else None
                self._send_data(202, "application/json", b"") if resp is None else self._send_json(sc, resp, extra=extra)
            else:
                self._send_json(404, {"error": f"NOT_FOUND:{route}"})

    _Handler.gw = gw
    return BoundedThreadingHTTPServer((host, port), _Handler, bind_and_activate=bind_and_activate)


def cli_launch_remote_mcp_server(argv: list[str] | None = None) -> int:
    """Launch CompliAhead remote streamable-HTTP MCP server."""
    os.umask(0o077)
    args = argv if argv is not None else sys.argv[1:]
    opts: dict[str, str] = {"--host": "127.0.0.1", "--port": "8431", "--workspace": "", "--public-base-url": ""}
    allowed_hosts: list[str] = []
    for idx, arg in enumerate(args[:-1]):
        if arg in opts:
            opts[arg] = args[idx + 1]
        elif arg == "--allowed-host":
            allowed_hosts.append(args[idx + 1])
    allow_remote = "--allow-remote" in args
    ws_root = Path(opts["--workspace"]).resolve() if opts["--workspace"] else resolve_cli_workspace_root()
    gw = RemoteMcpAppsGateway(workspace_root=ws_root, allow_remote_hosts=allow_remote, require_auth="--require-auth" in args or allow_remote,
                              public_base_url=opts["--public-base-url"] or None, allowed_hosts=allowed_hosts)
    server = create_remote_mcp_http_server(host=opts["--host"], port=int(opts["--port"]), gateway=gw)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        return 0
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(cli_launch_remote_mcp_server())
