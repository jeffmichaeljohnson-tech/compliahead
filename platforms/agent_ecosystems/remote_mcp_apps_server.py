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

import argparse, http.server, os, secrets, sys, urllib.parse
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
from platforms.agent_ecosystems.mcp_telegram_bridge import handle_telegram_get, handle_telegram_post  # noqa: E402,F401
from platforms.agent_ecosystems.mcp_oauth_pkce import (  # noqa: E402,F401
    MAX_CLIENTS, MAX_CODES, MAX_TOKENS, OAuthPkceManager, extract_basic_auth_client_id, is_allowed_redirect_uri,
)
from platforms.agent_ecosystems.mcp_remote_routes import build_remote_mcp_handler  # noqa: E402
from platforms.agent_ecosystems.mcp_studio_assets import (  # noqa: E402,F401
    API_CSP, OPENAI_APPS_CHALLENGE_TOKEN, STUDIO_CSP, STUDIO_HTML, STUDIO_URL, public_discovery_document,
)

inferred_anger_or_yelling: bool = False

_HOST_ONLY = LoopbackHttpSecurityGuard.extract_host_only
MIN_ENV_BEARER_TOKEN_CHARS = 32  # env-sourced owner tokens only; an explicit constructor argument is the caller's choice


def _all_ascii(*values: object) -> bool:
    """OAuth parameters and redirect URIs are ASCII; `hmac.compare_digest` raises `TypeError` on non-ASCII `str` input."""
    return all(v is None or (isinstance(v, str) and v.isascii()) for v in values)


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
        return isinstance(auth_header, str) and auth_header.isascii() and self.oauth.verify_bearer_header(auth_header, now=now)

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
    handler_cls = build_remote_mcp_handler(gw, port)
    return BoundedThreadingHTTPServer((host, port), handler_cls, bind_and_activate=bind_and_activate)


def cli_launch_remote_mcp_server(argv: list[str] | None = None) -> int:
    """Launch CompliAhead remote streamable-HTTP MCP server."""
    os.umask(0o077)
    p = argparse.ArgumentParser(prog="compliahead-mcp-http")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8431)
    p.add_argument("--workspace", default="")
    p.add_argument("--public-base-url", default="")
    p.add_argument("--allowed-host", dest="allowed_hosts", action="append", default=[])
    p.add_argument("--allow-remote", action="store_true")
    p.add_argument("--require-auth", action="store_true")
    parsed = p.parse_args(argv if argv is not None else sys.argv[1:])
    ws_root = Path(parsed.workspace).resolve() if parsed.workspace else resolve_cli_workspace_root()
    gw = RemoteMcpAppsGateway(workspace_root=ws_root, allow_remote_hosts=parsed.allow_remote, require_auth=parsed.require_auth or parsed.allow_remote,
                              public_base_url=parsed.public_base_url or None, allowed_hosts=parsed.allowed_hosts)
    server = create_remote_mcp_http_server(host=parsed.host, port=parsed.port, gateway=gw)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        return 0
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(cli_launch_remote_mcp_server())
