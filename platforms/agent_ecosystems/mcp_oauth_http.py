"""
CompliAhead OAuth 2.1 HTTP Helpers for the Remote MCP Apps Server (`mcp_oauth_http.py`).

- Zero-inline (no `<script>` / `<style>`) owner-consent page + HMAC-SHA256 CSRF binding for
  `GET /oauth/authorize` when bearer auth is required.
- `Sec-Fetch-Mode` / `Sec-Fetch-Dest` subresource blocking (`<img>` / `<script>` auth-code minting).
- RFC 6749 §2.3.1 token-endpoint client authentication resolution (Basic XOR form `client_secret`).
- `--allow-remote` pinned public base URL validation (no `Host` header reflection).
"""

from __future__ import annotations

import hashlib
import hmac
import html
import os
import re
import secrets
import threading
import urllib.parse
from typing import Any, Mapping

from apps.verification.loopback_http_guard import LoopbackHttpSecurityGuard
from platforms.agent_ecosystems.mcp_oauth_pkce import extract_basic_auth_credentials

inferred_anger_or_yelling: bool = False

CONSENT_CSP_BASE: str = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
OAUTH_FIELDS: tuple[str, ...] = ("client_id", "redirect_uri", "code_challenge", "code_challenge_method", "state", "scope")
_CSP_ORIGIN_RE: re.Pattern[str] = re.compile(r"(?:https|http)://(?:\[[0-9a-fA-F:]+\]|[a-z0-9.\-]+)(?::[0-9]{1,5})?")


def validate_public_base_url(raw: str) -> str:
    """Require an `https://host[:port]` origin with no path, query, fragment, or userinfo."""
    parsed = urllib.parse.urlsplit(str(raw or "").strip())
    host = LoopbackHttpSecurityGuard.extract_host_only(parsed.netloc)
    if parsed.scheme != "https" or not host or parsed.username or parsed.password:
        raise ValueError("public_base_url must be an https origin without userinfo")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("public_base_url must not include a path, query, or fragment")
    return f"https://{parsed.netloc.lower()}"


def extract_oauth_params(source: Mapping[str, Any]) -> dict[str, str]:
    """Extract the canonical OAuth authorization fields as strings (missing -> empty)."""
    out: dict[str, str] = {}
    for key in OAUTH_FIELDS:
        val = source.get(key, "")
        out[key] = str(val[0] if isinstance(val, list) and val else ("" if isinstance(val, list) else val))
    return out


def consent_csrf_token(secret_key: bytes, params: Mapping[str, str]) -> str:
    """HMAC-SHA256 CSRF token bound to every OAuth authorization field."""
    canon = "\n".join(f"{k}={params.get(k, '')}" for k in OAUTH_FIELDS)
    return hmac.new(secret_key, f"oauth-consent|{canon}".encode("utf-8"), hashlib.sha256).hexdigest()


def is_subresource_request(headers: Mapping[str, str]) -> bool:
    """True for `no-cors` fetches or non-document destinations (img/script/iframe/empty)."""
    norm = {str(k).lower(): str(v).strip().lower() for k, v in headers.items()}
    return norm.get("sec-fetch-mode", "") == "no-cors" or norm.get("sec-fetch-dest", "") not in ("", "document")


def build_consent_csp(redirect_uri: str) -> str:
    """Consent CSP permitting form submission to `self` plus the validated redirect origin only."""
    parsed = urllib.parse.urlsplit(redirect_uri)
    origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    return CONSENT_CSP_BASE + (f" {origin}" if _CSP_ORIGIN_RE.fullmatch(origin) else "")


def render_consent_page(params: Mapping[str, str], csrf_token: str) -> str:
    """Zero-inline owner-consent form posting CSRF + owner token to `POST /oauth/authorize`."""
    hidden = "".join(
        f'<input type="hidden" name="{k}" value="{html.escape(params.get(k, ""), quote=True)}">' for k in OAUTH_FIELDS
    )
    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>CompliAhead OAuth Consent</title></head><body>'
        f"<h1>Authorize {html.escape(params.get('client_id', ''))}</h1>"
        f"<p>Redirect: {html.escape(params.get('redirect_uri', ''))}</p>"
        f"<p>Scope: {html.escape(params.get('scope', '') or 'mcp:read')}</p>"
        f'<form method="post" action="/oauth/authorize">{hidden}'
        f'<input type="hidden" name="csrf_token" value="{html.escape(csrf_token, quote=True)}">'
        '<label>Owner token <input type="password" name="owner_token" autocomplete="off" required></label>'
        '<button type="submit">Approve</button></form></body></html>'
    )


def build_code_redirect_location(redirect_uri: str, issued: Mapping[str, str]) -> str:
    """Append `code` (+ `state`) to the validated redirect URI."""
    q_out = [("code", str(issued["code"]))] + ([("state", str(issued["state"]))] if issued.get("state") else [])
    sep = "&" if "?" in redirect_uri else "?"
    return f"{redirect_uri}{sep}{urllib.parse.urlencode(q_out)}"


def resolve_token_client_auth(auth_header: str, payload: Mapping[str, Any]) -> tuple[str, str | None, str]:
    """Return `(client_id, client_secret_or_None, error)`; rejects simultaneous Basic + form secrets or empty Basic client_id."""
    has_basic = isinstance(auth_header, str) and auth_header.startswith("Basic ")
    b_cid, b_secret = extract_basic_auth_credentials(auth_header)
    f_secret = payload.get("client_secret")
    if has_basic and not b_cid:
        return "", None, "Invalid Basic authorization header: client_id required"
    if b_cid and f_secret is not None:
        return "", None, "Multiple client authentication methods"
    cid = str(payload.get("client_id") or "") or b_cid
    if b_cid and cid != b_cid:
        return "", None, "client_id mismatch between Basic auth and request body"
    secret: str | None = b_secret if b_cid else (str(f_secret) if f_secret is not None else None)
    return cid, secret, ""


def require_oauth_str(payload: Mapping[str, Any], key: str, *, default: str = "", required: bool = False) -> str:
    """Strictly extract a string OAuth field (rejects dict/list/bool coercion)."""
    if key not in payload or payload[key] is None:
        if required and not default:
            raise ValueError(f"{key}_REQUIRED")
        return default
    val = payload[key]
    if not isinstance(val, str):
        raise ValueError(f"{key}_MUST_BE_STRING")
    if required and not val:
        raise ValueError(f"{key}_REQUIRED")
    return val


class McpSessionRegistry:
    """Thread-safe bounded registry for Streamable-HTTP `Mcp-Session-Id` values."""

    MAX_SESSIONS = 256

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._sessions: dict[str, bool] = {}

    def create(self) -> str:
        with self._lock:
            while len(self._sessions) >= self.MAX_SESSIONS:
                self._sessions.pop(next(iter(self._sessions)), None)
            sid = f"mcp_sess_{secrets.token_hex(16)}"
            self._sessions[sid] = True
            return sid

    def exists(self, sid: str) -> bool:
        with self._lock:
            return bool(sid) and sid in self._sessions

    def delete(self, sid: str) -> bool:
        with self._lock:
            return self._sessions.pop(sid, None) is not None


def handle_mcp_batch_or_single(gw: Any, payload: Any, granted_scopes: frozenset[str] | None) -> tuple[int, Any, bool]:
    """Dispatch single JSON-RPC dict or batch list; returns `(http_status, body_or_None, is_initialize)`."""
    if isinstance(payload, list):
        if not payload or len(payload) > 32:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: batch must have 1..32 items"}}
            return 400, err, False
        replies = [r for item in payload if (r := gw.dispatch_mcp_jsonrpc(item, granted_scopes=granted_scopes)) is not None]
        return (202, None, False) if not replies else (200, replies, False)
    is_init = isinstance(payload, dict) and payload.get("method") == "initialize"
    resp = gw.dispatch_mcp_jsonrpc(payload, granted_scopes=granted_scopes)
    if resp is None:
        return 202, None, False
    code = 400 if resp.get("error", {}).get("code") == -32600 else 200
    return code, resp, (is_init and code == 200 and "result" in resp)


APPLE_TEAM_ID_RE = re.compile(r"^[A-Z0-9]{10}$")
ANDROID_CERT_SHA256_RE = re.compile(r"^[0-9A-F]{2}(?::[0-9A-F]{2}){31}$")
ANDROID_PACKAGE_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$")
APPLE_BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
IOS_BUNDLE_ID = "org.compliahead.mobile"
ANDROID_PACKAGE = "org.compliahead.watch"
ASSETLINKS_RELATIONS: tuple[str, ...] = ("delegate_permission/common.handle_all_urls", "delegate_permission/common.get_login_creds")


def build_apple_app_site_association(
    team_id: str, bundle_id: str = IOS_BUNDLE_ID, *, extra_bundle_ids: tuple[str, ...] = (), include_applinks: bool = False
) -> dict[str, Any]:
    """AASA granting passkey `webcredentials` to `<TEAM_ID>.<bundle_id>` (+ extras); `applinks` for `/verify/*` only on request."""
    if not isinstance(team_id, str) or not APPLE_TEAM_ID_RE.fullmatch(team_id) or set(team_id) == {"0"}:
        raise ValueError("APPLE_TEAM_ID_MUST_MATCH_^[A-Z0-9]{10}$_AND_NOT_ALL_ZERO")
    ids = (bundle_id, *tuple(extra_bundle_ids))
    if any(not isinstance(b, str) or not APPLE_BUNDLE_ID_RE.fullmatch(b) for b in ids):
        raise ValueError("APPLE_BUNDLE_ID_INVALID")
    apps = [f"{team_id}.{b}" for b in dict.fromkeys(ids)]
    doc: dict[str, Any] = {"webcredentials": {"apps": apps}}
    if include_applinks:
        doc["applinks"] = {"details": [{"appIDs": list(apps), "components": [{"/": "/verify/*"}]}]}
    return doc


def apple_aasa_options_from_env() -> tuple[str, tuple[str, ...], bool]:
    """`COMPLIAHEAD_APPLE_BUNDLE_IDS` (comma-separated, first is primary) and `COMPLIAHEAD_APPLE_APPLINKS=1`."""
    ids = [b.strip() for b in os.environ.get("COMPLIAHEAD_APPLE_BUNDLE_IDS", "").split(",") if b.strip()] or [IOS_BUNDLE_ID]
    return ids[0], tuple(ids[1:]), os.environ.get("COMPLIAHEAD_APPLE_APPLINKS", "").strip() == "1"


def build_android_assetlinks(cert_sha256: str, package_name: str = ANDROID_PACKAGE) -> list[dict[str, Any]]:
    """`/.well-known/assetlinks.json` (Digital Asset Links); comma-separated fingerprints allowed; rejects all-zero placeholders."""
    parts = [p.strip().upper() for p in cert_sha256.split(",") if p.strip()] if isinstance(cert_sha256, str) else []
    if not parts or any(not ANDROID_CERT_SHA256_RE.fullmatch(fp) or set(fp.replace(":", "")) == {"0"} for fp in parts):
        raise ValueError("ANDROID_CERT_SHA256_MUST_BE_32_NONZERO_COLON_SEPARATED_HEX_BYTES")
    if not isinstance(package_name, str) or not ANDROID_PACKAGE_RE.fullmatch(package_name):
        raise ValueError("ANDROID_PACKAGE_NAME_INVALID")
    fps = list(dict.fromkeys(parts))
    return [{"relation": list(ASSETLINKS_RELATIONS), "target": {"namespace": "android_app", "package_name": package_name, "sha256_cert_fingerprints": fps}}]


def handle_zk_register_session(gw: Any, payload: dict[str, Any], write_token_header: str = "") -> tuple[int, dict[str, Any]]:
    """Register a zero-knowledge blind relay session; returns `(http_status, json_body)`."""
    if not isinstance(payload, dict):
        return 400, {"error": "invalid_zk_session", "error_description": "JSON object required"}
    raw_sid = payload.get("session_id")
    if not isinstance(raw_sid, str) or not raw_sid.strip():
        return 400, {"error": "invalid_zk_session", "error_description": "session_id must be a non-empty string"}
    raw_rwt = payload.get("require_write_token", False)
    if not isinstance(raw_rwt, bool):
        return 400, {"error": "invalid_zk_session", "error_description": "require_write_token must be a boolean"}
    raw_wt = payload.get("write_token", "")
    if not isinstance(raw_wt, str):
        return 400, {"error": "invalid_zk_session", "error_description": "write_token must be a string"}
    wt = (raw_wt or write_token_header or "").strip()
    if raw_rwt and wt:
        return 400, {"error": "invalid_zk_session", "error_description": "CANNOT_COMBINE_REQUIRE_WRITE_TOKEN_AND_EXPLICIT_WRITE_TOKEN"}
    try:
        return 200, gw.zk_relay.register_session(raw_sid.strip(), require_write_token=raw_rwt, write_token=wt)
    except PermissionError as exc:
        return 403, {"error": "forbidden_zk_session", "error_description": str(exc)}
    except ValueError as exc:
        return 400, {"error": "invalid_zk_session", "error_description": str(exc)}
