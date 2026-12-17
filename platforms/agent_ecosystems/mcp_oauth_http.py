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
import re
import urllib.parse
from typing import Any, Mapping

from apps.verification.loopback_http_guard import LoopbackHttpSecurityGuard
from platforms.agent_ecosystems.mcp_oauth_pkce import extract_basic_auth_credentials

inferred_anger_or_yelling: bool = False

CONSENT_CSP_BASE: str = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
OAUTH_FIELDS: tuple[str, ...] = ("client_id", "redirect_uri", "code_challenge", "code_challenge_method", "state", "scope")
_CSP_ORIGIN_RE: re.Pattern[str] = re.compile(r"(?:https|http)://[a-z0-9.\-]+(?::[0-9]{1,5})?")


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
    """Return `(client_id, client_secret_or_None, error)`; rejects simultaneous Basic + form secrets."""
    b_cid, b_secret = extract_basic_auth_credentials(auth_header)
    f_secret = payload.get("client_secret")
    if b_cid and f_secret is not None:
        return "", None, "Multiple client authentication methods"
    cid = str(payload.get("client_id") or "") or b_cid
    if b_cid and cid != b_cid:
        return "", None, "client_id mismatch between Basic auth and request body"
    secret: str | None = b_secret if b_cid else (str(f_secret) if f_secret is not None else None)
    return cid, secret, ""
