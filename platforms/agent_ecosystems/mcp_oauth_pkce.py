"""
CompliAhead RFC 8414 / RFC 7591 / RFC 7636 / RFC 9728 OAuth 2.0 PKCE (S256) & DCR Manager.

Enforces strict S256-only PKCE (zero plain/empty downgrade), redirect_uri & client_id binding,
OpenAI/Anthropic HTTPS + loopback redirect_uri allowlisting, 2048-char OAuth state preservation,
RFC 6749 §2.3.1 client_secret_basic / client_secret_post verification against HMAC-SHA256 digests
(plaintext secrets are never stored), `grant_type` validation, rejection of unknown/evicted issued
client IDs (no wildcard-loopback downgrade), `mcp:read` / `mcp:write` scope binding, 3600s token TTL,
and `threading.RLock` serialization for multi-threaded HTTP servers.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import threading
import time
import urllib.parse
from typing import Any, Sequence

inferred_anger_or_yelling: bool = False

MAX_TOKENS: int = 1024
MAX_CLIENTS: int = 256
MAX_CODES: int = 512
MAX_STATE_LEN: int = 2048
TOKEN_TTL_SEC: float = 3600.0
CODE_TTL_SEC: float = 300.0

TRUSTED_REDIRECT_URIS: tuple[str, ...] = (
    "https://claude.ai/api/auth/callback",
    "https://chatgpt.com/connector_platform_oauth_redirect",
    "https://chatgpt.com/aip/callback",
    "https://chat.openai.com/aip/callback",
)
LOOPBACK_REDIRECT_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
SUPPORTED_SCOPES: frozenset[str] = frozenset({"mcp:read", "mcp:write"})
DEFAULT_SCOPE: str = "mcp:read"
TOKEN_AUTH_METHODS: frozenset[str] = frozenset({"none", "client_secret_post", "client_secret_basic"})

PKCE_CHALLENGE_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9_-]{43,128}$")
PKCE_VERIFIER_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
ISSUED_CLIENT_ID_RE: re.Pattern[str] = re.compile(r"(?:ca_)?client_[0-9a-f]{16}")


def extract_basic_auth_credentials(auth_header: str) -> tuple[str, str]:
    """Extract RFC 6749 §2.3.1 URL-encoded `(client_id, client_secret)` from `Authorization: Basic`."""
    if not isinstance(auth_header, str) or not auth_header.startswith("Basic "):
        return "", ""
    b64_part = auth_header[len("Basic ") :].strip()
    if not b64_part or len(b64_part) > 1024:
        return "", ""
    try:
        decoded = base64.b64decode(b64_part, validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return "", ""
    if ":" not in decoded:
        return "", ""
    raw_cid, raw_secret = decoded.split(":", 1)
    return urllib.parse.unquote(raw_cid).strip()[:128], urllib.parse.unquote(raw_secret)[:256]


def extract_basic_auth_client_id(auth_header: str) -> str:
    """Extract RFC 6749 §2.3.1 URL-encoded client_id from `Authorization: Basic <base64>`."""
    return extract_basic_auth_credentials(auth_header)[0]


def is_allowed_redirect_uri(uri: str, registered_uris: Sequence[str] | None = None) -> bool:
    """Validate OAuth 2.0 redirect_uri per RFC 6749 §3.1.2 & MCP 2025-03-26 security rules."""
    if not isinstance(uri, str) or not uri or uri != uri.strip() or len(uri) > 512:
        return False
    if any(ch in uri for ch in ("#", "\r", "\n", "\x00", "@", "\\")):
        return False
    parsed = urllib.parse.urlparse(uri)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    if scheme == "http":
        if host not in LOOPBACK_REDIRECT_HOSTS:
            return False
    elif scheme != "https":
        return False

    if registered_uris is not None:
        if len(registered_uris) == 0:
            return False
        ub = uri.encode("utf-8", "surrogatepass")
        return any(hmac.compare_digest(ub, reg.encode("utf-8", "surrogatepass")) for reg in registered_uris if isinstance(reg, str))

    return uri in TRUSTED_REDIRECT_URIS or host in LOOPBACK_REDIRECT_HOSTS


def normalize_requested_scope(scope: str) -> str:
    """Validate a space-delimited RFC 6749 §3.3 scope string against `SUPPORTED_SCOPES`."""
    tokens = [t for t in str(scope or "").split(" ") if t]
    if not tokens:
        return DEFAULT_SCOPE
    if len(tokens) > 8 or any(t not in SUPPORTED_SCOPES for t in tokens):
        raise ValueError("invalid_scope: requested scope is not supported")
    return " ".join(sorted(set(tokens)))


class OAuthPkceManager:
    """Bounded, TTL-enforced, thread-safe OAuth 2.0 Dynamic Client Registration & PKCE S256 token store."""

    def __init__(self, master_token: str | None = None, *, now: float | None = None) -> None:
        _ = time.time() if now is None else float(now)
        self._lock = threading.RLock()
        self._secret_pepper: bytes = secrets.token_bytes(32)
        self.master_token: str = master_token or secrets.token_urlsafe(32)
        self.registered_clients: dict[str, dict[str, Any]] = {}
        self.auth_codes: dict[str, dict[str, Any]] = {}
        self.valid_access_tokens: dict[str, float] = {self.master_token: float("inf")}
        self.token_scopes: dict[str, frozenset[str]] = {self.master_token: SUPPORTED_SCOPES}

    def _hash_secret(self, secret: str) -> str:
        return hmac.new(self._secret_pepper, str(secret).encode("utf-8"), hashlib.sha256).hexdigest()

    def _prune_tokens(self, ts: float) -> None:
        expired = [tok for tok, exp in self.valid_access_tokens.items() if tok != self.master_token and exp <= ts]
        for tok in expired:
            self.valid_access_tokens.pop(tok, None)
            self.token_scopes.pop(tok, None)

    def _prune_codes(self, ts: float) -> None:
        expired = [c for c, rec in self.auth_codes.items() if float(rec.get("expires_at", 0.0)) <= ts]
        for c in expired:
            self.auth_codes.pop(c, None)

    def get_discovery_metadata(self, base_url: str, resource_uri: str) -> dict[str, Any]:
        """RFC 8414, RFC 7591 & RFC 9728 OAuth 2.0 authorization server & resource metadata."""
        return {
            "issuer": base_url,
            "authorization_servers": [base_url],
            "authorization_endpoint": f"{base_url}/oauth/authorize",
            "token_endpoint": f"{base_url}/oauth/token",
            "registration_endpoint": f"{base_url}/oauth/register",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": sorted(TOKEN_AUTH_METHODS),
            "bearer_methods_supported": ["header"],
            "scopes_supported": sorted(SUPPORTED_SCOPES),
            "redirect_uris_supported": list(TRUSTED_REDIRECT_URIS),
            "resource": resource_uri,
        }

    def register_client(self, payload: dict[str, Any], *, now: float | None = None) -> dict[str, Any]:
        """RFC 7591 Dynamic Client Registration (secret returned once, stored only as HMAC digest)."""
        if not isinstance(payload, dict):
            raise ValueError("Client registration payload must be a JSON object")
        raw_uris = payload.get("redirect_uris", [])
        if not isinstance(raw_uris, (list, tuple)) or not (1 <= len(raw_uris) <= 16):
            raise ValueError("redirect_uris must be a non-empty list of at most 16 URIs")
        validated_uris: list[str] = []
        for u in raw_uris:
            if not isinstance(u, str) or not is_allowed_redirect_uri(u):
                raise ValueError(f"Rejected insecure or malformed redirect_uri: {u!r}")
            validated_uris.append(u)
        auth_method = str(payload.get("token_endpoint_auth_method", "client_secret_basic") or "client_secret_basic")
        if auth_method not in TOKEN_AUTH_METHODS:
            raise ValueError(f"Unsupported token_endpoint_auth_method: {auth_method!r}")

        ts = time.time() if now is None else float(now)
        cid = f"client_{secrets.token_hex(8)}"
        stored: dict[str, Any] = {
            "client_id": cid,
            "client_name": str(payload.get("client_name", "CompliAhead Client"))[:128],
            "redirect_uris": validated_uris,
            "token_endpoint_auth_method": auth_method,
            "created_at": ts,
            "client_id_issued_at": int(ts),
        }
        response = dict(stored)
        if auth_method != "none":
            secret = secrets.token_urlsafe(32)
            stored["client_secret_sha256"] = self._hash_secret(secret)
            response["client_secret"] = secret
            response["client_secret_expires_at"] = 0
        with self._lock:
            while len(self.registered_clients) >= MAX_CLIENTS:
                self.registered_clients.pop(next(iter(self.registered_clients)), None)
            self.registered_clients[cid] = stored
        return response

    def validate_authorization_request(
        self,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str = "S256",
        state: str = "",
        *,
        scope: str = "",
    ) -> str:
        """Validate an authorization request without issuing a code; returns the normalized granted scope."""
        if not isinstance(client_id, str) or not client_id.strip() or len(client_id) > 128:
            raise ValueError("Invalid client_id")
        if code_challenge_method != "S256":
            raise ValueError("PKCE downgrade rejected: code_challenge_method must strictly be 'S256'")
        if not isinstance(code_challenge, str) or not PKCE_CHALLENGE_RE.fullmatch(code_challenge):
            raise ValueError("Invalid PKCE S256 code_challenge: base64url string of length 43..128 required")
        if not isinstance(state, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in state):
            raise ValueError("Invalid control character in OAuth state")
        granted_scope = normalize_requested_scope(scope)
        with self._lock:
            client_rec = self.registered_clients.get(client_id)
            if client_rec is None and ISSUED_CLIENT_ID_RE.fullmatch(client_id):
                raise ValueError("Unknown or evicted registered client_id")
            reg_uris = client_rec.get("redirect_uris") if isinstance(client_rec, dict) else None
            uri_ok = (
                is_allowed_redirect_uri(redirect_uri, registered_uris=reg_uris)
                if client_rec is not None
                else is_allowed_redirect_uri(redirect_uri)
            )
        if not uri_ok:
            raise ValueError(f"Untrusted or unregistered redirect_uri: {redirect_uri!r}")
        return granted_scope

    def issue_auth_code(
        self,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str = "S256",
        state: str = "",
        *,
        scope: str = "",
        now: float | None = None,
    ) -> dict[str, Any]:
        """Issue PKCE S256 challenge-bound authorization code (fails closed on downgrade/bad URI)."""
        with self._lock:
            granted_scope = self.validate_authorization_request(
                client_id, redirect_uri, code_challenge, code_challenge_method, state, scope=scope
            )
            ts = time.time() if now is None else float(now)
            self._prune_codes(ts)
            while len(self.auth_codes) >= MAX_CODES:
                self.auth_codes.pop(next(iter(self.auth_codes)), None)

            clean_state = state[:MAX_STATE_LEN]
            code = f"code_{secrets.token_hex(16)}"
            crec = self.registered_clients.get(client_id) if isinstance(client_id, str) else None
            self.auth_codes[code] = {
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
                "state": clean_state,
                "scope": granted_scope,
                "client_secret_sha256": str(crec.get("client_secret_sha256", "")) if isinstance(crec, dict) else "",
                "expires_at": ts + CODE_TTL_SEC,
            }
        return {"code": code, "state": clean_state}

    def exchange_token(
        self,
        code: str,
        code_verifier: str,
        *,
        client_id: str = "",
        redirect_uri: str = "",
        require_client_binding: bool = False,
        client_secret: str | None = None,
        require_client_auth: bool = False,
        grant_type: str = "",
        now: float | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Verify RFC 7636 PKCE S256 + RFC 6749 §4.1.3 binding + §2.3.1 client auth and mint a TTL token."""
        if str(grant_type or "") not in ("", "authorization_code"):
            return 400, {"error": "unsupported_grant_type", "error_description": "Only authorization_code is supported"}
        ts = time.time() if now is None else float(now)
        with self._lock:
            self._prune_codes(ts)
            entry = self.auth_codes.pop(code, None) if isinstance(code, str) and code else None
            if not isinstance(entry, dict) or float(entry.get("expires_at", 0.0)) <= ts:
                return 400, {"error": "invalid_grant", "error_description": "Authorization code expired or invalid"}

            stored_method = str(entry.get("code_challenge_method", ""))
            stored_challenge = str(entry.get("code_challenge", ""))
            if stored_method != "S256" or not PKCE_CHALLENGE_RE.fullmatch(stored_challenge):
                return 400, {"error": "invalid_grant", "error_description": "PKCE S256 challenge invariant violated"}

            if require_client_binding and (not client_id or not redirect_uri):
                return 400, {"error": "invalid_grant", "error_description": "client_id and redirect_uri are required"}
            bound_cid = str(entry.get("client_id", ""))
            _b = lambda s: str(s).encode("utf-8", "surrogatepass")
            if client_id and not hmac.compare_digest(_b(client_id), _b(bound_cid)):
                return 400, {"error": "invalid_grant", "error_description": "client_id does not match authorization code"}
            if redirect_uri and not hmac.compare_digest(_b(redirect_uri), _b(entry.get("redirect_uri", ""))):
                return 400, {"error": "invalid_grant", "error_description": "redirect_uri does not match authorization code"}

            client_rec = self.registered_clients.get(bound_cid)
            stored_digest = str(client_rec.get("client_secret_sha256", "")) if isinstance(client_rec, dict) else str(entry.get("client_secret_sha256", ""))
            if stored_digest and (client_secret is not None or require_client_auth):
                if not hmac.compare_digest(self._hash_secret(client_secret or ""), stored_digest):
                    return 401, {"error": "invalid_client", "error_description": "Client authentication failed"}

            if not isinstance(code_verifier, str) or not PKCE_VERIFIER_RE.fullmatch(code_verifier):
                return 400, {"error": "invalid_grant", "error_description": "Invalid PKCE code_verifier format"}

            raw_hash = hashlib.sha256(code_verifier.encode("ascii")).digest()
            computed = base64.urlsafe_b64encode(raw_hash).decode("ascii").rstrip("=")
            if not hmac.compare_digest(computed, stored_challenge):
                return 400, {"error": "invalid_grant", "error_description": "PKCE S256 verification failed"}

            self._prune_tokens(ts)
            while len(self.valid_access_tokens) >= MAX_TOKENS:
                evict_tok = next((t for t in self.valid_access_tokens if t != self.master_token), None)
                if evict_tok is None:
                    break
                self.valid_access_tokens.pop(evict_tok, None)
                self.token_scopes.pop(evict_tok, None)

            granted = str(entry.get("scope", DEFAULT_SCOPE) or DEFAULT_SCOPE)
            token = f"ca_tok_{secrets.token_hex(24)}"
            self.valid_access_tokens[token] = ts + TOKEN_TTL_SEC
            self.token_scopes[token] = frozenset(granted.split(" "))
        return 200, {"access_token": token, "token_type": "Bearer", "expires_in": int(TOKEN_TTL_SEC), "scope": granted}

    def get_bearer_scopes(self, auth_header: str, *, now: float | None = None) -> frozenset[str] | None:
        """Return granted scopes for a valid, unexpired Bearer token (constant-time match), else `None`."""
        if not isinstance(auth_header, str) or not auth_header.startswith("Bearer "):
            return None
        tok = auth_header[len("Bearer ") :].strip()
        if not tok:
            return None
        ts = time.time() if now is None else float(now)
        matched: frozenset[str] | None = None
        with self._lock:
            self._prune_tokens(ts)
            for candidate, exp in list(self.valid_access_tokens.items()):
                if exp > ts and hmac.compare_digest(tok, candidate):
                    matched = self.token_scopes.get(candidate, frozenset({DEFAULT_SCOPE}))
        return matched

    def verify_bearer_header(self, auth_header: str, *, now: float | None = None) -> bool:
        """Verify Authorization Bearer token with TTL expiration and constant-time comparison."""
        return self.get_bearer_scopes(auth_header, now=now) is not None

    def verify_owner_header(self, auth_header: str) -> bool:
        """Accept strictly the owner `master_token`, never delegated OAuth `ca_tok_*` tokens."""
        if not isinstance(auth_header, str) or not auth_header.startswith("Bearer "):
            return False
        tok = auth_header[len("Bearer ") :].strip()
        if not tok:
            return False
        return hmac.compare_digest(tok.encode("utf-8", "surrogatepass"), self.master_token.encode("utf-8", "surrogatepass"))
