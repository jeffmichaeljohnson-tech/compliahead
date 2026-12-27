"""HTTP handler class builder for the remote Streamable-HTTP MCP Apps server (`mcp_remote_routes.py`)."""

from __future__ import annotations

import json
import os
import urllib.parse
from typing import Any

from apps.verification.loopback_http_guard import LoopbackHttpSecurityGuard, constant_time_str_equal
from platforms.agent_ecosystems.mcp_http_handler_base import GuardedJsonHandlerBase
from platforms.agent_ecosystems.mcp_oauth_http import (
    build_consent_csp,
    consent_csrf_token,
    extract_oauth_params,
    handle_mcp_batch_or_single,
    handle_zk_register_session,
    is_subresource_request,
    render_consent_page,
    require_oauth_str,
    resolve_token_client_auth,
)
from platforms.agent_ecosystems.mcp_studio_assets import (
    API_CSP,
    OPENAI_APPS_CHALLENGE_TOKEN,
    STUDIO_CSP,
    STUDIO_HTML,
    public_discovery_document,
)
from platforms.agent_ecosystems.mcp_telegram_bridge import handle_telegram_get, handle_telegram_post

inferred_anger_or_yelling: bool = False
_HOST_ONLY = LoopbackHttpSecurityGuard.extract_host_only


def _all_ascii(*values: object) -> bool:
    return all(v.isascii() for v in values if isinstance(v, str))


def build_remote_mcp_handler(gw: Any, default_port: int) -> type[GuardedJsonHandlerBase]:
    """Return a configured `GuardedJsonHandlerBase` subclass bound to `gw`."""

    class _Handler(GuardedJsonHandlerBase):
        def _base_url(self) -> str:
            if gw.allow_remote_hosts:
                return gw.public_base_url
            bound_port = self.server.server_address[1] if hasattr(self.server, "server_address") else default_port
            host_only = _HOST_ONLY(str(self.headers.get("Host", "") or ""))
            return f"http://localhost:{bound_port}" if host_only == "localhost" else f"http://127.0.0.1:{bound_port}"

        def _enforce_mcp_bearer_if_required(self, base_url: str) -> bool:
            if not (gw.allow_remote_hosts or gw.require_auth) or gw.verify_auth_header(self._auth_header()):
                return True
            www_auth = f'Bearer resource_metadata="{base_url}/.well-known/oauth-protected-resource"'
            self._send_json(
                401,
                {"error": "unauthorized", "error_description": "Valid OAuth 2.0 Bearer token required"},
                extra={"WWW-Authenticate": www_auth},
            )
            return False

        def _enforce_zk_write(self, base_url: str) -> bool:
            ok, scopes = gw.authenticate_bearer(self._auth_header())
            if not ok:
                www_auth = f'Bearer resource_metadata="{base_url}/.well-known/oauth-protected-resource"'
                self._send_json(
                    401,
                    {"error": "unauthorized", "error_description": "Valid OAuth 2.0 Bearer token required"},
                    extra={"WWW-Authenticate": www_auth},
                )
            elif scopes is not None and "mcp:write" not in scopes:
                self._send_json(403, {"error": "insufficient_scope", "error_description": "mcp:write scope required"})
            return ok and (scopes is None or "mcp:write" in scopes)

        def _get_authorize(self, query: str) -> None:
            if is_subresource_request(dict(self.headers)):
                self._send_json(403, {"error": "OAUTH_AUTHORIZE_SUBRESOURCE_BLOCKED"})
                return
            qs = urllib.parse.parse_qs(query, keep_blank_values=True)
            if (qs.get("response_type") or [""])[0] != "code":
                self._send_json(400, {"error": "unsupported_response_type"})
                return
            params = extract_oauth_params(qs)
            try:
                if not _all_ascii(*params.values()):
                    raise ValueError("OAUTH_PARAMETER_MUST_BE_ASCII")
                if not gw.require_auth or gw.verify_owner_header(self._auth_header()):
                    self._send_data(302, "text/plain; charset=utf-8", b"", extra={"Location": gw.issue_code_from_params(params)})
                    return
                gw.oauth.validate_authorization_request(
                    params["client_id"] or "client_public",
                    params["redirect_uri"],
                    params["code_challenge"],
                    params["code_challenge_method"],
                    params["state"],
                    scope=params["scope"],
                )
            except ValueError as exc:
                self._send_json(400, {"error": "invalid_request", "error_description": str(exc)})
                return
            body = render_consent_page(params, consent_csrf_token(gw.secret_key, params)).encode("utf-8")
            self._send_data(200, "text/html; charset=utf-8", body, csp=build_consent_csp(params["redirect_uri"]))

        def _post_authorize_form(self, payload: dict[str, str]) -> None:
            params = extract_oauth_params(payload)
            if not constant_time_str_equal(str(payload.get("csrf_token", "")), consent_csrf_token(gw.secret_key, params)):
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
                self._send_json(400, {"error": "missing_session_id"})
                return
            try:
                env = gw.zk_relay.poll_encrypted_envelope(sid)
            except ValueError as exc:
                self._send_json(400, {"error": "invalid_session_id", "error_description": str(exc)})
                return
            if env is None:
                self._send_json(404, {"status": "EMPTY", "session_id": sid, "envelope": None})
            else:
                self._send_json(200, {**env, "envelope": env, "status": "READY"})

        def do_GET(self) -> None:  # noqa: N802
            if not self._check_security(b""):
                return
            parsed = urllib.parse.urlparse(self.path)
            route = parsed.path.rstrip("/") or "/"
            base_url = self._base_url()
            if route in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-authorization-server"):
                self._send_json(200, gw.get_oauth_discovery(base_url))
            elif route == "/.well-known/openai-apps-challenge":
                tok = os.environ.get("COMPLIAHEAD_OPENAI_APPS_CHALLENGE", OPENAI_APPS_CHALLENGE_TOKEN).strip()
                self._send_data(200, "text/plain; charset=utf-8", tok.encode("utf-8"), csp=API_CSP)
            elif route in ("/.well-known/apple-app-site-association", "/.well-known/assetlinks.json"):
                doc = gw.well_known_docs.get(route)
                if doc is None:
                    self._send_json(404, {"error": "WELL_KNOWN_NOT_CONFIGURED", "route": route})
                else:
                    self._send_data(200, "application/json", json.dumps(doc, sort_keys=True).encode("utf-8"), csp=API_CSP)
            elif route == "/oauth/authorize":
                self._get_authorize(parsed.query)
            elif route == "/mcp":
                if not self._enforce_mcp_bearer_if_required(base_url):
                    return
                if "text/event-stream" in str(self.headers.get("Accept", "") or "").lower():
                    self._send_json(405, {"error": "SSE_STREAM_NOT_OFFERED"}, extra={"Allow": "POST"})
                    return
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
                self._send_json(404, {"error": "NOT_FOUND"})
                return
            if not self._enforce_mcp_bearer_if_required(self._base_url()):
                return
            sid = str(self.headers.get("Mcp-Session-Id", "") or "").strip()
            if gw.sessions.delete(sid):
                self._send_data(204, "text/plain; charset=utf-8", b"")
            else:
                self._send_json(404, {"error": "MCP_SESSION_NOT_FOUND"})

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
                    self._send_json(401, {"error": "unauthorized", "error_description": "Valid owner token required"})
                    return
                try:
                    code_res = gw.issue_auth_code(
                        require_oauth_str(payload, "client_id", default="client_public"),
                        require_oauth_str(payload, "redirect_uri", required=True),
                        require_oauth_str(payload, "code_challenge", required=True),
                        require_oauth_str(payload, "code_challenge_method", required=True),
                        require_oauth_str(payload, "state"),
                        scope=require_oauth_str(payload, "scope"),
                    )
                    self._send_json(200, code_res)
                except ValueError as exc:
                    self._send_json(400, {"error": "invalid_request", "error_description": str(exc)})
            elif route == "/oauth/token":
                cid, secret, auth_err = resolve_token_client_auth(self._auth_header(), payload)
                if auth_err:
                    self._send_json(400, {"error": "invalid_request", "error_description": auth_err})
                    return
                try:
                    sc, tok_res = gw.exchange_token(
                        require_oauth_str(payload, "code"),
                        require_oauth_str(payload, "code_verifier"),
                        client_id=cid,
                        redirect_uri=require_oauth_str(payload, "redirect_uri"),
                        require_client_binding=True,
                        client_secret=secret,
                        require_client_auth=True,
                        grant_type=require_oauth_str(payload, "grant_type"),
                    )
                    self._send_json(sc, tok_res, extra={"WWW-Authenticate": 'Basic realm="oauth"'} if sc == 401 else None)
                except ValueError as exc:
                    self._send_json(400, {"error": "invalid_request", "error_description": str(exc)})
            elif route == "/zk/register-session":
                if self._enforce_zk_write(base_url):
                    wt = str(self.headers.get("X-ZK-Write-Token", "") or "")
                    self._send_json(*handle_zk_register_session(gw, payload, wt))
            elif route == "/zk/envelope":
                if self._enforce_zk_write(base_url):
                    wt = str(self.headers.get("X-ZK-Write-Token", "") or "")
                    try:
                        self._send_json(200, gw.zk_relay.push_encrypted_envelope(payload, write_token=wt))
                    except PermissionError as exc:
                        self._send_json(403, {"error": "forbidden_zk_envelope", "error_description": str(exc)})
                    except ValueError as exc:
                        self._send_json(400, {"error": "invalid_zk_envelope", "error_description": str(exc)})
            elif route == "/mcp":
                ok, scopes = gw.authenticate_bearer(self._auth_header())
                if not ok:
                    www_auth = f'Bearer resource_metadata="{base_url}/.well-known/oauth-protected-resource"'
                    self._send_json(
                        401,
                        {"error": "unauthorized", "error_description": "Valid OAuth 2.0 Bearer token required"},
                        extra={"WWW-Authenticate": www_auth},
                    )
                    return
                sid = str(self.headers.get("Mcp-Session-Id", "") or "").strip()
                if sid and not gw.sessions.exists(sid):
                    self._send_json(404, {"error": "MCP_SESSION_NOT_FOUND"})
                    return
                sc, resp, is_init = handle_mcp_batch_or_single(gw, payload, scopes)
                extra = {"Mcp-Session-Id": gw.sessions.create()} if is_init and not sid else None
                if resp is None:
                    self._send_data(202, "application/json", b"")
                else:
                    self._send_json(sc, resp, extra=extra)
            else:
                self._send_json(404, {"error": f"NOT_FOUND:{route}"})

    _Handler.gw = gw
    return _Handler
