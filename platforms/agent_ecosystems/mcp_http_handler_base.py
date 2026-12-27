"""
CompliAhead Guarded JSON HTTP Handler Base for the Remote MCP Apps Server (`mcp_http_handler_base.py`).

Shared request framing and transport security for `remote_mcp_apps_server.py`:
- `Transfer-Encoding` rejection and duplicate security-header rejection (`Host`, `Origin`, `Authorization`, ...).
- Strict `Content-Length` parsing with a 256 KiB body cap.
- Loopback DNS-rebinding / `Sec-Fetch-Site` / cross-origin POST guard, and pinned allowed-host
  validation when `--allow-remote` is enabled (the request `Host` header is never reflected).
- JSON / form payload parsing with JSON-RPC `-32700` / `-32600` error envelopes.
"""

from __future__ import annotations

import http.server
import json
import urllib.parse
from typing import Any, ClassVar

from apps.verification.loopback_http_guard import LoopbackHttpSecurityGuard
from platforms.agent_ecosystems.mcp_studio_assets import API_CSP

inferred_anger_or_yelling: bool = False

DUP_GUARDED_HEADERS: tuple[str, ...] = (
    "Content-Length", "Host", "Origin", "Authorization", "Content-Type", "X-CompliAhead-CSRF", "X-Nomos-CSRF", "X-Telegram-Init-Data", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest",
)
MAX_BODY_BYTES: int = 262_144
MAX_JSON_NESTING: int = 64


class GuardedJsonHandlerBase(http.server.BaseHTTPRequestHandler):
    """BaseHTTPRequestHandler with framing, host-pinning, and loopback guards. Subclasses set `gw`."""

    gw: ClassVar[Any] = None
    max_body_bytes: ClassVar[int] = MAX_BODY_BYTES

    def _send_data(self, code: int, ctype: str, body: bytes, *, csp: str = API_CSP, extra: dict[str, str] | None = None) -> None:
        if code >= 400:
            self.close_connection = True
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        merged = {**LoopbackHttpSecurityGuard.security_headers(csp), "Referrer-Policy": "no-referrer", **(extra or {})}
        for hk, hv in merged.items():
            self.send_header(hk, hv)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, code: int, obj: dict[str, Any], *, extra: dict[str, str] | None = None) -> None:
        body = json.dumps(obj, sort_keys=True).encode("utf-8")
        self._send_data(code, "application/json; charset=utf-8", body, csp=API_CSP, extra=extra)

    def _check_header_framing(self) -> bool:
        if self.headers.get_all("Transfer-Encoding"):
            self._send_json(400, {"error": "TRANSFER_ENCODING_NOT_SUPPORTED"})
            return False
        for hname in DUP_GUARDED_HEADERS:
            if len(self.headers.get_all(hname) or []) > 1:
                self._send_json(400, {"error": f"DUPLICATE_HEADER_REJECTED:{hname}"})
                return False
        return True

    def _read_body(self) -> bytes | None:
        if not self._check_header_framing():
            return None
        raw_cl = (self.headers.get("Content-Length") or "0").strip()
        if not raw_cl.isascii() or len(raw_cl) > 18 or not (raw_cl.isdigit() or (raw_cl.startswith("-") and raw_cl[1:].isdigit())):
            self._send_json(400, {"error": "INVALID_CONTENT_LENGTH"})
            return None
        length = int(raw_cl)
        if length < 0:
            self._send_json(400, {"error": "NEGATIVE_CONTENT_LENGTH"})
            return None
        if length > self.max_body_bytes:
            self._send_json(413, {"error": f"PAYLOAD_TOO_LARGE:{length}>{self.max_body_bytes}"})
            return None
        return self.rfile.read(length) if length > 0 else b""

    def _check_security(self, raw_body: bytes) -> bool:
        if not self._check_header_framing():
            return False
        if len(raw_body) > self.max_body_bytes:
            self._send_json(413, {"error": "PAYLOAD_TOO_LARGE"})
            return False
        hdrs = {str(k).lower(): str(v) for k, v in self.headers.items()}
        gw = self.gw
        if gw is not None and gw.allow_remote_hosts:
            h_only = LoopbackHttpSecurityGuard.extract_host_only(hdrs.get("host", ""))
            if h_only not in gw.allowed_hosts and h_only not in LoopbackHttpSecurityGuard.ALLOWED_LOOPBACK_HOSTS:
                self._send_json(403, {"error": "HOST_NOT_IN_PINNED_ALLOWLIST"})
                return False
            hdrs["host"] = "localhost"
            if hdrs.get("origin", "").rstrip("/").lower() in gw.trusted_origins:
                hdrs["origin"] = "http://localhost"
        verdict = LoopbackHttpSecurityGuard.validate_request(
            method=self.command, headers=hdrs, body_bytes=raw_body, max_body_bytes=self.max_body_bytes
        )
        if verdict.status_code != 200:
            self._send_json(verdict.status_code, {"error": verdict.message})
            return False
        return True

    def _parse_post_payload(self, raw: bytes, is_form: bool, *, allow_list: bool = False) -> Any:
        if is_form:
            try:
                return dict(urllib.parse.parse_qsl(raw.decode("utf-8"), keep_blank_values=True, strict_parsing=False))
            except UnicodeDecodeError:
                self._send_json(400, {"error": "invalid_request", "error_description": "Invalid UTF-8 form body"})
                return None
        try:
            payload = json.loads(raw.decode("utf-8") or "{}") if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
            return None
        level, depth = [payload] if isinstance(payload, (dict, list)) else [], 0
        while level and depth < MAX_JSON_NESTING:
            level, depth = [c for n in level for c in (n.values() if isinstance(n, dict) else n) if isinstance(c, (dict, list))], depth + 1
        if level:
            self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "JSON_NESTING_TOO_DEEP"}})
            return None
        if not isinstance(payload, dict) and not (allow_list and isinstance(payload, list) and payload and all(isinstance(item, dict) for item in payload)):
            err = {"code": -32600, "message": "Invalid Request: JSON object expected"}
            self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": err})
            return None
        return payload

    def _auth_header(self) -> str:
        return str(self.headers.get("Authorization", "") or "")

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return
