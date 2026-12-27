"""
CompliAhead Unified Loopback HTTP Security Guard Middleware (`loopback_http_guard.py`).

Provides centralized Host/DNS-rebinding protection, strict RFC 3986 hostname validation,
Origin & Sec-Fetch-Site cross-origin blocking, Transfer-Encoding smuggling defense,
GET/HEAD body smuggling rejection, constant-time HMAC CSRF & Bearer verification,
and a socket-timeout-bounded `BoundedThreadingHTTPServer`.
"""

from __future__ import annotations

import hmac
import re
import socket
import socketserver
import urllib.parse
from dataclasses import dataclass
from http.server import ThreadingHTTPServer
from typing import Any, Mapping

inferred_anger_or_yelling: bool = False

_SAFE_HOST_RE: re.Pattern[str] = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)*|\[[0-9a-f:]+\])$"
)
DUP_GUARDED_HEADERS: tuple[str, ...] = (
    "Content-Length", "Host", "Origin", "Authorization", "Content-Type",
    "X-CompliAhead-CSRF", "X-Nomos-CSRF", "X-Telegram-Init-Data",
    "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest",
)
MAX_JSON_NESTING: int = 64


def check_header_framing(
    headers: Any,
    *,
    guarded_headers: tuple[str, ...] = DUP_GUARDED_HEADERS,
    dup_error_prefix: str | None = "DUPLICATE_HEADER_REJECTED:",
) -> str | None:
    """Reject `Transfer-Encoding` and duplicate security headers across all HTTP transports."""
    if hasattr(headers, "get_all") and headers.get_all("Transfer-Encoding"):
        return "TRANSFER_ENCODING_NOT_SUPPORTED"
    for hname in guarded_headers:
        if hasattr(headers, "get_all") and len(headers.get_all(hname) or []) > 1:
            return f"{dup_error_prefix}{hname}" if dup_error_prefix else "DUPLICATE_SECURITY_HEADER_REJECTED"
    return None


def constant_time_str_equal(left: str, right: str) -> bool:
    """Constant-time compare on UTF-8 bytes so non-ASCII latin-1 HTTP headers never raise `TypeError`."""
    return hmac.compare_digest(
        left.encode("utf-8", "surrogatepass"),
        right.encode("utf-8", "surrogatepass"),
    )


def parse_bounded_content_length(headers: Any, max_bytes: int) -> tuple[int, str | None]:
    """Validate `Content-Length` with a 18-digit cap before `int()` to avoid Python 3.11+ 4300-digit `ValueError`."""
    values = headers.get_all("Content-Length") if hasattr(headers, "get_all") else None
    if values and len(values) > 1:
        return 0, "DUPLICATE_HEADER_REJECTED:Content-Length"
    raw_cl = (values[0] if values else (headers.get("Content-Length") or "0")).strip()
    if raw_cl.startswith("-") and raw_cl[1:].isascii() and raw_cl[1:].isdigit():
        return 0, "NEGATIVE_CONTENT_LENGTH"
    if not (raw_cl.isascii() and raw_cl.isdigit() and len(raw_cl) <= 18):
        return 0, "INVALID_CONTENT_LENGTH"
    length = int(raw_cl)
    if length > max_bytes:
        return 0, f"PAYLOAD_TOO_LARGE:{length}>{max_bytes}"
    return length, None


def check_json_nesting_depth(payload: Any, max_depth: int = MAX_JSON_NESTING) -> bool:
    """Iterative container nesting depth check (returns True when within `max_depth`)."""
    level, depth = [payload] if isinstance(payload, (dict, list)) else [], 0
    while level and depth < max_depth:
        level = [
            child
            for node in level
            for child in (node.values() if isinstance(node, dict) else node)
            if isinstance(child, (dict, list))
        ]
        depth += 1
    return not level


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """Threaded loopback HTTPServer with 128-slot listen backlog, daemon threads, and 10s socket timeout."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128
    request_socket_timeout = 10.0

    def server_bind(self) -> None:
        """Bind loopback socket without calling `socket.getfqdn()` (avoids 25-30s macOS CI reverse-DNS stalls)."""
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host or "127.0.0.1"
        self.server_port = port

    def get_request(self) -> tuple[socket.socket, Any]:
        conn, addr = super().get_request()
        conn.settimeout(self.request_socket_timeout)
        return conn, addr


@dataclass(frozen=True)
class LoopbackGuardVerdict:
    status_code: int
    message: str


class LoopbackHttpSecurityGuard:
    """Security guard for localhost loopback HTTP services and dispatchers."""

    ALLOWED_LOOPBACK_HOSTS: tuple[str, ...] = ("127.0.0.1", "localhost", "[::1]")

    @classmethod
    def extract_host_only(cls, host_header: str) -> str:
        host = str(host_header).strip().lower()
        if not host or len(host) > 255 or any(ord(ch) <= 32 or ord(ch) >= 127 for ch in host):
            return ""
        if any(ch in host for ch in ("@", "/", "\\", "'", '"', ";", "<", ">")):
            return ""
        if host.startswith("["):
            end_bracket = host.find("]")
            if end_bracket == -1:
                return ""
            rest = host[end_bracket + 1 :]
            if rest and not (rest.startswith(":") and rest[1:].isascii() and rest[1:].isdigit()):
                return ""
            candidate = host[: end_bracket + 1]
        elif ":" in host:
            name, port_part = host.split(":", 1)
            if not (port_part.isascii() and port_part.isdigit()):
                return ""
            candidate = name
        else:
            candidate = host
        if not _SAFE_HOST_RE.fullmatch(candidate):
            return ""
        return candidate

    @classmethod
    def _is_loopback_origin(cls, origin_value: str) -> bool:
        orig = origin_value.strip()
        if not orig or orig.lower() == "null":
            return False
        parsed = urllib.parse.urlsplit(orig)
        if parsed.scheme.lower() not in ("http", "https"):
            return False
        if parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            return False
        hostname = (parsed.hostname or "").lower()
        if not hostname:
            return False
        norm_host = f"[{hostname}]" if ":" in hostname else hostname
        return norm_host in cls.ALLOWED_LOOPBACK_HOSTS

    @classmethod
    def validate_request(
        cls,
        method: str,
        headers: Mapping[str, str],
        body_bytes: bytes = b"",
        *,
        path: str = "",
        max_body_bytes: int = 262_144,
        expected_csrf_token: str = "",
        csrf_header_name: str = "x-nomos-csrf",
        expected_bearer_token: str = "",
    ) -> LoopbackGuardVerdict:
        verb = method.upper()
        norm = {str(k).lower(): str(v) for k, v in headers.items()}
        raw_host = norm.get("host", "").strip().lower()
        host_only = cls.extract_host_only(raw_host)
        if host_only not in cls.ALLOWED_LOOPBACK_HOSTS:
            return LoopbackGuardVerdict(403, f"DNS_REBINDING_BLOCKED:Untrusted Host '{raw_host}'")

        if "transfer-encoding" in norm:
            return LoopbackGuardVerdict(400, "TRANSFER_ENCODING_NOT_SUPPORTED")

        if "content-length" in norm:
            raw_cl = norm["content-length"].strip()
            if raw_cl.startswith("-") and raw_cl[1:].isascii() and raw_cl[1:].isdigit():
                return LoopbackGuardVerdict(400, "NEGATIVE_CONTENT_LENGTH_REJECTED")
            if not (raw_cl.isascii() and raw_cl.isdigit() and len(raw_cl) <= 18):
                return LoopbackGuardVerdict(400, "INVALID_CONTENT_LENGTH_HEADER")
            cl = int(raw_cl)
            if verb in ("GET", "HEAD") and cl > 0:
                return LoopbackGuardVerdict(400, "NON_ZERO_CONTENT_LENGTH_ON_GET_REJECTED")
            if cl > max_body_bytes:
                return LoopbackGuardVerdict(413, f"PAYLOAD_TOO_LARGE:{cl}>{max_body_bytes}")

        if verb in ("GET", "HEAD") and len(body_bytes) > 0:
            return LoopbackGuardVerdict(400, "BODY_FORBIDDEN_ON_GET_OR_HEAD")

        if len(body_bytes) > max_body_bytes:
            return LoopbackGuardVerdict(413, "PAYLOAD_TOO_LARGE")

        sfs = norm.get("sec-fetch-site", "").strip().lower()
        sfm = norm.get("sec-fetch-mode", "").strip().lower()
        is_api_route = path.startswith("/api/")
        if sfs == "cross-site" and (verb == "POST" or is_api_route or sfm != "navigate"):
            return LoopbackGuardVerdict(403, "CROSS_SITE_FETCH_BLOCKED")

        if verb == "POST":
            if "origin" in norm and not cls._is_loopback_origin(norm["origin"]):
                return LoopbackGuardVerdict(403, f"CROSS_ORIGIN_POST_BLOCKED:{norm['origin']}")
            if expected_csrf_token:
                supplied_csrf = norm.get(csrf_header_name.lower(), "")
                if not supplied_csrf or not constant_time_str_equal(supplied_csrf, expected_csrf_token):
                    return LoopbackGuardVerdict(403, "CSRF_TOKEN_MISMATCH")

        if expected_bearer_token:
            auth_val = norm.get("authorization", "")
            if not auth_val.startswith("Bearer "):
                return LoopbackGuardVerdict(401, "UNAUTHORIZED_BEARER_TOKEN")
            token_part = auth_val[len("Bearer ") :].strip()
            if not token_part or not constant_time_str_equal(token_part, expected_bearer_token):
                return LoopbackGuardVerdict(401, "UNAUTHORIZED_BEARER_TOKEN")

        return LoopbackGuardVerdict(200, "OK")

    @staticmethod
    def security_headers(csp_policy: str) -> dict[str, str]:
        return {
            "Content-Security-Policy": csp_policy,
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Cache-Control": "no-store",
        }
