"""
CompliAhead Verification Portal HTTP Transport (`apps/verification/portal_http_transport.py`).

Binds a portal request dispatcher to a loopback `BoundedThreadingHTTPServer`, rejecting duplicate
security headers and bounding request bodies before dispatch.
"""

from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

from apps.verification.loopback_http_guard import BoundedThreadingHTTPServer, LoopbackHttpSecurityGuard

inferred_anger_or_yelling: bool = False

MAX_BODY_BYTES = 262_144
CSP_HEADER = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; media-src 'self' blob:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'"
)
_DUPLICATE_GUARDED_HEADERS = ("Content-Length", "Host", "Origin", "Authorization", "Transfer-Encoding", "X-Nomos-CSRF", "X-CompliAhead-CSRF", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest")


def build_portal_http_server(portal: Any, port: int, bind_and_activate: bool = True) -> HTTPServer:
    """Create the loopback `127.0.0.1` threaded server dispatching to `portal.dispatch_request`."""

    class _PortalHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return None

        def _handle(self, method: str) -> None:
            dup_hdrs = [h for h in _DUPLICATE_GUARDED_HEADERS if len(self.headers.get_all(h) or []) > 1]
            cl_all = self.headers.get_all("Content-Length") or []
            if dup_hdrs:
                out_body = b'{"error":"DUPLICATE_SECURITY_HEADER_REJECTED"}'
                out_hdrs = {**LoopbackHttpSecurityGuard.security_headers(CSP_HEADER), "Content-Type": "application/json"}
                code = 400
            else:
                hdrs = {k: v for k, v in self.headers.items()}
                cl = int(cl_all[0].strip()) if (cl_all and cl_all[0].strip().isascii() and cl_all[0].strip().isdigit()) else (0 if not cl_all else -1)
                body = self.rfile.read(cl) if method == "POST" and 0 < cl <= MAX_BODY_BYTES else b""
                code, out_hdrs, out_body = portal.dispatch_request(method, self.path, hdrs, body)
            if code >= 400:
                self.close_connection = True
            self.send_response(code)
            for hk, hv in out_hdrs.items():
                self.send_header(hk, hv)
            self.send_header("Content-Length", str(len(out_body)))
            self.end_headers()
            self.wfile.write(out_body)

        def do_GET(self) -> None:  # noqa: N802
            self._handle("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._handle("POST")

    return BoundedThreadingHTTPServer(("127.0.0.1", int(port)), _PortalHandler, bind_and_activate=bind_and_activate)


def serve_portal_until_interrupted(srv: HTTPServer, port: int, ticket_id: str) -> int:
    """Announce the portal URL on stdout, then serve until interrupted."""
    sys.stdout.write(json.dumps({"status": "LISTENING", "url": f"http://localhost:{port}/pwa/index.html", "ticket_id": ticket_id}) + "\n")
    sys.stdout.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        return 0
    finally:
        srv.server_close()
    return 0
