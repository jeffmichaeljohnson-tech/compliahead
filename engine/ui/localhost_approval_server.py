"""
Nomos-42 Out-of-Band Localhost Semantic Step-Up Approval Portal Server.
NOTE: Invoked ONLY out-of-band by a human running './nomos ui --legacy-stepup' in an unsandboxed user terminal.
NEVER imported or called by any lifecycle hook (hooks remain 100% socketless per RF-HYB-01).
Enforces:
- Strict 127.0.0.1 loopback bind + DNS-rebinding Host allowlist (RF-APP-06)
- Ephemeral per-boot CSRF token in X-Nomos-StepUp-CSRF header
- Per-response nonce CSP: only the page's own nonce-tagged script and style run, and ticket fields are
  written as text, so a spooled summary cannot add script to the page that approves tickets
- No WebAuthn check here: approval rests on dwell and the typed token, and replies say `webauthn_verified: false`
- Server-measured >= 1,500ms human review dwell + case-insensitive semantic token (.casefold())
"""

from __future__ import annotations

import hmac
import http.server
import json
import secrets
import time
from pathlib import Path
from typing import Any

from engine import WORKSPACE_ROOT
from engine.integrity_ledger import PersistentWormLedgerFIM

ALLOWED_HOST_PREFIXES: tuple[str, ...] = ("localhost", "127.0.0.1")
PAGE_CSP = (
    "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
JSON_CSP = "default-src 'none'; frame-ancestors 'none'"


def validate_anti_ssrf_and_csrf(
    host_header: str, csrf_header: str, expected_csrf: str
) -> tuple[bool, str]:
    """Deterministic DNS-rebinding & CSRF gate testable without opening sockets."""
    clean_host = (host_header or "").split(":")[0].strip().casefold()
    if clean_host not in ALLOWED_HOST_PREFIXES:
        return False, "RF-APP-06_DNS_REBINDING_HOST_BLOCKED"
    csrf_b = csrf_header.encode("utf-8", errors="surrogateescape") if csrf_header else b""
    if not csrf_b or not hmac.compare_digest(csrf_b, expected_csrf.encode("utf-8")):
        return False, "RF-APP-06_CSRF_HEADER_INVALID"
    return True, "OK"


class StepUpApprovalPortalState:
    """Tracks ticket render timestamps to enforce server-side >= 1,500ms human review dwell."""

    def __init__(self, workspace_root: Path | None = None) -> None:
        self.workspace_root = Path(workspace_root or WORKSPACE_ROOT).resolve()
        self.ledger = PersistentWormLedgerFIM(self.workspace_root)
        self.csrf_token = secrets.token_urlsafe(32)
        self.rendered_at_ns: dict[str, int] = {}
        self.html_path = Path(__file__).resolve().parent / "approval_portal.html"

    def record_tickets_rendered(self) -> list[dict[str, Any]]:
        tickets = self.ledger.list_pending_tickets()
        now_ns = time.monotonic_ns()
        for t in tickets:
            self.rendered_at_ns.setdefault(t["ticket_id"], now_ns)
        return tickets

    def approve_from_portal(self, ticket_id: str, typed_semantic_token: str) -> dict[str, Any]:
        start_ns = self.rendered_at_ns.get(ticket_id)
        if start_ns is None:
            raise PermissionError("RF-APP-06_TICKET_NOT_RENDERED: Must view diff before approving")
        dwell_ms = (time.monotonic_ns() - start_ns) / 1_000_000.0
        sig = self.ledger.approve_stepup_ticket(ticket_id, typed_semantic_token, dwell_ms)
        return {
            "status": "APPROVED",
            "ticket_id": ticket_id,
            "dwell_ms": round(dwell_ms, 1),
            "webauthn_verified": False,
            "approval_sig_hex": sig,
        }


def build_localhost_portal(
    port: int = 8420, workspace_root: Path | None = None
) -> tuple[http.server.HTTPServer, StepUpApprovalPortalState]:
    """Bind the 127.0.0.1 step-up approval server without serving it, so callers and tests can drive and close it."""
    state = StepUpApprovalPortalState(workspace_root)

    class PortalHandler(http.server.BaseHTTPRequestHandler):
        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, sort_keys=True).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", JSON_CSP)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            host = self.headers.get("Host", "")
            if (host.split(":")[0].strip().casefold()) not in ALLOWED_HOST_PREFIXES:
                self._send_json(403, {"error": "RF-APP-06_DNS_REBINDING_HOST_BLOCKED"})
                return
            if self.path == "/":
                nonce = secrets.token_urlsafe(18)
                html = state.html_path.read_text(encoding="utf-8").replace("__NOMOS_CSRF_TOKEN__", state.csrf_token)
                raw = html.replace("__NOMOS_CSP_NONCE__", nonce).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Content-Security-Policy", PAGE_CSP.format(nonce=nonce))
                self.end_headers()
                self.wfile.write(raw)
            elif self.path == "/api/tickets":
                ok, reason = validate_anti_ssrf_and_csrf(host, self.headers.get("X-Nomos-StepUp-CSRF", ""), state.csrf_token)
                if not ok:
                    self._send_json(403, {"error": reason})
                    return
                self._send_json(200, {"tickets": state.record_tickets_rendered()})
            else:
                self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            host = self.headers.get("Host", "")
            ok, reason = validate_anti_ssrf_and_csrf(host, self.headers.get("X-Nomos-StepUp-CSRF", ""), state.csrf_token)
            if not ok:
                self._send_json(403, {"error": reason})
                return
            if self.path != "/api/approve":
                self._send_json(404, {"error": "Not found"})
                return
            try:
                length = max(0, min(int(self.headers.get("Content-Length", "0")), 16384))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                if not isinstance(body, dict):
                    raise ValueError("JSON object required")
                res = state.approve_from_portal(str(body.get("ticket_id", "")), str(body.get("semantic_token", "")))
                self._send_json(200, res)
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    return http.server.HTTPServer(("127.0.0.1", port), PortalHandler), state


def run_localhost_portal(port: int = 8420, workspace_root: Path | None = None) -> None:
    """Start local 127.0.0.1 step-up approval server for interactive Owner use."""
    server, _ = build_localhost_portal(port, workspace_root)
    print(f"Nomos-42 Step-Up Portal listening on http://localhost:{port} (127.0.0.1 loopback only)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()
