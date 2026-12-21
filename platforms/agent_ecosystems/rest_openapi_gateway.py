"""
Nomos-42 Dual-Mode REST OpenAPI + Stdio MCP Gateway (`rest_openapi_gateway.py`).
- Mode 1 (Stdio JSON-RPC 2.0): Bridges directly to `mcp/compliahead_mcp_server.py` handlers with zero sockets.
- Mode 2 (Localhost Loopback HTTP OpenAPI 3.1): Binds strictly to `127.0.0.1` when explicitly started
  by the Owner, enforcing HMAC Bearer authentication, Telegram Mini-App HMAC step-up, and strict CSP headers.
`GET /v1/openapi.json` and `GET /v1/health` are public; every other `/v1/*` route (including the read-only
`/v1/audit-trail`, `/v1/brand-sync`, `/v1/readiness-status` and `POST /v1/verify-binder`, alias `POST /api/v1/verify_binder`,
body <= 4 MiB, `.zip` packs via `binder_path` / `binder_zip_b64`) needs the Bearer token.
"""

from __future__ import annotations

import hashlib, hmac, http.server, importlib, importlib.util, json, os, secrets, time, urllib.parse  # noqa: E401
from pathlib import Path
from typing import Any, Iterable

from apps.autopilot.binder_verifier import recompute_worm_chain
from apps.verification.loopback_http_guard import BoundedThreadingHTTPServer, LoopbackHttpSecurityGuard
from engine import ScanContext, WORKSPACE_ROOT
from engine.exporters import EvidenceExporter
from engine.integrity_ledger import PersistentWormLedgerFIM
from engine.policy_gate import CONFORMITY_BANNERS, PolicyGate
from platforms.agent_ecosystems.mcp_binder_io import BINDER_REQUEST_FIELDS, normalize_assessment_metadata, verify_binder_request
from platforms.agent_ecosystems.mcp_studio_assets import CONFORMITY_NOT_CLAIMED, brand_alignment_summary, build_openapi_v1_spec, readiness_summary
from platforms.agent_ecosystems.openclaw_connector import OpenClawGovernanceConnector

inferred_anger_or_yelling: bool = False
DEFAULT_MAX_BODY_BYTES = 262_144
VERIFY_BINDER_MAX_BODY_BYTES = 4 * 1024 * 1024  # binder routes only; every other route keeps DEFAULT_MAX_BODY_BYTES
VERIFY_BINDER_ROUTES = frozenset({"/v1/verify-binder", "/api/v1/verify_binder"})
MAX_JSON_NESTING = 64  # `json.loads` accepts ~100k levels, but `str()` on a value that deep overflows the C stack in a handler

def locate_compliahead_mcp(package_names: tuple[str, ...] = ("mcp", "compliahead_mcp")) -> tuple[str, str]:
    """`(package, module)` of this project's MCP server: `mcp/` in a checkout, `compliahead_mcp/` in a wheel or editable install.

    `find_spec` on a top-level name inspects without running code, so the unrelated `mcp` SDK is never imported, and a
    real import error inside the server is raised rather than hidden by a `ModuleNotFoundError` fallback.
    """
    for pkg in package_names:
        spec = importlib.util.find_spec(pkg)
        for loc in (spec.submodule_search_locations or []) if spec else []:
            if (Path(loc) / "nomos_mcp_server.py").is_file():
                return pkg, "compliahead_mcp_server" if (Path(loc) / "compliahead_mcp_server.py").is_file() else "nomos_mcp_server"
    raise ModuleNotFoundError("COMPLIAHEAD_MCP_SERVER_NOT_FOUND", name="compliahead_mcp")


_MCP_PACKAGE, _MCP_MODULE = locate_compliahead_mcp()
handle_jsonrpc_request = importlib.import_module(f"{_MCP_PACKAGE}.{_MCP_MODULE}").handle_jsonrpc_request

_STATIC_DIR = Path(__file__).resolve().parent
_MINI_APP_STATIC: dict[str, tuple[str, str]] = {
    "/telegram_mini_app.html": ("telegram_mini_app.html", "text/html; charset=utf-8"),
    "/telegram_mini_app.css": ("telegram_mini_app.css", "text/css; charset=utf-8"),
    "/telegram_mini_app.js": ("telegram_mini_app.js", "application/javascript; charset=utf-8"),
}
_MINI_APP_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self' https://web.telegram.org"
)
_DUP_GUARDED_HEADERS: tuple[str, ...] = (
    "Content-Length", "Host", "Origin", "Authorization", "Content-Type", "X-CompliAhead-CSRF", "X-Nomos-CSRF", "X-Telegram-Init-Data", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest",
)


def _same_secret(provided: str, expected: str) -> bool:
    """Constant-time compare on UTF-8 bytes: `hmac.compare_digest` raises `TypeError` on non-ASCII `str` input."""
    return hmac.compare_digest(provided.encode("utf-8", "surrogatepass"), expected.encode("utf-8", "surrogatepass"))


def _json_object_body(body_bytes: bytes) -> tuple[dict[str, Any], tuple[int, dict[str, Any]] | None]:
    """Parse a JSON object body; invalid UTF-8/JSON or nesting deeper than `MAX_JSON_NESTING` is a 400, never an escaped exception."""
    try:
        payload = json.loads(body_bytes.decode("utf-8") or "{}")
    except (UnicodeDecodeError, ValueError, RecursionError):
        return {}, (400, {"error": "INVALID_JSON_PAYLOAD"})
    level, depth = [payload] if isinstance(payload, (dict, list)) else [], 0
    while level and depth < MAX_JSON_NESTING:  # one level of containers per pass, so the check itself never recurses
        level, depth = [c for n in level for c in (n.values() if isinstance(n, dict) else n) if isinstance(c, (dict, list))], depth + 1
    if level:
        return {}, (400, {"error": "JSON_NESTING_TOO_DEEP"})
    return (payload, None) if isinstance(payload, dict) else ({}, (400, {"error": "JSON_OBJECT_REQUIRED"}))


class DualModeOpenApiMcpGateway:
    """In-memory and loopback-HTTP Dual-Mode REST OpenAPI + Stdio MCP dispatcher."""

    def __init__(
        self,
        workspace_root: Path | None = None,
        bearer_token: str | None = None,
        *,
        telegram_bot_token: str | None = None,
        allowed_telegram_user_ids: Iterable[int | str] | None = None,
        allow_unauthenticated_ticket_view: bool = False,
    ) -> None:
        self.workspace_root = Path(workspace_root or WORKSPACE_ROOT).resolve()
        self.ledger = PersistentWormLedgerFIM(self.workspace_root)
        self.gate = PolicyGate(self.workspace_root, self.ledger)
        self.exporter = EvidenceExporter(self.workspace_root)
        self.openclaw = OpenClawGovernanceConnector(self.workspace_root, allowed_telegram_user_ids=allowed_telegram_user_ids)
        self.bearer_token = bearer_token or secrets.token_urlsafe(32)
        self.csrf_token = secrets.token_urlsafe(24)
        self.telegram_bot_token = (
            telegram_bot_token if telegram_bot_token is not None else os.environ.get("COMPLIAHEAD_TELEGRAM_BOT_TOKEN", "")
        )
        self.allow_unauthenticated_ticket_view = bool(allow_unauthenticated_ticket_view)
        self._ticket_opened_monotonic: dict[str, float] = {}

    def verify_bearer(self, auth_header: str) -> bool:
        if not auth_header.startswith("Bearer "):
            return False
        provided = auth_header[len("Bearer ") :].strip()
        return bool(provided) and _same_secret(provided, self.bearer_token)

    def _ticket_view_authorized(self, auth_header: str, telegram_init_data: str) -> bool:
        """`GET /v1/telegram-ticket` requires Bearer auth or a fresh, HMAC-valid `X-Telegram-Init-Data`."""
        if self.verify_bearer(auth_header):
            return True
        if not telegram_init_data or not self.telegram_bot_token:
            return False
        try:
            self.openclaw.verify_telegram_operator(telegram_init_data, self.telegram_bot_token)
        except (PermissionError, ValueError):
            return False
        return True

    def dispatch_stdio_mcp(self, jsonrpc_req: dict[str, Any]) -> dict[str, Any] | None:
        """Forward a JSON-RPC 2.0 MCP request through the zero-socket stdio MCP handler with v23 tool extensions."""
        resp = handle_jsonrpc_request(jsonrpc_req, self.workspace_root)
        if (
            isinstance(resp, dict)
            and jsonrpc_req.get("method") == "tools/list"
            and isinstance(resp.get("result"), dict)
            and isinstance(resp["result"].get("tools"), list)
        ):
            tools = list(resp["result"]["tools"])
            existing = {t.get("name") for t in tools if isinstance(t, dict)}
            if "compliahead_spool_stepup" not in existing and "nomos_spool_stepup" not in existing:
                tools.append(
                    {
                        "name": "compliahead_spool_stepup",
                        "description": "Spool a consequential step-up approval ticket in the WORM ledger.",
                        "inputSchema": {"type": "object", "properties": {"action_summary": {"type": "string"}}},
                    }
                )
            resp["result"]["tools"] = tools
        return resp

    def dispatch_rest_request(
        self,
        method: str,
        path_with_query: str,
        *,
        auth_header: str = "",
        csrf_header: str = "",
        body_bytes: bytes = b"",
        telegram_init_data: str = "",
        content_type: str = "",
    ) -> tuple[int, dict[str, Any]]:
        """Evaluate an OpenAPI 3.1 REST call (the `paths` of `build_openapi_v1_spec()`, plus `/v1/telegram-*`)."""
        parsed = urllib.parse.urlparse(path_with_query)
        route = parsed.path.rstrip("/") or "/"
        query = dict(urllib.parse.parse_qsl(parsed.query))

        if route == "/v1/openapi.json" and method.upper() == "GET":
            return 200, build_openapi_v1_spec()
        if route == "/v1/health" and method.upper() == "GET":
            return 200, {"status": "OK", "service": "CompliAhead Local Sovereign Gateway", "version": "23.16.2", "conformity": CONFORMITY_NOT_CLAIMED}

        if route == "/v1/telegram-ticket" and method.upper() == "GET":
            if not self.allow_unauthenticated_ticket_view and not self._ticket_view_authorized(auth_header, telegram_init_data):
                return 401, {"error": "TELEGRAM_TICKET_VIEW_REQUIRES_BEARER_OR_INIT_DATA"}
            tkt_id = str(query.get("ticket_id", "")).strip()
            match = next((t for t in self.ledger.list_pending_tickets() if t["ticket_id"] == tkt_id), None)
            if match is None:
                return 404, {"error": "TICKET_NOT_FOUND_OR_NOT_PENDING"}
            while len(self._ticket_opened_monotonic) >= 512 and tkt_id not in self._ticket_opened_monotonic:
                del self._ticket_opened_monotonic[next(iter(self._ticket_opened_monotonic))]
            self._ticket_opened_monotonic.setdefault(tkt_id, time.monotonic())
            return 200, {**{k: match[k] for k in ("ticket_id", "action_summary", "diff_sha256", "semantic_target")}, "csrf_token": self.csrf_token}

        if route == "/v1/telegram-approve" and method.upper() == "POST":
            if not csrf_header or not _same_secret(csrf_header, self.csrf_token):
                return 403, {"error": "CSRF_TOKEN_MISMATCH"}
            payload, bad = _json_object_body(body_bytes)
            if bad:
                return bad
            tkt_id = str(payload.get("ticket_id", "")).strip()
            match = next((t for t in self.ledger.list_pending_tickets() if t["ticket_id"] == tkt_id), None)
            if match is None:
                return 404, {"error": "TICKET_NOT_FOUND_OR_NOT_PENDING"}
            if not _same_secret(str(payload.get("diff_sha256", "")), str(match["diff_sha256"])):
                return 409, {"error": "AUTHORITATIVE_DIFF_SHA256_MISMATCH"}
            raw_dwell = payload.get("dwell_ms", 0.0)
            if isinstance(raw_dwell, bool) or not isinstance(raw_dwell, (int, float)):
                return 400, {"error": "INVALID_DWELL_MS"}
            opened_at = self._ticket_opened_monotonic.get(tkt_id)
            server_dwell_ms = (time.monotonic() - opened_at) * 1000.0 if opened_at is not None else 0.0
            effective_dwell = min(float(raw_dwell), server_dwell_ms)
            try:
                approved = self.openclaw.approve_via_telegram_mini_app(
                    init_data_query=str(payload.get("init_data", "")),
                    bot_token=self.telegram_bot_token,
                    ticket_id=tkt_id,
                    typed_token=str(payload.get("typed_token", "")),
                    dwell_ms=effective_dwell,
                )
            except (PermissionError, ValueError) as exc:
                return 403, {"error": str(exc)}
            self._ticket_opened_monotonic.pop(tkt_id, None)
            return 200, approved

        if not self.verify_bearer(auth_header):
            return 401, {"error": "UNAUTHORIZED_BEARER_TOKEN"}

        if route == "/v1/status" and method.upper() == "GET":
            prof = self.gate.get_active_profile()
            alerts = self.ledger.verify_and_self_heal(auto_restore=False, fast_path=True)
            return 200, {
                "status": "CLEAN" if not alerts else "DRIFT_DETECTED",
                "profile": prof,
                "conformity_banner": CONFORMITY_BANNERS[prof],
                "alerts": alerts,
            }

        if route == "/v1/audit-trail" and method.upper() == "GET":
            chain = recompute_worm_chain(self.workspace_root)
            hashes = chain.pop("chain_hashes", [])
            return 200, {"worm_chain": chain, "chain_tip_hash": hashes[-1] if hashes else "", "pending_tickets": self.ledger.list_pending_tickets()}
        if route == "/v1/brand-sync" and method.upper() == "GET":
            return 200, brand_alignment_summary()
        if route == "/v1/readiness-status" and method.upper() == "GET":
            return 200, readiness_summary(self.workspace_root)
        if route in VERIFY_BINDER_ROUTES and method.upper() == "POST":
            if content_type.split(";", 1)[0].strip().lower() != "application/json":
                return 415, {"error": "CONTENT_TYPE_MUST_BE_APPLICATION_JSON"}
            if len(body_bytes) > VERIFY_BINDER_MAX_BODY_BYTES:
                return 413, {"error": "PAYLOAD_TOO_LARGE"}
            payload, bad = _json_object_body(body_bytes)
            if bad:
                return bad
            if set(payload) - BINDER_REQUEST_FIELDS:
                return 400, {"error": "JSON_OBJECT_WITH_BINDER_FIELDS_ONLY_REQUIRED"}
            result = verify_binder_request(self.workspace_root, payload)
            return (200 if result["ok"] else 400), result

        if route in ("/v1/scan", "/v1/compliance-check") and method.upper() == "POST":
            payload, bad = _json_object_body(body_bytes)
            if bad:
                return bad
            raw_depth = payload.get("delegation_depth", 0)
            if isinstance(raw_depth, bool) or not isinstance(raw_depth, int):
                return 400, {"error": "INVALID_DELEGATION_DEPTH"}
            raw_meta = payload.get("metadata")
            if raw_meta is not None and not isinstance(raw_meta, dict):
                return 400, {"error": "INVALID_METADATA_OBJECT"}
            ctx = ScanContext(
                action_type=str(payload.get("action_type", "REST_OPENAPI_SCAN")),
                tool_name=str(payload.get("tool_name", "rest_client")),
                target_path=str(payload.get("target_path", "")),
                content_text=str(payload.get("content_text", "")),
                delegation_depth=raw_depth,
                metadata=dict(raw_meta or {}),
            )
            dec = self.gate.evaluate_context(ctx)
            tkt = ""
            if dec.requires_stepup:
                d_sha = hashlib.sha256(f"{ctx.tool_name}|{ctx.target_path}|{ctx.content_text}".encode("utf-8")).hexdigest()
                tkt = self.ledger.spool_stepup_ticket(dec.stepup_reason, d_sha, dec.semantic_target)
            return 200, {
                "allowed": dec.allowed,
                "requires_stepup": dec.requires_stepup,
                "profile": dec.profile,
                "conformity_banner": dec.conformity_banner,
                "stepup_ticket_id": tkt,
                "findings": [f.__dict__ for f in dec.findings],
            }

        if route == "/v1/stepup" and method.upper() == "POST":
            payload, bad = _json_object_body(body_bytes)
            if bad:
                return bad
            tkt = self.ledger.spool_stepup_ticket(
                str(payload.get("action_summary", "Consequential REST action")),
                str(payload.get("diff_sha256", hashlib.sha256(body_bytes).hexdigest())),
                str(payload.get("semantic_target", "consequential-action")),
            )
            return 200, {"status": "SPOOLED", "ticket_id": tkt}

        if route == "/v1/export" and method.upper() == "GET":
            fmt = str(query.get("format", "oscal"))
            try:
                return 200, normalize_assessment_metadata(self.exporter.export_artifact(fmt))
            except ValueError as exc:
                return 400, {"error": str(exc)}

        return 404, {"error": f"UNKNOWN_ROUTE:{method.upper()} {route}"}

    def create_loopback_http_server(self, port: int = 0, bind_and_activate: bool = True) -> http.server.HTTPServer:
        """Bind an HTTPServer strictly to `127.0.0.1` (never `0.0.0.0`) with Host & Content-Length guards."""
        gateway = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def _send_bytes(self, code: int, body: bytes, content_type: str, csp: str) -> None:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                for hk, hv in LoopbackHttpSecurityGuard.security_headers(csp).items():
                    self.send_header(hk, hv)
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _send_json(self, code: int, resp: dict[str, Any]) -> None:
                encoded = json.dumps(resp, sort_keys=True).encode("utf-8")
                self._send_bytes(code, encoded, "application/json; charset=utf-8", "default-src 'none'; frame-ancestors 'none'")

            def _handle_all(self, method: str) -> None:
                if self.headers.get_all("Transfer-Encoding"):
                    self._send_json(400, {"error": "TRANSFER_ENCODING_NOT_SUPPORTED"})
                    return
                for hname in _DUP_GUARDED_HEADERS:
                    if len(self.headers.get_all(hname) or []) > 1:
                        self._send_json(400, {"error": f"DUPLICATE_HEADER_REJECTED:{hname}"})
                        return
                raw_len = str(self.headers.get("Content-Length", "0") or "0").strip()
                if raw_len.startswith("-") and raw_len[1:].isdigit():
                    self._send_json(400, {"error": "NEGATIVE_CONTENT_LENGTH"})
                    return
                if not (raw_len.isascii() and raw_len.isdigit() and len(raw_len) <= 18):  # `int()` refuses > 4300 digits with ValueError
                    self._send_json(400, {"error": "INVALID_CONTENT_LENGTH"})
                    return
                length, route_only = int(raw_len), urllib.parse.urlparse(self.path).path
                # The larger binder cap applies only once the Bearer token checks out: an anonymous caller is read <= 256 KiB.
                big = route_only.rstrip("/") in VERIFY_BINDER_ROUTES and gateway.verify_bearer(str(self.headers.get("Authorization", "")))
                max_body_bytes = VERIFY_BINDER_MAX_BODY_BYTES if big else DEFAULT_MAX_BODY_BYTES
                raw = self.rfile.read(min(max(0, length), max_body_bytes + 1)) if length > 0 else b""
                verdict = LoopbackHttpSecurityGuard.validate_request(
                    method=method,
                    headers=dict(self.headers),
                    body_bytes=raw,
                    max_body_bytes=max_body_bytes,
                )
                if verdict.status_code != 200:
                    err_msg = "DNS_REBINDING_BLOCKED" if verdict.status_code == 403 else ("PAYLOAD_TOO_LARGE" if verdict.status_code == 413 else verdict.message)
                    self._send_json(verdict.status_code, {"error": err_msg})
                    return
                if method == "GET" and route_only in _MINI_APP_STATIC:
                    fname, mime = _MINI_APP_STATIC[route_only]
                    fp = _STATIC_DIR / fname
                    if fp.is_file() and not fp.is_symlink():
                        self._send_bytes(200, fp.read_bytes(), mime, _MINI_APP_CSP)
                        return
                code, resp = gateway.dispatch_rest_request(
                    method,
                    self.path,
                    auth_header=str(self.headers.get("Authorization", "")),
                    csrf_header=str(self.headers.get("X-CompliAhead-CSRF", "")),
                    body_bytes=raw,
                    telegram_init_data=str(self.headers.get("X-Telegram-Init-Data", "") or ""),
                    content_type=str(self.headers.get("Content-Type", "") or ""),
                )
                self._send_json(code, resp)

            def do_GET(self) -> None:  # noqa: N802
                self._handle_all("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._handle_all("POST")

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        return BoundedThreadingHTTPServer(("127.0.0.1", port), _Handler, bind_and_activate=bind_and_activate)
