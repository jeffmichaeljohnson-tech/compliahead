"""Studio dispatcher. The HTTP transport, static assets and CLI are in http_transport."""

from __future__ import annotations
import hashlib, json, os, secrets, sys, unicodedata, urllib.parse
from pathlib import Path
from typing import Any

from apps.autopilot.binder_organizer import binder_synthesis_lock
from apps.command_center.inchat_cards import evaluate_shield_studio_payload, normalize_webauthn_rp_id
from apps.command_center.covenant_store import (
    TIER_RANKS as _TIER_RANKS,
    check_tier_downgrade_guard,
    evaluate_questionnaire_post,
    persist_signed_covenant,
    validate_accountable_identity,
)
from apps.command_center.connection_routes import connection_response
from apps.command_center.credit_routes import credit_response
from apps.command_center.media_routes import media_response
from apps.command_center.launch_routes import launch_response
from apps.command_center.policy_routes import policy_response
from apps.command_center.monitor_routes import monitor_response
from apps.command_center.runtime_routes import runtime_response
from bootstrap.creator_connections import AccountSource, CreatorConnections
from apps.command_center.autopilot_detail_routes import dispatch_autopilot_detail_get, dispatch_autopilot_detail_post
from apps.command_center.http_transport import (
    AUDITOR_MAX_BODY_BYTES, CSP_POLICY, LARGE_BODY_ROUTES, MAX_BODY_BYTES, STATIC_ROUTES,
    cli_launch_command_center, create_command_center_http_server,
)
from apps.command_center.compliance_mode_routes import dispatch_compliance_mode_get, dispatch_compliance_mode_post
from apps.command_center.extension_receipts_bridge import dispatch_extension_receipts_get, dispatch_extension_receipts_post
from bootstrap.gdpr_subject_vault import dispatch_gdpr_vault_get, dispatch_gdpr_vault_post
from apps.command_center.onboarding_routes import (
    chat_preview, dispatch_autopilot_get, dispatch_autopilot_post, limited_gate, project_folders, readiness_preview,
)
from apps.command_center.surface_routes import dispatch_surface_get, dispatch_surface_post
from apps.verification.loopback_http_guard import LoopbackHttpSecurityGuard
from apps.verification.portal_server import MultiModalVerificationPortal
from bootstrap.brand_loader import load_brand_tokens
from bootstrap.cli_main import resolve_cli_workspace_root
from bootstrap.publish_gate import evaluate_project_publish_readiness
from bootstrap.questionnaire_wizard import (
    ACCEPTED_CONFIRMATION_TOKENS,
    COMPLIANCE_TIERS,
    CORE_VALUES_MODES,
    PUBLISHING_SURFACES,
    QUESTIONNAIRE_PHASES,
    REGIONAL_INDUSTRY_PACKS,
    load_founders_note,
    render_project_core_values,
    sign_human_ai_covenant,
    validate_core_values_mode,
)
from bootstrap.repo_recon import scan_target_project
from engine.integrity_ledger import PersistentWormLedgerFIM, derive_fim_hmac_key
from shields.brand_clearance import DEFAULT_PROTECTED_AI_MARKS

inferred_anger_or_yelling: bool = False

_REVIEW_ROUTES = {
    "/api/media-credits": credit_response,
    "/api/project-media": media_response,
    "/api/launch-review": launch_response,
    "/api/policy-review": policy_response,
    "/api/live-monitor": monitor_response,
    "/api/runtime-status": runtime_response,
}

PROTECTED_MARKS = list(DEFAULT_PROTECTED_AI_MARKS)
# Forwarded with their raw query string (`?diff_sha256=`, `?ticket_id=`, `?challenge_id=`, `optical=1`) intact.
_PORTAL_GET_ROUTES = frozenset({"/api/challenge", "/api/challenge/optical-qr", "/api/challenge-status", "/api/wallet-pass.pkpass"})


class CommandCenterStudio:
    """Flagship Command Center Studio request dispatcher and live engine facade."""

    def __init__(
        self, workspace_root: str | Path | None = None, rp_id: str = "localhost", origin: str = "http://localhost:8430",
        *, account_source: AccountSource | None = None, reuse_source=None,
        standard_host=None, processing_host=None,
    ) -> None:
        self.workspace_root = Path(workspace_root or resolve_cli_workspace_root()).resolve()
        self.rp_id = normalize_webauthn_rp_id(rp_id)
        self.origin = origin
        self.static_dir = Path(__file__).resolve().parent / "static"
        self.portal = MultiModalVerificationPortal(workspace_root=self.workspace_root, rp_id=self.rp_id, origin=origin)
        self.csrf_token = self.portal.csrf_token
        self.launch_nonce = secrets.token_urlsafe(24)
        self.connections = CreatorConnections(self.workspace_root, account_source, reuse_source=reuse_source)
        self.youtube = None
        self.standard_host = standard_host
        self.processing_host = processing_host

    def _security_headers(self) -> dict[str, str]:
        return {**LoopbackHttpSecurityGuard.security_headers(CSP_POLICY), "X-Frame-Options": "SAMEORIGIN"}

    def _safe_json(self, data: Any, code: int = 200) -> tuple[int, dict[str, str], bytes]:
        payload = json.dumps(data, indent=2, sort_keys=True).encode("utf-8")
        return code, {**self._security_headers(), "Content-Type": "application/json; charset=utf-8"}, payload

    def _check_tier_downgrade_guard(self, requested_tier: str, stepup_ticket_id: str) -> str | None:
        return check_tier_downgrade_guard(self.workspace_root, requested_tier, stepup_ticket_id)

    def _evaluate_questionnaire_post(self, payload: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
        return evaluate_questionnaire_post(self, payload)

    def dispatch_request(
        self, method: str, raw_path: str, headers: dict[str, str] | None = None, body_bytes: bytes = b""
    ) -> tuple[int, dict[str, str], bytes]:
        hdrs = headers or {"Host": "127.0.0.1:8430"}
        parsed = urllib.parse.urlsplit(raw_path)
        route, qs, verb = parsed.path, urllib.parse.parse_qs(parsed.query), method.upper()

        norm = {str(k).lower(): str(v) for k, v in hdrs.items()}
        csrf_hdr = "x-compliahead-csrf" if "x-compliahead-csrf" in norm else "x-nomos-csrf"
        verdict = LoopbackHttpSecurityGuard.validate_request(
            method=method,
            headers=hdrs,
            body_bytes=body_bytes,
            path=route,
            max_body_bytes=AUDITOR_MAX_BODY_BYTES if route in LARGE_BODY_ROUTES else MAX_BODY_BYTES,
            expected_csrf_token=self.csrf_token if verb == "POST" else "",
            csrf_header_name=csrf_hdr,
        )
        if verdict.status_code != 200:
            return self._safe_json({"error": verdict.message}, verdict.status_code)

        if verb == "GET":
            if route == "/youtube-return" and self.youtube is not None:
                self.youtube.finish(norm.get("host", ""), urllib.parse.parse_qs(parsed.query, keep_blank_values=True))
                return 303, {**self._security_headers(), "Referrer-Policy": "no-referrer",
                             "Location": "/studio?tab=readiness#creator-connections"}, b""
            if route == "/api/connections":
                return connection_response(self, health_only=qs.get("view") == ["health"])
            if route in _REVIEW_ROUTES:
                return _REVIEW_ROUTES[route](self)
            if route in STATIC_ROUTES:
                f_name, c_type = STATIC_ROUTES[route]
                if route == "/" and any(k in qs for k in ("tab", "view")):
                    view_val = str((qs.get("view") or [""])[0]).strip().lower()
                    f_name = "os_layer.html" if view_val in ("os-layer", "os_layer") else "index.html"
                return 200, {**self._security_headers(), "Content-Type": c_type}, (self.static_dir / f_name).read_bytes()
            if route == "/api/bootstrap-meta":
                return self._safe_json({
                    "brand_tokens": load_brand_tokens(),
                    "founders_note": load_founders_note(),
                    "questionnaire_phases": list(QUESTIONNAIRE_PHASES),
                    "compliance_tiers": list(COMPLIANCE_TIERS),
                    "regional_industry_packs": list(REGIONAL_INDUSTRY_PACKS),
                    "publishing_surfaces": list(PUBLISHING_SURFACES),
                    "core_values_modes": list(CORE_VALUES_MODES),
                    "rp_id": self.rp_id,
                    "csrf_token": self.csrf_token,
                    "launch_nonce": self.launch_nonce,
                })
            if route == "/api/readiness-live":
                cmd = str((qs.get("cmd") or ["git push"])[0])
                if not cmd.strip() or len(cmd) > 16384 or "\x00" in cmd:
                    return self._safe_json({"error": "INVALID_ACTION", "allowed": False}, 400)
                return readiness_preview(self, cmd)
            if route == "/api/quorum-challenge":
                return self.portal.dispatch_request("GET", f"/api/challenge?{parsed.query}", hdrs)
            if route.startswith("/pwa/") or route in _PORTAL_GET_ROUTES:
                return self.portal.dispatch_request("GET", raw_path, hdrs)
            for handled in (dispatch_compliance_mode_get(self, route), dispatch_extension_receipts_get(self, route), dispatch_gdpr_vault_get(self, route), dispatch_autopilot_detail_get(self, route, qs), dispatch_surface_get(self, route, hdrs), dispatch_autopilot_get(self, route)):
                if handled is not None:
                    return handled

        if verb == "POST":
            if route == "/api/creator-controls":
                from apps.command_center.creator_routes import creator_response
                return creator_response(self, body_bytes)
            try:
                payload = json.loads(body_bytes.decode("utf-8") or "{}")
            except (UnicodeDecodeError, ValueError):
                return self._safe_json({"error": "INVALID_JSON"}, 400)
            if not isinstance(payload, dict):
                return self._safe_json({"error": "JSON_OBJECT_REQUIRED"}, 400)

            if route == "/api/connections":
                return connection_response(self, payload)
            if route in _REVIEW_ROUTES:
                return _REVIEW_ROUTES[route](self, payload)
            if route == "/api/questionnaire-evaluate":
                return self._evaluate_questionnaire_post(payload)

            if route == "/api/shield-studio":
                return self._safe_json(evaluate_shield_studio_payload(payload, PROTECTED_MARKS))

            if route == "/api/quorum-verify":
                return self.portal.dispatch_request("POST", "/api/verify-quorum", hdrs, body_bytes)
            if route in ("/api/enroll-guardian", "/api/wallet-pass", "/api/verify-quorum", "/api/companion-receipt", "/api/companion-optical"):
                return self.portal.dispatch_request("POST", route, hdrs, body_bytes)
            if route == "/api/inchat-simulate":
                return chat_preview(self, str(payload.get("chat_prompt", "")))
            for dispatcher in (dispatch_compliance_mode_post, dispatch_extension_receipts_post, dispatch_gdpr_vault_post, dispatch_autopilot_detail_post, dispatch_surface_post, dispatch_autopilot_post):
                handled = dispatcher(self, route, payload)
                if handled is not None:
                    return handled

        return self._safe_json({"error": "NOT_FOUND"}, 404)


__all__ = [
    "AUDITOR_MAX_BODY_BYTES",
    "CSP_POLICY",
    "CommandCenterStudio",
    "MAX_BODY_BYTES",
    "STATIC_ROUTES",
    "cli_launch_command_center",
    "create_command_center_http_server",
    "normalize_webauthn_rp_id",
]


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(cli_launch_command_center(sys.argv[1:]))
