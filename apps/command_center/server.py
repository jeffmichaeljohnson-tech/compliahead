"""Studio dispatcher. The HTTP transport, static assets and CLI are in http_transport."""

from __future__ import annotations
import hashlib, json, os, secrets, sys, unicodedata, urllib.parse
from pathlib import Path
from typing import Any

from apps.autopilot.binder_organizer import binder_synthesis_lock
from apps.command_center.inchat_cards import DEFAULT_SHIELD_SAMPLE, evaluate_shield_studio_payload, normalize_webauthn_rp_id
from apps.command_center.covenant_store import persist_signed_covenant, validate_accountable_identity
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
_TIER_RANKS: dict[str, int] = {"skip": 0, "shield": 1, "builder": 2, "enterprise": 3, "emergency": 4}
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
        cov_path = self.workspace_root / "governance" / "HUMAN_AI_COMPLIANCE_COVENANT.json"
        if not cov_path.is_file() or cov_path.is_symlink():
            return None
        try:
            existing = json.loads(cov_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        existing_tier = str(existing.get("compliance_tier", "")).strip().lower()
        if _TIER_RANKS.get(requested_tier, 1) >= _TIER_RANKS.get(existing_tier, 0):
            return None
        if stepup_ticket_id:
            ledger = PersistentWormLedgerFIM(self.workspace_root)
            target_hash = hashlib.sha256(f"tier_downgrade:{existing_tier}->{requested_tier}".encode("utf-8")).hexdigest()
            if ledger.is_ticket_approved(stepup_ticket_id, target_hash):
                return None
        return f"TIER_DOWNGRADE_STEPUP_REQUIRED:{existing_tier}->{requested_tier}"

    def _evaluate_questionnaire_post(self, payload: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
        try:
            mode = validate_core_values_mode(payload.get("core_values_mode", "founder_default"))
        except ValueError as exc:
            return self._safe_json({"error": f"INVALID_CORE_VALUES_MODE:{exc}"}, 400)

        raw_dis = payload.get("disabled_core_values_sections")
        if raw_dis is not None and not isinstance(raw_dis, list):
            return self._safe_json({"error": "INVALID_DISABLED_CORE_VALUES_SECTIONS"}, 400)
        disabled_secs = [str(s).strip() for s in (raw_dis or []) if str(s).strip()]

        raw_custom = payload.get("custom_core_values_text", "")
        if raw_custom is not None and not isinstance(raw_custom, str):
            return self._safe_json({"error": "INVALID_CUSTOM_CORE_VALUES:must_be_string"}, 400)
        try:
            rendered_cv = render_project_core_values(
                mode=mode, custom_text=raw_custom or "", disabled_sections=disabled_secs
            )
        except ValueError as exc:
            return self._safe_json({"error": f"INVALID_CUSTOM_CORE_VALUES:{exc}"}, 400)

        cv_sha256 = hashlib.sha256(rendered_cv.encode("utf-8")).hexdigest()
        tier = str(payload.get("compliance_tier", "shield")).strip().lower()[:32] or "shield"
        if tier not in _TIER_RANKS:
            return self._safe_json({"error": f"INVALID_COMPLIANCE_TIER:{tier}"}, 400)
        proj_mode = str(payload.get("project_mode", "BROWNFIELD"))[:64]
        actor_role = str(payload.get("actor_role", "deployer"))[:64]
        raw_tracks = payload.get("regulatory_tracks")
        raw_packs = payload.get("regional_industry_packs")
        raw_surfs = payload.get("publishing_surfaces")
        tracks = [str(x) for x in raw_tracks] if isinstance(raw_tracks, list) and raw_tracks else ["iso_42001_42005_42006", "gdpr_iso_27701"]
        packs = [str(x) for x in raw_packs] if isinstance(raw_packs, list) and raw_packs else ["general_software"]
        surfs = [str(x) for x in raw_surfs] if isinstance(raw_surfs, list) and raw_surfs else ["git_push"]

        with binder_synthesis_lock(self.workspace_root, self.workspace_root / ".nomos42_data" / "autopilot"):
            folders = project_folders(self)
            scan_res = scan_target_project(self.workspace_root, selected_folders=folders)
            pub_res = (evaluate_project_publish_readiness(self.workspace_root, "git push") if folders is None
                       else limited_gate(folders))
        mode_entry = next((m for m in CORE_VALUES_MODES if m.get("value") == mode or m.get("id") == mode), CORE_VALUES_MODES[0])

        covenant_preview = {
            "covenant_model": "95_5_HUMAN_AI_COMPLIANCE_COVENANT",
            "project_mode": proj_mode,
            "compliance_tier": tier,
            "core_values_mode": mode,
            "core_values_sha256": cv_sha256,
            "disabled_core_values_sections": disabled_secs,
            "actor_role": actor_role,
            "regulatory_tracks": tracks,
            "regional_industry_packs": packs,
            "publishing_surfaces": surfs,
            "beliefs_bound": list(mode_entry.get("invariants", [])),
            "accessibility_neutrality": {"all_caps_visual_clarity_enabled": True, "inferred_anger_or_yelling": False},
            "status": "READY_FOR_FOUNDER_SIGNATURE",
        }
        out: dict[str, Any] = {
            "project_scan": scan_res,
            "publish_readiness": pub_res,
            "covenant_preview": covenant_preview,
            "core_values_mode": mode,
            "core_values_sha256": cv_sha256,
            "rendered_core_values_md": rendered_cv,
        }
        if bool(payload.get("sign_covenant")):
            identity, identity_err = validate_accountable_identity(
                payload.get("accountable_human_name"), payload.get("accountable_human_email")
            )
            if identity_err:
                return self._safe_json({"error": identity_err}, 400)
            downgrade_err = self._check_tier_downgrade_guard(tier, str(payload.get("stepup_ticket_id", "")).strip())
            if downgrade_err:
                return self._safe_json({"error": downgrade_err}, 403)
            confirm_raw = str(payload.get("covenant_confirmation", "")).strip()
            norm_confirm = unicodedata.normalize("NFKC", confirm_raw).strip().casefold()
            if norm_confirm not in ACCEPTED_CONFIRMATION_TOKENS:
                return self._safe_json({"error": "COVENANT_CONFIRMATION_REJECTED"}, 400)
            all_caps = bool(confirm_raw) and confirm_raw == confirm_raw.upper() and any(c.isalpha() for c in confirm_raw)
            q_for_sig = {
                "project_mode": proj_mode,
                "actor_role": actor_role,
                "compliance_tier": tier,
                "regulatory_tracks": tracks,
                "regional_industry_packs": packs,
                "publishing_surfaces": surfs,
                "core_values_mode": mode,
                "core_values_sha256": cv_sha256,
                "covenant_accepted": True,
                "accessibility_neutrality": {
                    "all_caps_input_detected": all_caps,
                    "inferred_anger_or_yelling": False,
                    "tone_penalty": 0.0,
                },
            }
            ledger = PersistentWormLedgerFIM(self.workspace_root)
            raw_key = ledger.key_path.read_bytes()
            hmac_key = derive_fim_hmac_key(raw_key[:32], raw_key[32:])
            out["signed_covenant"] = sign_human_ai_covenant(q_for_sig, hmac_key=hmac_key, workspace_root=self.workspace_root)
            if identity is None:
                out["covenant_persisted"] = False
                out["covenant_persist_blocker"] = "ACCOUNTABLE_HUMAN_NAME_AND_EMAIL_REQUIRED"
            else:
                out["covenant_persisted"] = True
                out["persisted_paths"] = persist_signed_covenant(
                    self.workspace_root, rendered_cv, out["signed_covenant"], identity
                )
                out["accountable_human"] = identity
        return self._safe_json(out)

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
