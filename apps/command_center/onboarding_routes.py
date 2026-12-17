"""
6-Slide Onboarding & 24/7 Persistent OS Service Route Dispatcher (`apps/command_center/onboarding_routes.py`).

Handles `/api/autopilot/*` endpoints for installing persistent OS background services,
granting All-Files & Read-Only Cloud scopes, running multi-core Audit Binder synthesis,
applying auto-remediation fixes, and streaming `compliahead_24x7_auditor_pack.zip`.
Onboarding selections are validated, persisted atomically to `autopilot_state.json` for both
`always_on=True` and `always_on=False`, and passed into `AutopilotOrganizer`.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from apps.command_center.autopilot_detail_routes import (
    load_covenant_status,
    load_onboarding_draft,
    merge_and_save_onboarding_draft,
)
from apps.autopilot.binder_organizer import (
    AutopilotOrganizer,
    deregister_background_worker,
    get_or_create_background_worker,
)
from apps.autopilot.os_service import (
    ALLOWED_CLOUD_SCOPES,
    ALLOWED_CPU_MODES,
    ALLOWED_WATCH_SCOPES,
    detect_host_capabilities,
    get_autopilot_service_state,
    install_persistent_os_services,
    persist_autopilot_state,
    uninstall_persistent_os_services,
)
from apps.autopilot.workspace_scope import ALLOWED_REGIONS, FolderScopeError, normalize_selected_folders
from bootstrap.fs_atomic_writer import write_regular_file_atomic
from bootstrap.questionnaire_wizard import validate_core_values_mode

if TYPE_CHECKING:
    from apps.command_center.server import CommandCenterStudio

inferred_anger_or_yelling: bool = False

_SCALE_TO_TIER = {"solo": "shield", "startup": "builder", "enterprise": "enterprise"}
_DEFAULT_CLOUD = ["github_readonly_pr", "cloud_infra_readonly", "openai_zk_sync"]
_REGION_TRACKS = {
    "us": ["nist_rmf_omb_m25_22"],
    "eu": ["eu_ai_act_pren_18286", "gdpr_iso_27701"],
    "global": ["eu_ai_act_pren_18286", "gdpr_iso_27701", "nist_rmf_omb_m25_22", "imda_agentic_ai"],
}
_SURFACE_PUBLISHING = {"code_agents": ["git_push"], "saas_api": ["git_push", "vercel_netlify"], "media_voice": ["git_push"]}


def _questionnaire_scope(regions: list[str], surface: str) -> dict[str, list[str]]:
    """Map Slide 1 regions & surface onto questionnaire regulatory tracks, packs, and publishing surfaces."""
    tracks = ["iso_42001_42005_42006"]
    for reg in regions:
        tracks.extend(t for t in _REGION_TRACKS.get(reg, []) if t not in tracks)
    packs = ["general_software"]
    if surface == "media_voice":
        tracks.append("c2pa_2_1_iscc")
        packs.append("creator_c2pa_shield")
    return {
        "regulatory_tracks": tracks,
        "regional_industry_packs": packs,
        "publishing_surfaces": list(_SURFACE_PUBLISHING.get(surface, ["git_push"])),
    }


def _validate_regions(raw: Any) -> tuple[list[str] | None, str]:
    if raw is None or (isinstance(raw, list) and not raw):
        return list(ALLOWED_REGIONS), ""
    if not isinstance(raw, list):
        return None, "INVALID_REGIONS:must_be_list"
    picked: list[str] = []
    for item in raw:
        code = str(item).strip().lower()
        if code not in ALLOWED_REGIONS:
            return None, f"INVALID_REGION:{code[:24]}"
        if code not in picked:
            picked.append(code)
    return [r for r in ALLOWED_REGIONS if r in picked], ""


def dispatch_autopilot_get(
    studio: "CommandCenterStudio",
    route: str,
) -> tuple[int, dict[str, str], bytes] | None:
    """Handle GET `/api/autopilot/status`, `/api/autopilot/binder`, and `/api/autopilot/binder.zip`."""
    ws = studio.workspace_root
    if route == "/api/autopilot/status":
        svc = get_autopilot_service_state(ws)
        cpu_mode = str(svc.get("cpu_mode", "all_cores"))
        worker = get_or_create_background_worker(ws, cpu_mode=cpu_mode, auto_start=bool(svc.get("installed")))
        organizer = AutopilotOrganizer.from_saved_state(ws, cpu_mode=cpu_mode).get_cached_or_build_summary()
        return studio._safe_json(
            {
                "host": detect_host_capabilities(ws),
                "service": svc,
                "worker": worker.status_dict(),
                "organizer": organizer,
                "onboarding_state": load_onboarding_draft(ws),
                "covenant": load_covenant_status(ws),
            }
        )
    if route == "/api/autopilot/binder":
        organizer = AutopilotOrganizer.from_saved_state(ws).get_cached_or_build_summary()
        return studio._safe_json({"ok": True, "organizer": organizer})
    if route == "/api/autopilot/binder.zip":
        zip_bytes = AutopilotOrganizer.from_saved_state(ws).build_auditor_pack_zip_bytes()
        hdrs = {
            **studio._security_headers(),
            "Content-Type": "application/zip",
            "Content-Disposition": 'attachment; filename="compliahead_24x7_auditor_pack.zip"',
        }
        return 200, hdrs, zip_bytes
    return None


def _onboard_install(studio: "CommandCenterStudio", payload: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
    ws = studio.workspace_root
    cpu_mode = str(payload.get("cpu_mode", "all_cores")).strip()
    watch_scope = str(payload.get("watch_scope", "all_files")).strip()
    if cpu_mode not in ALLOWED_CPU_MODES:
        return studio._safe_json({"error": f"INVALID_CPU_MODE:{cpu_mode[:32]}"}, 400)
    if watch_scope not in ALLOWED_WATCH_SCOPES:
        return studio._safe_json({"error": f"INVALID_WATCH_SCOPE:{watch_scope[:32]}"}, 400)

    raw_cloud = payload.get("cloud_scopes")
    if raw_cloud is not None and not isinstance(raw_cloud, list):
        return studio._safe_json({"error": "INVALID_CLOUD_SCOPES"}, 400)
    cloud_scopes = [str(s) for s in (raw_cloud if raw_cloud is not None else _DEFAULT_CLOUD) if str(s) in ALLOWED_CLOUD_SCOPES]

    try:
        cv_mode = validate_core_values_mode(payload.get("core_values_mode", "founder_default"))
    except ValueError as exc:
        return studio._safe_json({"error": f"INVALID_CORE_VALUES_MODE:{exc}"}, 400)
    regions, region_err = _validate_regions(payload.get("regions"))
    if regions is None:
        return studio._safe_json({"error": region_err}, 400)
    try:
        selected_folders = normalize_selected_folders(ws, payload.get("selected_folders"))
    except FolderScopeError as exc:
        return studio._safe_json({"error": f"INVALID_SELECTED_FOLDERS:{exc}"}, 400)

    scale = str(payload.get("scale", "startup")).strip().lower()
    tier = _SCALE_TO_TIER.get(scale, "builder")
    surface = str(payload.get("surface", "code_agents")).strip()[:40]
    q_status, _, q_body = studio._evaluate_questionnaire_post(
        {
            "compliance_tier": tier,
            "core_values_mode": cv_mode,
            "disabled_core_values_sections": payload.get("disabled_core_values_sections") or [],
            "custom_core_values_text": payload.get("custom_core_values_text", ""),
            "covenant_confirmation": "I ACCEPT",
            "sign_covenant": False,
            **_questionnaire_scope(regions, surface),
        }
    )
    if q_status != 200:
        return q_status, studio._security_headers(), q_body
    q_res = json.loads(q_body)

    always_on = bool(payload.get("always_on", True))
    auto_stage_fixes = bool(payload.get("auto_stage_fixes", True))
    profile_meta = {
        "scale": scale,
        "compliance_tier": tier,
        "surface": surface,
        "regions": regions,
        "core_values_mode": cv_mode,
        "core_values_sha256": q_res.get("core_values_sha256", ""),
        "always_on": always_on,
        "auto_stage_fixes": auto_stage_fixes,
        "selected_folders": selected_folders,
    }
    dry_os = bool(payload.get("dry_os_register", False))
    if always_on:
        try:  # temp/disabled paths return a REFUSED_* mode; a symlinked or missing workspace raises before any write
            svc = install_persistent_os_services(
                ws,
                cpu_mode=cpu_mode,
                watch_scope=watch_scope,
                cloud_scopes=cloud_scopes,
                onboarding_profile=profile_meta,
                dry_os_register=dry_os,
            )
        except PermissionError as exc:
            return studio._safe_json({"ok": False, "error": str(exc)}, 409)
        worker = get_or_create_background_worker(ws, cpu_mode=cpu_mode, auto_start=True)
    else:
        deregister_background_worker(ws)
        svc = uninstall_persistent_os_services(ws, dry_os_register=dry_os)
        svc.update({"cpu_mode": cpu_mode, "watch_scope": watch_scope, "cloud_scopes": cloud_scopes, "onboarding_profile": profile_meta})
        persist_autopilot_state(ws, svc)
        worker = get_or_create_background_worker(ws, cpu_mode=cpu_mode, auto_start=False)

    write_regular_file_atomic(
        ws / ".nomos42_data" / "autopilot" / "CORE_VALUES_SELECTED.md",
        str(q_res.get("rendered_core_values_md", "")),
        root_boundary=ws,
    )
    merge_and_save_onboarding_draft(ws, {"v5_setup_completed": True})
    organizer = AutopilotOrganizer.from_saved_state(ws, cpu_mode=cpu_mode).build_full_audit_binder()
    return studio._safe_json(
        {
            "ok": True,
            "status": "AUTOPILOT_ONBOARDED_AND_ACTIVE" if always_on else "AUTOPILOT_ONBOARDED_MANUAL_MODE",
            "host": detect_host_capabilities(ws),
            "service": svc,
            "worker": worker.status_dict(),
            "organizer": organizer,
            "covenant_preview": q_res.get("covenant_preview", {}),
        }
    )


def dispatch_autopilot_post(
    studio: "CommandCenterStudio",
    route: str,
    payload: dict[str, Any],
) -> tuple[int, dict[str, str], bytes] | None:
    """Handle POST `/api/autopilot/*` onboarding, service lifecycle, and organizer routes."""
    ws = studio.workspace_root

    if route == "/api/autopilot/onboard-install":
        return _onboard_install(studio, payload)

    if route == "/api/autopilot/scan-now":
        svc = get_autopilot_service_state(ws)
        cpu_mode = str(payload.get("cpu_mode") or svc.get("cpu_mode", "all_cores"))
        if cpu_mode not in ALLOWED_CPU_MODES:
            return studio._safe_json({"error": f"INVALID_CPU_MODE:{cpu_mode[:32]}"}, 400)
        organizer = AutopilotOrganizer.from_saved_state(ws, cpu_mode=cpu_mode).build_full_audit_binder()
        worker = get_or_create_background_worker(ws, cpu_mode=cpu_mode, auto_start=bool(svc.get("installed")))
        return studio._safe_json({"ok": True, "organizer": organizer, "worker": worker.status_dict()})

    if route == "/api/autopilot/apply-fixes":
        res = AutopilotOrganizer.from_saved_state(ws).apply_staged_autofixes()
        return studio._safe_json({"ok": True, **res})

    if route in ("/api/autopilot/service-toggle", "/api/autopilot/toggle-service"):
        enable = bool(payload.get("enable", True))
        dry_os = bool(payload.get("dry_os_register", False))
        svc_cur = get_autopilot_service_state(ws)
        cpu_mode = str(svc_cur.get("cpu_mode", "all_cores"))
        worker = get_or_create_background_worker(ws, cpu_mode=cpu_mode, auto_start=False)
        if enable:
            try:  # same contract as onboard-install: JSON refusal, never an unhandled PermissionError
                svc = install_persistent_os_services(
                    ws,
                    cpu_mode=cpu_mode,
                    watch_scope=str(svc_cur.get("watch_scope", "all_files")),
                    cloud_scopes=list(svc_cur.get("cloud_scopes", _DEFAULT_CLOUD)),
                    onboarding_profile=svc_cur.get("onboarding_profile") if isinstance(svc_cur.get("onboarding_profile"), dict) else None,
                    dry_os_register=dry_os,
                )
            except PermissionError as exc:
                return studio._safe_json({"ok": False, "error": str(exc)}, 409)
            worker.start_worker()
        else:
            worker.terminate_worker()
            deregister_background_worker(ws)
            svc = uninstall_persistent_os_services(ws, dry_os_register=dry_os)
        return studio._safe_json({"ok": True, "service": svc, "worker": worker.status_dict()})

    return None
