"""Onboarding install handler extracted from `onboarding_routes.py` for modularity and LOC headroom."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from apps.autopilot.binder_organizer import (
    AutopilotOrganizer, background_worker_status,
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
    scope_details,
)
from apps.autopilot.workspace_scope import (
    ALLOWED_REGIONS,
    FolderScopeError,
    ScanUnavailable,
    check_scan_folders,
    normalize_selected_folders,
    validate_regions,
)
from apps.command_center.autopilot_detail_routes import (
    level_revision, load_onboarding_draft, merge_and_save_onboarding_draft,
)
from apps.command_center.compliance_mode_routes import selected_level, setup_level
from apps.command_center.policy_routes import market_change, market_options, questionnaire_scope
from bootstrap import policy_review
from bootstrap.compliance_modes import check_mode_downgrade_allowed
from apps.command_center.initial_core_values import render_selection
from bootstrap.fs_atomic_writer import write_regular_file_atomic

if TYPE_CHECKING:
    from apps.command_center.server import CommandCenterStudio

inferred_anger_or_yelling: bool = False
_SCALE_TO_TIER = {"solo": "shield", "startup": "builder", "enterprise": "enterprise"}


def finish_scan(studio, cpu_mode, change, *, setup=False, tier=None, revision=None, inferred=False, retry=False):
    """Only a successful scan for the saved setup can finish onboarding."""
    ws = studio.workspace_root
    organizer = AutopilotOrganizer.from_saved_state(ws, cpu_mode=cpu_mode)
    draft = load_onboarding_draft(ws)
    recovering = retry and draft.get("pending_setup_key") == organizer.cache_key
    if recovering:
        inferred = draft.get("pending_setup_inferred") is True
        revision = draft.get("pending_setup_revision")
        tier = draft.get("pending_setup_tier") if revision == draft.get("compliance_mode_updated_ns") else None
        if tier is not None:
            profile = get_autopilot_service_state(ws).get("onboarding_profile") or {}
            if tier != profile.get("compliance_tier") or check_mode_downgrade_allowed(ws, tier):
                raise ValueError("Review the current setup before retrying")

    def prepare():
        if change is not None:
            policy_review.update(ws, change)
        if setup:
            merge_and_save_onboarding_draft(ws, {"pending_setup_key": organizer.cache_key,
                                                 "pending_setup_tier": tier,
                                                 "pending_setup_revision": revision,
                                                 "pending_setup_inferred": inferred})

    summary = organizer.build_full_audit_binder(prepare=prepare)
    if (setup or recovering) and summary["status"] in ("SCAN_COMPLETE", "PARTIAL"):
        complete = {"v5_setup_completed": True, "pending_setup_key": None,
                    "pending_setup_tier": None, "pending_setup_revision": None, "pending_setup_inferred": None}
        if tier is not None:
            complete.update(compliance_mode=tier, compliance_mode_selected=True, compliance_mode_updated_ns=time.time_ns(),
                            compliance_mode_source="onboarding_scale" if inferred else "onboarding_wizard")
        merge_and_save_onboarding_draft(ws, complete, expected_level_revision=revision)
    return summary


def onboard_install(studio: "CommandCenterStudio", payload: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
    """Validate and apply onboarding setup choices, install optional OS services, and run the initial scan."""
    ws = studio.workspace_root
    cpu_mode = str(payload.get("cpu_mode", "all_cores")).strip()
    watch_scope = str(payload.get("watch_scope", "workspace_only")).strip()
    for key in ("always_on", "dry_os_register", "auto_stage_fixes", "commercial_publishing"):
        if key in payload and type(payload[key]) is not bool:
            return studio._safe_json({"error": f"INVALID_{key.upper()}"}, 400)
    if cpu_mode not in ALLOWED_CPU_MODES:
        return studio._safe_json({"error": f"INVALID_CPU_MODE:{cpu_mode[:32]}"}, 400)
    if watch_scope not in ALLOWED_WATCH_SCOPES:
        return studio._safe_json({"error": f"INVALID_WATCH_SCOPE:{watch_scope[:32]}"}, 400)

    raw_cloud = payload.get("cloud_scopes")
    if raw_cloud is not None and not isinstance(raw_cloud, list):
        return studio._safe_json({"error": "INVALID_CLOUD_SCOPES"}, 400)
    cloud_scopes = [s for s in (raw_cloud or []) if isinstance(s, str) and s in ALLOWED_CLOUD_SCOPES]

    try:
        cv_mode, rendered, cv_sha = render_selection(payload)
    except ValueError as exc:
        return studio._safe_json({"error": f"INVALID_CORE_VALUES_MODE:{exc}"}, 400)
    regions, region_err = validate_regions(payload.get("regions", list(ALLOWED_REGIONS)))
    if regions is None:
        return studio._safe_json({"error": region_err}, 400)
    try:
        selected_folders = normalize_selected_folders(ws, payload.get("selected_folders"))
    except FolderScopeError as exc:
        return studio._safe_json({"error": f"INVALID_SELECTED_FOLDERS:{exc}"}, 400)

    try:
        if watch_scope == "workspace_only":
            check_scan_folders(ws, selected_folders)
            if not selected_folders and "state_markets" in payload:
                return studio._safe_json({"error": "SELECT_FOLDER_FIRST"}, 400)
        change = market_change(ws, payload, regions)
    except policy_review.StaleReview:
        return studio._safe_json({"error": "MARKETS_CHANGED"}, 409)
    except ValueError:
        return studio._safe_json({"error": "INVALID_FOLDER_OR_MARKETS"}, 400)

    scale = str(payload.get("scale", "startup")).strip().lower()
    raw_tier = payload.get("compliance_tier", payload.get("compliance_mode"))
    if ("compliance_tier" in payload or "compliance_mode" in payload) and (
        not isinstance(raw_tier, str) or not raw_tier.strip()
    ):
        return studio._safe_json({"error": "INVALID_COMPLIANCE_TIER"}, 400)
    try:
        tier, pending = setup_level(ws, raw_tier, _SCALE_TO_TIER.get(scale, "builder"))
    except ValueError as exc:
        return studio._safe_json({"error": f"INVALID_COMPLIANCE_TIER:{exc}"}, 400)
    if "level_revision" in payload and payload["level_revision"] != level_revision(pending.get("revision")):
        return studio._safe_json({"error": "LEVEL_CHANGED"}, 409)
    dg_err = check_mode_downgrade_allowed(ws, tier, stepup_ticket_id=str(payload.get("stepup_ticket_id") or "").strip())
    if dg_err:
        return studio._safe_json({"error": dg_err}, 403)
    surface = str(payload.get("surface", "code_agents")).strip()[:40]
    preview = {
        "status": "UNSIGNED_PREVIEW",
        "compliance_tier": tier,
        "core_values_mode": cv_mode,
        "core_values_sha256": cv_sha,
        **questionnaire_scope(regions, surface),
    }
    always_on = payload.get("always_on", False)
    auto_stage_fixes = bool(payload.get("auto_stage_fixes", True))
    profile_meta = {
        "scale": scale,
        "commercial_publishing": payload.get("commercial_publishing", True),
        "compliance_tier": tier,
        "surface": surface,
        "regions": regions,
        "core_values_mode": cv_mode,
        "core_values_sha256": preview["core_values_sha256"],
        "always_on": always_on,
        "auto_stage_fixes": auto_stage_fixes,
        "selected_folders": selected_folders,
    }
    dry_os = bool(payload.get("dry_os_register", False))
    if always_on:
        try:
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
        if svc.get("os_registration_confirmed"):
            deregister_background_worker(ws)
        else:
            get_or_create_background_worker(ws, cpu_mode=cpu_mode, auto_start=True, watch_scope=watch_scope)
    else:
        svc = get_autopilot_service_state(ws)
        if svc.get("installed"):
            prior = svc.get("onboarding_profile") or {}
            if svc.get("watch_scope") == "workspace_only" and (
                watch_scope != "workspace_only"
                or not set(selected_folders) <= set(prior.get("selected_folders", []))
            ):
                return studio._safe_json({"error": "REVIEW_EXISTING_MONITORING_SCOPE"}, 409)
            profile_meta = {
                **prior, "selected_folders": selected_folders,
                "core_values_mode": cv_mode, "core_values_sha256": preview["core_values_sha256"],
            }
            if "commercial_publishing" in payload:
                profile_meta["commercial_publishing"] = payload["commercial_publishing"]
            if "regions" in payload:
                profile_meta["regions"] = regions
            cloud_scopes = svc.get("cloud_scopes", [])
        else:
            svc["cpu_mode"] = cpu_mode
        svc.update(scope_details(ws, watch_scope, profile_meta, cloud_scopes))
        svc["onboarding_profile"] = profile_meta
        persist_autopilot_state(ws, svc)

    write_regular_file_atomic(
        ws / ".nomos42_data" / "autopilot" / "CORE_VALUES_SELECTED.md",
        rendered,
        root_boundary=ws,
    )
    try:
        organizer = finish_scan(studio, cpu_mode, change, setup=True, **pending)
    except ScanUnavailable:
        return studio._safe_json({"error": "FOLDER_UNAVAILABLE"}, 409)
    except policy_review.StaleReview:
        return studio._safe_json({"error": "MARKETS_CHANGED"}, 409)
    except (OSError, ValueError):
        return studio._safe_json({"error": "SCAN_UNCONFIRMED"}, 503)
    return studio._safe_json(
        {
            "ok": True,
            "status": "AUTOPILOT_ONBOARDED_AND_ACTIVE" if always_on else "AUTOPILOT_ONBOARDED_MANUAL_MODE",
            "host": detect_host_capabilities(ws),
            "service": svc,
            "worker": background_worker_status(ws),
            "organizer": organizer,
            "covenant_preview": preview,
            "selected_compliance_mode": selected_level(ws),
            "level_revision": level_revision(load_onboarding_draft(ws).get("compliance_mode_updated_ns")),
            "state_markets": market_options(ws),
        }
    )
