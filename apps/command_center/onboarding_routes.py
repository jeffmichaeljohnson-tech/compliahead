"""Studio setup, saved project scope, readiness previews and local monitoring routes."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from apps.command_center.onboarding_install import _SCALE_TO_TIER, finish_scan, onboard_install as _onboard_install
from apps.command_center.inchat_cards import build_inchat_simulation_response
from bootstrap import policy_review
from bootstrap.runtime_status import worker_state
from apps.command_center.compliance_mode_routes import selected_level, setup_level
from bootstrap.compliance_modes import check_mode_downgrade_allowed
from apps.command_center.policy_routes import market_options, market_change
from bootstrap.publish_gate import evaluate_project_publish_readiness
from readiness.verifier import ReadinessOracle
from apps.command_center.autopilot_detail_routes import (
    ONBOARDING_ENUMS, level_revision, load_covenant_status, load_onboarding_draft,
)
from apps.autopilot.binder_organizer import (
    AutopilotOrganizer, background_worker_status, binder_synthesis_lock,
    deregister_background_worker, get_or_create_background_worker,
)
from apps.autopilot.os_service import (
    ALLOWED_CPU_MODES, ALLOWED_WATCH_SCOPES, detect_host_capabilities,
    get_autopilot_service_state, install_persistent_os_services, persist_autopilot_state,
    scope_details, uninstall_persistent_os_services,
)
from apps.autopilot.workspace_scope import (
    ALLOWED_REGIONS, FolderScopeError, ScanUnavailable, first_scan_settings, load_saved_autopilot_settings,
    normalize_selected_folders, validate_regions,
)

if TYPE_CHECKING:
    from apps.command_center.server import CommandCenterStudio

inferred_anger_or_yelling: bool = False


def project_folders(studio: "CommandCenterStudio") -> list[str] | None:
    """Studio requests may only use saved grants, never a pending UI selection."""
    settings = load_saved_autopilot_settings(studio.workspace_root)
    if not settings["configured"]:
        return []
    return None if settings["watch_scope"] == "all_files" else settings["selected_folders"]


def limited_gate(folders: list[str]) -> dict[str, Any]:
    reason = "LIMITED_SCOPE" if folders else "NO_FOLDERS"
    return {"allowed": False, "status": reason, "blocking_reasons": [reason],
            "remediations": ["Review the project folders in Setup."]}


def chat_preview(studio: "CommandCenterStudio", prompt: str) -> tuple[int, dict[str, str], bytes]:
    ws = studio.workspace_root
    with binder_synthesis_lock(ws, ws / ".nomos42_data" / "autopilot"):
        folders = project_folders(studio)
        if folders is None:
            return studio._safe_json(build_inchat_simulation_response(ws, studio.origin, prompt))
        gate = limited_gate(folders)
        message = "Readiness needs whole-project scope" if folders else "No project files selected"
        link = "compliahead://bootstrap"
        return studio._safe_json({
            "intent_detected": True, "matched_keywords": [],
            "workspace_scan": {**gate, "readiness_pct": None},
            "openai_apps_sdk": {"title": "CompliAhead", "subtitle": message, "stage2_local_lock_uri": link},
            "claude_mcp_apps": {"resource_uri": "ui://compliahead/compliance-studio",
                                "stage2_local_lock_uri": link,
                                "action_card": {**gate, "readiness_score_pct": None}},
        })


def readiness_preview(studio: "CommandCenterStudio", command: str) -> tuple[int, dict[str, str], bytes]:
    ws = studio.workspace_root
    with binder_synthesis_lock(ws, ws / ".nomos42_data" / "autopilot"):
        folders = project_folders(studio)
        if folders is not None:
            pub = limited_gate(folders)
            result = {"total_count": 0}
        else:
            result = ReadinessOracle(ws).verify_all(run_tests=False)
            pub = evaluate_project_publish_readiness(ws, command_line=command)
        if not isinstance(result, dict):
            result = {}
        total = result.get("total_count")
        verified = result.get("verified_count", 0 if total == 0 else None)
        genesis = result.get("genesis", {})
        percent = result.get("completion_percent")
        valid_counts = type(total) is int and type(verified) is int and 0 <= verified <= total
        if not valid_counts or (total and (
            not isinstance(genesis, dict) or genesis.get("genesis_complete", True) is not True or
            type(percent) not in (float, int) or percent != round(verified / total * 100, 2)
        )):
            return studio._safe_json({"status": "CHECK_ERROR", "all_verified": False,
                                    "completion_percent": None, "publish_readiness": {"allowed": False}}, 503)
        return studio._safe_json({
            "status": pub["status"] if folders is not None else ("CHECKED" if total else "NO_CHECKS"),
            "all_verified": bool(total and verified == total and result.get("all_verified") is True),
            "verified_count": verified,
            "total_count": total,
            "completion_percent": percent if total else None,
            "requirements_status": result.get("requirements_status", []),
            "publish_readiness": pub,
            "command_tested": command,
            "timestamp_ns": time.time_ns(),
        })


def dispatch_autopilot_get(
    studio: "CommandCenterStudio",
    route: str,
) -> tuple[int, dict[str, str], bytes] | None:
    """Serve status and binder metadata. The signed ZIP has a single owner in surface_routes."""
    ws = studio.workspace_root
    if route == "/api/autopilot/status":
        svc = get_autopilot_service_state(ws)
        cpu_mode = str(svc.get("cpu_mode", "all_cores"))
        worker = background_worker_status(ws)
        worker = {**worker, "activity": worker_state(worker, int(time.time()))}
        organizer = AutopilotOrganizer.from_saved_state(ws, cpu_mode=cpu_mode).cached_summary()
        draft = load_onboarding_draft(ws)
        # A monitor cycle can fail before scanning. The saved summary tracks interrupted scans.
        return studio._safe_json(
            {
                "host": detect_host_capabilities(ws),
                "can_start_scan": not (load_saved_autopilot_settings(ws)["configured"]
                                       or worker.get("worker_running") or svc.get("installed")),
                "service": svc,
                "worker": worker,
                "organizer": organizer,
                "onboarding_state": draft,
                "level_revision": level_revision(draft.get("compliance_mode_updated_ns")),
                "selected_compliance_mode": selected_level(ws),
                "project_name": ws.name,
                "state_markets": market_options(ws),
                "covenant": load_covenant_status(ws),
            }
        )
    if route == "/api/autopilot/binder":
        organizer = AutopilotOrganizer.from_saved_state(ws).cached_summary()
        return studio._safe_json({"ok": True, "organizer": organizer})
    return None


def dispatch_autopilot_post(
    studio: "CommandCenterStudio",
    route: str,
    payload: dict[str, Any],
) -> tuple[int, dict[str, str], bytes] | None:
    """Handle POST `/api/autopilot/*` onboarding, service lifecycle, and organizer routes."""
    ws = studio.workspace_root

    if route == "/api/autopilot/onboard-install":
        with binder_synthesis_lock(ws, ws / ".nomos42_data" / "autopilot"):
            return _onboard_install(studio, payload)

    if route == "/api/autopilot/scan-now":
        with binder_synthesis_lock(ws, ws / ".nomos42_data" / "autopilot"):
            svc = get_autopilot_service_state(ws)
            cpu_mode = str(payload.get("cpu_mode") or svc.get("cpu_mode", "all_cores"))
            if cpu_mode not in ALLOWED_CPU_MODES:
                return studio._safe_json({"error": f"INVALID_CPU_MODE:{cpu_mode[:32]}"}, 400)
            settings = load_saved_autopilot_settings(ws)
            profile = change = None
            pending = {}
            setup_keys = {"scale", "surface", "commercial_publishing", "auto_stage_fixes", "compliance_tier", "level_revision"}
            if setup_keys.intersection(payload) and "first_scope" not in payload:
                return studio._safe_json({"error": "FIRST_SCOPE_REQUIRED"}, 400)
            if "first_scope" in payload:
                if settings["configured"] or svc.get("installed") or background_worker_status(ws).get("worker_running"):
                    return studio._safe_json({"error": "SCAN_SCOPE_CHANGED"}, 409)
                try:
                    raw = {key: value for key, value in payload.items() if key != "state_markets" and key not in setup_keys}
                    scope, profile = first_scan_settings(ws, raw)
                    for key in ("scale", "surface"):
                        if key in payload:
                            if payload[key] not in ONBOARDING_ENUMS[key]:
                                return studio._safe_json({"error": "INVALID_" + key.upper()}, 400)
                            profile[key] = payload[key]
                    for key in ("commercial_publishing", "auto_stage_fixes"):
                        if key in payload:
                            if type(payload[key]) is not bool:
                                return studio._safe_json({"error": "INVALID_" + key.upper()}, 400)
                            profile[key] = payload[key]
                    requested = payload.get("compliance_tier")
                    if "compliance_tier" in payload and (not isinstance(requested, str) or not requested.strip()):
                        return studio._safe_json({"error": "INVALID_COMPLIANCE_TIER"}, 400)
                    if requested or "scale" in profile:
                        try:
                            tier, pending = setup_level(ws, requested, _SCALE_TO_TIER.get(profile.get("scale"), "builder"))
                        except ValueError:
                            return studio._safe_json({"error": "INVALID_COMPLIANCE_TIER"}, 400)
                        if "level_revision" in payload and payload["level_revision"] != level_revision(pending.get("revision")):
                            return studio._safe_json({"error": "LEVEL_CHANGED"}, 409)
                        if refusal := check_mode_downgrade_allowed(ws, tier):
                            return studio._safe_json({"error": refusal}, 403)
                        profile["compliance_tier"] = tier
                    change = market_change(ws, payload, profile["regions"])
                except policy_review.StaleReview:
                    return studio._safe_json({"error": "MARKETS_CHANGED"}, 409)
                except (OSError, ValueError):
                    return studio._safe_json({"error": "INVALID_FIRST_SCOPE"}, 400)
            elif "expected_scope" in payload:
                current = AutopilotOrganizer.from_saved_state(ws).scope
                if not settings["configured"] or payload["expected_scope"] != current:
                    return studio._safe_json({"error": "SCAN_SCOPE_CHANGED"}, 409)
            # Retain an explicit first manual scan's target across CPU changes and service pauses.
            elif not settings["configured"]:
                draft = load_onboarding_draft(ws)
                scope = draft.get("watch_scope", "all_files")
                if scope not in ALLOWED_WATCH_SCOPES:
                    return studio._safe_json({"error": "INVALID_WATCH_SCOPE"}, 400)
                try:
                    folders = normalize_selected_folders(ws, draft.get("selected_folders"))
                except FolderScopeError:
                    return studio._safe_json({"error": "INVALID_SELECTED_FOLDERS"}, 400)
                regions, error = validate_regions(draft.get("regions", list(ALLOWED_REGIONS)))
                if regions is None:
                    return studio._safe_json({"error": error}, 400)
                profile = {"selected_folders": folders, "always_on": False, "regions": regions}
            if profile is not None:
                svc.update(scope_details(ws, scope, profile, []))
                svc.update(cpu_mode=cpu_mode, onboarding_profile=profile)
                persist_autopilot_state(ws, svc)
            try:
                organizer = finish_scan(studio, cpu_mode, change, setup="first_scope" in payload,
                                        retry="expected_scope" in payload, **pending)
            except ScanUnavailable:
                return studio._safe_json({"error": "FOLDER_UNAVAILABLE"}, 409)
            except policy_review.StaleReview:
                return studio._safe_json({"error": "MARKETS_CHANGED"}, 409)
            except (OSError, ValueError):
                return studio._safe_json({"error": "SCAN_UNCONFIRMED"}, 503)
            except RuntimeError as error:
                if str(error).startswith("RF-SYS-04_DISK_CIRCUIT_BREAKER"):
                    return studio._safe_json({"error": "INSUFFICIENT_DISK_SPACE"}, 503)
                raise
        return studio._safe_json({"ok": True, "organizer": organizer, "worker": background_worker_status(ws),
                                  "state_markets": market_options(ws)})

    if route in ("/api/autopilot/service-toggle", "/api/autopilot/toggle-service"):
        if type(payload.get("enable")) is not bool or type(payload.get("dry_os_register", False)) is not bool:
            return studio._safe_json({"error": "EXPLICIT_SERVICE_CHOICE_REQUIRED"}, 400)
        enable = payload["enable"]
        dry_os = bool(payload.get("dry_os_register", False))
        svc_cur = get_autopilot_service_state(ws)
        cpu_mode = str(svc_cur.get("cpu_mode", "all_cores"))
        worker = get_or_create_background_worker(ws, cpu_mode=cpu_mode, auto_start=False)
        if dry_os and svc_cur.get("os_registration_mode") in ("MACOS_LAUNCHAGENT_LOADED", "MACOS_LAUNCHAGENT_WRITTEN"):
            return studio._safe_json({"error": "USE_BACKGROUND_SETTINGS"}, 409)
        if enable:
            try:  # same contract as onboard-install: JSON refusal, never an unhandled PermissionError
                svc = install_persistent_os_services(
                    ws, cpu_mode=cpu_mode, watch_scope=str(svc_cur.get("watch_scope", "workspace_only")),
                    cloud_scopes=list(svc_cur.get("cloud_scopes", [])),
                    onboarding_profile=svc_cur.get("onboarding_profile") if isinstance(svc_cur.get("onboarding_profile"), dict) else None,
                    dry_os_register=dry_os,
                )
            except PermissionError as exc:
                return studio._safe_json({"ok": False, "error": str(exc)}, 409)
            if not svc.get("os_registration_confirmed"):
                worker.start_worker()
        else:
            worker.terminate_worker()
            deregister_background_worker(ws)
            svc = uninstall_persistent_os_services(ws, dry_os_register=dry_os)
            if svc.get("host_service_skipped") == "REMOVAL_UNCONFIRMED" or svc.get("installed") is not False:
                return studio._safe_json({"ok": False, "error": "REMOVAL_UNCONFIRMED"}, 409)
        return studio._safe_json({"ok": True, "service": svc, "worker": worker.status_dict()})

    return None
