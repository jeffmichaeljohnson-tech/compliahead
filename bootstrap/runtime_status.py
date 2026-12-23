"""Local, read-only observations. Never start workers or infer editor connections."""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

inferred_anger_or_yelling: bool = False
ROOT = Path(__file__).resolve().parents[1]
VERSION = "23.16.2"
CORE = ("bootstrap/release_decision.py", "bootstrap/publish_gate.py", "bootstrap/final_export.py",
        "bootstrap/destination_monitor.py", "apps/autopilot/background_status.py", "bootstrap/connector_sources.py",
        "bootstrap/editor_setup.py", "bootstrap/connection_discovery.py", "bootstrap/monitor_preferences.py",
        "bootstrap/jurisdiction_topics.py", "bootstrap/jurisdiction_additions.py", "bootstrap/connector_check.py",
        "readiness/packaged_launch.py", "apps/command_center/setup_routes.py",
        "bootstrap/creator_overview.py", "apps/autopilot/draft_updates.py",
        "bootstrap/creator_workflow.py", "apps/command_center/static/creator_workflow.js",
        "readiness/creator_trial.py",
        "bootstrap/creator_pilot.py", "apps/command_center/static/creator_pilot.js",
        "readiness/creator_endurance.py",
        "bootstrap/launch_assistance.py", "apps/command_center/static/launch_assistance.js",
        "readiness/creator_assistance.py",
        "bootstrap/launch_bundle.py", "bootstrap/launch_preferences.py",
        "apps/command_center/static/launch_bundle.js", "readiness/creator_bundle.py",
        "apps/command_center/static/media_changes.js", "bootstrap/media_changes.py",
        "readiness/creator_changes.py",
        "apps/autopilot/media_progress.py", "apps/command_center/static/media_progress.js",
        "readiness/creator_progress.py",
        "readiness/creator_corrections.py",
        "bootstrap/correction_drafts.py",
        "bootstrap/correction_preferences.py",
        "bootstrap/creator_standards.py",
        "bootstrap/processing_modes.py",
        "bootstrap/platform_coverage.py",
        "bootstrap/policy_obligations.py",
        "bootstrap/jurisdiction_coverage.py",
        "bootstrap/launch_coordinator.py",
        "bootstrap/audit_packet.py",
        "apps/command_center/static/creator_standards.js",
        "apps/command_center/static/processing_modes.js",
        "apps/command_center/static/platform_coverage.js",
        "apps/command_center/static/policy_obligations.js",
        "apps/command_center/static/jurisdiction_coverage.js",
        "apps/command_center/static/launch_coordinator.js",
        "apps/command_center/static/audit_packet.js",
        "apps/command_center/static/creator_controls.css",
        "apps/autopilot/processing_worker.py",
        "apps/command_center/creator_routes.py",
        "readiness/creator_acceptance.py",
        "apps/autopilot/correction_history.py",
        "apps/autopilot/media_corrections.py",
        "apps/command_center/static/media_corrections.js",
        "apps/command_center/static/creator_overview.js", "apps/command_center/static/creator_overview.css",
        "apps/command_center/static/creator_setup.js", "apps/command_center/static/creator_setup.css",
        "bootstrap/setup_guide.py", "bootstrap/connection_health.py", "bootstrap/export_attribution.py",
        "apps/command_center/static/setup_guide.js", "apps/command_center/static/setup_guide.css",
        "bootstrap/editor_status.py", "bootstrap/runtime_setup.py", "apps/autopilot/media_cache.py",
        "bootstrap/runtime_status.py", "apps/autopilot/media_index.py", "apps/autopilot/binder_organizer.py")


def _regular(path):
    return not path.parent.is_symlink() and not path.is_symlink() and path.is_file() and path.stat().st_nlink == 1


def installation(root=ROOT):
    """Inspect only this installation, independent of the active project."""
    try:
        tokens = root / "governance/brand_tokens.json"
        if not _regular(tokens) or tokens.stat().st_size > 131072:
            return "unknown", None
        data = json.loads(tokens.read_bytes())
        value = data.get("version") if isinstance(data, dict) else None
        if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,6}(?:\.[0-9]{1,6}){2}", value):
            return "unknown", None
        if value != VERSION:
            current = tuple(map(int, value.split(".")))
            return ("outdated" if current < tuple(map(int, VERSION.split("."))) else "mismatch"), value
        if not all(_regular(root / name) for name in CORE):
            return "incomplete", value
        if not any(all(_regular(root / package / name) for name in ("compliahead_mcp_server.py", "nomos_mcp_server.py"))
                   for package in ("compliahead_mcp", "mcp")):
            return "incomplete", value
        return "available", value
    except (OSError, ValueError, RecursionError):
        return "unknown", None


def worker_state(worker, now):
    if worker.get("last_error"):
        return "error"
    if worker.get("worker_running") is not True:
        return "unobserved"
    beat = worker.get("last_heartbeat_epoch")
    if not beat:
        return "starting"
    if type(beat) is not int or not 0 <= now - beat <= 60:
        return "stale"
    return "running" if worker.get("last_successful_scan_epoch") else "waiting"


def project_scope(project, saved):
    """Use the same saved folder selection at startup and in the Studio guide."""
    if not saved["configured"]:
        return "unset"
    if saved["watch_scope"] == "all_files":
        return "project"
    folders = saved["selected_folders"]
    if folders and all((project / name).is_dir() for name in folders):
        return "selected"
    return "unset"


def runtime_report(project):
    from bootstrap.editor_status import observations
    from apps.autopilot.background_status import options
    from apps.autopilot.binder_organizer import background_worker_status
    from apps.autopilot.os_service import get_autopilot_service_state
    from apps.autopilot.workspace_scope import load_saved_autopilot_settings

    component, version = installation()
    saved = load_saved_autopilot_settings(project)
    service = get_autopilot_service_state(project)
    scope = project_scope(project, saved)
    worker = background_worker_status(project)
    activity = worker_state(worker, int(time.time()))
    if activity == "running" and (scope == "unset" or
                                  worker.get("watch_scope") not in ("", None, saved["watch_scope"])):
        activity = "scope_changed"
    return dict(background=options(project, saved, service, component), runtime=component, version=version, expected=VERSION, scope=scope, worker=activity,
                registration_recorded=service.get("installed") is True and service.get("os_registration_confirmed") is True,
                editor="unverified", bridges=observations(project))
