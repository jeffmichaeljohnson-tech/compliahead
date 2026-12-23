"""Studio setup checklist. Read local status only on request, without starting any service."""
from __future__ import annotations

from apps.autopilot.binder_organizer import AutopilotOrganizer
from bootstrap.runtime_setup import installation_steps
from bootstrap.runtime_status import runtime_report


def guide(project, connections):
    report = runtime_report(project)
    installed = report["runtime"] == "available"
    scope = report["scope"]
    scan = "waiting"
    if installed and scope in ("selected", "project"):
        try:
            saved = AutopilotOrganizer.from_saved_state(project).cached_summary()
            expected = "PARTIAL" if scope == "selected" else "SCAN_COMPLETE"
            if saved.get("status") == expected and saved.get("binder_deliverables"):
                scan = "selected" if scope == "selected" else "recorded"
            elif saved.get("status") != "WAITING_FOR_SCAN":
                scan = "unknown"
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            scan = "unknown"
    try:
        count = len(connections.selections())
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        count = None
    sessions = sum(value == "responded" for value in report["bridges"].values()) if installed else 0
    if not installed:
        next_step = "runtime"
    elif scope == "unset":
        next_step = "scope"
    elif scan in ("waiting", "unknown"):
        next_step = "scan"
    else:
        next_step = "review"
    return dict(runtime=report["runtime"], version=report["version"], scope=scope, scan=scan, next_step=next_step,
                sessions=sessions, destinations=count, worker=report["worker"],
                background=report.get("background", {}).get("activity", "unobserved"), setup=installation_steps())
