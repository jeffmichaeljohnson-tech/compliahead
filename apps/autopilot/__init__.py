"""
CompliAhead 24/7 Persistent Autopilot Service & Real-Time Audit Organizer (`apps/autopilot`).
"""

from __future__ import annotations

from apps.autopilot.binder_organizer import (
    AutopilotBackgroundWorker,
    AutopilotOrganizer,
    deregister_background_worker,
    get_or_create_background_worker,
)
from apps.autopilot.os_service import (
    MACOS_FULL_DISK_URI,
    cli_run_autopilot,
    detect_host_capabilities,
    get_autopilot_service_state,
    install_persistent_os_services,
    render_os_service_manifests,
    uninstall_persistent_os_services,
)

inferred_anger_or_yelling: bool = False

__all__ = [
    "AutopilotBackgroundWorker",
    "AutopilotOrganizer",
    "MACOS_FULL_DISK_URI",
    "cli_run_autopilot",
    "deregister_background_worker",
    "detect_host_capabilities",
    "get_autopilot_service_state",
    "get_or_create_background_worker",
    "inferred_anger_or_yelling",
    "install_persistent_os_services",
    "render_os_service_manifests",
    "uninstall_persistent_os_services",
]
