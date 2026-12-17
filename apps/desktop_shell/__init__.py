"""
CompliAhead Cross-Platform Tauri v2 Desktop Shell & `compliahead://` Deep-Link Router (`apps/desktop_shell/`).
Supports macOS (`.app`/`.dmg`), Windows (`.msi`/NSIS `.exe`), and Linux (`.deb`/`.AppImage`).
"""

from __future__ import annotations

from apps.desktop_shell.deep_link_router import (
    ALLOWED_DEEP_LINK_ACTIONS,
    ParsedDeepLink,
    cli_route_deep_link,
    generate_os_protocol_manifests,
    parse_and_validate_deep_link,
)

__all__ = [
    "ALLOWED_DEEP_LINK_ACTIONS",
    "ParsedDeepLink",
    "cli_route_deep_link",
    "generate_os_protocol_manifests",
    "parse_and_validate_deep_link",
]
