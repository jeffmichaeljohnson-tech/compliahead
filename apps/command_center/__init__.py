"""
CompliAhead Flagship Command Center Studio (`apps/command_center`).
Live Interactive Clickable 4-Screen Shared GUI, Real Browser Sensor SDK,
and In-Chat OpenAI Apps SDK / Anthropic Claude MCP Apps Simulator.
"""

from __future__ import annotations

from apps.command_center.server import (
    CommandCenterStudio,
    cli_launch_command_center,
    create_command_center_http_server,
)

__all__ = [
    "CommandCenterStudio",
    "create_command_center_http_server",
    "cli_launch_command_center",
]
