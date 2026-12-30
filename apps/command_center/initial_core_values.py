"""Bind Studio's governance baseline to the beliefs reviewed during onboarding."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from apps.autopilot.os_service import get_autopilot_service_state
from bootstrap.covenant_core_values import render_project_core_values, validate_core_values_mode
from bootstrap.fs_atomic_writer import read_regular_file_bytes


inferred_anger_or_yelling: bool = False


def draft_beliefs(raw: dict) -> dict:
    """Preserve partial input without truncating it or applying an unsigned choice."""
    text = raw.get("custom_core_values_text", "")
    sections = raw.get("disabled_core_values_sections", [])
    if not isinstance(text, str) or len(text) > 16384:
        raise ValueError("Invalid draft text")
    if not isinstance(sections, list) or len(sections) > 16 or any(
        not isinstance(section, str) or len(section) > 48 for section in sections
    ):
        raise ValueError("Invalid draft sections")
    return {key: raw[key] for key in ("custom_core_values_text", "disabled_core_values_sections") if key in raw}


def render_selection(payload: dict, default_mode: str = "founder_default") -> tuple[str, str, str]:
    """Use one validated rendering for scan preview and baseline confirmation."""
    mode = payload.get("core_values_mode", default_mode)
    if not isinstance(mode, str) or not mode.strip():
        raise ValueError("INVALID_CORE_VALUES_MODE")
    mode = validate_core_values_mode(mode)
    custom = payload.get("custom_core_values_text", "")
    disabled = payload.get("disabled_core_values_sections", [])
    if not isinstance(custom, str) or not isinstance(disabled, list) or not all(isinstance(s, str) for s in disabled):
        raise ValueError("INVALID_CUSTOM_CORE_VALUES")
    if mode == "bring_your_own" and not custom.strip():
        raise ValueError("CUSTOM_CORE_VALUES_REQUIRED")

    # Use the same template as the onboarding preview, including optional section choices.
    text = render_project_core_values(mode=mode, custom_text=custom, disabled_sections=disabled)
    data = text.encode("utf-8")
    digest = hashlib.sha256(data).hexdigest()
    return mode, text, digest


def initial_core_values(root: Path, payload: dict) -> tuple[str, str, str]:
    """Validate the submitted choices against the saved preview and any existing project file."""
    profile = get_autopilot_service_state(root).get("onboarding_profile") or {}
    if not isinstance(profile, dict):
        raise FileExistsError("CORE_VALUES_SELECTION_CHANGED")
    saved_mode = profile.get("core_values_mode")
    mode, text, digest = render_selection(payload, saved_mode if saved_mode is not None else "founder_default")
    if (saved_mode is not None and saved_mode != mode) or profile.get("core_values_sha256", digest) != digest:
        raise FileExistsError("CORE_VALUES_SELECTION_CHANGED")
    verify_core_values_file(root, text.encode("utf-8"), allow_missing=True)
    return mode, text, digest


def verify_core_values_file(root: Path, expected: bytes, *, allow_missing: bool = False) -> None:
    """Reject conflicting files and links before recording a baseline digest."""
    path = root / "governance" / "CORE_VALUES.md"
    if allow_missing and not os.path.lexists(path):
        return
    try:
        if read_regular_file_bytes(path, max_bytes=len(expected), boundary=root) == expected:
            return
    except (OSError, ValueError):
        pass
    raise FileExistsError("CORE_VALUES_FILE_CONFLICT")
