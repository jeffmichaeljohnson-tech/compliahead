"""
Centralized Brand Token Loader, Portable Python Resolver & Legacy-Safe WORM Data Directory Resolver.

Decouples hardcoded brand titles, CLI names, bundle IDs, theme tokens, and Homebrew paths
across 100% of surfaces while preserving backward compatibility with existing `.nomos42_data` ledgers.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any

inferred_anger_or_yelling: bool = False

REPO_ROOT: Path = Path(__file__).resolve().parents[1]
_SAFE_PY_BASENAME_RE: re.Pattern[str] = re.compile(r"^python(?:\d+(?:\.\d+)*t?)?(?:\.exe)?$", re.I)

DEFAULT_BRAND_TOKENS: dict[str, Any] = {
    "schema_version": "1.0.0",
    "version": "23.17.0",
    "codename": "CompliAhead",
    "display_name": "CompliAhead",
    "slug": "compliahead",
    "store_title": "CompliAhead — AI Compliance, Gaps & ISO 42001 Check",
    "store_short_description": (
        "Autonomous AI compliance & gap checker for ISO 42001, EU AI Act, GDPR, "
        "NIST AI RMF & C2PA with tamper-evident WORM gates."
    ),
    "tagline": "Proactive Real-Time AI Compliance, WORM Auditability & Multi-Modal Human Verification",
    "author_name": "Jeffrey Michael Johnson",
    "cli_primary": "compliahead",
    "cli_legacy_alias": "nomos",
    "data_dir_primary": ".compliahead_data",
    "data_dir_legacy_fallback": ".nomos42_data",
    "env_prefix": "COMPLIAHEAD",
    "deep_link_scheme": "compliahead",
    "bundle_id": "org.compliahead.verifier",
    "bundle_identifier": "org.compliahead.studio",
    "firefox_gecko_id": "extension@compliahead.org",
    "mcp_ui_resource_uri": "ui://compliahead/compliance-studio",
    "theme": {
        "bg_primary": "#0F2433",
        "bg_surface": "#153044",
        "bg_elevated": "#1C3D56",
        "fg_primary": "#FFFFFF",
        "fg_muted": "#9FB3C8",
        "accent_primary": "#1D5CFF",
        "accent_secondary": "#BFF160",
        "verified_emerald": "#BFF160",
        "surface_mist": "#F4F7FA",
        "warn": "#F59E0B",
        "danger": "#EF4444",
        "border": "#254A67",
        "font_display": "'Plus Jakarta Sans', 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif",
        "font_sans": "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif",
        "font_mono": "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace",
    },
}


def load_brand_tokens(workspace_root: Path | None = None) -> dict[str, Any]:
    """Load canonical brand configuration from `governance/brand_tokens.json` with deep theme merge."""
    candidates = []
    if workspace_root is not None:
        candidates.append(Path(workspace_root).resolve() / "governance" / "brand_tokens.json")
    candidates.append(REPO_ROOT / "governance" / "brand_tokens.json")
    for path in candidates:
        if path.is_file() and not path.is_symlink():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    merged = dict(DEFAULT_BRAND_TOKENS)
                    merged.update(loaded)
                    default_theme = dict(DEFAULT_BRAND_TOKENS["theme"])
                    if isinstance(loaded.get("theme"), dict):
                        default_theme.update(loaded["theme"])
                    merged["theme"] = default_theme
                    return merged
            except (OSError, ValueError):
                continue
    fallback = dict(DEFAULT_BRAND_TOKENS)
    fallback["theme"] = dict(DEFAULT_BRAND_TOKENS["theme"])
    return fallback


def _is_usable_python(candidate: str | Path) -> bool:
    p = Path(candidate)
    if not p.is_absolute():
        return False
    norm = str(p).replace("\\", "/").casefold()
    if os.name == "nt":
        if "microsoft/windowsapps" in norm or p.suffix.casefold() != ".exe":
            return False
    return _SAFE_PY_BASENAME_RE.match(p.name) is not None and p.is_file() and os.access(p, os.X_OK)


def resolve_portable_python() -> str:
    """Resolve an executable Python >= 3.11 interpreter across macOS, Linux, and Windows."""
    env_override = (os.environ.get("COMPLIAHEAD_PYTHON") or os.environ.get("NOMOS_PYTHON") or "").strip()
    if env_override:
        cand = Path(env_override)
        if cand.is_absolute() and cand.exists():
            if _is_usable_python(cand):
                return str(cand)
    if sys.executable and sys.version_info >= (3, 11) and _is_usable_python(sys.executable):
        return sys.executable
    if os.name != "nt":
        homebrew_py = Path("/opt/homebrew/bin/python3")
        if _is_usable_python(homebrew_py):
            return str(homebrew_py)
    for name in ("python3", "python"):
        which_py = shutil.which(name)
        if which_py and _is_usable_python(which_py):
            return which_py
    return sys.executable


def resolve_workspace_data_dir(workspace_root: Path, *, prefer_legacy_if_present: bool = True) -> Path:
    """Return `.nomos42_data` if an existing WORM ledger is already anchored there, else `.compliahead_data`."""
    root = Path(workspace_root).resolve()
    tokens = load_brand_tokens(root)
    legacy_dir = root / str(tokens["data_dir_legacy_fallback"])
    primary_dir = root / str(tokens["data_dir_primary"])
    if prefer_legacy_if_present and legacy_dir.is_dir():
        return legacy_dir
    return primary_dir


PRODUCT_VERSION: str = str(DEFAULT_BRAND_TOKENS["version"])
