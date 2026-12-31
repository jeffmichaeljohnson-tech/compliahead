#!/usr/bin/env python3
"""
CompliAhead Cross-Browser Chrome + Firefox MV3 Manifest & Icon Builder (`build_manifests.py`).

Builds:
- `manifest.chrome.json` (Chrome Web Store MV3, title <= 45 chars, short desc <= 132 chars)
- `manifest.firefox.json` (Firefox Add-ons AMO MV3 with `browser_specific_settings.gecko`)
- `manifest.json` (canonical active extension manifest)
- Deterministic non-symlink PNG icons (`icons/icon16.png`, `icon32.png`, `icon48.png`, `icon128.png`)
"""

from __future__ import annotations

import json, os, stat, sys
from pathlib import Path
from typing import Any

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

DIR = Path(__file__).resolve().parent
ROOT = DIR.parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.brand_loader import load_brand_tokens  # noqa: E402
from scripts.build_companion_store_assets import _write_regular_file, render_rgba_icon_png  # noqa: E402

inferred_anger_or_yelling: bool = False

SHORT_DESC = "Keep local receipts for media events and downloads on nine AI studios. Review, export or clear them in your browser."
ICON_SIZES: tuple[int, ...] = (16, 32, 48, 128)
ICON_MAP: dict[str, str] = {str(sz): f"icons/icon{sz}.png" for sz in ICON_SIZES}
STUDIO_HOSTS: tuple[str, ...] = (
    "runwayml.com",
    "midjourney.com",
    "elevenlabs.io",
    "suno.com",
    "udio.com",
    "heygen.com",
    "sora.com",
    "pika.art",
    "leonardo.ai",
)
STUDIO_MATCH_PATTERNS: list[str] = [
    pat for host in STUDIO_HOSTS for pat in (f"https://{host}/*", f"https://*.{host}/*")
]
EXTENSION_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';"
)


def render_deterministic_shield_png(size: int) -> bytes:
    """Render a deterministic RGBA PNG (`size x size`) from the full-bleed transparent CompliAhead mark."""
    if size < 16 or size > 1024:
        raise ValueError("ICON_SIZE_OUT_OF_RANGE")
    return render_rgba_icon_png(size, variant="mark_full")


def ensure_extension_icons(target_dir: Path | None = None) -> dict[str, str]:
    """Write deterministic `icon16.png`, `icon32.png`, `icon48.png`, and `icon128.png` files with zero symlinks."""
    base = Path(target_dir or DIR)
    if os.path.lexists(base) and not stat.S_ISDIR(os.lstat(base).st_mode):
        raise ValueError(f"NON_DIRECTORY_EXTENSION_ROOT_REJECTED:{base}")
    icons_dir = base / "icons"
    if os.path.lexists(icons_dir) and not stat.S_ISDIR(os.lstat(icons_dir).st_mode):
        raise ValueError(f"NON_DIRECTORY_ICONS_DIR_REJECTED:{icons_dir}")
    icons_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(icons_dir, 0o755)
    mapping: dict[str, str] = {}
    for sz in ICON_SIZES:
        rel = f"icons/icon{sz}.png"
        dest = base / rel
        if dest.is_symlink():
            raise ValueError(f"SYMLINK_ICON_REJECTED:{dest}")
        _write_regular_file(dest, render_deterministic_shield_png(sz))
        mapping[str(sz)] = rel
    return mapping


def _resolve_titles(workspace_root: Path | None = None) -> tuple[str, str, str]:
    tokens = load_brand_tokens(workspace_root or ROOT)
    codename = str(tokens.get("codename") or "CompliAhead").strip()
    slug = str(tokens.get("slug") or "compliahead").strip().lower()
    version = str(tokens.get("version") or "23.17.0").strip()
    chrome_title = f"{codename}: Media Receipts"[:45]
    return chrome_title, slug, version


def build_chrome_manifest(workspace_root: Path | None = None) -> dict[str, Any]:
    chrome_title, _, version = _resolve_titles(workspace_root)
    return {
        "manifest_version": 3,
        "name": chrome_title,
        "version": version,
        "description": SHORT_DESC[:132],
        "permissions": ["storage", "downloads", "activeTab"],
        "icons": dict(ICON_MAP),
        "action": {"default_icon": dict(ICON_MAP), "default_popup": "popup.html", "default_title": chrome_title},
        "background": {"service_worker": "service_worker.js"},
        "content_scripts": [
            {
                "matches": STUDIO_MATCH_PATTERNS,
                "js": ["content_mse_canvas_hook.js"],
                "run_at": "document_start",
            },
            {
                "matches": STUDIO_MATCH_PATTERNS,
                "js": ["page_mse_canvas_interceptor.js"],
                "run_at": "document_start",
                "world": "MAIN",
            },
        ],
        "content_security_policy": {"extension_pages": EXTENSION_CSP},
    }


def build_firefox_manifest(workspace_root: Path | None = None) -> dict[str, Any]:
    chrome_title, slug, version = _resolve_titles(workspace_root)
    return {
        "manifest_version": 3,
        "name": chrome_title,
        "version": version,
        "description": SHORT_DESC[:132],
        "permissions": ["storage", "downloads", "activeTab"],
        "icons": dict(ICON_MAP),
        "action": {"default_icon": dict(ICON_MAP), "default_popup": "popup.html", "default_title": chrome_title},
        "background": {"scripts": ["service_worker.js"]},
        "browser_specific_settings": {
            "gecko": {
                "id": f"extension@{slug}.org",
                "strict_min_version": "140.0",
                "data_collection_permissions": {"required": ["none"]},
            },
            "gecko_android": {
                "strict_min_version": "142.0",
            },
        },
        "content_scripts": [
            {
                "matches": STUDIO_MATCH_PATTERNS,
                "js": ["content_mse_canvas_hook.js"],
                "run_at": "document_start",
            },
            {
                "matches": STUDIO_MATCH_PATTERNS,
                "js": ["page_mse_canvas_interceptor.js"],
                "run_at": "document_start",
                "world": "MAIN",
            },
        ],
        "content_security_policy": {"extension_pages": EXTENSION_CSP},
    }


def write_manifests() -> tuple[Path, Path, Path]:
    ensure_extension_icons(DIR)
    chrome_data = build_chrome_manifest()
    firefox_data = build_firefox_manifest()

    chrome_path = DIR / "manifest.chrome.json"
    firefox_path = DIR / "manifest.firefox.json"
    default_path = DIR / "manifest.json"

    for p, data in ((chrome_path, chrome_data), (firefox_path, firefox_data), (default_path, chrome_data)):
        p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        os.chmod(p, 0o644)

    return chrome_path, firefox_path, default_path


def verify_manifest_parity() -> dict[str, Any]:
    """Verify deterministic byte-for-byte parity of Chrome, Firefox, default MV3 manifests, and PNG icons."""
    expected_cr = json.dumps(build_chrome_manifest(), indent=2) + "\n"
    expected_ff = json.dumps(build_firefox_manifest(), indent=2) + "\n"
    actual_cr = (DIR / "manifest.chrome.json").read_text(encoding="utf-8")
    actual_ff = (DIR / "manifest.firefox.json").read_text(encoding="utf-8")
    actual_def = (DIR / "manifest.json").read_text(encoding="utf-8")
    icons_ok = all(
        (DIR / f"icons/icon{sz}.png").is_file()
        and not (DIR / f"icons/icon{sz}.png").is_symlink()
        and (DIR / f"icons/icon{sz}.png").read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
        for sz in ICON_SIZES
    )
    chrome_ok = actual_cr == expected_cr
    firefox_ok = actual_ff == expected_ff
    default_ok = actual_def == expected_cr
    return {
        "parity_verified": chrome_ok and firefox_ok and default_ok and icons_ok,
        "chrome_match": chrome_ok,
        "firefox_match": firefox_ok,
        "default_match": default_ok,
        "icons_verified": icons_ok,
    }


if __name__ == "__main__":
    os.umask(0o077)
    c_p, f_p, d_p = write_manifests()
    sys.stdout.write(f"Generated {c_p.name}, {f_p.name}, {d_p.name}, and MV3 icons\n")
