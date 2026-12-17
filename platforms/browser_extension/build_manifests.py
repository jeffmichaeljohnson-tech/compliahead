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

import json, os, struct, sys, zlib
from pathlib import Path
from typing import Any

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

DIR = Path(__file__).resolve().parent
ROOT = DIR.parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.brand_loader import load_brand_tokens  # noqa: E402

inferred_anger_or_yelling: bool = False

SHORT_DESC = (
    "Zero-knowledge local C2PA 2.1 & ISCC provenance shadow for web AI generation studios. "
    "Zero raw pixels or prompts leave the device."
)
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
    """Render a deterministic RGBA PNG (`size x size`) using pure Python stdlib `zlib` + `struct`."""
    if size < 8 or size > 1024:
        raise ValueError("ICON_SIZE_OUT_OF_RANGE")
    rows: list[bytes] = []
    pad = max(1, size // 8)
    border = max(1, size // 12)
    for y in range(size):
        row = bytearray([0])
        for x in range(size):
            in_box = pad <= x < (size - pad) and pad <= y < (size - pad)
            on_edge = in_box and (
                x < pad + border or x >= size - pad - border or y < pad + border or y >= size - pad - border
            )
            in_core = abs(x - (size // 2)) + abs(y - (size // 2)) <= max(2, size // 5)
            if on_edge or in_core:
                row.extend((16, 185, 129, 255))
            else:
                row.extend((11, 15, 25, 255))
        rows.append(bytes(row))
    raw_scanlines = b"".join(rows)

    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(raw_scanlines, level=9)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def ensure_extension_icons(target_dir: Path | None = None) -> dict[str, str]:
    """Write deterministic `icon16.png`, `icon32.png`, `icon48.png`, and `icon128.png` files with zero symlinks."""
    base = Path(target_dir or DIR)
    icons_dir = base / "icons"
    icons_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(icons_dir, 0o755)
    mapping: dict[str, str] = {}
    for sz in ICON_SIZES:
        rel = f"icons/icon{sz}.png"
        dest = base / rel
        if dest.is_symlink():
            raise ValueError(f"SYMLINK_ICON_REJECTED:{dest}")
        dest.write_bytes(render_deterministic_shield_png(sz))
        os.chmod(dest, 0o644)
        mapping[str(sz)] = rel
    return mapping


def _resolve_titles(workspace_root: Path | None = None) -> tuple[str, str, str]:
    tokens = load_brand_tokens(workspace_root or ROOT)
    codename = str(tokens.get("codename") or "CompliAhead").strip()
    slug = str(tokens.get("slug") or "compliahead").strip().lower()
    version = str(tokens.get("version") or "23.0.0").strip()
    chrome_title = f"{codename}: AI Compliance Check"[:45]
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
            }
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
