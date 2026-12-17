#!/usr/bin/env python3
"""
CompliAhead companion store-asset generator (`scripts/build_companion_store_assets.py`).

Deterministically renders the iOS and watchOS `AppIcon-1024.png` marketing icons and the Wear OS
`mipmap-*/ic_launcher.png` launcher icons with the standard library only (`zlib` + `struct`, no Pillow).
Every PNG is 8-bit truecolor RGB (IHDR colour_type 2, bit_depth 8) with no alpha channel and no `tRNS`
chunk, because App Store Connect refuses marketing icons that carry alpha (ITMS-90717).

Artwork: deep-obsidian `#0B1020` field with a cyan-to-indigo geometric shield, a dark inset, and an inner
cyan-to-indigo shield. All geometry uses integer arithmetic so two runs emit byte-identical output for a
given zlib build.

Usage: `/opt/homebrew/bin/python3 -I scripts/build_companion_store_assets.py [--check] [--root <dir>]`
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import struct
import sys
import tempfile
import zlib
from pathlib import Path

inferred_anger_or_yelling: bool = False

ROOT = Path(__file__).resolve().parents[1]
VA = "apps/verification"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"

BACKGROUND_RGB: tuple[int, int, int] = (0x0B, 0x10, 0x20)  # CompliAhead deep obsidian
INSET_RGB: tuple[int, int, int] = (0x12, 0x1A, 0x35)
CYAN_RGB: tuple[int, int, int] = (0x22, 0xD3, 0xEE)
INDIGO_RGB: tuple[int, int, int] = (0x63, 0x66, 0xF1)

APPLE_ICON_SIZE = 1024
WEAR_OS_DENSITIES: dict[str, int] = {"mdpi": 48, "hdpi": 72, "xhdpi": 96, "xxhdpi": 144, "xxxhdpi": 192}

# Shield layers as (top, shoulder, tip, half_width) in 1/1000ths of the icon edge, plus the fill kind.
_LAYERS: tuple[tuple[int, int, int, int, str], ...] = (
    (170, 470, 870, 300, "gradient"),
    (235, 480, 790, 235, "inset"),
    (330, 500, 680, 140, "gradient"),
)


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)


def _gradient(y: int, size: int) -> bytes:
    """Vertical cyan-to-indigo blend for row `y` (integer interpolation)."""
    t, span = y, max(size - 1, 1)
    return bytes(c + (i - c) * t // span for c, i in zip(CYAN_RGB, INDIGO_RGB))


def _half_width(y: int, size: int, top: int, shoulder: int, tip: int, half: int) -> int:
    """Half-width of one shield layer at row `y`: straight sides to the shoulder, then a convex taper to a tip."""
    y_top, y_sh, y_tip, w = size * top // 1000, size * shoulder // 1000, size * tip // 1000, size * half // 1000
    if y < y_top or y >= y_tip:
        return -1
    if y < y_sh:
        return w
    depth, d = y_tip - y_sh, y - y_sh
    return w * (depth * depth - d * d) // (depth * depth)


def render_shield_png(size: int) -> bytes:
    """Deterministic 8-bit RGB (colour_type 2) PNG of the CompliAhead shield mark; no alpha, no tRNS."""
    if not isinstance(size, int) or not 16 <= size <= 1024:
        raise ValueError(f"UNSUPPORTED_ICON_SIZE:{size}")
    centre = size // 2
    background = bytes(BACKGROUND_RGB) * size
    raw = bytearray()
    for y in range(size):
        row = bytearray(background)
        for top, shoulder, tip, half, kind in _LAYERS:
            w = _half_width(y, size, top, shoulder, tip, half)
            if w < 0:
                continue
            left, right = max(centre - w, 0), min(centre + w, size)
            colour = _gradient(y, size) if kind == "gradient" else bytes(INSET_RGB)
            row[3 * left:3 * right] = colour * (right - left)
        raw.append(0)  # PNG filter type 0 (None) for every scanline
        raw += row
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    return PNG_MAGIC + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", zlib.compress(bytes(raw), 9)) + _png_chunk(b"IEND", b"")


def companion_asset_plan() -> dict[str, int]:
    """Repository-relative output path -> square pixel size for all seven companion PNGs."""
    plan = {
        f"{VA}/ios_companion/Assets.xcassets/AppIcon.appiconset/AppIcon-1024.png": APPLE_ICON_SIZE,
        f"{VA}/watchos/Assets.xcassets/AppIcon.appiconset/AppIcon-1024.png": APPLE_ICON_SIZE,
    }
    for density, px in WEAR_OS_DENSITIES.items():
        plan[f"{VA}/wearos/src/main/res/mipmap-{density}/ic_launcher.png"] = px
    return plan


def render_companion_assets() -> dict[str, bytes]:
    """Render every planned PNG in memory (each distinct size is rendered once)."""
    cache: dict[int, bytes] = {}
    return {rel: cache.setdefault(px, render_shield_png(px)) for rel, px in companion_asset_plan().items()}


def _reject_non_regular_parents(root: Path, target: Path) -> None:
    cur = target.parent
    while cur != root and root in cur.parents:
        if os.path.lexists(cur) and not stat.S_ISDIR(os.lstat(cur).st_mode):
            raise ValueError(f"NON_DIRECTORY_ASSET_PARENT_REJECTED:{cur.relative_to(root)}")
        cur = cur.parent


def _write_regular_file(path: Path, data: bytes) -> None:
    if os.path.lexists(path) and not stat.S_ISREG(os.lstat(path).st_mode):
        raise ValueError(f"NON_REGULAR_ASSET_TARGET_REJECTED:{path.name}")
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))  # O_EXCL temp name
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        if os.path.lexists(tmp):
            os.unlink(tmp)
        raise


def write_companion_assets(root: Path | None = None) -> dict[str, str]:
    """Materialize all seven PNGs under `root` as regular single-link files; returns SHA-256 per path."""
    base = Path(root or ROOT).resolve()
    rendered = render_companion_assets()
    for rel, data in rendered.items():
        target = base / rel
        _reject_non_regular_parents(base, target)
        target.parent.mkdir(parents=True, exist_ok=True)
        _write_regular_file(target, data)
    return {rel: hashlib.sha256(data).hexdigest() for rel, data in sorted(rendered.items())}


def decode_png_pixels(data: bytes) -> tuple[bytes, bytes]:
    """(IHDR body, inflated scanlines), CRC-checked. Comparing these, not raw bytes, keeps `--check` stable
    across zlib builds whose compressed streams differ for identical pixels."""
    if data[:8] != PNG_MAGIC:
        raise ValueError("PNG_SIGNATURE_INVALID")
    ihdr, idat, pos = b"", bytearray(), 8
    while pos + 12 <= len(data):
        (length,) = struct.unpack(">I", data[pos:pos + 4])
        tag, body = data[pos + 4:pos + 8], data[pos + 8:pos + 8 + length]
        if len(body) != length or data[pos + 8 + length:pos + 12 + length] != struct.pack(">I", zlib.crc32(tag + body) & 0xFFFFFFFF):
            raise ValueError(f"PNG_CHUNK_CORRUPT:{tag!r}")
        ihdr, pos = body if tag == b"IHDR" else ihdr, pos + 12 + length
        if tag == b"IDAT":
            idat += body
    return ihdr, zlib.decompress(bytes(idat))


def check_companion_assets(root: Path | None = None) -> dict[str, bool]:
    """Compare on-disk PNGs with a fresh render; True means a regular single-link file with identical pixels."""
    base = Path(root or ROOT).resolve()
    out: dict[str, bool] = {}
    for rel, data in sorted(render_companion_assets().items()):
        p = base / rel
        try:
            meta = os.lstat(p)
            out[rel] = stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and decode_png_pixels(p.read_bytes()) == decode_png_pixels(data)
        except (OSError, ValueError, zlib.error):
            out[rel] = False
    return out


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = list(sys.argv[1:] if argv is None else argv)
    root, check = ROOT, False
    i = 0
    while i < len(args):
        if args[i] == "--check":
            check, i = True, i + 1
        elif args[i] == "--root" and i + 1 < len(args):
            root, i = Path(args[i + 1]).resolve(), i + 2
        else:
            sys.stderr.write(json.dumps({"error": "UNKNOWN_COMPANION_ASSET_ARG", "arg": args[i]}) + "\n")
            return 2
    if check:
        res = check_companion_assets(root)
        sys.stdout.write(json.dumps({"status": "MATCH" if all(res.values()) else "DRIFT", "files": res}, indent=2, sort_keys=True) + "\n")
        return 0 if all(res.values()) else 1
    sys.stdout.write(json.dumps({"status": "COMPANION_ASSETS_WRITTEN", "sha256": write_companion_assets(root)}, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
