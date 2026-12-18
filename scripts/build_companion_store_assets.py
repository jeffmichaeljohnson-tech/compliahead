#!/usr/bin/env python3
"""CompliAhead companion & brand icon generator (`scripts/build_companion_store_assets.py`, stdlib-only).

Renders 8-bit RGB (no alpha/tRNS for Apple ITMS-90717) and 8-bit RGBA icons from
`platforms/brand_assets/` variants. Usage:
`/opt/homebrew/bin/python3 -I scripts/build_companion_store_assets.py [--check] [--root <dir>]`"""

from __future__ import annotations

import functools, hashlib, json, os, stat, struct, sys, tempfile, zlib
from pathlib import Path

inferred_anger_or_yelling: bool = False

ROOT, VA, MASTER_ICON_REL = Path(__file__).resolve().parents[1], "apps/verification", "platforms/brand_assets/compliahead_icon_1024.png"
PNG_MAGIC, BACKGROUND_RGB, APPLE_ICON_SIZE = b"\x89PNG\r\n\x1a\n", (0x0F, 0x24, 0x33), 1024
WEAR_OS_DENSITIES: dict[str, int] = {"mdpi": 48, "hdpi": 72, "xhdpi": 96, "xxhdpi": 144, "xxxhdpi": 192}
ICON_VARIANTS: dict[str, str] = {"default": MASTER_ICON_REL, **{k: f"platforms/brand_assets/compliahead_icon_{k}_1024.png" for k in ("light_squircle", "dark_squircle", "mark_full", "mark_padded")}}


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)


def _encode_png(size: int, color_type: int, raw_scanlines: bytes) -> bytes:
    ihdr = struct.pack(">IIBBBBB", size, size, 8, color_type, 0, 0, 0)
    return PNG_MAGIC + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", zlib.compress(raw_scanlines, 9)) + _png_chunk(b"IEND", b"")


def _variant_rel(variant: str) -> str:
    if variant not in ICON_VARIANTS:
        raise ValueError(f"UNKNOWN_ICON_VARIANT:{variant}")
    return ICON_VARIANTS[variant]


def _validated_root(root: Path | None) -> Path:
    raw = ROOT if root is None else Path(root)
    if os.path.lexists(raw) and stat.S_ISLNK(os.lstat(raw).st_mode):
        raise ValueError("SYMLINK_ROOT_REJECTED")
    return raw.resolve()


def _resolve_master_root(root: Path | None, rel: str = MASTER_ICON_REL) -> Path:
    if root is not None:
        base = _validated_root(root)
        if os.path.lexists(base / rel) or any(os.path.islink(base / d) for d in ("platforms", "platforms/brand_assets")):
            return base
    return ROOT


@functools.lru_cache(maxsize=16)
def _load_master_rgba(master_root: Path = ROOT, rel: str = MASTER_ICON_REL) -> tuple[int, bytes]:
    master_path = master_root / rel
    _reject_non_regular_parents(master_root, master_path)
    if not os.path.lexists(master_path) or not stat.S_ISREG((meta := os.lstat(master_path)).st_mode) or meta.st_nlink != 1:
        raise ValueError(f"MASTER_ICON_MISSING_OR_SYMLINK:{rel}")
    ihdr, raw = decode_png_pixels(master_path.read_bytes())
    w, h, depth, ctype, comp, flt, inter = struct.unpack(">IIBBBBB", ihdr)
    if (w, h, depth, ctype, comp, flt, inter) != (APPLE_ICON_SIZE, APPLE_ICON_SIZE, 8, 6, 0, 0, 0):
        raise ValueError(f"MASTER_ICON_FORMAT_INVALID:{(w, h, depth, ctype)}")
    stride = w * 4
    if len(raw) != h * (1 + stride):
        raise ValueError("MASTER_ICON_SCANLINE_LENGTH_INVALID")
    if any(raw[y * (1 + stride)] != 0 for y in range(h)):
        raise ValueError("MASTER_ICON_REQUIRES_FILTER_0")
    return w, b"".join(raw[y * (1 + stride) + 1:(y + 1) * (1 + stride)] for y in range(h))


@functools.lru_cache(maxsize=48)
def _mip_rgba(side: int, master_root: Path = ROOT, rel: str = MASTER_ICON_REL) -> bytes:
    master_side, master_px = _load_master_rgba(master_root, rel)
    if side == master_side:
        return master_px
    prev, row_stride, out = _mip_rgba(side * 2, master_root, rel), (side * 2) * 4, bytearray(side * side * 4)
    for y in range(side):
        r0, dst = (2 * y) * row_stride, y * side * 4
        r1 = r0 + row_stride
        for x in range(side):
            c0 = x * 8
            p00, p01, p10, p11 = r0 + c0, r0 + c0 + 4, r1 + c0, r1 + c0 + 4
            for ch in range(4):
                out[dst + ch] = (prev[p00 + ch] + prev[p01 + ch] + prev[p10 + ch] + prev[p11 + ch] + 2) >> 2
            dst += 4
    return bytes(out)


@functools.lru_cache(maxsize=64)
def _resized_rgba(size: int, master_root: Path = ROOT, rel: str = MASTER_ICON_REL) -> bytes:
    if not isinstance(size, int) or isinstance(size, bool) or not 16 <= size <= 1024:
        raise ValueError(f"UNSUPPORTED_ICON_SIZE:{size}")
    src_side = 16
    while src_side < size and src_side < 1024:
        src_side *= 2
    src = _mip_rgba(src_side, master_root, rel)
    if size == src_side:
        return src
    src_span, out, max_s = src_side * 4, bytearray(size * size * 4), src_side - 1
    scale = (max_s << 16) // (size - 1)
    for y in range(size):
        sy = y * scale
        y0, wy = sy >> 16, sy & 0xFFFF
        y1, wy0 = (y0 + 1 if y0 < max_s else max_s), 65536 - wy
        r0, r1, dst = y0 * src_span, y1 * src_span, y * size * 4
        for x in range(size):
            sx = x * scale
            x0, wx = sx >> 16, sx & 0xFFFF
            x1, wx0 = (x0 + 1 if x0 < max_s else max_s), 65536 - wx
            w00, w01, w10, w11 = wx0 * wy0, wx * wy0, wx0 * wy, wx * wy
            p00, p01, p10, p11 = r0 + x0 * 4, r0 + x1 * 4, r1 + x0 * 4, r1 + x1 * 4
            for ch in range(4):
                out[dst + ch] = (src[p00 + ch] * w00 + src[p01 + ch] * w01 + src[p10 + ch] * w10 + src[p11 + ch] * w11 + (1 << 31)) >> 32
            dst += 4
    return bytes(out)


def render_rgba_icon_png(size: int, root: Path | None = None, variant: str = "default") -> bytes:
    """Deterministic 8-bit RGBA (`colour_type 6`) PNG scaled from the selected 1024x1024 icon variant."""
    rel = _variant_rel(variant)
    px, stride = _resized_rgba(size, _resolve_master_root(root, rel), rel), size * 4
    return _encode_png(size, 6, b"".join(b"\x00" + px[y * stride:(y + 1) * stride] for y in range(size)))


def render_shield_png(size: int, root: Path | None = None, variant: str = "dark_squircle") -> bytes:
    """Deterministic 8-bit RGB (`colour_type 2`) PNG over solid Midnight Navy background; no alpha, no tRNS."""
    rel = _variant_rel(variant)
    px, rgb_stride = _resized_rgba(size, _resolve_master_root(root, rel), rel), size * 3
    raw, si = bytearray(size * (1 + rgb_stride)), 0
    for y in range(size):
        di = y * (1 + rgb_stride)
        raw[di], di = 0, di + 1
        for _ in range(size):
            a = px[si + 3]
            if a == 255:
                raw[di:di + 3] = px[si:si + 3]
            elif a == 0:
                raw[di:di + 3] = BACKGROUND_RGB
            else:
                inv = 255 - a
                for ch in range(3):
                    raw[di + ch] = (px[si + ch] * a + BACKGROUND_RGB[ch] * inv + 127) // 255
            si, di = si + 4, di + 3
    return _encode_png(size, 2, bytes(raw))


def companion_asset_plan() -> dict[str, int]:
    """Repository-relative output path -> square pixel size for all seven companion PNGs."""
    plan = {
        f"{VA}/ios_companion/Assets.xcassets/AppIcon.appiconset/AppIcon-1024.png": APPLE_ICON_SIZE,
        f"{VA}/watchos/Assets.xcassets/AppIcon.appiconset/AppIcon-1024.png": APPLE_ICON_SIZE,
    }
    for density, px in WEAR_OS_DENSITIES.items():
        plan[f"{VA}/wearos/src/main/res/mipmap-{density}/ic_launcher.png"] = px
    return plan


def render_companion_assets(root: Path | None = None) -> dict[str, bytes]:
    """Render every planned PNG in memory (each distinct size is rendered once)."""
    cache: dict[int, bytes] = {}
    return {rel: cache.setdefault(px, render_shield_png(px, root)) for rel, px in companion_asset_plan().items()}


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
        if os.path.lexists(tmp): os.unlink(tmp)
        raise


def write_companion_assets(root: Path | None = None) -> dict[str, str]:
    """Materialize all seven PNGs under `root` as regular single-link files; returns SHA-256 per path."""
    base = _validated_root(root)
    rendered = render_companion_assets(base)
    for rel, data in rendered.items():
        target = base / rel
        _reject_non_regular_parents(base, target)
        target.parent.mkdir(parents=True, exist_ok=True)
        _write_regular_file(target, data)
    return {rel: hashlib.sha256(data).hexdigest() for rel, data in sorted(rendered.items())}


def decode_png_pixels(data: bytes) -> tuple[bytes, bytes]:
    """(IHDR body, inflated scanlines), CRC- and IEND-checked across zlib builds."""
    if data[:8] != PNG_MAGIC:
        raise ValueError("PNG_SIGNATURE_INVALID")
    ihdr, idat, pos, saw_iend = b"", bytearray(), 8, False
    while pos + 12 <= len(data):
        (length,) = struct.unpack(">I", data[pos:pos + 4])
        tag, body = data[pos + 4:pos + 8], data[pos + 8:pos + 8 + length]
        if len(body) != length or data[pos + 8 + length:pos + 12 + length] != struct.pack(">I", zlib.crc32(tag + body) & 0xFFFFFFFF):
            raise ValueError(f"PNG_CHUNK_CORRUPT:{tag!r}")
        if tag == b"IHDR" and (pos != 8 or ihdr): raise ValueError("PNG_IHDR_INVALID_OR_DUPLICATE")
        ihdr, pos = body if tag == b"IHDR" else ihdr, pos + 12 + length
        if tag == b"IDAT":
            idat += body
        elif tag == b"IEND":
            if length != 0: raise ValueError("PNG_IEND_OR_TRAILING_DATA_INVALID")
            saw_iend = True; break
    if len(ihdr) != 13 or not saw_iend or pos != len(data): raise ValueError("PNG_IEND_OR_TRAILING_DATA_INVALID")
    return ihdr, zlib.decompress(bytes(idat))


def check_companion_assets(root: Path | None = None) -> dict[str, bool]:
    """Compare on-disk PNGs with a fresh render; True means a regular single-link file with identical pixels."""
    base = _validated_root(root)
    out: dict[str, bool] = {}
    for rel, data in sorted(render_companion_assets(base).items()):
        p = base / rel
        try:
            meta = os.lstat(p)
            out[rel] = stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and decode_png_pixels(p.read_bytes()) == decode_png_pixels(data)
        except (OSError, ValueError, zlib.error):
            out[rel] = False
    return out


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args, root, check, i = list(sys.argv[1:] if argv is None else argv), ROOT, False, 0
    while i < len(args):
        if args[i] == "--check":
            check, i = True, i + 1
        elif args[i] == "--root" and i + 1 < len(args):
            if not args[i + 1].strip():
                sys.stderr.write(json.dumps({"error": "EMPTY_ROOT_REFUSED"}) + "\n")
                return 2
            root, i = Path(args[i + 1]), i + 2
        else:
            sys.stderr.write(json.dumps({"error": "UNKNOWN_COMPANION_ASSET_ARG", "arg": args[i]}) + "\n")
            return 2
    try:
        if check:
            res = check_companion_assets(root)
            sys.stdout.write(json.dumps({"status": "MATCH" if all(res.values()) else "DRIFT", "files": res}, indent=2, sort_keys=True) + "\n")
            return 0 if all(res.values()) else 1
        sys.stdout.write(json.dumps({"status": "COMPANION_ASSETS_WRITTEN", "sha256": write_companion_assets(root)}, indent=2, sort_keys=True) + "\n")
        return 0
    except ValueError as exc:
        sys.stderr.write(json.dumps({"error": str(exc)}) + "\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
