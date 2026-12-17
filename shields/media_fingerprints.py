"""
Nomos-42 Phase 6 Pillar 4: Media Fingerprinting, ISCC Invariant Hashing & Sparse I-Frames.

Zero-knowledge privacy filters, <=448KB sparse video sampler, and mirror-invariant ISCC DCT64 (F42, F44).
"""

from __future__ import annotations

import hashlib
import hmac
import importlib
import math
import os
import time
from pathlib import Path
from typing import Any, Sequence

inferred_anger_or_yelling: bool = False

CHUNK_BYTES = 64 * 1024
MAX_SPARSE_CHUNKS = 7
MAX_SPARSE_READ_BYTES = CHUNK_BYTES * MAX_SPARSE_CHUNKS  # 448 KiB exact ceiling

NON_COMMERCIAL_LICENSES = frozenset({
    "suno-free-nc", "bfl-nc-1.0", "runway-free", "cc-by-nc-4.0", "udio-free-nc", "non-commercial",
})

PRIVATE_CATEGORIES = frozenset({
    "private_browsing", "personal_chat", "email_client", "banking", "medical_portal", "password_manager", "notes",
})

AI_ENDPOINT_SNI_SUFFIXES = (
    "suno.com", "udio.com", "runwayml.com", "midjourney.com", "bfl.ml",
    "elevenlabs.io", "openai.com", "replicate.delivery", "klingai.com",
)

_COS_TABLE: tuple[tuple[float, ...], ...] = tuple(
    tuple(math.cos(math.pi * (2 * x + 1) * u / 16.0) for x in range(8))
    for u in range(8)
)
_ALPHA: tuple[float, ...] = tuple(
    (1.0 / math.sqrt(8.0)) if u == 0 else math.sqrt(2.0 / 8.0) for u in range(8)
)


class PrivacyFirewallFilter:
    """Zero-knowledge local media lineage filter; drops private browsing/chats and hashes filenames."""

    def __init__(self, workspace_salt: str) -> None:
        if not workspace_salt:
            raise ValueError("workspace_salt must be non-empty")
        self._salt = workspace_salt.encode("utf-8")
        self.dropped_private_events = 0

    def hash_local_path(self, path_or_name: str | Path) -> str:
        basename = Path(path_or_name).name.encode("utf-8")
        return hmac.new(self._salt, basename, hashlib.sha256).hexdigest()

    def filter_event(self, event: dict[str, Any]) -> dict[str, Any] | None:
        cat = str(event.get("category", "")).strip().casefold()
        if cat in PRIVATE_CATEGORIES or not event.get("ai_origin", False):
            self.dropped_private_events += 1
            return None
        raw_path = str(event.get("file_path") or event.get("filename") or "unnamed")
        lic = str(event.get("license_id", "unknown")).strip().lower()
        return {
            "salted_filename_hmac": self.hash_local_path(raw_path),
            "ai_vendor": str(event.get("ai_vendor", "unknown")),
            "license_id": lic,
            "iscc_code": str(event.get("iscc_code", "")),
            "created_at_epoch": float(event.get("created_at_epoch", 0.0)),
            "commercial_safe": lic not in NON_COMMERCIAL_LICENSES and lic != "unknown",
        }


def sample_sparse_video_iframes(file_path: str | Path) -> dict[str, Any]:
    """Read deterministic <=448KB head/stride/tail 64KB chunks from arbitrarily large video files."""
    p = Path(file_path)
    if p.is_symlink():
        raise PermissionError(f"RF-SEC-02_SYMLINK_REJECTED: {p}")
    t0 = time.perf_counter_ns()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(p), flags)
    chunks: list[bytes] = []
    offsets: list[int] = []

    with os.fdopen(fd, "rb") as fh:
        file_size = os.fstat(fh.fileno()).st_size
        if file_size <= MAX_SPARSE_READ_BYTES:
            offsets.append(0)
            chunks.append(fh.read(MAX_SPARSE_READ_BYTES))
        else:
            last_start = file_size - CHUNK_BYTES
            offsets = [0] + [(i * last_start) // 6 for i in range(1, 6)] + [last_start]
            for off in offsets:
                fh.seek(off, os.SEEK_SET)
                chunks.append(fh.read(CHUNK_BYTES))

    combined = b"".join(chunks)
    elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    low = combined.lower()
    detected_markers = [
        m.decode("ascii")
        for m in (b"c2pa", b"jumb", b"suno", b"bfl-nc-1.0", b"runway", b"midjourney", b"sora")
        if m in low
    ]
    return {
        "file_size_bytes": file_size,
        "bytes_read": len(combined),
        "within_448kb_budget": len(combined) <= MAX_SPARSE_READ_BYTES,
        "chunk_offsets": offsets,
        "elapsed_ms": round(elapsed_ms, 4),
        "detected_container_markers": detected_markers,
        "sparse_digest_sha256": hashlib.sha256(combined).hexdigest(),
        "sampled_bytes": combined,
    }


MAX_IMAGE_INPUT_BYTES = 16 * 1024 * 1024


def _parse_pgm_p5(raw: bytes) -> list[list[float]] | None:
    """Parse binary PGM (`P5`) skipping `#` header comment lines per Netpbm spec."""
    if not raw.startswith(b"P5"):
        return None
    idx = 2
    n = len(raw)
    tokens: list[bytes] = []
    while idx < n and len(tokens) < 3:
        while idx < n and raw[idx] in b" \t\r\n":
            idx += 1
        if idx < n and raw[idx] == ord("#"):
            while idx < n and raw[idx] not in b"\r\n":
                idx += 1
            continue
        start = idx
        while idx < n and raw[idx] not in b" \t\r\n#":
            idx += 1
        if idx > start:
            tokens.append(raw[start:idx])
    if len(tokens) < 3 or idx >= n:
        return None
    if raw[idx] in b" \t\r\n":
        idx += 1
    try:
        w, h, maxval = int(tokens[0]), int(tokens[1]), int(tokens[2])
    except ValueError:
        return None
    pix = raw[idx:]
    if w < 8 or h < 8 or w * h > 4_194_304 or not (1 <= maxval <= 65535):
        return None
    if maxval <= 255:
        if len(pix) < w * h:
            return None
        return [[float(pix[r * w + c]) for c in range(w)] for r in range(h)]
    if len(pix) < 2 * w * h:
        return None
    return [
        [float((pix[2 * (r * w + c)] << 8) | pix[2 * (r * w + c) + 1]) for c in range(w)]
        for r in range(h)
    ]


def _bytes_or_matrix_to_grid(media_input: Any) -> list[list[float]]:
    if isinstance(media_input, (Path, str)):
        p = Path(media_input)
        if p.is_symlink():
            raise PermissionError(f"RF-SEC-02_SYMLINK_REJECTED: {p}")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(p), flags)
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read(MAX_IMAGE_INPUT_BYTES)
    elif isinstance(media_input, (bytes, bytearray, memoryview)):
        raw = bytes(media_input[:MAX_IMAGE_INPUT_BYTES])
    elif isinstance(media_input, Sequence) and media_input and isinstance(media_input[0], Sequence):
        return [[float(v) for v in row] for row in media_input]
    else:
        raise TypeError("Unsupported media_input for ISCC DCT64 computation")

    pgm_grid = _parse_pgm_p5(raw)
    if pgm_grid is not None:
        return pgm_grid
    if not raw:
        raw = b"\x00" * 1024
    grid: list[list[float]] = []
    n = len(raw)
    for r in range(32):
        row: list[float] = []
        for c in range(32):
            idx = ((r * 32 + c) * n) // 1024
            row.append(float(raw[idx % n]))
        grid.append(row)
    return grid


def _downsample_exact_8x8(region: list[list[float]]) -> list[list[float]]:
    """Reflection-exact integer-overlap 8x8 box downsampler guaranteeing mirror(downsample)==downsample(mirror)."""
    h = len(region)
    w = len(region[0]) if h else 0
    if h == 0 or w == 0:
        return [[0.0] * 8 for _ in range(8)]
    int_reg = [[int(round(px * 1_000_000)) for px in row] for row in region]
    y_overlaps = [
        [(r, min(8 * (r + 1), (by + 1) * h) - max(8 * r, by * h)) for r in range(h) if min(8 * (r + 1), (by + 1) * h) > max(8 * r, by * h)]
        for by in range(8)
    ]
    x_overlaps = [
        [(c, min(8 * (c + 1), (bx + 1) * w) - max(8 * c, bx * w)) for c in range(w) if min(8 * (c + 1), (bx + 1) * w) > max(8 * c, bx * w)]
        for bx in range(8)
    ]
    denom = float(h * w * 1_000_000)
    out: list[list[float]] = []
    for by in range(8):
        row_out: list[float] = []
        for bx in range(8):
            acc = 0
            for r, oy in y_overlaps[by]:
                r_vals = int_reg[r]
                for c, ox in x_overlaps[bx]:
                    acc += oy * ox * r_vals[c]
            row_out.append(acc / denom)
        out.append(row_out)
    return out


def _dct64_hash_single(grid8: list[list[float]]) -> int:
    coeffs: list[float] = []
    for u in range(8):
        cu = _COS_TABLE[u]
        au = _ALPHA[u]
        for v in range(8):
            cv = _COS_TABLE[v]
            total = 0.0
            for y in range(8):
                cy = cu[y]
                gy = grid8[y]
                for x in range(8):
                    total += gy[x] * cy * cv[x]
            coeffs.append(au * _ALPHA[v] * total)
    ac = sorted(coeffs[1:])
    median_ac = ac[len(ac) // 2]
    bits = 0
    for idx, val in enumerate(coeffs):
        if idx == 0:
            if val > 0.0:
                bits |= 1 << 63
        elif val > median_ac:
            bits |= 1 << (63 - idx)
    return bits


compute_dct_phash64 = _dct64_hash_single


def _mirror_invariant_region_hash(region: list[list[float]]) -> tuple[int, int, int]:
    g_orig = _downsample_exact_8x8(region)
    g_mir = [list(reversed(r)) for r in g_orig]
    h_orig = _dct64_hash_single(g_orig)
    h_mir = _dct64_hash_single(g_mir)
    return min(h_orig, h_mir), h_orig, h_mir


def compute_mirror_invariant_iscc(media_input: Any) -> dict[str, Any]:
    """Compute 64-bit 2D-DCT hash & 5-quadrant mirror-invariant ISCC (F44)."""
    grid = _bytes_or_matrix_to_grid(media_input)
    h = len(grid)
    w = len(grid[0])
    hy, wy = max(1, h // 2), max(1, w // 2)
    cy, cx = h // 4, w // 4

    regions = {
        "full": grid,
        "center": [row[cx : w - cx] for row in grid[cy : h - cy]] if (h >= 4 and w >= 4) else grid,
        "top_left": [row[:wy] for row in grid[:hy]],
        "top_right": [row[w - wy :] for row in grid[:hy]],
        "bottom_left": [row[:wy] for row in grid[h - hy :]],
        "bottom_right": [row[w - wy :] for row in grid[h - hy :]],
    }
    quad_hashes: dict[str, str] = {}
    quad_ints: dict[str, int] = {}
    full_min, full_orig, full_mir = _mirror_invariant_region_hash(regions["full"])
    quad_ints["full"] = full_min
    quad_hashes["full"] = f"{full_min:016x}"
    for name in ("center", "top_left", "top_right", "bottom_left", "bottom_right"):
        m_int, _, _ = _mirror_invariant_region_hash(regions[name])
        quad_ints[name] = m_int
        quad_hashes[name] = f"{m_int:016x}"

    mode = "Mode_B_nomos_dct64_stdlib"
    try:
        importlib.import_module("iscc_core")
        mode = "Mode_A_iscc_core_plus_dct64"
    except ModuleNotFoundError:
        pass

    sorted_five = tuple(sorted(quad_hashes[k] for k in ("center", "top_left", "top_right", "bottom_left", "bottom_right")))
    composite_digest = hashlib.sha256("|".join(sorted_five).encode("ascii")).hexdigest()[:16]
    return {
        "engine_mode": mode,
        "canonical_iscc": f"nomos-dct64:v1:{full_min:016x}:{composite_digest}",
        "canonical_hash_int": full_min,
        "raw_orig_hash_hex": f"{full_orig:016x}",
        "raw_mirrored_hash_hex": f"{full_mir:016x}",
        "quadrant_hashes": quad_hashes,
        "quadrant_ints": quad_ints,
        "invariant_quadrant_set": sorted_five,
    }


def match_mirror_invariant_iscc(sig_a: dict[str, Any], sig_b: dict[str, Any], max_hamming_bits: int = 8) -> dict[str, Any]:
    """Compare two mirror-invariant ISCC signatures across full frame, center, and 4 quadrants."""
    qa = sig_a.get("quadrant_ints", {})
    qb = sig_b.get("quadrant_ints", {})
    best_dist = 64
    matched_pair = ("", "")
    for ka, va in qa.items():
        for kb, vb in qb.items():
            dist = (int(va) ^ int(vb)).bit_count()
            if dist < best_dist:
                best_dist = dist
                matched_pair = (ka, kb)
    return {
        "matched": best_dist <= max_hamming_bits,
        "min_hamming_distance": best_dist,
        "matched_regions": matched_pair,
        "exact_mirror_or_crop_match": best_dist == 0,
    }
