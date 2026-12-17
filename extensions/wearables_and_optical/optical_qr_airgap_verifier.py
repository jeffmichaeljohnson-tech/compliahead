"""
Air-gapped optical step-up helper: offline HMAC challenge-response with deterministic rendering.

Flow: issue_challenge() -> the human reads the displayed challenge (ASCII or SVG) and types it
into an offline device holding the shared secret -> that device runs offline_response() and shows
an 8-digit code -> the human types the code back -> verify_response() checks it.

The 8x8 block glyph is a visual fingerprint of the challenge for side-by-side comparison. It is
not a QR code and is not machine-scannable by QR readers. Nothing here uses a camera,
microphone, biometric sensor or network. Single-use enforcement is the caller's `used_ids` set.

render_svg() returns an <svg> element for inline embedding in HTML, where the HTML parser
assigns the SVG namespace. It carries no xmlns attribute: the core PolicyGate S15 check treats
the namespace URI as a plaintext transport endpoint. A standalone .svg file needs that attribute
added by the caller.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from typing import Any

from extensions import require_enabled

_PACK = "extensions.wearables_and_optical"
_DOMAIN = b"nomos42-optical-v1|"
_RESPONSE_DIGITS = 8
_GRID = 8
_B32_RE = re.compile(r"\A[A-Z2-7]+\Z")


def _normalise_b32(text: str) -> str:
    return "".join(ch for ch in str(text).upper() if ch not in " -")


def _mac(shared_secret: bytes, nonce: bytes, issued_epoch: int) -> bytes:
    if len(shared_secret) < 16:
        raise ValueError("shared_secret must be at least 16 bytes")
    msg = _DOMAIN + nonce + b"|" + str(int(issued_epoch)).encode("ascii")
    return hmac.new(shared_secret, msg, hashlib.sha256).digest()


def _truncate(mac: bytes) -> str:
    offset = mac[-1] & 0x0F
    value = int.from_bytes(mac[offset:offset + 4], "big") & 0x7FFFFFFF
    return str(value % (10 ** _RESPONSE_DIGITS)).zfill(_RESPONSE_DIGITS)


def issue_challenge(
    shared_secret: bytes, now_epoch: int, ttl_seconds: int = 120, nonce: bytes | None = None
) -> dict[str, Any]:
    """Create a challenge. `nonce` may be supplied for deterministic tests; otherwise 10 random bytes."""
    require_enabled(_PACK)
    if not 30 <= int(ttl_seconds) <= 900:
        raise ValueError("ttl_seconds must be between 30 and 900")
    raw = nonce if nonce is not None else secrets.token_bytes(10)
    if len(raw) != 10:
        raise ValueError("nonce must be exactly 10 bytes")
    _mac(shared_secret, raw, now_epoch)
    code = base64.b32encode(raw).decode("ascii")
    return {
        "challenge_id": hashlib.sha256(_DOMAIN + raw).hexdigest()[:16],
        "display_code": " ".join(code[i:i + 4] for i in range(0, len(code), 4)),
        "issued_epoch": int(now_epoch),
        "expires_epoch": int(now_epoch) + int(ttl_seconds),
    }


def offline_response(shared_secret: bytes, display_code: str, issued_epoch: int) -> str:
    """Run on the offline device: derive the 8-digit response from the typed challenge code."""
    code = _normalise_b32(display_code)
    if len(code) != 16 or not _B32_RE.fullmatch(code):
        raise ValueError("display_code must be 16 base32 characters")
    return _truncate(_mac(shared_secret, base64.b32decode(code), issued_epoch))


def verify_response(
    shared_secret: bytes,
    challenge: dict[str, Any],
    typed_response: str,
    now_epoch: int,
    used_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Verify a typed response: not expired, not reused, constant-time digit comparison."""
    require_enabled(_PACK)
    cid = str(challenge["challenge_id"])
    if used_ids is not None and cid in used_ids:
        return {"verified": False, "reason": "CHALLENGE_ALREADY_USED", "challenge_id": cid}
    if int(now_epoch) > int(challenge["expires_epoch"]) or int(now_epoch) < int(challenge["issued_epoch"]):
        return {"verified": False, "reason": "CHALLENGE_OUTSIDE_VALIDITY_WINDOW", "challenge_id": cid}
    expected = offline_response(shared_secret, str(challenge["display_code"]), int(challenge["issued_epoch"]))
    typed = "".join(ch for ch in str(typed_response) if ch.isdigit())
    ok = hmac.compare_digest(typed.encode("ascii"), expected.encode("ascii"))
    if ok and used_ids is not None:
        used_ids.add(cid)
    return {"verified": ok, "reason": "OK" if ok else "RESPONSE_MISMATCH", "challenge_id": cid}


def _grid_bits(display_code: str) -> list[list[bool]]:
    digest = hashlib.sha256(_DOMAIN + _normalise_b32(display_code).encode("ascii")).digest()
    bits = int.from_bytes(digest[:_GRID * _GRID // 8], "big")
    return [[bool((bits >> (row * _GRID + col)) & 1) for col in range(_GRID)] for row in range(_GRID)]


def render_ascii(challenge: dict[str, Any]) -> str:
    """Deterministic ASCII rendering: block fingerprint plus the challenge code."""
    require_enabled(_PACK)
    rows = ["".join("##" if cell else "  " for cell in row) for row in _grid_bits(challenge["display_code"])]
    border = "+" + "-" * (_GRID * 2) + "+"
    body = [border, *("|" + r + "|" for r in rows), border]
    body.append(f"CHALLENGE: {challenge['display_code']}")
    body.append(f"ID: {challenge['challenge_id']}  EXPIRES: {challenge['expires_epoch']}")
    return "\n".join(body) + "\n"


def render_svg(challenge: dict[str, Any], cell_px: int = 16) -> str:
    """Deterministic inline-SVG rendering (high contrast, text alternative for screen readers)."""
    require_enabled(_PACK)
    if not 4 <= int(cell_px) <= 64:
        raise ValueError("cell_px must be between 4 and 64")
    size = _GRID * cell_px
    code = str(challenge["display_code"])
    if not _B32_RE.fullmatch(_normalise_b32(code)):
        raise ValueError("display_code must be base32")
    rects = [
        f'<rect x="{c * cell_px}" y="{r * cell_px}" width="{cell_px}" height="{cell_px}" fill="#000"/>'
        for r, row in enumerate(_grid_bits(code))
        for c, cell in enumerate(row)
        if cell
    ]
    height = size + cell_px * 2
    return (
        f'<svg width="{size}" height="{height}" '
        f'viewBox="0 0 {size} {height}" role="img" aria-label="Step-up challenge {code}">'
        f"<title>Step-up challenge {code}</title>"
        f'<rect width="{size}" height="{height}" fill="#fff"/>'
        + "".join(rects)
        + f'<text x="0" y="{size + cell_px * 1.5}" font-family="monospace" font-size="{cell_px}" fill="#000">{code}</text>'
        "</svg>\n"
    )
