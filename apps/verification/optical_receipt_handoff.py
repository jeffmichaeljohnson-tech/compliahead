"""
CompliAhead Zero-LAN Optical Receipt Handoff (`apps/verification/optical_receipt_handoff.py`).

Two QR legs that need no shared network between the portal host and the companion device:

The 7-key receipt shape contract lives in `cloud/zk_companion_relay.py` and is re-exported here.

1. Portal -> companion: `encode_optical_pairing_challenge_qr` renders a `CA1P.<compact_json>` ISO/IEC 18004 QR
   carrying the challenge id, server-bound ticket, purpose, the three candidate codes and a per-challenge
   pairing secret for the blind-relay envelope. The answer (`confirm_code`) is never placed in it. A challenge
   with a server-pinned `diff_sha256` adds `"d"` (43-char base64url of the 32 digest bytes) and may use QR V7..V9
   (<= 230 bytes); without one the payload stays <= 134 bytes (V1..V6).
2. Companion -> portal: the companion returns `CA1.<base64url_json>` holding exactly the 7 keys that
   `verify_companion_receipt` consumes. `decode_optical_companion_token` checks shape and types only; the
   signature, code, dwell and ticket binding stay with the verifier, so a decoded token proves nothing alone.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any

from apps.verification.qr_iso18004 import encode_iso18004_qr_matrix, render_qr_svg
from cloud.zk_companion_relay import COMPANION_RECEIPT_KEYS, strict_json_object, validate_companion_receipt_shape

inferred_anger_or_yelling: bool = False

OPTICAL_COMPANION_TOKEN_PREFIX = "CA1."
OPTICAL_PAIRING_PREFIX = "CA1P."
MAX_OPTICAL_TOKEN_CHARS = 4096
MAX_PAIRING_FIELD_CHARS = 64
QR_V6L_MAX_PAYLOAD_BYTES = 134
QR_V9L_MAX_PAYLOAD_BYTES = 230
_B64URL_RE: re.Pattern[str] = re.compile(r"\A[A-Za-z0-9_-]+\Z")
_HEX64_RE: re.Pattern[str] = re.compile(r"\A[0-9a-f]{64}\Z")


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode_canonical(text: str) -> bytes:
    if not _B64URL_RE.fullmatch(text) or len(text) % 4 == 1:
        raise ValueError("OPTICAL_TOKEN_NOT_BASE64URL")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise ValueError("OPTICAL_TOKEN_NOT_BASE64URL") from exc
    if _b64url_encode(raw) != text:
        raise ValueError("OPTICAL_TOKEN_NON_CANONICAL_BASE64URL")
    return raw


def encode_optical_companion_token(receipt: dict[str, Any]) -> str:
    """Serialize a 7-key receipt as `CA1.<base64url(canonical JSON)>`, the companion's return-QR payload."""
    clean = validate_companion_receipt_shape(receipt)
    body = json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    token = OPTICAL_COMPANION_TOKEN_PREFIX + _b64url_encode(body)
    if len(token) > MAX_OPTICAL_TOKEN_CHARS:
        raise ValueError("OPTICAL_TOKEN_TOO_LONG")
    return token


def decode_optical_companion_token(token_str: Any) -> dict[str, Any]:
    """Decode `CA1.<base64url_json>` into the 7-key receipt dict, or raise `ValueError` with a reason code."""
    if not isinstance(token_str, str):
        raise ValueError("OPTICAL_TOKEN_NOT_STRING")
    if len(token_str) > MAX_OPTICAL_TOKEN_CHARS + 64:
        raise ValueError("OPTICAL_TOKEN_TOO_LONG")
    token = token_str.strip()
    if len(token) > MAX_OPTICAL_TOKEN_CHARS:
        raise ValueError("OPTICAL_TOKEN_TOO_LONG")
    if not token.startswith(OPTICAL_COMPANION_TOKEN_PREFIX):
        raise ValueError("OPTICAL_TOKEN_PREFIX_MISSING")
    body = token[len(OPTICAL_COMPANION_TOKEN_PREFIX) :]
    if not body:
        raise ValueError("OPTICAL_TOKEN_EMPTY")
    return validate_companion_receipt_shape(strict_json_object(_b64url_decode_canonical(body)))


def build_optical_pairing_payload(challenge: dict[str, Any], pairing_secret_b64: str = "") -> str:
    """Compact `CA1P.` payload a companion needs to sign offline. Raises if the server answer is present."""
    if "confirm_code" in challenge:
        raise ValueError("CONFIRM_CODE_MUST_NOT_REACH_THE_COMPANION")
    candidates = challenge.get("confirm_candidates")
    if (
        not isinstance(candidates, list)
        or len(candidates) != 3
        or not all(isinstance(c, int) and not isinstance(c, bool) and 0 <= c <= 99 for c in candidates)
    ):
        raise ValueError("OPTICAL_CHALLENGE_CANDIDATES_INVALID")
    challenge_id = str(challenge.get("challenge_b64url", ""))
    if not challenge_id or not _B64URL_RE.fullmatch(challenge_id):
        raise ValueError("OPTICAL_CHALLENGE_ID_INVALID")
    semantic_target, ticket_id = str(challenge.get("semantic_target", "")), str(challenge.get("ticket_id", "")).strip()
    # Refused, not truncated: a companion signing a shortened ticket would only produce an unverifiable receipt.
    if len(semantic_target) > MAX_PAIRING_FIELD_CHARS or len(ticket_id) > MAX_PAIRING_FIELD_CHARS:
        raise ValueError("OPTICAL_CHALLENGE_FIELD_TOO_LONG")
    compact: dict[str, Any] = {"c": challenge_id, "n": list(candidates), "s": semantic_target, "t": ticket_id}
    diff_hex = challenge.get("diff_sha256")
    if diff_hex not in (None, ""):
        if not isinstance(diff_hex, str) or not _HEX64_RE.fullmatch(diff_hex):
            raise ValueError("OPTICAL_CHALLENGE_DIFF_INVALID")
        compact["d"] = _b64url_encode(bytes.fromhex(diff_hex))
    if pairing_secret_b64:
        compact["k"] = pairing_secret_b64
    return OPTICAL_PAIRING_PREFIX + json.dumps(compact, separators=(",", ":"), ensure_ascii=True)


def decode_optical_pairing_payload(payload: Any) -> dict[str, Any]:
    """Inverse of `build_optical_pairing_payload`, for tests and desktop tooling."""
    if not isinstance(payload, str) or not payload.startswith(OPTICAL_PAIRING_PREFIX) or len(payload) > 512:
        raise ValueError("OPTICAL_PAIRING_PAYLOAD_INVALID")
    obj = strict_json_object(payload[len(OPTICAL_PAIRING_PREFIX) :].encode("utf-8"))
    if len(payload.encode("utf-8")) > (QR_V9L_MAX_PAYLOAD_BYTES if "d" in obj else QR_V6L_MAX_PAYLOAD_BYTES):
        raise ValueError("OPTICAL_PAIRING_PAYLOAD_TOO_LONG")
    if not set(obj) <= {"c", "n", "s", "t", "k", "d"} or not {"c", "n", "s", "t"} <= set(obj):
        raise ValueError("OPTICAL_PAIRING_PAYLOAD_KEYS_INVALID")
    codes = obj["n"]
    if not all(isinstance(obj[k], str) for k in obj if k != "n") or not isinstance(codes, list) or len(codes) != 3:
        raise ValueError("OPTICAL_PAIRING_PAYLOAD_TYPES_INVALID")
    if not all(isinstance(c, int) and not isinstance(c, bool) and 0 <= c <= 99 for c in codes):
        raise ValueError("OPTICAL_PAIRING_PAYLOAD_TYPES_INVALID")
    if "d" in obj:
        try:
            raw_d = _b64url_decode_canonical(obj["d"]) if len(obj["d"]) == 43 else b""
        except ValueError:
            raw_d = b""
        if len(raw_d) != 32:
            raise ValueError("OPTICAL_PAIRING_DIFF_INVALID")
        obj["diff_sha256"] = raw_d.hex()
    return obj


def encode_optical_pairing_challenge_qr(challenge: dict[str, Any], pairing_secret_b64: str = "") -> dict[str, Any]:
    """Render the pairing payload as a real ISO/IEC 18004 QR (ECC-L) SVG: V1..V6, or up to V9 when `"d"` is bound."""
    payload = build_optical_pairing_payload(challenge, pairing_secret_b64)
    size, bound = len(payload.encode("utf-8")), bool(challenge.get("diff_sha256"))
    cap, label = (QR_V9L_MAX_PAYLOAD_BYTES, "V9L") if bound else (QR_V6L_MAX_PAYLOAD_BYTES, "V6L")
    if size > cap:
        raise ValueError(f"OPTICAL_PAIRING_PAYLOAD_EXCEEDS_QR_{label}:{size}>{cap}")
    matrix = encode_iso18004_qr_matrix(payload)
    return {
        "optical_payload": payload,
        "optical_payload_bytes": size,
        "optical_diff_sha256_bound": bound,
        "optical_qr_modules": len(matrix),
        "optical_qr_svg": render_qr_svg(payload),
        "return_token_prefix": OPTICAL_COMPANION_TOKEN_PREFIX,
        "return_receipt_keys": sorted(COMPANION_RECEIPT_KEYS),
    }


__all__ = [
    "COMPANION_RECEIPT_KEYS",
    "MAX_OPTICAL_TOKEN_CHARS",
    "OPTICAL_COMPANION_TOKEN_PREFIX",
    "OPTICAL_PAIRING_PREFIX",
    "build_optical_pairing_payload",
    "decode_optical_companion_token",
    "decode_optical_pairing_payload",
    "encode_optical_companion_token",
    "encode_optical_pairing_challenge_qr",
    "strict_json_object",
    "validate_companion_receipt_shape",
]
