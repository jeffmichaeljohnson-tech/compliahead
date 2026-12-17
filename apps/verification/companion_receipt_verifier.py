"""
CompliAhead Companion Approval Receipt Verifier (`apps/verification/companion_receipt_verifier.py`).

Defines the single canonical transcript signed by the watchOS, Wear OS, and macOS companions, and verifies
a receipt against a server-issued challenge and an enrolled guardian key. When the challenge carries a server-pinned
`diff_sha256` (minted with one, or bound from its step-up ticket), the receipt must sign exactly that digest; a
generic challenge without one accepts any well-formed digest. A verified receipt is a report: it never approves a
WORM step-up ticket.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import math
import re
from typing import Any

from apps.verification.webauthn_crypto import GuardianKeyStore, verify_ecdsa_p256_sha256_openssl

inferred_anger_or_yelling: bool = False

COMPANION_TRANSCRIPT_DOMAIN = "COMPLIAHEAD-COMPANION-V1"
MAX_SIGNATURE_B64URL_CHARS = 256
_HEX64_RE: re.Pattern[str] = re.compile(r"[0-9a-f]{64}")
_B64URL_RE: re.Pattern[str] = re.compile(r"[A-Za-z0-9_-]+")


def _length_prefixed(value: str) -> str:
    return f"{len(value.encode('utf-8'))}:{value}"


def canonical_companion_transcript(challenge_b64url: str, ticket_id: str, diff_sha256: str, selected_code: int, dwell_ms: int) -> bytes:
    """Build the length-prefixed UTF-8 transcript so no field can shift into a neighbouring field."""
    return "|".join(
        (
            COMPANION_TRANSCRIPT_DOMAIN,
            _length_prefixed(challenge_b64url),
            _length_prefixed(ticket_id),
            _length_prefixed(diff_sha256),
            str(selected_code),
            str(dwell_ms),
        )
    ).encode("utf-8")


def _decode_signature(raw: Any) -> bytes | None:
    if not isinstance(raw, str) or not raw or len(raw) > MAX_SIGNATURE_B64URL_CHARS or not _B64URL_RE.fullmatch(raw):
        return None
    try:
        return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except (binascii.Error, ValueError):
        return None


def _is_plain_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def verify_companion_receipt(
    receipt: dict[str, Any],
    challenge: dict[str, Any],
    guardian_store: GuardianKeyStore,
    server_elapsed_ms: float,
) -> dict[str, Any]:
    """Verify a companion receipt against the server-held challenge, its server-bound ticket, and server dwell."""

    def _refuse(reason: str) -> dict[str, Any]:
        return {"receipt_verified": False, "reason": reason, "worm_ticket_approved": False}

    min_dwell = float(challenge.get("min_dwell_ms", 1500.0))
    if not math.isfinite(server_elapsed_ms) or server_elapsed_ms < min_dwell:
        return _refuse("SERVER_MONOTONIC_DWELL_BELOW_MINIMUM")

    credential_id = receipt.get("credential_id")
    guardian = guardian_store.get_guardian(credential_id) if isinstance(credential_id, str) and credential_id else None
    if guardian is None:
        return _refuse("UNKNOWN_GUARDIAN_CREDENTIAL")

    ticket_id = str(challenge.get("ticket_id", "")).strip()
    if receipt.get("ticket_id", "") != ticket_id:
        return _refuse("TICKET_NOT_BOUND_TO_CHALLENGE")

    diff_sha256 = receipt.get("diff_sha256")
    if not isinstance(diff_sha256, str) or not _HEX64_RE.fullmatch(diff_sha256):
        return _refuse("INVALID_DIFF_SHA256")
    expected_diff = str(challenge.get("diff_sha256") or "").strip()
    if expected_diff and not (_HEX64_RE.fullmatch(expected_diff) and hmac.compare_digest(diff_sha256, expected_diff)):
        return _refuse("DIFF_SHA256_MISMATCH")

    selected_code, dwell_ms = receipt.get("selected_code"), receipt.get("dwell_ms")
    if not _is_plain_int(selected_code) or not 0 <= selected_code <= 99:
        return _refuse("INVALID_SELECTED_CODE")
    expected_code = challenge.get("confirm_code")
    if not _is_plain_int(expected_code):
        return _refuse("CHALLENGE_HAS_NO_CONFIRM_CODE")
    if selected_code != expected_code:
        return _refuse("CONFIRM_CODE_MISMATCH")
    if not _is_plain_int(dwell_ms) or dwell_ms < min_dwell:
        return _refuse("COMPANION_DWELL_BELOW_MINIMUM")

    signature = _decode_signature(receipt.get("signature_b64url"))
    if signature is None:
        return _refuse("MALFORMED_SIGNATURE")

    transcript = canonical_companion_transcript(str(challenge["challenge_b64url"]), ticket_id, diff_sha256, selected_code, dwell_ms)
    if not verify_ecdsa_p256_sha256_openssl(str(guardian["public_key_spki_pem"]), transcript, signature):
        return _refuse("SIGNATURE_VERIFICATION_FAILED")

    return {
        "receipt_verified": True,
        "reason": "COMPANION_RECEIPT_VERIFIED",
        "credential_id": credential_id,
        "ticket_id": ticket_id,
        "diff_sha256": diff_sha256,
        "diff_sha256_server_pinned": bool(expected_diff),
        "effective_dwell_ms": min(float(dwell_ms), server_elapsed_ms),
        "worm_ticket_approved": False,
    }
