"""WebAuthn ES256 hardware passkey assertion verification route (`apps/command_center/passkey_routes.py`)."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from apps.verification.portal_server import CHALLENGE_TTL_SECONDS
from apps.verification.webauthn_crypto import verify_webauthn_es256_assertion_typed

if TYPE_CHECKING:
    from apps.command_center.server import CommandCenterStudio

inferred_anger_or_yelling: bool = False


def verify_hardware_passkey_post(
    studio: "CommandCenterStudio", payload: dict[str, Any]
) -> tuple[int, dict[str, str], bytes]:
    """Cryptographically verify a WebAuthn ES256 hardware assertion against an active single-use challenge."""
    ch_id = str(payload.get("challenge_b64url", "")).strip()
    if not ch_id:
        return studio._safe_json({"verified": False, "reason": "CHALLENGE_REQUIRED"}, 400)
    with studio.portal._challenges_lock:
        challenge = studio.portal.active_challenges.get(ch_id)
        if challenge is None or challenge.get("passkey_consumed") or challenge.get("passkey_verified"):
            return studio._safe_json({"verified": False, "reason": "UNKNOWN_OR_REPLAYED_CHALLENGE"}, 400)
        elapsed_s = time.monotonic() - float(challenge.get("issued_monotonic", 0.0))
        if elapsed_s > CHALLENGE_TTL_SECONDS:
            studio.portal.active_challenges.pop(ch_id, None)
            return studio._safe_json({"verified": False, "reason": "CHALLENGE_EXPIRED"}, 403)
        ticket_id = str(challenge.get("ticket_id", "")).strip()
        min_dwell = float(challenge.get("min_dwell_ms", 1500.0))
        if ticket_id and (elapsed_s * 1000.0) < min_dwell:
            return studio._safe_json({"verified": False, "reason": "SERVER_MONOTONIC_DWELL_BELOW_MINIMUM"}, 403)
        challenge["passkey_consumed"] = True

    studio.portal._pin_guardians_beside_ledger()
    assertion_obj = payload.get("webauthn_assertion")
    telem = payload.get("client_telemetry") if isinstance(payload.get("client_telemetry"), dict) else None
    contract = verify_webauthn_es256_assertion_typed(
        assertion=assertion_obj if isinstance(assertion_obj, dict) else {},
        expected_challenge_b64url=ch_id,
        expected_rp_id=studio.rp_id,
        expected_origin=studio.origin,
        guardian_store=studio.portal.guardian_store,
        client_telemetry=telem,
    )
    if not contract.verified:
        return studio._safe_json({"verified": False, "reason": contract.reason}, 403)
    with studio.portal._challenges_lock:
        active_ch = studio.portal.active_challenges.get(ch_id)
        if active_ch is None:
            return studio._safe_json({"verified": False, "reason": "UNKNOWN_OR_REPLAYED_CHALLENGE"}, 400)
        active_ch["passkey_verified"] = True
        active_ch["verified_credential_id"] = contract.credential_id
    return studio._safe_json(
        {
            "verified": True,
            "reason": contract.reason,
            "credential_id": contract.credential_id,
            "guardian_label": contract.guardian_label,
            "sign_count": contract.sign_count,
            "user_verified": True,
        }
    )


__all__ = ["verify_hardware_passkey_post"]
