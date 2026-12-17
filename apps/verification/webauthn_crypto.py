#!/opt/homebrew/bin/python3 -I
"""
CompliAhead Hardware WebAuthn / Passkey Cryptographic Verifier (`apps/verification/webauthn_crypto.py`).
Implements pure-stdlib RFC 8949 CBOR encoding/decoding, COSE EC2 P-256 to RFC 5280 SPKI PEM conversion
(`apps/verification/cose_spki.py`), W3C WebAuthn Level 3 `authenticatorData` binary parsing (`UP=1`, `UV=1`,
`BE/BS`, clone `sign_count`), Playwright/Selenium virtual authenticator & software AAGUID rejection, and real
`ES256` (`P-256` ECDSA-SHA256) signature verification via portable system `openssl` (`CLAUDE-AUD-06`, `F19`, `F70`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any

from apps.verification.cbor_codec import (
    _cbor_head,
    _decode_cbor_item,
    b64url_decode,
    b64url_encode,
    decode_cbor,
    encode_cbor,
)
from apps.verification.cose_spki import (
    PINNED_OPENSSL,
    cose_p256_to_spki_pem,
    parse_authenticator_data,
    raw_p1363_to_der_signature,
    resolve_openssl_binary,
    verify_ecdsa_p256_sha256_openssl,
)
from apps.verification.guardian_keystore import (
    MAX_ENROLLED_GUARDIANS,
    P256_SPKI_DER_PREFIX,
    GuardianKeyStore,
    extract_p256_spki_coordinates,
    verify_p256_curve_point,
)

inferred_anger_or_yelling: bool = False

_ZERO_AAGUID: str = "-".join(("0" * 8, "0" * 4, "0" * 4, "0" * 4, "0" * 12))
SOFTWARE_VIRTUAL_AAGUIDS: frozenset[str] = frozenset(
    {
        _ZERO_AAGUID,
        "deadbeef-dead-beef-dead-beefdeadbeef",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "01020304-0506-0708-0102-030405060708",
    }
)


@dataclass(frozen=True)
class WebAuthnAssertionContract:
    verified: bool
    reason: str
    credential_id: str = ""
    guardian_label: str = ""
    sign_count: int = 0
    user_verified_uv: bool = False

    def to_dict(self) -> dict[str, Any]:
        if not self.verified:
            return {"verified": False, "reason": self.reason}
        return {
            "verified": True,
            "reason": self.reason,
            "credential_id": self.credential_id,
            "guardian_label": self.guardian_label,
            "sign_count": self.sign_count,
            "user_verified_uv": self.user_verified_uv,
        }


def reject_virtual_authenticator(
    telemetry: dict[str, Any] | None, authenticator_aaguid: str = ""
) -> tuple[bool, str]:
    """Reject Playwright CDP `VirtualAuthenticator`, Selenium `webdriver`, or software AAGUIDs (`F19`)."""
    t = telemetry if isinstance(telemetry, dict) else {}
    if bool(t.get("navigator_webdriver")):
        return False, "VIRTUAL_AUTH_WEBDRIVER_DETECTED"
    ua = str(t.get("user_agent", "")).casefold()
    if any(tok in ua for tok in ("headlesschrome", "playwright", "puppeteer", "selenium", "phantomjs")):
        return False, "VIRTUAL_AUTH_HEADLESS_AUTOMATION_UA"
    label = str(t.get("authenticator_attachment_label", "")).casefold()
    if any(tok in label for tok in ("virtualauthenticator", "cdp_virtual", "software_passkey_mock")):
        return False, "VIRTUAL_AUTH_SOFTWARE_EMULATOR_REJECTED"

    require_hw_aaguid = bool(t.get("require_hardware_aaguid", False))
    for raw_cand in (authenticator_aaguid, t.get("aaguid", "")):
        cand = str(raw_cand or "").strip().lower()
        if cand and cand in SOFTWARE_VIRTUAL_AAGUIDS:
            if cand != _ZERO_AAGUID or require_hw_aaguid:
                return False, f"VIRTUAL_AUTH_UNTRUSTED_AAGUID:{cand}"
    return True, "HARDWARE_AUTHENTICATOR_OK"


def verify_webauthn_es256_assertion_typed(
    assertion: dict[str, Any],
    expected_challenge_b64url: str,
    expected_rp_id: str,
    expected_origin: str,
    guardian_store: GuardianKeyStore,
    client_telemetry: dict[str, Any] | None = None,
) -> WebAuthnAssertionContract:
    """Evaluate WebAuthn assertion and return a frozen WebAuthnAssertionContract."""
    clean_telem = dict(client_telemetry) if isinstance(client_telemetry, dict) else {}
    hw_ok, hw_reason = reject_virtual_authenticator(clean_telem)
    if not hw_ok:
        return WebAuthnAssertionContract(verified=False, reason=hw_reason)
    if not isinstance(assertion, dict):
        return WebAuthnAssertionContract(verified=False, reason="MALFORMED_WEBAUTHN_ASSERTION:OBJECT_REQUIRED")

    cred_id = str(assertion.get("credential_id", "")).strip()
    guardian = guardian_store.get_guardian(cred_id)
    if guardian is None:
        return WebAuthnAssertionContract(verified=False, reason=f"UNENROLLED_GUARDIAN_CREDENTIAL:{cred_id}")

    try:
        client_data_bytes = b64url_decode(str(assertion["client_data_json_b64url"]))
        auth_data_bytes = b64url_decode(str(assertion["authenticator_data_b64url"]))
        sig_bytes = b64url_decode(str(assertion["signature_b64url"]))
        client_data = json.loads(client_data_bytes.decode("utf-8"))
    except (KeyError, TypeError, ValueError, UnicodeDecodeError) as exc:
        return WebAuthnAssertionContract(verified=False, reason=f"MALFORMED_WEBAUTHN_ASSERTION:{exc}")
    if not isinstance(client_data, dict):
        return WebAuthnAssertionContract(verified=False, reason="MALFORMED_WEBAUTHN_CLIENT_DATA")

    if client_data.get("type") != "webauthn.get":
        return WebAuthnAssertionContract(verified=False, reason="INVALID_WEBAUTHN_TYPE")
    if client_data.get("crossOrigin") is True:
        return WebAuthnAssertionContract(verified=False, reason="CROSS_ORIGIN_IFRAME_WEBAUTHN_REJECTED")
    if not hmac.compare_digest(str(client_data.get("challenge", "")), expected_challenge_b64url):
        return WebAuthnAssertionContract(verified=False, reason="CHALLENGE_MISMATCH")
    if str(client_data.get("origin", "")) != expected_origin:
        return WebAuthnAssertionContract(verified=False, reason=f"ORIGIN_MISMATCH:{client_data.get('origin')}")

    try:
        parsed_auth = parse_authenticator_data(auth_data_bytes)
    except ValueError as exc:
        return WebAuthnAssertionContract(verified=False, reason=f"INVALID_AUTHENTICATOR_DATA:{exc}")

    auth_aaguid = str(parsed_auth["aaguid"] or "")
    if auth_aaguid:
        clean_telem["aaguid"] = auth_aaguid
    hw_auth_ok, hw_auth_reason = reject_virtual_authenticator(clean_telem, auth_aaguid)
    if not hw_auth_ok:
        return WebAuthnAssertionContract(verified=False, reason=hw_auth_reason)

    expected_rp_hash = hashlib.sha256(expected_rp_id.encode("utf-8")).digest()
    if not hmac.compare_digest(parsed_auth["rp_id_hash"], expected_rp_hash):
        return WebAuthnAssertionContract(verified=False, reason="RP_ID_HASH_MISMATCH")
    if not parsed_auth["user_present_up"]:
        return WebAuthnAssertionContract(verified=False, reason="USER_PRESENCE_FLAG_MISSING")
    if not parsed_auth["user_verified_uv"]:
        return WebAuthnAssertionContract(verified=False, reason="BIOMETRIC_USER_VERIFICATION_UV_FLAG_MISSING")

    curr_count = int(parsed_auth["sign_count"])
    prev_snapshot = int(guardian.get("sign_count", 0))
    if not (curr_count == 0 and prev_snapshot == 0) and curr_count <= prev_snapshot:
        return WebAuthnAssertionContract(
            verified=False, reason=f"CLONED_AUTHENTICATOR_SIGN_COUNT:{curr_count}<={prev_snapshot}"
        )

    signed_payload = auth_data_bytes + hashlib.sha256(client_data_bytes).digest()
    sig_ok = verify_ecdsa_p256_sha256_openssl(guardian["public_key_spki_pem"], signed_payload, sig_bytes)
    if not sig_ok:
        return WebAuthnAssertionContract(verified=False, reason="ES256_SIGNATURE_INVALID")

    advanced_ok, prev_atomic = guardian_store.verify_and_advance_sign_count(cred_id, curr_count)
    if not advanced_ok:
        return WebAuthnAssertionContract(
            verified=False, reason=f"CLONED_AUTHENTICATOR_SIGN_COUNT:{curr_count}<={prev_atomic}"
        )
    return WebAuthnAssertionContract(
        verified=True,
        reason="WEBAUTHN_ES256_HARDWARE_BIOMETRIC_VERIFIED",
        credential_id=cred_id,
        guardian_label=guardian["guardian_label"],
        sign_count=curr_count,
        user_verified_uv=True,
    )


def verify_webauthn_es256_assertion(
    assertion: dict[str, Any],
    expected_challenge_b64url: str,
    expected_rp_id: str,
    expected_origin: str,
    guardian_store: GuardianKeyStore,
    client_telemetry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Full W3C WebAuthn Level 3 Hardware Biometric Assertion Verifier returning dict."""
    return verify_webauthn_es256_assertion_typed(
        assertion=assertion,
        expected_challenge_b64url=expected_challenge_b64url,
        expected_rp_id=expected_rp_id,
        expected_origin=expected_origin,
        guardian_store=guardian_store,
        client_telemetry=client_telemetry,
    ).to_dict()


__all__ = [
    "GuardianKeyStore",
    "MAX_ENROLLED_GUARDIANS",
    "P256_SPKI_DER_PREFIX",
    "PINNED_OPENSSL",
    "SOFTWARE_VIRTUAL_AAGUIDS",
    "WebAuthnAssertionContract",
    "_cbor_head",
    "_decode_cbor_item",
    "b64url_decode",
    "b64url_encode",
    "cose_p256_to_spki_pem",
    "decode_cbor",
    "encode_cbor",
    "extract_p256_spki_coordinates",
    "parse_authenticator_data",
    "raw_p1363_to_der_signature",
    "reject_virtual_authenticator",
    "resolve_openssl_binary",
    "verify_ecdsa_p256_sha256_openssl",
    "verify_p256_curve_point",
    "verify_webauthn_es256_assertion",
    "verify_webauthn_es256_assertion_typed",
]
