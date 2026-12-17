"""
COSE EC2 P-256 to RFC 5280 SPKI PEM, IEEE P1363-to-ASN.1 DER Signature & AuthenticatorData Helpers (`apps/verification/cose_spki.py`).

Extracted from `apps/verification/webauthn_crypto.py` to maintain generous LOC headroom below the 380-LOC module limit.
"""

from __future__ import annotations

import base64
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from apps.verification.cbor_codec import _decode_cbor_item, decode_cbor
from apps.verification.guardian_keystore import P256_SPKI_DER_PREFIX, verify_p256_curve_point
from engine import clean_subproc_env

inferred_anger_or_yelling: bool = False


def _openssl_env(tmp_dir: Path) -> dict[str, str]:
    extra = {"SYSTEMROOT": os.environ.get("SYSTEMROOT", "")} if sys.platform == "win32" else None
    return clean_subproc_env(tmp_dir, extra)


def resolve_openssl_binary() -> str:
    """Resolve portable OpenSSL binary across `/usr/bin/openssl`, Homebrew, `/usr/local`, and `PATH`."""
    if sys.platform == "win32":
        env_exe = os.environ.get("NOMOS42_OPENSSL_PATH", "").strip()
        if env_exe and os.path.isfile(env_exe):
            return env_exe
    for candidate in ("/usr/bin/openssl", "/opt/homebrew/bin/openssl", "/usr/local/bin/openssl"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which("openssl")
    if found and os.path.isfile(found) and os.access(found, os.X_OK):
        return found
    raise FileNotFoundError("OPENSSL_BINARY_NOT_FOUND")


PINNED_OPENSSL: str = (
    "/usr/bin/openssl"
    if os.path.isfile("/usr/bin/openssl")
    else (shutil.which("openssl") or "/usr/bin/openssl")
)


def cose_p256_to_spki_pem(
    cose_key_bytes_or_map: bytes | dict[Any, Any], *, check_curve_point: bool = False
) -> str:
    """Convert COSE_Key EC2 P-256 (`kty=2, alg=-7, crv=1`) into RFC 5280 SPKI PEM."""
    cose = (
        decode_cbor(cose_key_bytes_or_map)
        if isinstance(cose_key_bytes_or_map, (bytes, bytearray))
        else cose_key_bytes_or_map
    )
    if not isinstance(cose, dict):
        raise ValueError("COSE_Key must decode to a map")
    kty, alg, crv = cose.get(1), cose.get(3), cose.get(-1)
    if type(kty) is not int or type(alg) is not int or type(crv) is not int or (kty, alg, crv) != (2, -7, 1):
        raise ValueError("COSE_Key must be strict integer EC2 (kty=2), ES256 (alg=-7), P-256 (crv=1)")
    x = cose.get(-2)
    y = cose.get(-3)
    if not isinstance(x, (bytes, bytearray)) or not isinstance(y, (bytes, bytearray)) or len(x) != 32 or len(y) != 32:
        raise ValueError("COSE P-256 coordinates (-2, -3) must be exact 32-byte strings")
    if check_curve_point and not verify_p256_curve_point(bytes(x), bytes(y)):
        raise ValueError("COSE P-256 coordinates (-2, -3) are not on NIST P-256 curve")
    der = P256_SPKI_DER_PREFIX + bytes(x) + bytes(y)
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n"


def _encode_asn1_uint(raw_int_bytes: bytes) -> bytes:
    stripped = raw_int_bytes.lstrip(b"\x00") or b"\x00"
    if stripped[0] & 0x80:
        stripped = b"\x00" + stripped
    return bytes([0x02, len(stripped)]) + stripped


def _is_asn1_der_ecdsa_sig(sig: bytes) -> bool:
    if len(sig) < 8 or sig[0] != 0x30 or sig[1] + 2 != len(sig) or sig[2] != 0x02:
        return False
    r_len = sig[3]
    s_pos = 4 + r_len
    return r_len > 0 and s_pos + 2 <= len(sig) and sig[s_pos] == 0x02 and s_pos + 2 + sig[s_pos + 1] == len(sig)


def raw_p1363_to_der_signature(sig: bytes) -> bytes:
    """Convert 64-byte IEEE P1363 `r || s` ECDSA signature to ASN.1 DER `SEQUENCE { r, s }`."""
    if len(sig) == 64 and not _is_asn1_der_ecdsa_sig(sig):
        body = _encode_asn1_uint(sig[:32]) + _encode_asn1_uint(sig[32:])
        return bytes([0x30, len(body)]) + body
    return sig


def parse_authenticator_data(auth_data: bytes) -> dict[str, Any]:
    """Parse W3C WebAuthn Level 3 37+ byte `authenticatorData` structure."""
    if len(auth_data) < 37:
        raise ValueError(f"authenticatorData too short: {len(auth_data)} < 37 bytes")
    rp_id_hash = auth_data[:32]
    flags = auth_data[32]
    sign_count = struct.unpack(">I", auth_data[33:37])[0]
    up = bool(flags & 0x01)
    uv = bool(flags & 0x04)
    be = bool(flags & 0x08)
    bs = bool(flags & 0x10)
    at = bool(flags & 0x40)
    ed = bool(flags & 0x80)

    if not be and bs:
        raise ValueError("Invalid WebAuthn backup flags: BS=1 requires BE=1")

    aaguid_hex = ""
    cred_id = b""
    cose_public_key: dict[Any, Any] | None = None
    offset = 37
    if at:
        if len(auth_data) < 55:
            raise ValueError("AttestedCredentialData flag set but authenticatorData < 55 bytes")
        raw_aaguid = auth_data[37:53].hex()
        aaguid_hex = f"{raw_aaguid[:8]}-{raw_aaguid[8:12]}-{raw_aaguid[12:16]}-{raw_aaguid[16:20]}-{raw_aaguid[20:]}"
        cred_len = struct.unpack(">H", auth_data[53:55])[0]
        end_cred = 55 + cred_len
        if len(auth_data) < end_cred:
            raise ValueError("Truncated credentialId in AttestedCredentialData")
        cred_id = auth_data[55:end_cred]
        cose_public_key, offset = _decode_cbor_item(auth_data, end_cred)
    if ed:
        _, offset = _decode_cbor_item(auth_data, offset)
    if offset != len(auth_data):
        raise ValueError(f"Trailing unparsed bytes in authenticatorData ({len(auth_data) - offset} extra bytes)")

    return {
        "rp_id_hash_hex": rp_id_hash.hex(),
        "rp_id_hash": rp_id_hash,
        "flags": flags,
        "user_present_up": up,
        "user_verified_uv": uv,
        "backup_eligible": be,
        "backup_state": bs,
        "attested_credential_data_present": at,
        "sign_count": sign_count,
        "aaguid": aaguid_hex,
        "credential_id_hex": cred_id.hex(),
        "cose_public_key": cose_public_key,
    }


def verify_ecdsa_p256_sha256_openssl(public_key_spki_pem: str, message: bytes, signature: bytes) -> bool:
    """Verify P-256 ECDSA-SHA256 signature via portable `openssl` with sanitized environment."""
    openssl_bin = resolve_openssl_binary()
    der_sig = raw_p1363_to_der_signature(signature)
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        pub_p = tmp_dir / "guardian_pub.pem"
        sig_p = tmp_dir / "assertion.sig"
        msg_p = tmp_dir / "signed_payload.bin"
        pub_p.write_text(public_key_spki_pem, encoding="utf-8")
        sig_p.write_bytes(der_sig)
        msg_p.write_bytes(message)
        proc = subprocess.run(
            [openssl_bin, "dgst", "-sha256", "-verify", str(pub_p), "-signature", str(sig_p), str(msg_p)],
            env=_openssl_env(tmp_dir),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return proc.returncode == 0 and "Verified OK" in proc.stdout


__all__ = [
    "PINNED_OPENSSL",
    "cose_p256_to_spki_pem",
    "parse_authenticator_data",
    "raw_p1363_to_der_signature",
    "resolve_openssl_binary",
    "verify_ecdsa_p256_sha256_openssl",
]
