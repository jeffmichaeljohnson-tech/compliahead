"""
C2PA Signer Certificate Chain Verifier (`apps/verification/c2pa_pki_verifier.py`, `W3-GAP-07`).

Checks a C2PA claim signer's X.509 leaf (plus optional intermediates) against caller-supplied trust anchors with
`openssl verify -x509_strict -trusted` (`-trusted`, not `-CAfile`: OpenSSL 3+ also consults the default CA directory
after `-CAfile`), then reads the leaf's own DER extensions: `digitalSignature` KeyUsage, the
`id-kp-documentSigning` (`1.3.6.1.5.5.7.3.36`) or C2PA 2.4 `c2pa-kp-claimSigning` (`1.3.6.1.4.1.62558.2.1`) EKU, exact
OID match (the legacy `emailProtection` EKU is refused), and no `CA:TRUE`. Per C2PA 2.4 §14.5.1 the
leaf also must not carry `anyExtendedKeyUsage` or a second C2PA purpose (time-stamping, OCSP signing). Expired,
untrusted, CA-flagged, malformed, duplicate-extension or multi-certificate leaves are refused (fail-closed). Zero
network access. Intermediate and root EKUs are not read: §14.5.1.2 says a validator "shall ignore" a CA's EKU.

The leaf must be exactly one PEM certificate. It is re-encoded from the DER read here, so `openssl verify` checks the
same bytes whose extensions are inspected; no `x509 -text` layout (which differs across LibreSSL/OpenSSL) is parsed.

Scope (`F57`): a verified chain says the signer certificate chains to a supplied anchor. It does NOT verify the COSE
claim signature over the media, so callers keep `signature_validated: False` until those bytes are checked.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from apps.verification.webauthn_crypto import resolve_openssl_binary
from engine import clean_subproc_env

inferred_anger_or_yelling: bool = False

DOCUMENT_SIGNING_EKU_OID, CLAIM_SIGNING_EKU_OID = "1.3.6.1.5.5.7.3.36", "1.3.6.1.4.1.62558.2.1"  # C2PA 2.4 §14.4.1
_ANY_EKU_OID, _OTHER_PURPOSE_EKU_OIDS = "2.5.29.37.0", frozenset({"1.3.6.1.5.5.7.3.8", "1.3.6.1.5.5.7.3.9"})  # timeStamping, OCSPSigning
MAX_PEM_BYTES = 64 * 1024
_OID_KEY_USAGE, _OID_BASIC_CONSTRAINTS, _OID_EKU = "2.5.29.15", "2.5.29.19", "2.5.29.37"
_CERT_BEGIN, _CERT_END = b"-----BEGIN CERTIFICATE-----", b"-----END CERTIFICATE-----"
_KEY_MARKER = b"PRIVATE" + b" KEY"
_VERIFY_ERROR_LINE = re.compile(r"(?m)^error \d+ at ")
_VERIFY_REASONS: tuple[tuple[str, str], ...] = (
    ("certificate has expired", "PKI_CERT_EXPIRED"),
    ("certificate is not yet valid", "PKI_CERT_NOT_YET_VALID"),
    ("unable to get local issuer certificate", "PKI_UNTRUSTED_CA"),
    ("unable to get issuer certificate", "PKI_UNTRUSTED_CA"),
    ("self signed certificate", "PKI_UNTRUSTED_CA"),
    ("self-signed certificate", "PKI_UNTRUSTED_CA"),
    ("invalid CA certificate", "PKI_CA_INVALID"),
    ("invalid non-CA certificate", "PKI_CA_INVALID"),
    ("path length constraint exceeded", "PKI_CA_INVALID"),
    ("certificate signature failure", "PKI_SIGNATURE_INVALID"),
)


def _result(verified: bool, reason: str, **extra: Any) -> dict[str, Any]:
    return {
        "pki_chain_verified": verified,
        "pki_reason": reason,
        "signature_validated": False,
        "scope": "X.509 chain and leaf usage only; the COSE claim signature over the media is not verified here.",
        **extra,
    }


def _pem_input(name: str, raw: Any, required: bool) -> tuple[bytes | None, str]:
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    if not isinstance(raw, (bytes, bytearray)):
        return None, f"PKI_{name}_NOT_BYTES"
    data = bytes(raw).strip()
    if not data:
        return (None, f"PKI_{name}_REQUIRED") if required else (b"", "")
    if len(data) > MAX_PEM_BYTES:
        return None, f"PKI_{name}_TOO_LARGE"
    if _KEY_MARKER in data:
        return None, f"PKI_{name}_CONTAINS_KEY_MATERIAL"
    if _CERT_BEGIN not in data:
        return None, f"PKI_{name}_NOT_PEM_CERTIFICATE"
    return data + b"\n", ""


def _single_cert_der(pem: bytes) -> bytes | None:
    """DER of the only PEM block in `pem`; None for zero or several blocks, or a body that is not strict base64."""
    if pem.count(b"-----BEGIN ") != 1 or pem.count(_CERT_END) != 1:
        return None
    body = pem.split(_CERT_BEGIN, 1)[1].split(_CERT_END, 1)[0]
    try:
        return base64.b64decode(b"".join(body.split()), validate=True) or None
    except (binascii.Error, ValueError):
        return None


def _pem_from_der(der: bytes) -> bytes:
    b64 = base64.b64encode(der)
    return b"\n".join([_CERT_BEGIN, *(b64[i : i + 64] for i in range(0, len(b64), 64)), _CERT_END]) + b"\n"


def _der_items(buf: bytes) -> list[tuple[int, bytes]]:
    """Split concatenated DER elements into `(tag, content)`; ValueError on truncation, high tags or long lengths."""
    items: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(buf):
        if pos + 2 > len(buf) or buf[pos] & 0x1F == 0x1F:
            raise ValueError("DER_MALFORMED")
        tag, length, pos = buf[pos], buf[pos + 1], pos + 2
        if length & 0x80:
            count = length & 0x7F
            if not 1 <= count <= 4 or pos + count > len(buf):
                raise ValueError("DER_MALFORMED")
            length, pos = int.from_bytes(buf[pos : pos + count], "big"), pos + count
        if pos + length > len(buf):
            raise ValueError("DER_MALFORMED")
        items.append((tag, buf[pos : pos + length]))
        pos += length
    return items


def _only(buf: bytes, tag: int) -> bytes:
    items = _der_items(buf)
    if len(items) != 1 or items[0][0] != tag:
        raise ValueError("DER_UNEXPECTED_SHAPE")
    return items[0][1]


def _oid(raw: bytes) -> str:
    arcs, value = [], 0
    for byte in raw:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    if not arcs or raw[-1] & 0x80:
        raise ValueError("DER_BAD_OID")
    head = min(arcs[0] // 40, 2)
    return ".".join(str(a) for a in (head, arcs[0] - 40 * head, *arcs[1:]))


def _der_time(tag: int, raw: bytes) -> str:
    text = raw.decode("ascii")
    if tag == 0x17 and len(text) == 13:  # UTCTime: RFC 5280 maps YY >= 50 to 19YY
        text = ("19" if int(text[:2]) >= 50 else "20") + text
    if tag not in (0x17, 0x18) or len(text) != 15 or not text.endswith("Z"):
        raise ValueError("DER_BAD_TIME")
    return f"{text[:4]}-{text[4:6]}-{text[6:8]}T{text[8:10]}:{text[10:12]}:{text[12:14]}Z"


def _leaf_profile(der: bytes) -> dict[str, Any]:
    """KeyUsage, EKU, BasicConstraints and validity read from the leaf's `tbsCertificate`; ValueError when malformed."""
    tbs = _der_items(_only(der, 0x30))
    if len(tbs) != 3 or tbs[0][0] != 0x30:
        raise ValueError("DER_NOT_A_CERTIFICATE")
    fields = _der_items(tbs[0][1])
    body = fields[1:] if fields and fields[0][0] == 0xA0 else fields  # serial, signature, issuer, validity, ...
    validity = _der_items(body[3][1]) if len(body) >= 6 and body[3][0] == 0x30 else []
    if len(validity) != 2:
        raise ValueError("DER_BAD_VALIDITY")
    ext: dict[str, bytes] = {}
    for tag, wrapped in fields:
        if tag != 0xA3:
            continue
        for ext_tag, ext_body in _der_items(_only(wrapped, 0x30)):
            parts = _der_items(ext_body)
            if ext_tag != 0x30 or len(parts) not in (2, 3) or parts[0][0] != 0x06 or parts[-1][0] != 0x04:
                raise ValueError("DER_BAD_EXTENSION")
            oid = _oid(parts[0][1])
            if oid in ext:
                raise ValueError("DER_DUPLICATE_EXTENSION")
            ext[oid] = parts[-1][1]
    ku = _der_items(ext.get(_OID_KEY_USAGE, b""))
    bc = _der_items(_only(ext[_OID_BASIC_CONSTRAINTS], 0x30)) if _OID_BASIC_CONSTRAINTS in ext else []
    eku_items = _der_items(_only(ext[_OID_EKU], 0x30)) if _OID_EKU in ext else []
    if any(tag != 0x06 for tag, _ in eku_items):  # KeyPurposeId is an OID; openssl also refuses this, but reports an untrusted chain
        raise ValueError("DER_BAD_EKU")
    eku = {_oid(v) for _, v in eku_items}
    return {
        "key_usage_digital_signature": len(ku) == 1 and ku[0][0] == 0x03 and len(ku[0][1]) >= 2 and bool(ku[0][1][1] & 0x80),
        "eku_document_signing": DOCUMENT_SIGNING_EKU_OID in eku,
        "eku_claim_signing": CLAIM_SIGNING_EKU_OID in eku,
        "eku_any_present": _ANY_EKU_OID in eku,
        "eku_other_purposes": sorted(eku & _OTHER_PURPOSE_EKU_OIDS),
        "leaf_is_ca": bool(bc) and bc[0][0] == 0x01 and bc[0][1] != b"\x00",
        "not_before": _der_time(*validity[0]),
        "not_after": _der_time(*validity[1]),
    }


def _write_private(tdir: Path, name: str, data: bytes) -> Path:
    path = tdir / name
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:  # O_EXCL in a fresh 0700 mkdtemp: a new regular file only this process created
        fh.write(data)
    return path


def _verify_reason(output: str) -> str:
    low = output.lower()
    for needle, code in _VERIFY_REASONS:
        if needle.lower() in low:
            return code
    return "PKI_CHAIN_VERIFY_FAILED"


def verify_c2pa_certificate_chain(
    leaf_pem: bytes,
    chain_pem: bytes = b"",
    trust_roots_pem: bytes = b"",
    *,
    require_document_signing_eku: bool = True,
) -> dict[str, Any]:
    """Verify `leaf_pem` (+ `chain_pem` intermediates) to `trust_roots_pem`; refuse on any failed check."""
    leaf, err = _pem_input("LEAF", leaf_pem, True)
    if leaf is None:
        return _result(False, err)
    chain, err = _pem_input("CHAIN", chain_pem, False)
    if chain is None:
        return _result(False, err)
    roots, err = _pem_input("TRUST_ROOTS", trust_roots_pem, True)
    if roots is None:
        return _result(False, "PKI_TRUST_ANCHORS_REQUIRED" if err.endswith("_REQUIRED") else err)
    leaf_der = _single_cert_der(leaf)
    if leaf_der is None:
        return _result(False, "PKI_LEAF_NOT_SINGLE_CERTIFICATE")
    try:
        usage = _leaf_profile(leaf_der)
    except (ValueError, IndexError):
        return _result(False, "PKI_LEAF_UNPARSEABLE")
    try:
        with tempfile.TemporaryDirectory(prefix="c2pa-pki-") as tmp:
            tdir = Path(tmp)  # mkdtemp is already 0700
            args = ["verify", "-x509_strict", "-trusted", str(_write_private(tdir, "roots.pem", roots))]
            if chain:
                args += ["-untrusted", str(_write_private(tdir, "chain.pem", chain))]
            args.append(str(_write_private(tdir, "leaf.pem", _pem_from_der(leaf_der))))
            ver = subprocess.run([resolve_openssl_binary(), *args], env=clean_subproc_env(tdir), capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return _result(False, f"PKI_OPENSSL_UNAVAILABLE:{type(exc).__name__}")
    output = ver.stdout + ver.stderr
    if ver.returncode != 0 or not ver.stdout.strip().endswith(": OK") or _VERIFY_ERROR_LINE.search(output):
        return _result(False, _verify_reason(output))
    if usage["leaf_is_ca"]:
        return _result(False, "PKI_LEAF_IS_CA", **usage)
    if not usage["key_usage_digital_signature"]:
        return _result(False, "PKI_KEY_USAGE_DIGITAL_SIGNATURE_MISSING", **usage)
    if usage["eku_any_present"]:  # §14.5.1.1: "shall not be present", whatever the caller requires
        return _result(False, "PKI_EKU_ANY_PRESENT", **usage)
    if usage["eku_other_purposes"]:  # §14.5.1.2: one of claim signing, time-stamping, OCSP signing per certificate
        return _result(False, "PKI_EKU_TIMESTAMP_OR_OCSP_PRESENT", **usage)
    if require_document_signing_eku and not (usage["eku_document_signing"] or usage["eku_claim_signing"]):  # either signer EKU
        return _result(False, "PKI_EKU_DOCUMENT_SIGNING_MISSING", **usage)
    return _result(True, "PKI_CHAIN_VERIFIED", **usage)


__all__ = ["CLAIM_SIGNING_EKU_OID", "DOCUMENT_SIGNING_EKU_OID", "MAX_PEM_BYTES", "verify_c2pa_certificate_chain"]
