"""
Strict RFC 8785 JSON Canonicalization Scheme (JCS), RFC 3161 ASN.1 DER TimeStampReq Builder (`F54`) and a
bounds-checked DER `TimeStampResp` structure verifier.

`verify_rfc3161_timestamp_response_der` checks PKIStatus, the CMS `SignedData` / `TSTInfo` structure, the SHA-256
message imprint, the nonce, and that the signed-attributes `messageDigest` equals SHA-256 of the `TSTInfo`. It does
NOT verify the TSA's CMS signature or certificate chain; the result reports `cms_signature_verified: False`.
"""

from __future__ import annotations

import hashlib, hmac, math, re  # noqa: E401
from decimal import Decimal
from typing import Any

inferred_anger_or_yelling: bool = False

SHA256_OID_DER = bytes.fromhex("0609608648016503040201")
MAX_SAFE_JS_INT = (1 << 53) - 1


def _encode_der_length(length: int) -> bytes:
    if length < 0:
        raise ValueError("DER length must be non-negative")
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _encode_der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _encode_der_length(len(value)) + value


def _encode_der_integer(val: int) -> bytes:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise ValueError("DER integer must be a non-negative int")
    if val == 0:
        return b"\x02\x01\x00"
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _encode_der_tlv(0x02, raw)


def _escape_jcs_string(s: str) -> str:
    out = ['"']
    for ch in s:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise ValueError(f"RFC 8785 forbids lone UTF-16 surrogate U+{cp:04X}")
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif cp == 0x08:
            out.append("\\b")
        elif cp == 0x09:
            out.append("\\t")
        elif cp == 0x0A:
            out.append("\\n")
        elif cp == 0x0C:
            out.append("\\f")
        elif cp == 0x0D:
            out.append("\\r")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _format_jcs_float(value: float) -> str:
    """Format finite non-zero IEEE-754 float per ECMA-262 §7.1.12.1 / RFC 8785 §3.2.2.3."""
    sign_prefix = "-" if value < 0.0 else ""
    _, dig_tup, exp_val = Decimal(repr(abs(value))).as_tuple()
    exp = int(exp_val)
    raw_digits = "".join(str(d) for d in dig_tup)
    n = len(raw_digits) + exp
    digits = raw_digits.rstrip("0") or "0"
    k = len(digits)
    if k <= n <= 21:
        body = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + ("0" * (-n)) + digits
    else:
        mant = digits[0] if k == 1 else f"{digits[0]}.{digits[1:]}"
        sci_exp = n - 1
        sign_e = "+" if sci_exp >= 0 else "-"
        body = f"{mant}e{sign_e}{abs(sci_exp)}"
    return sign_prefix + body


def canonicalize_rfc8785_strict(value: Any) -> str:
    """
    RFC 8785 JSON Canonicalization Scheme (JCS):
    - Enforces `str` object member keys, validates lone UTF-16 surrogates BEFORE UTF-16BE sort,
      sorts object keys lexicographically by UTF-16 code units, and enforces IEEE-754 safe integer
      bounds `±(2**53 - 1)` per RFC 8785 §3.2.2 / RFC 7493 I-JSON.
    """
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if not (-MAX_SAFE_JS_INT <= value <= MAX_SAFE_JS_INT):
            raise ValueError(f"RFC 8785 I-JSON safe integer range exceeded: {value}")
        return str(value)
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError("RFC 8785 forbids NaN and Infinity")
        if value == 0.0:
            return "0"
        return _format_jcs_float(value)
    if isinstance(value, str):
        return _escape_jcs_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize_rfc8785_strict(v) for v in value) + "]"
    if isinstance(value, dict):
        validated_pairs: list[tuple[str, str, Any]] = []
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"RFC 8785 object member keys must be str, got {type(k).__name__}")
            escaped_k = _escape_jcs_string(k)
            validated_pairs.append((k, escaped_k, v))
        sorted_items = sorted(validated_pairs, key=lambda item: item[0].encode("utf-16-be"))
        return "{" + ",".join(f"{esc_k}:{canonicalize_rfc8785_strict(v)}" for _, esc_k, v in sorted_items) + "}"
    raise TypeError(f"Unsupported type for RFC 8785 JCS: {type(value).__name__}")


def build_rfc3161_timestamp_query_der(sha256_digest: bytes, *, nonce: int | None = None, cert_req: bool = True) -> bytes:
    """
    Build an RFC 3161 ASN.1 DER `TimeStampReq` (`.tsq`) binary payload.
    When `nonce is None` and `cert_req is True`, emits the exact canonical 59-byte DER `.tsq`.
    """
    if not isinstance(sha256_digest, (bytes, bytearray)):
        raise TypeError(f"SHA-256 digest must be bytes, got {type(sha256_digest).__name__}")
    digest_bytes = bytes(sha256_digest)
    if len(digest_bytes) != 32:
        raise ValueError(f"SHA-256 digest must be 32 bytes, got {len(digest_bytes)}")
    if isinstance(nonce, bool) or (nonce is not None and not isinstance(nonce, int)):
        raise TypeError("RFC 3161 nonce must be an int or None")
    if nonce is not None and nonce < 0:
        raise ValueError("RFC 3161 nonce must be non-negative")
    if not isinstance(cert_req, bool):
        raise TypeError("RFC 3161 cert_req must be bool")
    version_der = _encode_der_integer(1)
    alg_id_der = _encode_der_tlv(0x30, SHA256_OID_DER + b"\x05\x00")
    hashed_msg_der = _encode_der_tlv(0x04, digest_bytes)
    msg_imprint_der = _encode_der_tlv(0x30, alg_id_der + hashed_msg_der)
    parts = [version_der, msg_imprint_der]
    if nonce is not None:
        parts.append(_encode_der_integer(nonce))
    if cert_req:
        parts.append(b"\x01\x01\xff")
    return _encode_der_tlv(0x30, b"".join(parts))


OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
MAX_TSR_BYTES = 65536
_GENTIME_RE = re.compile(r"\A[0-9]{14}(\.[0-9]{1,9})?Z\Z")


class DerError(ValueError):
    """Raised for malformed, truncated, or non-minimal DER input."""


def der_read_tlv(buf: bytes, pos: int, end: int) -> tuple[int, int, int, int]:
    """Read one DER TLV inside `buf[pos:end]`; return (tag, value_start, value_end, next_pos). Bounds-checked."""
    if pos + 2 > end or end > len(buf):
        raise DerError("DER_TRUNCATED_HEADER")
    tag, first, pos = buf[pos], buf[pos + 1], pos + 2
    if tag & 0x1F == 0x1F:
        raise DerError("DER_HIGH_TAG_NUMBER_UNSUPPORTED")
    length, n = (first, 0) if first < 0x80 else (0, first & 0x7F)
    if first >= 0x80:
        raw = buf[pos:pos + n]
        if n == 0 or n > 4 or pos + n > end or raw[0] == 0 or (n == 1 and raw[0] < 0x80):
            raise DerError("DER_LENGTH_INVALID")
        length, pos = int.from_bytes(raw, "big"), pos + n
    if pos + length > end:
        raise DerError("DER_VALUE_OVERRUNS_PARENT")
    return tag, pos, pos + length, pos + length


def der_children(buf: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    """Return (tag, value_start, value_end) for each direct child of a constructed value."""
    out: list[tuple[int, int, int]] = []
    pos = start
    while pos < end and len(out) <= 4096:
        tag, vs, ve, pos = der_read_tlv(buf, pos, end)
        out.append((tag, vs, ve))
    if pos < end:
        raise DerError("DER_TOO_MANY_CHILDREN")
    return out


def der_decode_oid(raw: bytes) -> str:
    if not raw or len(raw) > 64 or raw[-1] & 0x80 or any(b == 0x80 and (i == 0 or not raw[i - 1] & 0x80) for i, b in enumerate(raw)):
        raise DerError("DER_OID_MALFORMED")
    arcs, val = [], 0
    for b in raw:
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            arcs.append(val)
            val = 0
    first = arcs[0]
    head = [0, first] if first < 40 else ([1, first - 40] if first < 80 else [2, first - 80])
    return ".".join(str(a) for a in head + arcs[1:])


def der_decode_int(raw: bytes, max_len: int = 33) -> int:
    """Minimal two's-complement INTEGER of at most `max_len` octets (33 fits a P-256 scalar with its sign octet)."""
    if not raw or len(raw) > max_len or (len(raw) > 1 and ((raw[0] == 0 and raw[1] < 0x80) or (raw[0] == 0xFF and raw[1] >= 0x80))):
        raise DerError("DER_INTEGER_MALFORMED")
    return int.from_bytes(raw, "big", signed=True)


def _expect(buf: bytes, node: tuple[int, int, int], tag: int, what: str) -> tuple[int, int]:
    if node[0] != tag:
        raise DerError(f"DER_UNEXPECTED_TAG:{what}:0x{node[0]:02x}")
    return node[1], node[2]


def _seq(buf: bytes, node: tuple[int, int, int], what: str) -> list[tuple[int, int, int]]:
    return der_children(buf, *_expect(buf, node, 0x30, what))


def _oid_at(buf: bytes, node: tuple[int, int, int], what: str) -> str:
    return der_decode_oid(buf[slice(*_expect(buf, node, 0x06, what))])


def _parse_tst_info(tst: bytes) -> dict[str, Any]:
    tag, vs, ve, nxt = der_read_tlv(tst, 0, len(tst))
    if tag != 0x30 or nxt != len(tst):
        raise DerError("TSTINFO_NOT_A_SINGLE_SEQUENCE")
    kids = der_children(tst, vs, ve)
    if len(kids) < 5:  # version, policy, messageImprint, serialNumber, genTime are mandatory
        raise DerError("TSTINFO_TRUNCATED")
    if kids[1][0] != 0x06:
        raise DerError("TSTINFO_POLICY_OID_MISSING")
    version = der_decode_int(tst[slice(*_expect(tst, kids[0], 0x02, "version"))])
    policy = _oid_at(tst, kids[1], "policy")
    imprint = _seq(tst, kids[2], "messageImprint")
    alg = _seq(tst, imprint[0], "hashAlgorithm")
    hash_oid = _oid_at(tst, alg[0], "hashAlgorithm.oid")
    hashed = tst[slice(*_expect(tst, imprint[1], 0x04, "hashedMessage"))]
    serial = der_decode_int(tst[slice(*_expect(tst, kids[3], 0x02, "serialNumber"))])  # RFC 3161 2.4.2: >= 160 bits must be handled; 33 octets fits 256
    gen_time = tst[slice(*_expect(tst, kids[4], 0x18, "genTime"))].decode("ascii", errors="replace")
    nonce = next((der_decode_int(tst[n[1]:n[2]]) for n in kids[5:] if n[0] == 0x02), None)
    return {"version": version, "policy_oid": policy, "hash_oid": hash_oid, "hashed_message": hashed, "serial_number": serial, "gen_time": gen_time, "nonce": nonce}


def _signed_attrs_message_digest(buf: bytes, signer_infos: tuple[int, int, int]) -> bytes | None:
    infos = der_children(buf, *_expect(buf, signer_infos, 0x31, "signerInfos"))
    if len(infos) != 1:
        raise DerError("CMS_EXPECTED_EXACTLY_ONE_SIGNER_INFO")
    attrs = next((f for f in _seq(buf, infos[0], "signerInfo") if f[0] == 0xA0), (0, 0, 0))
    for attr in der_children(buf, attrs[1], attrs[2]):
        parts = _seq(buf, attr, "attribute")
        if len(parts) == 2 and _oid_at(buf, parts[0], "attr.oid") == OID_MESSAGE_DIGEST:
            vals = der_children(buf, *_expect(buf, parts[1], 0x31, "attr.values"))
            if len(vals) == 1:
                return buf[slice(*_expect(buf, vals[0], 0x04, "messageDigest"))]
    return None


def verify_rfc3161_timestamp_response_der(tsr_der: bytes, expected_sha256: bytes, *, expected_nonce: int | None = None) -> dict[str, Any]:
    """Fail-closed structural verification of an RFC 3161 `TimeStampResp`. `ok` never implies a CMS signature check."""
    out: dict[str, Any] = {"ok": False, "cms_signature_verified": False, "reason": ""}
    try:
        if not isinstance(tsr_der, (bytes, bytearray)) or not isinstance(expected_sha256, (bytes, bytearray)) or len(expected_sha256) != 32:
            raise DerError("INPUT_TYPE_INVALID")
        buf = bytes(tsr_der)
        if len(buf) > MAX_TSR_BYTES:
            raise DerError("TSR_TOO_LARGE")
        tag, vs, ve, nxt = der_read_tlv(buf, 0, len(buf))
        if tag != 0x30 or nxt != len(buf):
            raise DerError("TSR_NOT_A_SINGLE_SEQUENCE")
        top = der_children(buf, vs, ve)
        status = out["pki_status"] = der_decode_int(buf[slice(*_expect(buf, _seq(buf, top[0], "PKIStatusInfo")[0], 0x02, "status"))])
        if status not in (0, 1) or len(top) < 2:
            raise DerError(f"PKI_STATUS_REJECTED_OR_TOKEN_MISSING:{status}")
        content_info = _seq(buf, top[1], "ContentInfo")
        explicit = der_children(buf, *_expect(buf, content_info[1], 0xA0, "content[0]"))
        signed_data = _seq(buf, explicit[0], "SignedData")
        if len(signed_data) < 4:  # version, digestAlgorithms, encapContentInfo, [certificates], [crls], signerInfos
            raise DerError("CMS_SIGNED_DATA_TRUNCATED")
        encap = _seq(buf, signed_data[2], "encapContentInfo")
        if _oid_at(buf, content_info[0], "contentType") != OID_SIGNED_DATA or _oid_at(buf, encap[0], "eContentType") != OID_TST_INFO:
            raise DerError("CMS_CONTENT_TYPE_NOT_SIGNED_DATA_TSTINFO")
        e_wrap = der_children(buf, *_expect(buf, encap[1], 0xA0, "eContent[0]"))
        tst = buf[slice(*_expect(buf, e_wrap[0], 0x04, "eContent"))]
        info = _parse_tst_info(tst)
        md = _signed_attrs_message_digest(buf, signed_data[-1])
        for failed, code in (
            (info["version"] != 1, "TSTINFO_VERSION_NOT_1"),
            (info["hash_oid"] != OID_SHA256, "TSTINFO_HASH_ALGORITHM_NOT_SHA256"),
            (not hmac.compare_digest(info["hashed_message"], bytes(expected_sha256)), "TSTINFO_MESSAGE_IMPRINT_MISMATCH"),
            (info["serial_number"] < 0, "TSTINFO_SERIAL_NEGATIVE"),
            (not _GENTIME_RE.match(info["gen_time"]), "TSTINFO_GENTIME_MALFORMED"),
            (expected_nonce is not None and info["nonce"] != expected_nonce, "TSTINFO_NONCE_MISMATCH"),
            (md is None or not hmac.compare_digest(md, hashlib.sha256(tst).digest()), "CMS_SIGNED_ATTRS_MESSAGE_DIGEST_MISMATCH"),
        ):
            if failed:
                raise DerError(code)
    except (DerError, IndexError, UnicodeError, ValueError) as exc:
        out["reason"] = str(exc) if isinstance(exc, DerError) else f"DER_STRUCTURE_INVALID:{type(exc).__name__}"
        return out
    out.update({"ok": True, "serial_number": info["serial_number"], "gen_time": info["gen_time"], "nonce": info["nonce"], "policy_oid": info["policy_oid"]})
    return out


def _der_oid(dotted: str) -> bytes:
    arcs = [int(a) for a in dotted.split(".")]
    body = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        groups = [(arc >> (7 * k)) & 0x7F for k in range(max(1, (arc.bit_length() + 6) // 7) - 1, -1, -1)]
        body.extend([g | 0x80 for g in groups[:-1]] + groups[-1:])
    return _encode_der_tlv(0x06, bytes(body))


def build_synthetic_timestamp_response_der(
    message_sha256: bytes, *, serial: int = 1, gen_time: str = "20261031000000Z", nonce: int | None = None, status: int = 0, policy_oid: str = "1.3.6.1.4.1.99999.1"
) -> bytes:
    """Deterministic test fixture: a structurally valid `TimeStampResp` with a placeholder (unverifiable) signature."""
    alg = _encode_der_tlv(0x30, _der_oid(OID_SHA256) + b"\x05\x00")
    fields = [_encode_der_integer(1), _der_oid(policy_oid), _encode_der_tlv(0x30, alg + _encode_der_tlv(0x04, bytes(message_sha256))), _encode_der_integer(serial), _encode_der_tlv(0x18, gen_time.encode("ascii"))]
    if nonce is not None:
        fields.append(_encode_der_integer(nonce))
    tst = _encode_der_tlv(0x30, b"".join(fields))
    encap = _encode_der_tlv(0x30, _der_oid(OID_TST_INFO) + _encode_der_tlv(0xA0, _encode_der_tlv(0x04, tst)))
    md_attr = _encode_der_tlv(0x30, _der_oid(OID_MESSAGE_DIGEST) + _encode_der_tlv(0x31, _encode_der_tlv(0x04, hashlib.sha256(tst).digest())))
    sid = _encode_der_tlv(0x30, _encode_der_tlv(0x30, b"") + _encode_der_integer(1))
    signer = _encode_der_tlv(0x30, _encode_der_integer(1) + sid + alg + _encode_der_tlv(0xA0, md_attr) + alg + _encode_der_tlv(0x04, b"\x00" * 64))
    signed = _encode_der_tlv(0x30, _encode_der_integer(3) + _encode_der_tlv(0x31, alg) + encap + _encode_der_tlv(0x31, signer))
    token = _encode_der_tlv(0x30, _der_oid(OID_SIGNED_DATA) + _encode_der_tlv(0xA0, signed))
    status_info = _encode_der_tlv(0x30, _encode_der_integer(status))
    return _encode_der_tlv(0x30, status_info + (token if status in (0, 1) else b""))
