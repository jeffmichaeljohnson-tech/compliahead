"""
Nomos-42 Pure-Python NIST P-256 (secp256r1) ECDSA-SHA256 Verifier & Authority Pin Primitives (`engine/p256_verify.py`).
Stdlib only (`int`, `pow`, `hashlib.sha256`): verification needs the authority public key, never the private key.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
from pathlib import Path
from typing import Any, Callable

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_HEX = frozenset("0123456789abcdefABCDEF")
AUTHORITY_PUB_FIELDS = ("alg", "qx", "qy", "key_id", "store")

def parse_hex_int(value: object, max_digits: int = 64) -> int | None:
    return int(value, 16) if isinstance(value, str) and 0 < len(value) <= max_digits and set(value) <= _HEX else None

def is_on_curve(x: int, y: int) -> bool:
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0

def _add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None or p2 is None:
        return p2 if p1 is None else p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P

def _shamir(u1: int, g: tuple[int, int], u2: int, q: tuple[int, int]) -> tuple[int, int] | None:
    gq, acc = _add(g, q), None
    for i in range(max(u1.bit_length(), u2.bit_length()) - 1, -1, -1):
        acc = _add(acc, acc)
        b1, b2 = (u1 >> i) & 1, (u2 >> i) & 1
        acc = _add(acc, gq) if (b1 and b2) else (_add(acc, g) if b1 else (_add(acc, q) if b2 else acc))
    return acc

def _mul(k: int, pt: tuple[int, int]) -> tuple[int, int] | None:
    return _shamir(k, pt, 0, pt)

def p256_key_id(qx_hex: str, qy_hex: str) -> str:
    qx, qy = parse_hex_int(qx_hex), parse_hex_int(qy_hex)
    if qx is None or qy is None:
        raise ValueError("P256_PUBKEY_MALFORMED")
    return hashlib.sha256(qx.to_bytes(32, "big") + qy.to_bytes(32, "big")).hexdigest()[:32]

def is_valid_public_key(qx_hex: object, qy_hex: object) -> bool:
    qx, qy = parse_hex_int(qx_hex), parse_hex_int(qy_hex)
    return qx is not None and qy is not None and is_on_curve(qx, qy)

def verify_p256_sha256(qx_hex: object, qy_hex: object, message: bytes, r_hex: object, s_hex: object) -> bool:
    qx, qy, r, s = parse_hex_int(qx_hex), parse_hex_int(qy_hex), parse_hex_int(r_hex), parse_hex_int(s_hex)
    if qx is None or qy is None or r is None or s is None or not isinstance(message, (bytes, bytearray)) or not is_on_curve(qx, qy) or not (1 <= r < N and 1 <= s < N):
        return False
    e, w = int.from_bytes(hashlib.sha256(bytes(message)).digest(), "big"), pow(s, -1, N)
    pt = _shamir(e * w % N, (GX, GY), r * w % N, (qx, qy))
    return pt is not None and pt[0] % N == r

def normalize_authority_pub(doc: Any) -> dict[str, str]:
    if not isinstance(doc, dict) or doc.get("alg") != "ES256" or not is_valid_public_key(doc.get("qx"), doc.get("qy")):
        raise ValueError("RED_FLAG_AUTHORITY_PUBKEY_INVALID")
    qx, qy = f"{int(doc['qx'], 16):064x}", f"{int(doc['qy'], 16):064x}"
    if doc.get("key_id") != p256_key_id(qx, qy):
        raise ValueError("RED_FLAG_AUTHORITY_PUBKEY_INVALID: key_id mismatch")
    return {"alg": "ES256", "qx": qx, "qy": qy, "key_id": doc["key_id"], "store": str(doc.get("store", ""))}

def write_authority_pub(pub_path: Path, pub: dict[str, str]) -> None:
    if os.path.lexists(pub_path):
        raise PermissionError("NOMOS_AUTHORITY_ALREADY_ENROLLED")
    tmp = pub_path.with_name(f".{pub_path.name}.{secrets.token_hex(6)}")
    tmp.write_text(json.dumps({k: pub[k] for k in AUTHORITY_PUB_FIELDS}, indent=2, sort_keys=True), encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, pub_path)

def authority_message(domain: str, key_id: str, *fields: object) -> bytes:
    return "|".join([f"NOMOS42-{domain}-P256-v1", key_id, *(str(f) for f in fields)]).encode("utf-8")

def verify_authority_sig(pub: dict[str, str] | None, message: bytes, sig: object) -> bool:
    if not pub or pub.get("alg") != "ES256" or not isinstance(sig, str) or sig.count(":") != 1:
        return False
    r_hex, s_hex = sig.split(":")
    return verify_p256_sha256(pub["qx"], pub["qy"], message, r_hex, s_hex)

def require_authority_signer(pub: dict[str, str] | None, signer: Callable[[bytes], str] | None) -> None:
    if pub is not None and signer is None:
        raise PermissionError("NOMOS_AUTHORITY_SIGNER_REQUIRED: fim_authority_pub.json is enrolled; sign via the human CLI")

def sign_with_authority(pub: dict[str, str] | None, signer: Callable[[bytes], str] | None, message: bytes) -> str:
    require_authority_signer(pub, signer)
    try:
        r_raw, s_raw = str(signer(message)).strip().split(":")  # type: ignore[misc]
        sig = f"{int(r_raw, 16):064x}:{int(s_raw, 16):064x}"
    except (ValueError, TypeError) as exc:
        raise PermissionError("NOMOS_AUTHORITY_SIGNATURE_INVALID: malformed signer output") from exc
    if not verify_authority_sig(pub, message, sig):
        raise PermissionError("NOMOS_AUTHORITY_SIGNATURE_INVALID: signature does not verify against fim_authority_pub.json")
    return sig

def anchor_authority_fields(anchor_path: Path, pub: dict[str, str] | None, signer: Callable[[bytes], str] | None, seq_no: int, chain_hash: str, merkle_root: str) -> dict[str, str]:
    if pub is None:
        return {}
    msg = authority_message("ANCHOR", pub.get("key_id", ""), seq_no, chain_hash, merkle_root)
    if signer is None:
        try:
            prior = json.loads(anchor_path.read_text(encoding="utf-8")).get("anchor_p256_sig")
        except (OSError, ValueError, AttributeError):
            prior = None
        if verify_authority_sig(pub, msg, prior):
            return {"authority_key_id": pub["key_id"], "anchor_p256_sig": str(prior)}
    return {"authority_key_id": pub["key_id"], "anchor_p256_sig": sign_with_authority(pub, signer, msg)}
