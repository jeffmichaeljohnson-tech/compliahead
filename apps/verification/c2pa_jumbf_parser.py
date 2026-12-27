"""Real C2PA 2.1 JUMBF, bounded CBOR, COSE_Sign1 (OpenSSL), and exclusion-range hash verifier."""

from __future__ import annotations

import base64
import hashlib
import hmac
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from apps.verification.c2pa_cbor_boxes import (  # noqa: F401 - re-exported for callers
    C2PA_ISOBMFF_UUID,
    C2PA_STORE_UUID,
    _MAX_BOXES,
    _MAX_CBOR_LEN,
    _MAX_DEPTH,
    _box_header,
    _extract_isobmff_jumbf,
    _extract_jpeg_jumbf,
    _extract_png_jumbf,
    _extract_webp_jumbf,
    decode_cbor_bounded,
    extract_c2pa_jumbf,
    parse_jumbf_boxes,
)
from apps.verification.c2pa_pki_verifier import verify_c2pa_certificate_chain
from apps.verification.cbor_codec import encode_cbor
from apps.verification.cose_spki import _encode_asn1_uint, _openssl_env, resolve_openssl_binary

inferred_anger_or_yelling: bool = False
_ALG_MAP: dict[int, tuple[str, int | None]] = {-7: ("-sha256", 64), -35: ("-sha384", 96), -36: ("-sha512", 132), -37: ("-sha256", None)}
_HASH_ALG_MAP = {"sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512}


def _der_to_pem(der: bytes) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(b64[j : j + 64] for j in range(0, len(b64), 64)) + "\n-----END CERTIFICATE-----\n"


def _p1363_to_der(sig: bytes, total_len: int) -> bytes:
    half = total_len // 2
    if len(sig) == total_len:
        body = _encode_asn1_uint(sig[:half]) + _encode_asn1_uint(sig[half:])
        return bytes([0x30, len(body)]) + body
    return sig


def _check_alg_key_match(alg: int, key_text: str) -> bool:
    if alg == -37: return "RSA" in key_text.upper()
    curve = {-7: "prime256v1", -35: "secp384r1", -36: "secp521r1"}.get(alg, "")
    return bool(curve) and curve in key_text


def _verify_cose_sign1(cose_bytes: bytes, claim_bytes: bytes, trust_anchors_pem: bytes, trust_reason: str) -> dict[str, Any]:
    out: dict[str, Any] = {"cose_alg": None, "cose_signature_verified": False, "pki_chain_verified": False, "pki_reason": trust_reason, "errors": []}
    cose, _ = decode_cbor_bounded(cose_bytes)
    if not isinstance(cose, list) or len(cose) != 4:
        out["errors"].append("COSE_SIGN1_INVALID_STRUCTURE"); return out
    prot_b, unprot, payload, sig = cose
    if payload is not None:
        out["errors"].append("COSE_SIGN1_NON_DETACHED_PAYLOAD_REJECTED"); return out
    if not isinstance(prot_b, (bytes, bytearray)) or not isinstance(sig, (bytes, bytearray)):
        out["errors"].append("COSE_SIGN1_FIELD_TYPE_INVALID"); return out
    prot, _ = decode_cbor_bounded(bytes(prot_b))
    if not isinstance(prot, dict):
        out["errors"].append("COSE_PROTECTED_HEADER_NOT_MAP"); return out
    alg = prot.get(1)
    out["cose_alg"] = alg if isinstance(alg, int) else None
    spec = _ALG_MAP.get(alg) if isinstance(alg, int) else None
    if spec is None: out["errors"].append(f"COSE_UNSUPPORTED_ALG:{alg}"); return out
    dgst_flag, p1363_len = spec
    x5 = prot.get(33) or (unprot.get(33) if isinstance(unprot, dict) else None)
    certs = [bytes(x5)] if isinstance(x5, (bytes, bytearray)) else ([bytes(c) for c in x5 if isinstance(c, (bytes, bytearray))] if isinstance(x5, list) else [])
    if not certs: out["errors"].append("COSE_X5CHAIN_MISSING"); return out
    leaf_pem, chain_pem = _der_to_pem(certs[0]), "".join(_der_to_pem(c) for c in certs[1:])
    if trust_anchors_pem:
        pki = verify_c2pa_certificate_chain(leaf_pem, chain_pem, trust_anchors_pem)
        out["pki_chain_verified"], out["pki_reason"] = pki.get("pki_chain_verified") is True, str(pki.get("pki_reason", "PKI_VERIFY_FAILED"))
    sig_struct = encode_cbor(["Signature1", bytes(prot_b), b"", claim_bytes])
    sig_der = _p1363_to_der(bytes(sig), p1363_len) if p1363_len else bytes(sig)
    ossl = resolve_openssl_binary()
    with tempfile.TemporaryDirectory(prefix="c2pa-v-") as td:
        d = Path(td); d.chmod(0o700)
        leaf_p, pub_p, msg_p, sig_p = d / "leaf.pem", d / "pub.pem", d / "msg.bin", d / "sig.der"
        leaf_p.write_text(leaf_pem, encoding="utf-8"); msg_p.write_bytes(sig_struct); sig_p.write_bytes(sig_der)
        env = _openssl_env(d)
        pk = subprocess.run([ossl, "x509", "-in", str(leaf_p), "-pubkey", "-noout"], capture_output=True, text=True, timeout=10, env=env)
        if pk.returncode != 0 or "PUBLIC KEY" not in pk.stdout:
            out["errors"].append("OPENSSL_EXTRACT_PUBKEY_FAILED"); return out
        pub_p.write_text(pk.stdout, encoding="utf-8")
        kt = subprocess.run([ossl, "pkey", "-pubin", "-in", str(pub_p), "-text", "-noout"], capture_output=True, text=True, timeout=10, env=env)
        if kt.returncode != 0 or not _check_alg_key_match(alg, kt.stdout):
            out["errors"].append("COSE_ALG_KEY_TYPE_MISMATCH"); return out
        cmd = [ossl, "dgst", dgst_flag, "-verify", str(pub_p), "-signature", str(sig_p)] + (["-sigopt", "rsa_padding_mode:pss"] if alg == -37 else []) + [str(msg_p)]
        vr = subprocess.run(cmd, capture_output=True, text=True, timeout=10, env=env)
        out["cose_signature_verified"] = vr.returncode == 0
        if not out["cose_signature_verified"]: out["errors"].append("COSE_SIGNATURE_INVALID")
    return out


def _verify_data_hash(raw: bytes, hash_cbor: bytes) -> tuple[bool, str]:
    hdoc, _ = decode_cbor_bounded(hash_cbor)
    if not isinstance(hdoc, dict):
        return False, "HASH_DATA_NOT_MAP"
    hash_fn = _HASH_ALG_MAP.get(str(hdoc.get("alg") or "sha256").lower())
    expected, excls = hdoc.get("hash"), hdoc.get("exclusions")
    if hash_fn is None or not isinstance(expected, (bytes, bytearray)) or not isinstance(excls, list):
        return False, "HASH_DATA_FIELDS_INVALID"
    spans: list[tuple[int, int]] = []
    for e in excls:
        s, ln = (e.get("start"), e.get("length")) if isinstance(e, dict) else (None, None)
        if not isinstance(s, int) or not isinstance(ln, int) or s < 0 or ln < 0 or s + ln > len(raw):
            return False, "HASH_EXCLUSION_OUT_OF_RANGE"
        spans.append((s, s + ln))
    h, pos, hashed = hash_fn(), 0, 0
    for s, e in sorted(spans):
        if s > pos:
            h.update(raw[pos:s]); hashed += s - pos
        pos = max(pos, e)
    if pos < len(raw):
        h.update(raw[pos:]); hashed += len(raw) - pos
    return (False, "HASH_EXCLUDES_ENTIRE_FILE") if hashed == 0 else ((True, "") if hmac.compare_digest(h.digest(), bytes(expected)) else (False, "DATA_HASH_MISMATCH"))


def verify_c2pa_media(raw: bytes, *, trust_anchors_pem: bytes = b"", trust_anchors_reason: str = "PKI_TRUST_ANCHORS_NOT_CONFIGURED") -> dict[str, Any]:
    """Parse and cryptographically verify a C2PA 2.1 media asset (JPEG, PNG, WebP, ISO BMFF)."""
    fmt, jumbf = extract_c2pa_jumbf(raw)
    res: dict[str, Any] = {
        "container_format": fmt, "jumbf_present": False, "claim_generator": "", "assertion_labels": [],
        "cose_alg": None, "cose_signature_verified": False, "data_hash_verified": False,
        "claim_assertion_hash_verified": False, "signature_validated": False,
        "pki_chain_verified": False, "pki_reason": trust_anchors_reason, "verification_errors": [],
    }
    if not jumbf:
        return res
    try:
        nodes = parse_jumbf_boxes(jumbf)
    except ValueError as exc:
        res["verification_errors"].append(str(exc))
        return res
    boxes: dict[str, dict[str, Any]] = {}
    def _collect(items: list[dict[str, Any]]) -> None:
        for item in items:
            if item["type"] == b"jumb":
                if item["label"]: boxes[item["label"]] = item
                _collect(item["children"])
    _collect(nodes)
    claim_lbl = next((k for k in boxes if k in ("c2pa.claim.v2", "c2pa.claim")), "")
    if not claim_lbl or "c2pa.signature" not in boxes:
        res["verification_errors"].append("C2PA_CLAIM_OR_SIGNATURE_MISSING")
        return res
    res["jumbf_present"] = True
    res["assertion_labels"] = sorted(k for k in boxes if k.startswith("c2pa.") and k not in ("c2pa", claim_lbl, "c2pa.signature", "c2pa.assertions"))
    try:
        claim_cbor = next(k["body"] for k in boxes[claim_lbl]["children"] if k["type"] == b"cbor")
        sig_cbor = next(k["body"] for k in boxes["c2pa.signature"]["children"] if k["type"] in (b"c2cs", b"cbor"))
        claim_doc, _ = decode_cbor_bounded(claim_cbor)
        cgi = claim_doc.get("claim_generator_info") if isinstance(claim_doc, dict) else None
        res["claim_generator"] = f"{cgi.get('name', '')}/{cgi.get('version', '')}".strip("/") if isinstance(cgi, dict) else (str(claim_doc.get("claim_generator", ""))[:128] if isinstance(claim_doc, dict) else "")
        cose = _verify_cose_sign1(sig_cbor, claim_cbor, trust_anchors_pem, trust_anchors_reason)
        res.update({k: cose[k] for k in ("cose_alg", "cose_signature_verified", "pki_chain_verified", "pki_reason")})
        res["verification_errors"].extend(cose["errors"])
        if "c2pa.hash.data" in boxes:
            hd_node = boxes["c2pa.hash.data"]
            hd_ok, hd_err = _verify_data_hash(raw, next(k["body"] for k in hd_node["children"] if k["type"] == b"cbor"))
            res["data_hash_verified"] = hd_ok
            if hd_err: res["verification_errors"].append(hd_err)
            refs = (claim_doc.get("created_assertions") or claim_doc.get("assertions") or []) if isinstance(claim_doc, dict) else []
            hd_ref = next((a for a in refs if isinstance(a, dict) and "hash.data" in str(a.get("url", ""))), None)
            if hd_ref and isinstance(hd_ref.get("hash"), (bytes, bytearray)):
                res["claim_assertion_hash_verified"] = hmac.compare_digest(hashlib.sha256(hd_node["body"]).digest(), bytes(hd_ref["hash"]))
                if not res["claim_assertion_hash_verified"]: res["verification_errors"].append("CLAIM_ASSERTION_HASH_MISMATCH")
        else:
            res["verification_errors"].append("HASH_DATA_ASSERTION_MISSING")
    except (StopIteration, ValueError, OSError, subprocess.SubprocessError) as exc:
        res["verification_errors"].append(f"C2PA_VERIFY_ERROR:{exc}")
    anchors_unconfigured = (not trust_anchors_pem) and (trust_anchors_reason == "PKI_TRUST_ANCHORS_NOT_CONFIGURED")
    pki_ok = True if anchors_unconfigured else res["pki_chain_verified"]
    res["signature_validated"] = bool(res["cose_signature_verified"] and res["data_hash_verified"] and res["claim_assertion_hash_verified"] and pki_ok)
    return res
