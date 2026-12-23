"""Auditor Binder Verifier (`apps/autopilot/binder_verifier.py`): per-file SHA-256 against manifest, read-only WORM chain and
RFC 6962 Merkle recomputation (`worm_ledger.sqlite3` or `WORM_CHAIN_SNAPSHOT.json`), WORM tip binding and section presence across
every ISO/IEC 42001, EU AI Act, GDPR and OSCAL deliverable, plus full P-256 `(qx, qy)` + `key_id` signature verification when
pinned (`authority_pub`, `expected_key_id`, or `fim_authority_pub.json`). `conformity` stays NOT CLAIMED until human attestation."""

from __future__ import annotations

import base64, binascii, hashlib, hmac, io, json, os, sqlite3, struct, zipfile, zlib  # noqa: E401
from contextlib import closing
from pathlib import Path
from typing import Any

from apps.autopilot.project_evidence import FORMAT, compare_history, section_checks
from apps.autopilot.binder_templates import reported_scan_counts, MANIFEST_SIGNATURE_DOMAIN, MANIFEST_SIGNATURE_NAME, MAX_WORM_SNAPSHOT_BYTES, RFC3161_TOKEN_NAME, WORM_SNAPSHOT_FORMAT, WORM_SNAPSHOT_NAME
from arena.jcs_and_tsa import DerError, der_children, der_decode_int, der_read_tlv, verify_rfc3161_timestamp_response_der
from engine.ledger_verify import compute_rfc6962_merkle_root, load_authority_pub
from engine.p256_verify import p256_key_id, verify_p256_sha256

inferred_anger_or_yelling: bool = False

CONFORMITY_BANNER = "Conformity: NOT CLAIMED until human attestation"
MAX_ZIP_ENTRIES = 64
MAX_ZIP_TOTAL_BYTES = 32 * 1024 * 1024
MANIFEST_NAME = "MANIFEST_SHA256.json"
DATA_DIR_NAME = ".nomos42_data"  # fixed, as in engine.integrity_ledger; never redirected by workspace config
ALLOWLISTED_EXTRA_ENTRIES = frozenset({MANIFEST_NAME, WORM_SNAPSHOT_NAME, MANIFEST_SIGNATURE_NAME, RFC3161_TOKEN_NAME})
_HEX64 = frozenset("0123456789abcdef")
_ROW_FIELDS = ("seq_no", "timestamp_ns", "event_type", "prev_chain_hash", "merkle_root", "records_json", "chain_hash")

CLAUSE_CHECKS: tuple[dict[str, Any], ...] = tuple({"framework": f, "filename": n, "required_paths": tuple(ps)} for f, n, *ps in (
    ("ISO/IEC 42001", "03_ISO_42001_SOA_AND_READINESS.json", "iso_42001_controls_oracle", "publish_gate_readiness", "worm_binding"),
    ("EU AI Act Annex IV", "04_EU_AI_ACT_ANNEX_IV_DOSSIER.json", "regulation", "system_information.annex_iv_technical_dossier", "system_information.qms_clauses"),
    ("GDPR Art. 30 RoPA", "01_AI_SYSTEM_INVENTORY_AND_GDPR_ROPA.json", "gdpr_ropa.controller_details", "gdpr_ropa.cross_border_transfers", "gdpr_ropa.dpia_summary", "gdpr_ropa.erasure_mechanism_art_17"),
    ("NIST OSCAL Assessment Results", "05_NIST_OSCAL_CONTINUOUS_ASSESSMENT.json", "assessment-results.metadata", "assessment-results.import-ap", "assessment-results.results"),
))


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"JSON_NON_FINITE_CONSTANT:{name}")


_DECODER = json.JSONDecoder(parse_constant=_refuse_constant)


def _load_json(raw: bytes | str) -> Any:
    """Strict JSON load shared by every site: UTF-8, no NaN/Infinity, deep nesting refused as ValueError."""
    try:
        return _DECODER.decode(raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw)
    except RecursionError as exc:
        raise ValueError("JSON_NESTING_TOO_DEEP") from exc


def _has_path(doc: Any, dotted: str) -> bool:
    node = doc
    for part in dotted.split("."):
        node = node.get(part) if isinstance(node, dict) else None
    return node not in (None, "", [], {})


def _raw_member_values(rj: str) -> list[bytes]:
    """Exact raw value substrings of a top-level ASCII JSON object with strictly ascending keys (never re-serialized)."""
    dec, out, keys, i = _DECODER, [], [], 1
    if not (rj.isascii() and rj.startswith("{") and rj.endswith("}")):
        raise ValueError("RECORDS_JSON_NOT_ASCII_OBJECT")
    while rj != "{}":
        key, colon = dec.raw_decode(rj, i) if rj[i] == '"' else (None, i)
        if not isinstance(key, str) or rj[colon] != ":" or (keys and key <= keys[-1]):
            raise ValueError("RECORDS_JSON_KEY_INVALID")
        _, end = dec.raw_decode(rj, colon + 1)
        out.append(rj[colon + 1:end].encode("ascii"))
        keys.append(key)
        if end == len(rj) - 1:
            break
        if rj[end] != ",":
            raise ValueError("RECORDS_JSON_SEPARATOR_INVALID")
        i = end + 1
    return out


def verify_chain_rows(rows: list[tuple[Any, ...]], *, check_merkle: bool) -> dict[str, Any]:
    """Recompute `chain_hash` links (and optionally RFC 6962 Merkle roots) over checkpoint rows."""
    prev = "0" * 64
    hashes: list[str] = []
    base = {"checkpoints": len(rows), "hmac_checked": False, "merkle_checked": check_merkle}
    for seq, ts_ns, event_type, prev_hash, merkle_root, records_json, chain_hash in rows:
        if prev_hash != prev:
            return {**base, "status": "BROKEN", "reason": f"PREV_HASH_MISMATCH_AT_SEQ:{seq}", "chain_hashes": []}
        payload = f"{seq}|{ts_ns}|{event_type}|{prev_hash}|{merkle_root}|{records_json}"
        if hashlib.sha256(payload.encode("utf-8")).hexdigest() != chain_hash:
            return {**base, "status": "BROKEN", "reason": f"CHAIN_HASH_MISMATCH_AT_SEQ:{seq}", "chain_hashes": []}
        if check_merkle:
            try:
                ok = compute_rfc6962_merkle_root(_raw_member_values(records_json)) == merkle_root
            except (ValueError, TypeError, IndexError, RecursionError):
                ok = False
            if not ok:
                return {**base, "status": "BROKEN", "reason": f"MERKLE_ROOT_MISMATCH_AT_SEQ:{seq}", "chain_hashes": []}
        prev = chain_hash
        hashes.append(chain_hash)
    return {**base, "status": "INTACT" if rows else "UNKNOWN", "reason": "" if rows else "EMPTY_LEDGER", "chain_hashes": hashes}


def _data_dir(workspace_root: Path) -> Path:
    return Path(os.path.realpath(workspace_root)) / DATA_DIR_NAME


def recompute_worm_chain(workspace_root: Path, *, check_merkle: bool = True) -> dict[str, Any]:
    """Recompute the checkpoint hash chain and (by default) RFC 6962 Merkle roots read-only. HMACs are not checked here."""
    db_path = _data_dir(workspace_root) / "worm_ledger.sqlite3"
    unknown = {"status": "UNKNOWN", "checkpoints": 0, "hmac_checked": False, "merkle_checked": False, "chain_hashes": []}
    if not os.path.lexists(db_path):
        return {**unknown, "reason": "NO_LOCAL_LEDGER"}
    if db_path.is_symlink() or not db_path.is_file():
        return {**unknown, "status": "BROKEN", "reason": "LOCAL_LEDGER_NOT_A_REGULAR_FILE"}
    try:
        with closing(sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True, timeout=5.0)) as conn:
            rows = conn.execute(f"SELECT {', '.join(_ROW_FIELDS)} FROM worm_fim_checkpoints ORDER BY seq_no ASC").fetchall()
    except sqlite3.Error as exc:
        return {**unknown, "status": "BROKEN", "reason": f"LOCAL_LEDGER_UNREADABLE:{type(exc).__name__}"}
    return {**verify_chain_rows(rows, check_merkle=check_merkle), "source": "LOCAL_SQLITE"}


def verify_worm_snapshot(raw: bytes) -> dict[str, Any]:
    """Recompute chain links and Merkle roots from an embedded `WORM_CHAIN_SNAPSHOT.json` (auditor laptop mode)."""
    try:
        if len(raw) > MAX_WORM_SNAPSHOT_BYTES:
            raise ValueError("SNAPSHOT_TOO_LARGE")
        doc = _load_json(raw)
        if not isinstance(doc, dict) or doc.get("format") != WORM_SNAPSHOT_FORMAT or not isinstance(doc.get("checkpoints"), list):
            raise TypeError("SNAPSHOT_FORMAT")
        rows = [tuple(c[k] for k in _ROW_FIELDS) for c in doc["checkpoints"]]
        if doc.get("checkpoint_count", len(rows)) != len(rows):
            raise ValueError("SNAPSHOT_CHECKPOINT_COUNT_MISMATCH")
        for i, row in enumerate(rows):
            if type(row[0]) is not int or not 0 < row[0] <= (1 << 53) - 1 or (i and row[0] <= rows[i - 1][0]):
                raise TypeError("SNAPSHOT_SEQ_NO_INVALID")
            if not all(isinstance(v, str) for v in row[1:]) or str(int(row[1])) != row[1]:
                raise TypeError("SNAPSHOT_FIELD_TYPE")
    except (UnicodeDecodeError, ValueError, TypeError, KeyError) as exc:
        return {"status": "BROKEN", "reason": f"SNAPSHOT_UNPARSEABLE:{type(exc).__name__}", "checkpoints": 0, "hmac_checked": False, "chain_hashes": []}
    return {**verify_chain_rows(rows, check_merkle=True), "source": "EMBEDDED_SNAPSHOT"}


def _der_sig_to_rs_hex(der: bytes) -> tuple[str, str] | None:
    try:
        tag, vs, ve, nxt = der_read_tlv(der, 0, len(der))
        kids = der_children(der, vs, ve)
        if tag != 0x30 or nxt != len(der) or len(kids) != 2 or any(k[0] != 0x02 for k in kids):
            return None
        r, s = (der_decode_int(der[k[1]:k[2]]) for k in kids)
    except DerError:
        return None
    return (f"{r:064x}", f"{s:064x}") if r > 0 and s > 0 else None


def _pinned_signer(workspace_root: Path, expected_key_id: str | None = None, authority_pub: dict[str, Any] | None = None) -> tuple[str | None, tuple[str, str] | None]:
    if authority_pub is not None:
        qx, qy = (str(authority_pub.get(k, "")).lower() if isinstance(authority_pub, dict) else "" for k in ("qx", "qy"))
        if not isinstance(authority_pub, dict) or authority_pub.get("alg") not in (None, "", "ES256") or not all(len(v) == 64 and set(v) <= _HEX64 for v in (qx, qy)):
            raise ValueError("AUTHORITY_PUB_COORDINATES_INVALID")
        kid = p256_key_id(qx, qy)
        if authority_pub.get("key_id") not in (None, "", kid) or (expected_key_id and str(expected_key_id).strip().lower() != kid):
            raise ValueError("AUTHORITY_PUB_KEY_ID_MISMATCH")
        return kid, (qx, qy)
    pub = load_authority_pub(_data_dir(workspace_root) / "anchors" / "fim_authority_pub.json")
    if expected_key_id:
        kid = str(expected_key_id).strip().lower()
        return kid, ((pub["qx"], pub["qy"]) if pub and pub.get("alg") == "ES256" and pub.get("key_id") == kid else None)
    return (None, None) if pub is None else ((pub["key_id"], (pub["qx"], pub["qy"])) if pub.get("alg") == "ES256" else ("UNMATCHABLE_ANCHOR", ("0" * 64, "0" * 64)))


def pinned_signer_key_id(workspace_root: Path, expected_key_id: str | None = None) -> str | None:
    return _pinned_signer(workspace_root, expected_key_id)[0]


def verify_manifest_signature(manifest_raw: bytes, sig_raw: bytes, pinned_key_id: str | None, pinned_coords: tuple[str, str] | None = None) -> dict[str, Any]:
    """Verify `MANIFEST_SIGNATURE.json` over `COMPLIAHEAD-BINDER-MANIFEST-V1\\n<sha256(manifest)>` with `verify_p256_sha256`."""
    out: dict[str, Any] = {"present": True, "valid": False, "signer_key_id": "", "signer_matches_pinned_key": None}
    try:
        doc = _load_json(sig_raw)
        qx, qy, der = str(doc["qx"]), str(doc["qy"]), base64.b64decode(str(doc["signature_der_b64"]), validate=True)
        if not all(len(v) == 64 and set(v) <= _HEX64 for v in (qx, qy)):
            raise ValueError("P256_COORDINATE_MALFORMED")
        key_id = p256_key_id(qx, qy)
    except (UnicodeDecodeError, ValueError, TypeError, KeyError, binascii.Error) as exc:
        out["reason"] = f"SIGNATURE_UNPARSEABLE:{type(exc).__name__}"
        return out
    digest_hex, rs = hashlib.sha256(manifest_raw).hexdigest(), _der_sig_to_rs_hex(der)
    msg = f"{MANIFEST_SIGNATURE_DOMAIN}\n{digest_hex}".encode("utf-8")
    meta_ok = doc.get("alg") == "ES256" and doc.get("manifest_sha256") == digest_hex and doc.get("key_id") == key_id and doc.get("signed_message_domain", MANIFEST_SIGNATURE_DOMAIN) == MANIFEST_SIGNATURE_DOMAIN
    out["signer_key_id"], out["valid"] = key_id, bool(rs) and meta_ok and verify_p256_sha256(qx, qy, msg, rs[0], rs[1])
    if pinned_key_id is not None:
        coords_ok = pinned_coords is None or (hmac.compare_digest(pinned_coords[0], qx) and hmac.compare_digest(pinned_coords[1], qy))
        out["signer_matches_pinned_key"] = hmac.compare_digest(pinned_key_id, key_id) and coords_ok
    if not out["valid"]:
        out["reason"] = "SIGNATURE_INVALID" if meta_ok else "SIGNATURE_METADATA_MISMATCH"
    elif out["signer_matches_pinned_key"] is None:
        out["reason"] = "SIGNED_BY_UNPINNED_KEY"
    return out


def _zip_layout_error(buf: bytes, infos: list[zipfile.ZipInfo]) -> str:
    """EOCD must end the file with no comment, and local records must tile `[0, cd_offset)` exactly, each matching its
    central directory entry. Without this a hidden local record could be what an extractor such as `ditto` unpacks."""
    if len(buf) < 22 or buf[-22:-18] != b"PK\x05\x06" or buf[-2:] != b"\x00\x00":
        return "ZIP_EOCD_NOT_AT_END"
    cd_size, cd_off = struct.unpack_from("<II", buf, len(buf) - 10)
    if cd_off + cd_size != len(buf) - 22:
        return "ZIP_CENTRAL_DIRECTORY_NOT_CONTIGUOUS"
    pos = 0
    for info in sorted(infos, key=lambda i: i.header_offset):
        if info.header_offset != pos or pos + 30 > cd_off or buf[pos:pos + 4] != b"PK\x03\x04":
            return "ZIP_LOCAL_RECORDS_NOT_CONTIGUOUS"
        if info.flag_bits & 0x09 or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            return "ZIP_ENTRY_FLAGS_OR_METHOD_UNSUPPORTED"
        flags, method, _t, _d, crc, csize, usize, nl, xl = struct.unpack_from("<HHHHIIIHH", buf, pos + 6)
        if (flags, method, crc, csize, usize) != (info.flag_bits, info.compress_type, info.CRC, info.compress_size, info.file_size):
            return "ZIP_LOCAL_HEADER_MISMATCH"
        pos += 30 + nl + xl + csize
    return "" if pos == cd_off else "ZIP_LOCAL_RECORDS_NOT_CONTIGUOUS"


def _read_zip_entries(zip_bytes: bytes) -> tuple[dict[str, bytes] | None, str]:
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_ENTRIES:
                return None, "ZIP_TOO_MANY_ENTRIES"
            if sum(i.file_size for i in infos) > MAX_ZIP_TOTAL_BYTES:
                return None, "ZIP_UNCOMPRESSED_SIZE_LIMIT_EXCEEDED"
            if layout := _zip_layout_error(zip_bytes, infos):
                return None, layout
            out: dict[str, bytes] = {}
            for info in infos:
                name = info.filename
                if not name or name.startswith("/") or "\\" in name or "\x00" in name or ".." in name.split("/"):
                    return None, "ZIP_PATH_TRAVERSAL_REJECTED"
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    return None, "ZIP_SYMLINK_REJECTED"
                if name in out:
                    return None, "ZIP_DUPLICATE_ENTRY_REJECTED"
                if not info.is_dir():
                    out[name] = zf.read(info)
            return out, ""
    except (zipfile.BadZipFile, zlib.error, EOFError, OSError, RuntimeError, ValueError, NotImplementedError, struct.error) as exc:
        return None, f"ZIP_UNREADABLE:{type(exc).__name__}"


def verify_binder_zip(zip_bytes: bytes, workspace_root: Path, *, expected_key_id: str | None = None, authority_pub: dict[str, Any] | None = None) -> dict[str, Any]:
    """Verify one auditor pack (`integrity_ok` covers digests, chain binding and pinned ES256 coordinates/key_id, never conformity)."""
    out: dict[str, Any] = {"conformity": CONFORMITY_BANNER, "conformity_claimed": False, "zip_sha256": hashlib.sha256(zip_bytes).hexdigest(), "manifest_authenticated": False, "integrity_ok": False}
    try:
        _verify_into(out, zip_bytes, Path(workspace_root), expected_key_id, authority_pub)
    except (ValueError, TypeError, KeyError, RecursionError, sqlite3.Error, OSError) as exc:  # fail closed, never raise
        out.update({"integrity_ok": False, "manifest_authenticated": False, "error": f"VERIFIER_FAILED_CLOSED:{type(exc).__name__}"})
    return out


def _verify_into(out: dict[str, Any], zip_bytes: bytes, workspace_root: Path, expected_key_id: str | None, authority_pub: dict[str, Any] | None) -> None:
    entries, err = _read_zip_entries(zip_bytes)
    if entries is None:
        out["error"] = err
        return
    try:
        manifest = _load_json(entries[MANIFEST_NAME]) if MANIFEST_NAME in entries else None
    except (UnicodeDecodeError, ValueError):
        manifest = "unparseable"
    if not isinstance(manifest, dict):
        out["error"] = "MANIFEST_MISSING" if manifest is None else "MANIFEST_UNPARSEABLE"
        return

    counts = reported_scan_counts(manifest)
    if counts is not None:
        out["reported_scan"] = counts
    listed: dict[str, tuple[str, int]] = {}
    for key, folder, width in (("binder_deliverables", "audit_binder", 64), ("staged_fixes", "auto_fixes", 16)):
        for item in manifest.get(key) or []:
            if isinstance(item, dict) and isinstance(item.get("filename"), str):
                if f"{folder}/{item['filename']}" in listed:  # an ambiguous manifest is refused, never last-entry-wins
                    out["error"] = "DUPLICATE_MANIFEST_FILENAME"
                    return
                listed[f"{folder}/{item['filename']}"] = (str(item.get("sha256", "")), width)

    file_results: list[dict[str, Any]] = []
    for name, (recorded, width) in sorted(listed.items()):
        raw = entries.get(name)
        computed = hashlib.sha256(raw).hexdigest() if raw is not None else ""
        ok = raw is not None and len(recorded) == width and hmac.compare_digest(computed[:width], recorded)
        file_results.append({"path": name, "status": "MATCH" if ok else ("MISSING" if raw is None else "MISMATCH"), "recorded": recorded, "computed": computed, "digest_hex_chars_compared": width})
    snap_raw = entries.get(WORM_SNAPSHOT_NAME)
    snap_recorded = str(manifest.get("worm_snapshot_sha256", ""))
    if snap_raw is not None or snap_recorded:
        computed = hashlib.sha256(snap_raw).hexdigest() if snap_raw is not None else ""
        ok = snap_raw is not None and len(snap_recorded) == 64 and set(snap_recorded) <= _HEX64 and hmac.compare_digest(computed, snap_recorded)
        file_results.append({"path": WORM_SNAPSHOT_NAME, "status": "MATCH" if ok else ("MISSING" if snap_raw is None else "MISMATCH"), "recorded": snap_recorded, "computed": computed, "digest_hex_chars_compared": 64})
    unlisted = sorted(n for n in entries if n not in listed and n not in ALLOWLISTED_EXTRA_ENTRIES)
    digests_ok = bool(file_results) and all(r["status"] == "MATCH" for r in file_results) and not unlisted
    out.update({"files": file_results, "unlisted_entries": unlisted, "digests_ok": digests_ok})

    pinned, pinned_coords = _pinned_signer(workspace_root, expected_key_id, authority_pub)
    if MANIFEST_SIGNATURE_NAME in entries:
        sig = verify_manifest_signature(entries[MANIFEST_NAME], entries[MANIFEST_SIGNATURE_NAME], pinned, pinned_coords)
        signature_ok = out["manifest_authenticated"] = sig["valid"] and sig["signer_matches_pinned_key"] is not False
    else:  # owner decision 2026-10-31: a pinned key (expected or enrolled) makes the signature mandatory
        signature_ok = pinned is None
        sig = {"present": False, "valid": False, "reason": "UNSIGNED" if pinned is None else "SIGNATURE_REQUIRED_BY_PINNED_KEY_BUT_ABSENT"}
    out["manifest_signature"] = sig
    if RFC3161_TOKEN_NAME in entries:
        tsr = out["rfc3161_timestamp"] = verify_rfc3161_timestamp_response_der(entries[RFC3161_TOKEN_NAME], hashlib.sha256(entries[MANIFEST_NAME]).digest())
        signature_ok = signature_ok and tsr["ok"]

    local_chain = recompute_worm_chain(workspace_root)
    snap_chain = verify_worm_snapshot(snap_raw) if snap_raw is not None else None
    chain, prefix = compare_history(local_chain, snap_chain)
    if prefix is not None:
        out["snapshot_matches_local_chain_prefix"] = prefix
    draft = manifest.get("report_format") == FORMAT
    out["project_review_draft"] = draft
    bound_tips: dict[str, bool] = {}
    clauses: list[dict[str, Any]] = []
    for check in section_checks(manifest, CLAUSE_CHECKS):
        raw = entries.get(f"audit_binder/{check['filename']}")
        row = {"framework": check["framework"], "filename": check["filename"], "missing_sections": []}
        if raw is None:
            required = draft and check["filename"] not in manifest.get("excluded_deliverables", [])
            clauses.append({**row, "status": "SECTIONS_MISSING" if required else "NOT_IN_BINDER"})
            continue
        bound_tips[check["filename"]] = False  # every present clause deliverable must carry a tip found in the chain
        try:
            doc = _load_json(raw)
        except (UnicodeDecodeError, ValueError):
            clauses.append({**row, "status": "UNPARSEABLE"})
            continue
        missing = [p for p in check["required_paths"] if not _has_path(doc, p)]
        if draft and (not isinstance(doc, dict) or doc.get("report_format") != FORMAT or doc.get("status") != "NOT_EVALUATED"):
            missing.append("draft_metadata")
        clauses.append({**row, "status": "SECTIONS_PRESENT" if not missing else "SECTIONS_MISSING", "missing_sections": missing})
        binding = next((doc[k] for k in ("worm_anchor_binding", "worm_binding") if isinstance(doc, dict) and isinstance(doc.get(k), dict)), None)
        if binding is None and isinstance(doc, dict) and isinstance(doc.get("gdpr_ropa"), dict):
            binding = doc["gdpr_ropa"].get("worm_anchor_binding")
        bound_tips[check["filename"]] = bool(isinstance(binding, dict) and isinstance(binding.get("chain_tip_hash"), str) and binding["chain_tip_hash"] in chain["chain_hashes"])

    chain_bound = chain["status"] == "INTACT" and bool(bound_tips) and all(bound_tips.values())
    out.update({"worm_chain": {k: v for k, v in chain.items() if k != "chain_hashes"}, "binder_tips_found_in_local_chain": bound_tips, "chain_binding_ok": chain_bound})
    clauses_ok = all(c["status"] in ("SECTIONS_PRESENT", "NOT_IN_BINDER") for c in clauses)
    out.update({"clauses": clauses, "clauses_ok": clauses_ok, "clause_check_scope": "Section presence only; not an assessment of content adequacy.", "integrity_ok": digests_ok and chain_bound and signature_ok and clauses_ok})


__all__ = ["ALLOWLISTED_EXTRA_ENTRIES", "CLAUSE_CHECKS", "CONFORMITY_BANNER", "pinned_signer_key_id", "recompute_worm_chain", "verify_binder_zip", "verify_chain_rows", "verify_manifest_signature", "verify_worm_snapshot",
]
