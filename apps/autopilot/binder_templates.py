"""
Audit Binder Deliverable Specs, Region Gating & Staged Auto-Fix Templates (`apps/autopilot/binder_templates.py`).

Region-specific deliverables are emitted only for the markets selected during onboarding:
GDPR RoPA and EU AI Act Annex IV require `eu` or `global`; NIST AI RMF / OSCAL requires `us`
or `global`. Staged auto-fixes are drafted only when `auto_stage_fixes` is enabled.

`package_auditor_zip` embeds `WORM_CHAIN_SNAPSHOT.json` (checkpoint rows with `records_json` kept as the exact stored
string, HMACs excluded) when the workspace ledger exists, records its SHA-256 in the manifest, and optionally adds a
P-256 `MANIFEST_SIGNATURE.json` and an RFC 3161 `RFC3161_TIMESTAMP.tsr` over SHA-256 of `MANIFEST_SHA256.json`.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import sqlite3
import zipfile
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, Union

from arena.jcs_and_tsa import verify_rfc3161_timestamp_response_der
from engine.p256_verify import normalize_authority_pub, sign_with_authority

from apps.autopilot.draft_updates import (
    EU_REGION_CODES, US_REGION_CODES, draft_autofixes, find_workspace_html_sample,
    regions_cover_eu, regions_cover_us, reported_scan_counts,
)
from apps.autopilot.workspace_scope import ScanUnavailable
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors

inferred_anger_or_yelling: bool = False

DELIVERABLE_REGION_GATES: dict[str, frozenset[str]] = {
    "01_AI_SYSTEM_INVENTORY_AND_GDPR_ROPA.json": EU_REGION_CODES,
    "04_EU_AI_ACT_ANNEX_IV_DOSSIER.json": EU_REGION_CODES,
    "05_NIST_OSCAL_CONTINUOUS_ASSESSMENT.json": US_REGION_CODES,
}
WORM_SNAPSHOT_NAME = "WORM_CHAIN_SNAPSHOT.json"
WORM_SNAPSHOT_FORMAT = "COMPLIAHEAD-WORM-CHAIN-SNAPSHOT-V1"
MAX_WORM_SNAPSHOT_BYTES = 24 * 1024 * 1024
MANIFEST_SIGNATURE_NAME = "MANIFEST_SIGNATURE.json"
MANIFEST_SIGNATURE_DOMAIN = "COMPLIAHEAD-BINDER-MANIFEST-V1"
RFC3161_TOKEN_NAME = "RFC3161_TIMESTAMP.tsr"
AuthoritySigner = tuple[dict[str, str], Callable[[bytes], str]]
TsaToken = Union[bytes, Callable[[bytes], bytes]]


def deliverable_enabled(filename: str, regions: list[str]) -> bool:
    """Return True when a binder deliverable applies to at least one selected region."""
    gate = DELIVERABLE_REGION_GATES.get(filename)
    return gate is None or bool(set(regions) & gate)


def build_deliverable_specs(
    now_iso: str,
    recon: dict[str, Any],
    exports: dict[str, Any],
    soa_doc: dict[str, Any],
    regions: list[str],
) -> tuple[list[tuple[str, str, str, Any]], list[str]]:
    """Return (included deliverables, excluded filenames) for the selected regions."""
    candidates: list[tuple[str, str, str, Any]] = [
        (
            "01_AI_SYSTEM_INVENTORY_AND_GDPR_ROPA.json",
            "AI System Inventory & GDPR Art. 30 RoPA",
            "GDPR Art. 30 / ISO 27701",
            {"generated_at": now_iso, "auto_discovered_stack": recon, "gdpr_ropa": exports.get("gdpr-ropa")},
        ),
        ("02_AI_SBOM_SPDX3.json", "SPDX 3.0.1 Software & AI Bill of Materials", "SPDX 3.0.1 / NTIA SBOM", exports.get("spdx")),
        ("03_ISO_42001_SOA_AND_READINESS.json", "ISO/IEC 42001 Statement of Applicability & Gate Proof", "ISO/IEC 42001:2023", soa_doc),
        ("04_EU_AI_ACT_ANNEX_IV_DOSSIER.json", "EU AI Act Art. 11 & Annex IV Technical File", "EU AI Act (2024/1689)", exports.get("eu-annex4")),
        ("05_NIST_OSCAL_CONTINUOUS_ASSESSMENT.json", "NIST AI RMF / OSCAL v1.1.2 Assessment Results", "NIST AI RMF 1.0 / OSCAL", exports.get("oscal")),
    ]
    included = [c for c in candidates if deliverable_enabled(c[0], regions)]
    excluded = [c[0] for c in candidates if not deliverable_enabled(c[0], regions)]
    return included, excluded


def required_export_kinds(regions: list[str]) -> list[str]:
    """Return EvidenceExporter artifact kinds needed for the selected regions."""
    kinds = ["spdx"]
    if regions_cover_eu(regions):
        kinds.extend(["gdpr-ropa", "eu-annex4"])
    if regions_cover_us(regions):
        kinds.append("oscal")
    return kinds


def remove_stale_deliverables(binder_dir: Path, excluded: list[str]) -> None:
    """Remove previously generated deliverables that no longer apply to the selected regions."""
    if os.path.lexists(binder_dir):
        verify_no_symlink_ancestors(binder_dir)
    for fname in excluded:
        stale = binder_dir / fname
        if stale.is_file() and not stale.is_symlink():
            stale.unlink()


def read_worm_chain_snapshot(binder_dir: Path) -> bytes | None:
    """Serialize `worm_fim_checkpoints` from `binder_dir.parents[1]/worm_ledger.sqlite3` read-only, or None.

    Any row whose `records_json` is not text yields None: a partial snapshot would only fail verification later."""
    db_path = binder_dir.parents[1] / "worm_ledger.sqlite3" if len(binder_dir.parents) > 1 else None
    if db_path is not None and os.path.lexists(db_path.parent):
        verify_no_symlink_ancestors(db_path.parent)
    if db_path is None or db_path.is_symlink() or not db_path.is_file():
        return None
    query = "SELECT seq_no, timestamp_ns, event_type, prev_chain_hash, merkle_root, records_json, chain_hash FROM worm_fim_checkpoints ORDER BY seq_no ASC"
    try:
        with closing(sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True, timeout=5.0)) as conn:
            rows = conn.execute(query).fetchall()
    except sqlite3.Error:
        return None
    if any(not isinstance(row[5], str) for row in rows):
        return None
    checkpoints = [
        {"seq_no": int(seq), "timestamp_ns": str(ts_ns), "event_type": str(ev), "prev_chain_hash": str(prev), "merkle_root": str(mr), "records_json": rj, "chain_hash": str(ch)}
        for seq, ts_ns, ev, prev, mr, rj, ch in rows
    ]
    doc = {"format": WORM_SNAPSHOT_FORMAT, "hmac_included": False, "timestamp_ns_encoding": "decimal-string", "checkpoint_count": len(checkpoints), "checkpoints": checkpoints}
    return (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def manifest_signature_message(manifest_sha256_hex: str) -> bytes:
    return f"{MANIFEST_SIGNATURE_DOMAIN}\n{manifest_sha256_hex}".encode("utf-8")


def _der_int(v: int) -> bytes:
    raw = v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big")
    raw = b"\x00" + raw if raw[0] & 0x80 else raw
    return b"\x02" + bytes([len(raw)]) + raw


def ecdsa_rs_hex_to_der(sig: str) -> bytes:
    r_hex, s_hex = sig.split(":")
    body = _der_int(int(r_hex, 16)) + _der_int(int(s_hex, 16))
    return b"\x30" + bytes([len(body)]) + body


def build_manifest_signature(manifest_bytes: bytes, authority_signer: AuthoritySigner) -> bytes:
    """Sign `COMPLIAHEAD-BINDER-MANIFEST-V1\\n<sha256(manifest)>` with the authority key; the signature is verified before use."""
    pub_doc, signer = authority_signer
    pub = normalize_authority_pub(pub_doc)
    digest_hex = hashlib.sha256(manifest_bytes).hexdigest()
    sig = sign_with_authority(pub, signer, manifest_signature_message(digest_hex))
    doc = {
        "format": "COMPLIAHEAD-BINDER-MANIFEST-SIGNATURE-V1",
        "alg": "ES256",
        "key_id": pub["key_id"],
        "qx": pub["qx"],
        "qy": pub["qy"],
        "manifest_sha256": digest_hex,
        "signed_message_domain": MANIFEST_SIGNATURE_DOMAIN,
        "signature_der_b64": base64.b64encode(ecdsa_rs_hex_to_der(sig)).decode("ascii"),
    }
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def checked_files(directory: Path, rows: Any, width: int):
    """Yield each listed file once, using the bytes compared with the scan record."""
    try:
        expected = {row["filename"]: row["sha256"] for row in rows}
        if not isinstance(rows, list) or len(expected) != len(rows):
            raise ValueError("Invalid manifest entries")
        if not expected:
            return
        verify_no_symlink_ancestors(directory)
        for path in sorted(directory.iterdir()):
            if path.name not in expected:
                continue
            if path.name.startswith(".") or path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:
                raise ValueError("Expected a regular file")
            payload = path.read_bytes()
            if hashlib.sha256(payload).hexdigest()[:width] != expected.pop(path.name):
                raise ValueError("File changed")
            yield path.name, payload
        if expected:
            raise ValueError("File missing")
    except (OSError, KeyError, ValueError, TypeError) as exc:
        raise ScanUnavailable("BINDER_CHANGED") from exc


def package_auditor_zip(
    binder_dir: Path, fixes_dir: Path, summary: dict[str, Any], *, authority_signer: AuthoritySigner | None = None, tsa_token_der: TsaToken | None = None
) -> bytes:
    """Deterministically zip binder + staged-fix regular files (dotfiles/symlinks skipped) with a manifest.

    `authority_signer` is `(authority_pub_dict, signer_callable)`; `tsa_token_der` is DER bytes or a callable taking
    the 32-byte SHA-256 of `MANIFEST_SHA256.json` and returning a `TimeStampResp`.
    """
    for folder_path in (binder_dir, fixes_dir):
        if os.path.lexists(folder_path):
            verify_no_symlink_ancestors(folder_path)
    buf = io.BytesIO()
    fixed_dt = (2026, 10, 29, 0, 0, 0)
    manifest_doc = {k: v for k, v in summary.items() if k not in (
        "local_review_sources", "worm_snapshot_sha256", "worm_snapshot_omitted_reason")}
    snapshot = read_worm_chain_snapshot(binder_dir)
    if snapshot is not None and len(snapshot) > MAX_WORM_SNAPSHOT_BYTES:
        manifest_doc["worm_snapshot_omitted_reason"] = "WORM_SNAPSHOT_EXCEEDS_24_MIB"
        snapshot = None
    if snapshot is not None:
        manifest_doc["worm_snapshot_sha256"] = hashlib.sha256(snapshot).hexdigest()
    manifest_bytes = (json.dumps(manifest_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")

    def _put(zf: zipfile.ZipFile, name: str, payload: bytes) -> None:
        zi = zipfile.ZipInfo(name, date_time=fixed_dt)
        zi.external_attr = 0o644 << 16
        zi.compress_type = zipfile.ZIP_DEFLATED
        zf.writestr(zi, payload)

    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for folder, directory, key, width in (("audit_binder", binder_dir, "binder_deliverables", 64),
                                               ("auto_fixes", fixes_dir, "staged_fixes", 16)):
            for name, payload in checked_files(directory, summary.get(key), width):
                _put(zf, f"{folder}/{name}", payload)
        if snapshot is not None:
            _put(zf, WORM_SNAPSHOT_NAME, snapshot)
        _put(zf, "MANIFEST_SHA256.json", manifest_bytes)
        if authority_signer is not None:
            _put(zf, MANIFEST_SIGNATURE_NAME, build_manifest_signature(manifest_bytes, authority_signer))
        if tsa_token_der is not None:
            token = bytes(tsa_token_der(hashlib.sha256(manifest_bytes).digest()) if callable(tsa_token_der) else tsa_token_der)
            check = verify_rfc3161_timestamp_response_der(token, hashlib.sha256(manifest_bytes).digest())
            if not check["ok"]:  # never embed a token the verifier would reject
                raise ValueError(f"RFC3161_TOKEN_REJECTED:{check['reason']}")
            _put(zf, RFC3161_TOKEN_NAME, token)
    return buf.getvalue()


__all__ = [
    "DELIVERABLE_REGION_GATES",
    "MANIFEST_SIGNATURE_DOMAIN",
    "MANIFEST_SIGNATURE_NAME",
    "MAX_WORM_SNAPSHOT_BYTES",
    "RFC3161_TOKEN_NAME",
    "WORM_SNAPSHOT_FORMAT",
    "WORM_SNAPSHOT_NAME",
    "build_manifest_signature",
    "manifest_signature_message",
    "read_worm_chain_snapshot",
    "build_deliverable_specs",
    "checked_files",
    "deliverable_enabled",
    "draft_autofixes",
    "find_workspace_html_sample",
    "package_auditor_zip",
    "remove_stale_deliverables",
    "regions_cover_eu",
    "regions_cover_us",
    "reported_scan_counts",
    "required_export_kinds",
]
