"""Build regional report drafts and package checked files. Local history and HTML samples stay in Studio."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import sqlite3
import zipfile
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, Union

from arena.jcs_and_tsa import verify_rfc3161_timestamp_response_der
from engine.p256_verify import normalize_authority_pub, sign_with_authority

from apps.autopilot.project_evidence import HTML_DRAFT, public_manifest, validate_report_files
from apps.autopilot.workspace_scope import ScanUnavailable
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic
from platforms.marketplaces_and_oems.partner_oem_connectors import PartnerOEMConnectors
from shields.wcag_autofixer import audit_and_autofix_wcag_html

inferred_anger_or_yelling: bool = False

EU_REGION_CODES: frozenset[str] = frozenset({"eu", "global"})
US_REGION_CODES: frozenset[str] = frozenset({"us", "global"})
DELIVERABLE_REGION_GATES: dict[str, frozenset[str]] = {
    "01_AI_SYSTEM_INVENTORY_AND_GDPR_ROPA.json": EU_REGION_CODES,
    "04_EU_AI_ACT_ANNEX_IV_DOSSIER.json": EU_REGION_CODES,
    "05_NIST_OSCAL_CONTINUOUS_ASSESSMENT.json": US_REGION_CODES,
}
_HTML_SAMPLE_CANDIDATES: tuple[str, ...] = (
    "index.html",
    "public/index.html",
    "static/index.html",
    "apps/command_center/static/index.html",
)
WORM_SNAPSHOT_NAME = "WORM_CHAIN_SNAPSHOT.json"
WORM_SNAPSHOT_FORMAT = "COMPLIAHEAD-WORM-CHAIN-SNAPSHOT-V1"
MAX_WORM_SNAPSHOT_BYTES = 24 * 1024 * 1024
MANIFEST_SIGNATURE_NAME = "MANIFEST_SIGNATURE.json"
MANIFEST_SIGNATURE_DOMAIN = "COMPLIAHEAD-BINDER-MANIFEST-V1"
RFC3161_TOKEN_NAME = "RFC3161_TIMESTAMP.tsr"
AuthoritySigner = tuple[dict[str, str], Callable[[bytes], str]]
TsaToken = Union[bytes, Callable[[bytes], bytes]]
_FALLBACK_HTML = '<html lang="en"><body><img src="logo.png"><button></button></body></html>'


def regions_cover_eu(regions: list[str]) -> bool:
    return bool(set(regions) & EU_REGION_CODES)


def regions_cover_us(regions: list[str]) -> bool:
    return bool(set(regions) & US_REGION_CODES)


def deliverable_enabled(filename: str, regions: list[str]) -> bool:
    """Return True when a binder deliverable applies to at least one selected region."""
    gate = DELIVERABLE_REGION_GATES.get(filename)
    return gate is None or bool(set(regions) & gate)


def find_workspace_html_sample(workspace_root: Path) -> str:
    """Locate a regular (non-symlink) HTML entry page for WCAG auto-fix drafting."""
    for rel in _HTML_SAMPLE_CANDIDATES:
        cand = workspace_root / rel
        if cand.is_file() and not cand.is_symlink():
            try:
                raw = cand.read_text(encoding="utf-8", errors="replace")[:65536]
            except OSError:
                continue
            if "<html" in raw.lower() or "<body" in raw.lower():
                return raw
    return _FALLBACK_HTML


def build_deliverable_specs(
    exports: dict[str, Any],
    soa_doc: dict[str, Any],
    regions: list[str],
) -> tuple[list[tuple[str, str, str, Any]], list[str]]:
    """Return (included deliverables, excluded filenames) for the selected regions."""
    candidates: list[tuple[str, str, str, Any]] = [
        ("01_AI_SYSTEM_INVENTORY_AND_GDPR_ROPA.json", "Processing inventory draft", "GDPR Art. 30 / ISO 27701", exports["gdpr-ropa"]),
        ("02_AI_SBOM_SPDX3.json", "Software inventory draft", "SPDX preparation", exports["spdx"]),
        ("03_ISO_42001_SOA_AND_READINESS.json", "Project readiness review", "ISO/IEC 42001 preparation", soa_doc),
        ("04_EU_AI_ACT_ANNEX_IV_DOSSIER.json", "System documentation draft", "EU AI Act Annex IV", exports["eu-annex4"]),
        ("05_NIST_OSCAL_CONTINUOUS_ASSESSMENT.json", "Assessment planning draft", "NIST AI RMF / OSCAL", exports["oscal"]),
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


def _autofix_items(workspace_root: Path, recon: dict[str, Any], regions: list[str]) -> list[dict[str, str]]:
    sdks = ", ".join(recon.get("detected_ai_sdks", [])) or "none detected"
    vdbs = ", ".join(recon.get("detected_vector_dbs", [])) or "none detected"
    items: list[dict[str, str]] = []
    if regions_cover_eu(regions) or regions_cover_us(regions):
        eu_covered = regions_cover_eu(regions)
        items.append({
            "fix_id": "FIX_PRIVACY_SYNC",
            "title": "Privacy disclosure template",
            "filename": "PRIVACY_AI_DISCLOSURE_SYNC.md",
            "standard": "GDPR Art. 13 & ISO 27701" if eu_covered else "US State Privacy (CCPA/CPRA) & ISO 27701",
            "content": (
                "## Draft for review before use\n"
                f"- SDK import or dependency matches (Python, JavaScript and TypeScript): `{sdks}`\n"
                f"- Vector / Embedding Stores: `{vdbs}`\n"
                "- Confirm the data used, recipients, retention, encryption and deletion practices before writing a disclosure.\n"
            ),
        })
        items.append({
            "fix_id": "FIX_TERMS_ART50",
            "title": "AI transparency template",
            "filename": "TERMS_TRANSPARENCY_CLAUSE.md",
            "standard": "EU AI Act Art. 50" if eu_covered else "US AI Transparency & Disclosure",
            "content": (
                "## Draft transparency checklist\n"
                f"- Review these SDK matches: `{sdks}`. Confirm whether and how the product uses AI.\n"
                "- Check each output before describing its audit records or provenance.\n"
            ),
        })
    items.append({
        "fix_id": "FIX_SUPABASE_WORM_RLS",
        "title": "PostgreSQL migration example",
        "filename": "001_enable_rls_and_worm.sql",
        "standard": "ISO 42001 B.8 & SOC 2 CC6",
        "content": PartnerOEMConnectors.generate_supabase_worm_migration_sql("compliahead_audit_events"),
    })
    sample = find_workspace_html_sample(workspace_root)
    wcag_res = audit_and_autofix_wcag_html(sample)
    items.append({
        "fix_id": "FIX_WCAG_22_AA",
        "title": "Accessibility example" if sample == _FALLBACK_HTML else "Accessibility draft for an HTML sample",
        "filename": HTML_DRAFT,
        "standard": "WCAG 2.2 AA & EAA",
        "content": str(wcag_res.get("fixed_html", "")) + "\n",
    })
    from apps.autopilot.oss_notice_synthesizer import append_oss_notice_autofix
    append_oss_notice_autofix(workspace_root, items)
    return items


def draft_autofixes(
    workspace_root: Path,
    fixes_dir: Path,
    applied_dir: Path,
    recon: dict[str, Any],
    *,
    regions: list[str],
    auto_stage_fixes: bool,
) -> list[dict[str, Any]]:
    """Write staged auto-fix drafts (only when `auto_stage_fixes` is True) and return their summaries."""
    if not auto_stage_fixes:
        return []
    summary_out: list[dict[str, Any]] = []
    for item in _autofix_items(workspace_root, recon, regions):
        write_regular_file_atomic(fixes_dir / item["filename"], item["content"], root_boundary=workspace_root)
        copy = applied_dir / item["filename"]
        summary_out.append({"fix_id": item["fix_id"], "title": item["title"], "filename": item["filename"],
                            "standard": item["standard"], "sha256": hashlib.sha256(item["content"].encode("utf-8")).hexdigest()[:16],
                            "applied": copy.is_file() and not copy.is_symlink() and copy.read_bytes() == item["content"].encode()})
    return summary_out

def _guard_path(path: Path) -> None:
    if path.exists() or path.is_symlink():
        verify_no_symlink_ancestors(path)

def remove_stale_deliverables(binder_dir: Path, excluded: list[str]) -> None:
    """Remove previously generated deliverables that no longer apply to the selected regions."""
    _guard_path(binder_dir)
    for fname in excluded:
        stale = binder_dir / fname
        if stale.is_file() and not stale.is_symlink():
            stale.unlink()

def read_worm_chain_snapshot(binder_dir: Path) -> bytes | None:
    """Serialize `worm_fim_checkpoints` from `binder_dir.parents[1]/worm_ledger.sqlite3` read-only, or None."""
    db_path = binder_dir.parents[1] / "worm_ledger.sqlite3" if len(binder_dir.parents) > 1 else None
    if db_path is not None:
        _guard_path(db_path.parent)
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
    remaining = 32 * 1024 * 1024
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
            if path.stat().st_size > remaining:
                raise ValueError("File exceeds ZIP limit")
            payload = path.read_bytes()
            remaining -= len(payload)
            if hashlib.sha256(payload).hexdigest()[:width] != expected.pop(path.name):
                raise ScanUnavailable("BINDER_CHANGED", path.name)
            yield path.name, payload
        if expected:
            raise ValueError("File missing")
    except ScanUnavailable:
        raise
    except (OSError, KeyError, ValueError, TypeError) as exc:
        raise ScanUnavailable("BINDER_CHANGED") from exc


def checked_reports(directory, summary):
    """Validate only local report files. Do not reopen project sources or start a scan."""
    try:
        manifest = public_manifest(summary)
        reports = {} if manifest["status"] == "NO_FOLDERS" else validate_report_files(manifest, directory, checked_files, deliverable_enabled)
        return manifest, reports
    except ScanUnavailable:
        raise
    except (KeyError, TypeError, ValueError, RecursionError) as error:
        raise ScanUnavailable("BINDER_CHANGED") from error


def report_problem(directory, summary, regions):
    try:
        if summary.get("regions") != regions:
            return {"error": "BINDER_CHANGED"}
        checked_reports(directory, summary)
    except ScanUnavailable as exc:
        return {"error": "BINDER_CHANGED", "changed_report": exc.changed_report}


def package_auditor_zip(
    binder_dir: Path, fixes_dir: Path, summary: dict[str, Any], *, authority_signer: AuthoritySigner | None = None, tsa_token_der: TsaToken | None = None
) -> bytes:
    """Validate reports before signing. Timestamp callbacks receive the 32-byte manifest digest."""
    for folder_path in (binder_dir, fixes_dir):
        _guard_path(folder_path)
    buf = io.BytesIO()
    fixed_dt = (2026, 10, 29, 0, 0, 0)
    manifest_doc, reports = checked_reports(binder_dir, summary)
    if summary.get("local_history_only", True):
        snapshot = None
        manifest_doc["worm_snapshot_omitted_reason"] = "LOCAL_HISTORY_ONLY"
    else:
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
        for name, payload in reports.items():
            _put(zf, f"audit_binder/{name}", payload)
        for name, payload in checked_files(fixes_dir, summary.get("staged_fixes"), 16):
            if name != HTML_DRAFT:
                _put(zf, f"auto_fixes/{name}", payload)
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
    "DELIVERABLE_REGION_GATES", "MANIFEST_SIGNATURE_DOMAIN", "MANIFEST_SIGNATURE_NAME", "MAX_WORM_SNAPSHOT_BYTES",
    "RFC3161_TOKEN_NAME", "WORM_SNAPSHOT_FORMAT", "WORM_SNAPSHOT_NAME", "build_manifest_signature",
    "manifest_signature_message", "read_worm_chain_snapshot", "build_deliverable_specs", "deliverable_enabled",
    "checked_files", "report_problem", "reported_scan_counts", "draft_autofixes", "find_workspace_html_sample", "package_auditor_zip", "remove_stale_deliverables",
    "regions_cover_eu", "regions_cover_us", "required_export_kinds",
]
