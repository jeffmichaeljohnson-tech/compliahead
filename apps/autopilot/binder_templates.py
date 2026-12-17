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
import sqlite3
import zipfile
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, Union

from arena.jcs_and_tsa import verify_rfc3161_timestamp_response_der
from engine.p256_verify import normalize_authority_pub, sign_with_authority

from bootstrap.fs_atomic_writer import write_regular_file_atomic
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


def _autofix_items(workspace_root: Path, recon: dict[str, Any], regions: list[str]) -> list[dict[str, str]]:
    sdks = ", ".join(recon.get("detected_ai_sdks", [])) or "local sovereign AI engines"
    vdbs = ", ".join(recon.get("detected_vector_dbs", [])) or "none"
    items: list[dict[str, str]] = []
    if regions_cover_eu(regions):
        items.append({
            "fix_id": "FIX_PRIVACY_SYNC",
            "title": "Sync PRIVACY.md with detected AI SDKs",
            "filename": "PRIVACY_AI_DISCLOSURE_SYNC.md",
            "standard": "GDPR Art. 13 & ISO 27701",
            "content": (
                "## Auto-Synced AI Subprocessor & GDPR Art. 13/30 Disclosure\n"
                f"- Detected AI Runtimes: `{sdks}`\n"
                f"- Vector / Embedding Stores: `{vdbs}`\n"
                "- Envelope-encrypted storage & cryptographic key-shredding erasure enforced.\n"
            ),
        })
        items.append({
            "fix_id": "FIX_TERMS_ART50",
            "title": "Add EU AI Act Art. 50 transparency clause",
            "filename": "TERMS_TRANSPARENCY_CLAUSE.md",
            "standard": "EU AI Act Art. 50",
            "content": (
                "## Auto-Synced EU AI Act Art. 50 Transparency Clause\n"
                f"- Portions of this product use automated AI systems (`{sdks}`).\n"
                "- Outputs carry tamper-evident WORM audit trails and C2PA provenance.\n"
            ),
        })
    items.append({
        "fix_id": "FIX_SUPABASE_WORM_RLS",
        "title": "Enable PostgreSQL RLS + WORM append-only trigger",
        "filename": "001_enable_rls_and_worm.sql",
        "standard": "ISO 42001 B.8 & SOC 2 CC6",
        "content": PartnerOEMConnectors.generate_supabase_worm_migration_sql("compliahead_audit_events"),
    })
    wcag_res = audit_and_autofix_wcag_html(find_workspace_html_sample(workspace_root))
    items.append({
        "fix_id": "FIX_WCAG_22_AA",
        "title": "Auto-patch missing ARIA labels & image alts",
        "filename": "WCAG_ACCESSIBILITY_AUTOFIX.html",
        "standard": "WCAG 2.2 AA & EAA",
        "content": str(wcag_res.get("fixed_html", "")) + "\n",
    })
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
        summary_out.append(
            {
                "fix_id": item["fix_id"],
                "title": item["title"],
                "filename": item["filename"],
                "standard": item["standard"],
                "applied": (applied_dir / item["filename"]).is_file(),
                "sha256": hashlib.sha256(item["content"].encode("utf-8")).hexdigest()[:16],
            }
        )
    return summary_out


def remove_stale_deliverables(binder_dir: Path, excluded: list[str]) -> None:
    """Remove previously generated deliverables that no longer apply to the selected regions."""
    for fname in excluded:
        stale = binder_dir / fname
        if stale.is_file() and not stale.is_symlink():
            stale.unlink()


def read_worm_chain_snapshot(binder_dir: Path) -> bytes | None:
    """Serialize `worm_fim_checkpoints` from `binder_dir.parents[1]/worm_ledger.sqlite3` read-only, or None.

    Any row whose `records_json` is not text yields None: a partial snapshot would only fail verification later."""
    db_path = binder_dir.parents[1] / "worm_ledger.sqlite3" if len(binder_dir.parents) > 1 else None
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


def package_auditor_zip(
    binder_dir: Path, fixes_dir: Path, summary: dict[str, Any], *, authority_signer: AuthoritySigner | None = None, tsa_token_der: TsaToken | None = None
) -> bytes:
    """Deterministically zip binder + staged-fix regular files (dotfiles/symlinks skipped) with a manifest.

    `authority_signer` is `(authority_pub_dict, signer_callable)`; `tsa_token_der` is DER bytes or a callable taking
    the 32-byte SHA-256 of `MANIFEST_SHA256.json` and returning a `TimeStampResp`.
    """
    buf = io.BytesIO()
    fixed_dt = (2026, 10, 29, 0, 0, 0)
    manifest_doc = {k: v for k, v in summary.items() if k not in ("worm_snapshot_sha256", "worm_snapshot_omitted_reason")}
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
        for folder_name, folder_path in (("audit_binder", binder_dir), ("auto_fixes", fixes_dir)):
            if not folder_path.is_dir():
                continue
            for fpath in sorted(folder_path.iterdir()):
                if fpath.name.startswith(".") or fpath.is_symlink() or not fpath.is_file():
                    continue
                try:
                    payload = fpath.read_bytes()
                except OSError:
                    continue
                _put(zf, f"{folder_name}/{fpath.name}", payload)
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
    "deliverable_enabled",
    "draft_autofixes",
    "find_workspace_html_sample",
    "package_auditor_zip",
    "remove_stale_deliverables",
    "regions_cover_eu",
    "regions_cover_us",
    "required_export_kinds",
]
