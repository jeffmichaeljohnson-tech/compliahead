"""Prepare local text additions without changing a project, account or release."""
from __future__ import annotations

from contextlib import closing
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import time
from typing import Any

from apps.autopilot.project_evidence import FORMAT
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic
from bootstrap.launch_review import review_launch
from bootstrap.media_credits import compose
from engine.integrity_ledger import PersistentWormLedgerFIM
from platforms.marketplaces_and_oems.partner_oem_connectors import PartnerOEMConnectors
from shields.wcag_autofixer import audit_and_autofix_wcag_html

EU_REGION_CODES: frozenset[str] = frozenset({"eu", "global"})
US_REGION_CODES: frozenset[str] = frozenset({"us", "global"})
_HTML_SAMPLE_CANDIDATES: tuple[str, ...] = ("index.html", "public/index.html", "static/index.html", "apps/command_center/static/index.html")
_FALLBACK_HTML = '<html lang="en"><body><img src="logo.png"><button></button></body></html>'


def regions_cover_eu(regions: list[str]) -> bool:
    return bool(set(regions) & EU_REGION_CODES)


def regions_cover_us(regions: list[str]) -> bool:
    return bool(set(regions) & US_REGION_CODES)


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


def ensure_fresh_worm_genesis(workspace_root: Path) -> None:
    """Create a seq_no=1 genesis checkpoint for fresh workspaces without checkpoints or enrolled authority pins."""
    verify_no_symlink_ancestors(workspace_root)
    data_dir = Path(os.path.realpath(workspace_root)) / ".nomos42_data"
    if os.path.lexists(data_dir):
        verify_no_symlink_ancestors(data_dir, boundary=workspace_root)
    anchor_pub = data_dir / "anchors" / "fim_authority_pub.json"
    if os.path.lexists(anchor_pub):
        if anchor_pub.is_symlink():
            raise PermissionError(f"Refusing symlinked anchor file: {anchor_pub}")
        return
    db_path = data_dir / "worm_ledger.sqlite3"
    if os.path.lexists(db_path):
        if db_path.is_symlink() or not db_path.is_file():
            raise PermissionError(f"Refusing non-regular or symlinked ledger: {db_path}")
        with closing(sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True, timeout=5.0)) as conn:
            row = conn.execute("SELECT COUNT(*) FROM worm_fim_checkpoints;").fetchone()
            if row and int(row[0]) > 0:
                return
    PersistentWormLedgerFIM(workspace_root).create_checkpoint(event_type="STUDIO_FIRST_SCAN")


def _sanitize_inline_text(value: Any) -> str:
    return re.sub(r"[\r\n\x00-\x1f\x7f]+", " ", str(value)).strip()


def _escape_md_code(value: Any) -> str:
    return _sanitize_inline_text(value).replace("`", "'")


def _has_scan_targets(recon: dict[str, Any]) -> bool:
    return bool(recon.get("source_file_count", 0) or recon.get("media_count", 0) or len(recon.get("synthetic_media_files") or ()))


def blocker_notes_markdown(recon: dict[str, Any], pub: dict[str, Any] | None) -> str:
    """Return Markdown notes detailing observed release blockers when project source/media exists."""
    raw_reasons = pub.get("blocking_reasons") if isinstance(pub, dict) else None
    reasons = [_escape_md_code(r) for r in raw_reasons if _escape_md_code(r)] if isinstance(raw_reasons, list) else []
    raw_rems = pub.get("remediations") if isinstance(pub, dict) else None
    rems = [_sanitize_inline_text(rem) for rem in raw_rems if _sanitize_inline_text(rem)] if isinstance(raw_rems, list) else []
    if not (reasons and _has_scan_targets(recon)):
        return ""
    lines = ["", "### Observed workspace release blockers", *[f"- `{r}`" for r in reasons],
             "### Suggested actions", *([f"- {rem}" for rem in rems] if rems else ["- Resolve blockers and rescan."])]
    return "\n".join(lines) + "\n"


def blocker_notes_sql(recon: dict[str, Any], pub: dict[str, Any] | None) -> str:
    """Return SQL comment notes summarizing observed workspace release blockers."""
    raw_reasons = pub.get("blocking_reasons") if isinstance(pub, dict) else None
    reasons = [_sanitize_inline_text(r) for r in raw_reasons if _sanitize_inline_text(r)] if isinstance(raw_reasons, list) else []
    if not (reasons and _has_scan_targets(recon)):
        return ""
    return "".join(f"-- Release blocker: {r}\n" for r in reasons) + "\n"


def _autofix_items(
    workspace_root: Path, recon: dict[str, Any], regions: list[str], pub: dict[str, Any] | None = None,
) -> list[dict[str, str]]:
    sdks = ", ".join(recon.get("detected_ai_sdks", [])) or "none detected"
    vdbs = ", ".join(recon.get("detected_vector_dbs", [])) or "none detected"
    items: list[dict[str, str]] = []
    md_blockers, sql_blockers = blocker_notes_markdown(recon, pub), blocker_notes_sql(recon, pub)
    if regions_cover_eu(regions) or regions_cover_us(regions):
        eu_covered = regions_cover_eu(regions)
        items.append({
            "fix_id": "FIX_PRIVACY_SYNC", "title": "Privacy disclosure template", "filename": "PRIVACY_AI_DISCLOSURE_SYNC.md",
            "standard": "GDPR Art. 13 & ISO 27701" if eu_covered else "US State Privacy (CCPA/CPRA) & ISO 27701",
            "content": (
                "## Draft for review before use\n"
                f"- Possible AI SDKs: `{sdks}`\n- Vector / Embedding Stores: `{vdbs}`\n"
                "- Confirm the data used, recipients, retention, encryption and deletion practices before writing a disclosure.\n"
            ),
        })
        items.append({
            "fix_id": "FIX_TERMS_ART50", "title": "AI transparency template", "filename": "TERMS_TRANSPARENCY_CLAUSE.md",
            "standard": "EU AI Act Art. 50" if eu_covered else "US AI Transparency & Disclosure",
            "content": (
                "## Draft transparency checklist\n"
                f"- Review these SDK matches: `{sdks}`. Confirm whether and how the product uses AI.\n"
                "- Check each output before describing its audit records or provenance.\n" + md_blockers
            ),
        })
    items.append({
        "fix_id": "FIX_SUPABASE_WORM_RLS", "title": "PostgreSQL migration example", "filename": "001_enable_rls_and_worm.sql",
        "standard": "ISO 42001 B.8 & SOC 2 CC6",
        "content": sql_blockers + PartnerOEMConnectors.generate_supabase_worm_migration_sql("compliahead_audit_events"),
    })
    sample = find_workspace_html_sample(workspace_root)
    wcag_res = audit_and_autofix_wcag_html(sample)
    items.append({
        "fix_id": "FIX_WCAG_22_AA",
        "title": "Accessibility example" if sample == _FALLBACK_HTML else "Accessibility draft for an HTML sample",
        "filename": "WCAG_ACCESSIBILITY_AUTOFIX.html", "standard": "WCAG 2.2 AA & EAA",
        "content": str(wcag_res.get("fixed_html", "")) + "\n",
    })
    from apps.autopilot.oss_notice_synthesizer import append_oss_notice_autofix
    append_oss_notice_autofix(workspace_root, items)
    return items


def draft_autofixes(
    workspace_root: Path, fixes_dir: Path, applied_dir: Path, recon: dict[str, Any],
    *, regions: list[str], auto_stage_fixes: bool, pub: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Write staged auto-fix drafts (only when `auto_stage_fixes` is True) and return their summaries."""
    if not auto_stage_fixes:
        return []
    summary_out: list[dict[str, Any]] = []
    for item in _autofix_items(workspace_root, recon, regions, pub=pub):
        write_regular_file_atomic(fixes_dir / item["filename"], item["content"], root_boundary=workspace_root)
        copy = applied_dir / item["filename"]
        summary_out.append({
            "fix_id": item["fix_id"], "title": item["title"], "filename": item["filename"], "standard": item["standard"],
            "applied": copy.is_file() and not copy.is_symlink() and copy.read_bytes() == item["content"].encode(),
            "sha256": hashlib.sha256(item["content"].encode("utf-8")).hexdigest()[:16],
        })
    return summary_out


def reported_scan_counts(manifest: dict[str, Any]) -> dict[str, int] | None:
    """Only return bounded counts, separate from the file integrity verdict."""
    evidence = manifest.get("scan_evidence")
    counts = ("files_seen", "source_file_count", "text_files_read", "unreadable_count",
              "oversized_count", "verified_count", "control_count", "media_count", "policy_count")
    if (isinstance(evidence, dict) and all(type(evidence.get(k)) is int and 0 <= evidence[k] < 2**53 for k in counts)
            and evidence["verified_count"] <= evidence["control_count"]
            and evidence["source_file_count"] <= evidence["files_seen"]
            and evidence["text_files_read"] <= evidence["files_seen"]):
        return {k: evidence[k] for k in counts}
    return None


def build_binder_manifest(
    *, cache_key: str, inventory: Any, pub: Any, evidence: dict[str, Any], total: int, percent: float | None,
    now_iso: str, elapsed_ms: float, worker_threads: int, recon: dict[str, Any], regions: list[str],
    scope: dict[str, Any], limited: bool, auto_stage_fixes: bool, binder_items: list[dict[str, Any]],
    excluded: list[str], fixes: list[dict[str, Any]], local_review_sources: dict[str, Any] | None = None,
    report_format: str = FORMAT, local_history_only: bool = True, scan_epoch: int | None = None,
) -> dict[str, Any]:
    """Assemble fail-closed publish readiness summary and organizer manifest."""
    pub_doc = pub if isinstance(pub, dict) else {}
    raw_reasons, raw_rems = pub_doc.get("blocking_reasons"), pub_doc.get("remediations")
    reasons = [str(r) for r in raw_reasons] if isinstance(raw_reasons, list) else []
    rems = [str(r) for r in raw_rems] if isinstance(raw_rems, list) else []
    pub_summary = {
        "allowed": pub_doc.get("allowed") is True and isinstance(raw_reasons, list) and not reasons,
        "status": str(pub_doc.get("status", "")), "blocking_reasons": reasons, "remediations": rems,
    }
    return {
        "report_format": report_format, "local_history_only": bool(local_history_only),
        "status": "PARTIAL" if limited else "SCAN_COMPLETE", "cache_key": cache_key,
        "policy_inventory": inventory, "local_review_sources": {} if local_review_sources is None else local_review_sources,
        "publish_readiness_summary": pub_summary, "scan_evidence": evidence,
        "total_count": total, "completion_percent": percent,
        "last_organized_iso": now_iso, "last_organized_epoch": int(time.time()) if scan_epoch is None else int(scan_epoch),
        "elapsed_ms": elapsed_ms, "cpu_threads_used": worker_threads,
        "detected_stack": {"project_mode": recon.get("project_mode", "BROWNFIELD"),
                           "ai_sdks": recon.get("detected_ai_sdks", []),
                           "frameworks": recon.get("detected_frameworks", [])},
        "regions": list(regions), "scan_scope": scope, "auto_stage_fixes": auto_stage_fixes and not limited,
        "binder_deliverables": binder_items, "excluded_deliverables": excluded, "staged_fixes": fixes,
    }


def additions(review, draft):
    """Only suggest wording cleared for a corrected export by the current review.

    Return just the suffix. The editor owns the original and undo state. No
    download revision, eligibility or grant is inferred from this preview.
    """
    if review.get("preview_only") is not True:
        raise ValueError("Expected a local preview")
    rows = []
    for row in review["rows"]:
        if (row["status"] != "held" or row["reasons"] != ["MISSING_CREDITS"]
                or row["attribution"] != "missing" or row["checks"] or not row["missing"]
                or "ATTRIBUTION.txt" not in row.get("formats", {})):
            continue
        corrected = compose(draft, row["missing"])
        if corrected != draft and len(corrected) <= 262144:
            rows.append(dict(id=row["id"], label=row["label"], append=corrected[len(draft):]))
    return rows


def preview_updates(connections, *, accounts, files, software, text_only, draft):
    """Reuse the same scoped inventory, evidence and project checks as manual review."""
    if software != [] or text_only is not False or not accounts or not files:
        raise ValueError("Choose media and accounts for a local preview")
    result = review_launch(connections, accounts=accounts, files=files, draft=draft, software=[], text_only=False)
    return dict(preview_only=True, updates=additions(result, draft))
