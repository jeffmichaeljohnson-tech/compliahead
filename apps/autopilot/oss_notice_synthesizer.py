"""Deterministic read-only OSS license notice & license-copy synthesizer (staged only).

Writes exclusively into `.nomos42_data/autopilot/staged_fixes/oss_notices/` — never mutates
project root files. Escapes ANSI/bidi/HTML/Markdown injection. Conformity: NOT CLAIMED.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from bootstrap.brand_loader import resolve_workspace_data_dir
from bootstrap.fs_atomic_writer import read_regular_file_bytes, verify_no_symlink_ancestors, write_regular_file_atomic
from bootstrap.questionnaire_wizard import verify_human_ai_covenant
from engine.integrity_ledger import derive_fim_hmac_key
from engine.stepup_review import tty_visible_text
from shields.oss_license_inventory import scan_oss_license_inventory
from shields.spdx_expression_ast import (
    AMBIGUOUS_NEEDS_COUNSEL, CONFORMITY_NOT_CLAIMED, PERMISSIVE_ATTRIBUTION,
    RESTRICTED_BLOCKED, UNLICENSED_OR_CUSTOM_HOLD,
)

inferred_anger_or_yelling: bool = False

STAGED_SUBDIR = Path(".nomos42_data") / "autopilot" / "staged_fixes" / "oss_notices"
MANIFEST_NAME = "oss_notices_manifest.json"
NOTICE_BANNER = (
    "<!-- COMPLIAHEAD_GENERATED_NOTICES: v2 -->\n"
    "# Third-Party Notices\n\n"
    "> Conformity: NOT CLAIMED. Automated technical inventory from observed workspace files; "
    "not legal advice and does not clear commercial or distribution rights.\n\n"
)


def _normalize_lf(text: str) -> str:
    return (text or "").replace("\r\n", "\n").replace("\r", "\n")


def _sanitize_verbatim_lf(text: str) -> str:
    lines = [tty_visible_text(ln) for ln in _normalize_lf(text).rstrip("\n").split("\n")]
    return "\n".join(lines) + "\n"


def _clean_text(value: object, max_len: int = 160, *, strip_parens: bool = True) -> str:
    """Strip HTML tags and Markdown control syntax, escaping ANSI/bidi chars; optionally preserve '()'."""
    text = re.sub(r"<[^>]*>", "", str(value or ""))
    pat = r"[`\[\]()]" if strip_parens else r"[`\[\]]"
    text = re.sub(pat, " ", text).replace("<", "&lt;").replace(">", "&gt;")
    return tty_visible_text(text).strip()[:max_len]


def _fenced_verbatim(text: str) -> str:
    """Wrap untrusted license/notice text in a fence strictly longer than any internal backtick run."""
    safe = _sanitize_verbatim_lf(text).rstrip("\n")
    runs = re.findall(r"`+", safe)
    fence = "`" * max(3, max((len(r) for r in runs), default=0) + 1)
    return f"{fence}text\n{safe}\n{fence}\n"


def canonical_lf_sha256(path: Path, boundary: Path | None = None) -> str:
    """Compute LF-normalized SHA-256 of a regular non-symlink file, checking all ancestors first."""
    root = boundary or path.parent
    try:
        verify_no_symlink_ancestors(path, boundary=root)
    except PermissionError:
        return "UNREADABLE_OR_SYMLINK"
    if not path.is_file():
        return "NEW_FILE"
    try:
        raw = read_regular_file_bytes(path, boundary=root, single_link=True, max_bytes=1024 * 1024)
    except (OSError, PermissionError, ValueError):
        return "UNREADABLE_OR_SYMLINK"
    return hashlib.sha256(_normalize_lf(raw.decode("utf-8", errors="replace")).encode("utf-8")).hexdigest()


def resolve_workspace_commercial_flag(ws: Path) -> bool:
    """Read `commercial_publishing` from a verified signed covenant (fail-closed default: True)."""
    cov_path = ws / "governance" / "HUMAN_AI_COMPLIANCE_COVENANT.json"
    data_dir = resolve_workspace_data_dir(ws, prefer_legacy_if_present=True)
    key_path = (data_dir if data_dir.is_dir() else ws / ".nomos42_data") / "anchors" / "fim_session.key"
    try:
        verify_no_symlink_ancestors(cov_path, boundary=ws)
        verify_no_symlink_ancestors(key_path, boundary=ws)
        if cov_path.is_file() and key_path.is_file():
            raw_k = read_regular_file_bytes(key_path, boundary=ws, single_link=True, max_bytes=128)
            if len(raw_k) == 64:
                ok, _ = verify_human_ai_covenant(cov_path, derive_fim_hmac_key(raw_k[:32], raw_k[32:]))
                if ok:
                    doc = json.loads(read_regular_file_bytes(cov_path, boundary=ws, single_link=True, max_bytes=256 * 1024).decode("utf-8"))
                    if isinstance(doc, dict) and "commercial_publishing" in doc:
                        return bool(doc["commercial_publishing"])
    except (OSError, PermissionError, ValueError):
        pass
    return True


def _license_dest_rel(pkg: dict[str, Any]) -> str:
    eco = re.sub(r"[^a-z0-9_-]", "", str(pkg.get("ecosystem") or "vendored").casefold()) or "vendored"
    slug = re.sub(r"\.{2,}", "-", re.sub(r"[^a-z0-9._-]", "-", str(pkg.get("slug") or "pkg").casefold())).strip("-.") or "pkg"
    h6 = hashlib.sha256(str(pkg.get("path") or pkg.get("name") or slug).encode("utf-8")).hexdigest()[:6]
    return f"licenses/{eco}/{slug}-{h6}"


def render_oss_notice_artifacts(inventory: dict[str, Any]) -> dict[str, str]:
    """Return mapping `{target_relpath: lf_text}` for THIRD_PARTY_NOTICES.md and sanitized LICENSE/NOTICE copies."""
    artifacts: dict[str, str] = {}
    parts: list[str] = [NOTICE_BANNER]
    pkgs = sorted(
        (p for p in inventory.get("packages", []) if p.get("license_text") or p.get("declared_license") or p.get("ecosystem") == "vendored"),
        key=lambda p: (str(p.get("ecosystem", "")), str(p.get("slug", "")), str(p.get("path", ""))),
    )
    if not pkgs:
        parts.append("No third-party vendored packages or licensed dependencies detected.\n")
    for pkg in pkgs:
        name = _clean_text(pkg.get("name"), 120)
        ver = _clean_text(pkg.get("version"), 40)
        rel_src = _clean_text(pkg.get("path"), 180)
        state = _clean_text(pkg.get("state") or UNLICENSED_OR_CUSTOM_HOLD, 80)
        elected = _clean_text(pkg.get("elected_license") or pkg.get("declared_license") or "UNIDENTIFIED", 120)
        parts.append(f"## {name}{(' ' + ver) if ver else ''}\n\n")
        parts.append(f"- Source path: `{rel_src}`\n")
        parts.append(f"- Classification: `{state}` (license: `{elected}`)\n")
        if pkg.get("review_required") or state != PERMISSIVE_ATTRIBUTION:
            parts.append("- Review trigger: `NEEDS_HUMAN_OR_COUNSEL_REVIEW`\n")
        if pkg.get("apache_modified_files"):
            parts.append("- Apache-2.0 §4(b): `MODIFIED_APACHE_FILE_NOTICE_REQUIRED`\n")
        if pkg.get("conflicts"):
            parts.append(f"- Conflicts: `{_clean_text(','.join(pkg['conflicts']))}`\n")
        holders = [_clean_text(h, 200, strip_parens=False) for h in (pkg.get("copyright_holders") or [])]
        if holders:
            parts.append("- Copyright notices retained:\n" + "".join(f"  - {h}\n" for h in holders))
        dest_dir = _license_dest_rel(pkg)
        if pkg.get("license_text"):
            lic_rel = f"{dest_dir}/LICENSE.txt"
            artifacts[lic_rel] = _sanitize_verbatim_lf(str(pkg["license_text"]))
            parts.append(f"- Full license text copy: `{lic_rel}`\n\n")
        if pkg.get("notice_text"):
            not_rel = f"{dest_dir}/NOTICE.txt"
            not_lf = _sanitize_verbatim_lf(str(pkg["notice_text"]))
            artifacts[not_rel] = not_lf
            parts.append(f"- Upstream NOTICE (informational only per Apache-2.0 §4(d)): `{not_rel}`\n\n")
            parts.append(_fenced_verbatim(not_lf) + "\n")
        parts.append("\n")
    artifacts["THIRD_PARTY_NOTICES.md"] = "".join(parts)
    return artifacts


def stage_oss_notices(
    workspace_root: Path, *, commercial: bool | None = None,
    inventory: dict[str, Any] | None = None, artifacts: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Synthesize and stage OSS notice artifacts read-only under .nomos42_data/autopilot/staged_fixes/oss_notices/."""
    raw_ws = Path(workspace_root)
    verify_no_symlink_ancestors(raw_ws)
    ws = raw_ws.resolve()
    comm = resolve_workspace_commercial_flag(ws) if commercial is None else bool(commercial)
    inv = inventory if inventory is not None else scan_oss_license_inventory(ws, commercial=comm)
    arts = artifacts if artifacts is not None else render_oss_notice_artifacts(inv)
    stage_root = ws / STAGED_SUBDIR
    entries: list[dict[str, str]] = []
    for target_rel, content in sorted(arts.items()):
        stage_name = hashlib.sha256(target_rel.encode("utf-8")).hexdigest()[:24] + ".txt"
        write_regular_file_atomic(stage_root / stage_name, content, root_boundary=ws)
        staged_sha = hashlib.sha256(content.encode("utf-8")).hexdigest()
        base_sha = canonical_lf_sha256(ws / target_rel, ws)
        entries.append({"target_rel": target_rel, "stage_file": stage_name, "staged_sha256": staged_sha, "base_workspace_sha256": base_sha, "up_to_date": base_sha == staged_sha})
    combined_staged_sha = hashlib.sha256(json.dumps([(e["target_rel"], e["staged_sha256"]) for e in entries], sort_keys=True).encode("utf-8")).hexdigest()
    manifest = {
        "schema": "compliahead.oss_notices_manifest.v2", "conformity": CONFORMITY_NOT_CLAIMED,
        "modifies_project_source": False, "source_inputs_sha256": inv["source_inputs_sha256"],
        "staged_bundle_sha256": combined_staged_sha, "coverage_cap_exceeded": bool(inv.get("coverage_cap_exceeded")),
        "case_collisions": list(inv.get("case_collisions") or []), "entries": entries,
    }
    write_regular_file_atomic(stage_root / MANIFEST_NAME, json.dumps(manifest, indent=2, sort_keys=True) + "\n", root_boundary=ws)
    return manifest


def evaluate_oss_attribution_blocker(workspace_root: Path, inventory: dict[str, Any] | None = None, *, commercial: bool | None = None) -> dict[str, Any]:
    """Return GATE_5_MISSING_OSS_ATTRIBUTION findings without modifying workspace files."""
    ws = Path(workspace_root).resolve()
    comm = resolve_workspace_commercial_flag(ws) if commercial is None else bool(commercial)
    inv = inventory if inventory is not None else scan_oss_license_inventory(ws, commercial=comm)
    reasons: list[str] = []
    if inv.get("coverage_cap_exceeded"):
        reasons.append("GATE_5_OSS_COVERAGE_CAP_EXCEEDED: Package scan hit resource budget or skipped symlinks.")
    if inv.get("case_collisions"):
        reasons.append(f"GATE_5_OSS_CASE_COLLISION: {', '.join(inv['case_collisions'])}")
    artifacts = render_oss_notice_artifacts(inv)
    missing = [rel for rel, content in sorted(artifacts.items()) if canonical_lf_sha256(ws / rel, ws) != hashlib.sha256(content.encode("utf-8")).hexdigest()]
    all_pkgs = list(inv.get("packages", []))
    vendored = [p for p in all_pkgs if p.get("ecosystem") == "vendored"]
    if all_pkgs and missing:
        reasons.append(f"GATE_5_MISSING_OSS_ATTRIBUTION: Missing or stale notice/license copies ({', '.join(missing[:8])}).")
    for pkg in all_pkgs:
        is_vendored = pkg.get("ecosystem") == "vendored"
        if pkg.get("skipped_unreadable"):
            reasons.append(f"GATE_5_UNREADABLE_LICENSE_FILE: {pkg.get('name')} ({', '.join(pkg['skipped_unreadable'][:3])})")
        st = pkg.get("state")
        if st == RESTRICTED_BLOCKED:
            reasons.append(f"GATE_3_FORBIDDEN_LICENSE: {pkg.get('name')} ({pkg.get('elected_license') or pkg.get('declared_license')})")
        elif is_vendored and st == AMBIGUOUS_NEEDS_COUNSEL:
            reasons.append(f"GATE_5_LICENSE_CONFLICT_OR_AMBIGUOUS: {pkg.get('name')} ({pkg.get('reason')})")
        elif is_vendored and st == UNLICENSED_OR_CUSTOM_HOLD:
            reasons.append(f"GATE_5_UNLICENSED_OR_CUSTOM_HOLD: {pkg.get('name')} ({pkg.get('reason')})")
        elif is_vendored and pkg.get("apache_modified_files"):
            reasons.append(f"GATE_5_APACHE_MODIFIED_FILES: {pkg.get('name')} (Apache-2.0 §4(b) notice check)")
    return {"reasons": reasons, "missing_files": missing, "vendored_count": len(vendored), "inventory": inv}


def append_oss_notice_autofix(workspace_root: Path, items: list[dict[str, str]]) -> None:
    """Stage OSS notices read-only (single render pass) and append FIX_OSS_NOTICES when packages/risks exist."""
    ws = Path(workspace_root).resolve()
    comm = resolve_workspace_commercial_flag(ws)
    oss_inv = scan_oss_license_inventory(ws, commercial=comm)
    if oss_inv.get("packages") or oss_inv.get("case_collisions") or oss_inv.get("coverage_cap_exceeded"):
        arts = render_oss_notice_artifacts(oss_inv)
        stage_oss_notices(ws, commercial=comm, inventory=oss_inv, artifacts=arts)
        items.append({"fix_id": "FIX_OSS_NOTICES", "title": "Third-party OSS notices draft", "filename": "THIRD_PARTY_NOTICES.md",
                      "standard": "SPDX 3.0.1 & Apache-2.0 §4", "content": arts.get("THIRD_PARTY_NOTICES.md", "")})


__all__ = [
    "MANIFEST_NAME", "STAGED_SUBDIR", "append_oss_notice_autofix", "canonical_lf_sha256",
    "evaluate_oss_attribution_blocker", "render_oss_notice_artifacts",
    "resolve_workspace_commercial_flag", "stage_oss_notices",
]
