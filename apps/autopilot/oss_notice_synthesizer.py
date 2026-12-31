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

from bootstrap.fs_atomic_writer import read_regular_file_bytes, write_regular_file_atomic
from engine.stepup_review import tty_visible_text
from shields.oss_license_inventory import scan_oss_license_inventory
from shields.spdx_expression_ast import (
    AMBIGUOUS_NEEDS_COUNSEL, CONFORMITY_NOT_CLAIMED, PERMISSIVE_ATTRIBUTION,
    RESTRICTED_BLOCKED, UNLICENSED_OR_CUSTOM_HOLD, WEAK_COPYLEFT_REVIEW,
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


def _clean_copyright(value: object, max_len: int = 200) -> str:
    """Preserve '(c)' parentheses in copyright notices while neutralizing HTML, links, and control/bidi chars."""
    text = re.sub(r"<[^>]*>", "", str(value or ""))
    text = re.sub(r"[`\[\]]", " ", text).replace("<", "&lt;").replace(">", "&gt;")
    text = tty_visible_text(text).strip()
    return text[:max_len]


def _clean_meta(value: object, max_len: int = 160) -> str:
    """Strip HTML tags and Markdown link syntax, then escape control/bidi characters."""
    text = re.sub(r"<[^>]*>", "", str(value or ""))
    text = re.sub(r"[`\[\]()]", " ", text).replace("<", "&lt;").replace(">", "&gt;")
    text = tty_visible_text(text).strip()
    return text[:max_len]


def _fenced_verbatim(text: str) -> str:
    """Wrap untrusted license/notice text in a fence strictly longer than any internal backtick run."""
    lines = [tty_visible_text(ln) for ln in (text or "").replace("\r\n", "\n").replace("\r", "\n").rstrip("\n").split("\n")]
    safe = "\n".join(lines)
    runs = re.findall(r"`+", safe)
    fence = "`" * max(3, max((len(r) for r in runs), default=0) + 1)
    return f"{fence}text\n{safe}\n{fence}\n"


def _canonical_lf_sha256(path: Path, boundary: Path | None = None) -> str:
    if not path.is_file() or path.is_symlink():
        return "NEW_FILE"
    root = boundary or path.parent
    try:
        raw = read_regular_file_bytes(path, boundary=root, single_link=True, max_bytes=1024 * 1024)
    except (OSError, PermissionError, ValueError):
        return "UNREADABLE_OR_SYMLINK"
    txt = raw.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    return hashlib.sha256(txt.encode("utf-8")).hexdigest()


def _license_dest_rel(pkg: dict[str, Any]) -> str:
    eco = re.sub(r"[^a-z0-9_-]", "", str(pkg.get("ecosystem") or "vendored").lower()) or "vendored"
    slug = re.sub(r"\.{2,}", "-", re.sub(r"[^a-z0-9._-]", "-", str(pkg.get("slug") or "pkg").lower())).strip("-.") or "pkg"
    h6 = hashlib.sha256(str(pkg.get("path") or pkg.get("name") or slug).encode("utf-8")).hexdigest()[:6]
    return f"licenses/{eco}/{slug}-{h6}"


def render_oss_notice_artifacts(inventory: dict[str, Any]) -> dict[str, str]:
    """Return mapping `{target_relpath: lf_text}` for THIRD_PARTY_NOTICES.md and verbatim LICENSE/NOTICE copies."""
    artifacts: dict[str, str] = {}
    parts: list[str] = [NOTICE_BANNER]
    pkgs = sorted(
        (p for p in inventory.get("packages", []) if p.get("license_text") or p.get("declared_license") or p.get("ecosystem") == "vendored"),
        key=lambda p: (str(p.get("ecosystem", "")), str(p.get("slug", "")), str(p.get("path", ""))),
    )
    if not pkgs:
        parts.append("No third-party vendored packages or licensed dependencies detected.\n")
    for pkg in pkgs:
        name = _clean_meta(pkg.get("name"), 120)
        ver = _clean_meta(pkg.get("version"), 40)
        rel_src = _clean_meta(pkg.get("path"), 180)
        state = str(pkg.get("state") or UNLICENSED_OR_CUSTOM_HOLD)
        elected = _clean_meta(pkg.get("elected_license") or pkg.get("declared_license") or "UNIDENTIFIED", 120)
        parts.append(f"## {name}{(' ' + ver) if ver else ''}\n\n")
        parts.append(f"- Source path: `{rel_src}`\n")
        parts.append(f"- Classification: `{state}` (license: `{elected}`)\n")
        if pkg.get("review_required") or state != PERMISSIVE_ATTRIBUTION:
            parts.append("- Review trigger: `NEEDS_HUMAN_OR_COUNSEL_REVIEW`\n")
        if pkg.get("apache_modified_files"):
            parts.append("- Apache-2.0 §4(b): `MODIFIED_APACHE_FILE_NOTICE_REQUIRED`\n")
        if pkg.get("conflicts"):
            parts.append(f"- Conflicts: `{_clean_meta(','.join(pkg['conflicts']))}`\n")
        holders = [_clean_copyright(h, 200) for h in (pkg.get("copyright_holders") or [])]
        if holders:
            parts.append("- Copyright notices retained:\n" + "".join(f"  - {h}\n" for h in holders))
        dest_dir = _license_dest_rel(pkg)
        if pkg.get("license_text"):
            lic_rel = f"{dest_dir}/LICENSE.txt"
            lic_lf = str(pkg["license_text"]).replace("\r\n", "\n").replace("\r", "\n").rstrip("\n") + "\n"
            artifacts[lic_rel] = lic_lf
            parts.append(f"- Full license text copy: `{lic_rel}`\n\n")
        if pkg.get("notice_text"):
            not_rel = f"{dest_dir}/NOTICE.txt"
            not_lf = str(pkg["notice_text"]).replace("\r\n", "\n").replace("\r", "\n").rstrip("\n") + "\n"
            artifacts[not_rel] = not_lf
            parts.append(f"- Upstream NOTICE (informational only per Apache-2.0 §4(d)): `{not_rel}`\n\n")
            parts.append(_fenced_verbatim(not_lf) + "\n")
        parts.append("\n")
    artifacts["THIRD_PARTY_NOTICES.md"] = "".join(parts)
    return artifacts


def stage_oss_notices(workspace_root: Path, *, commercial: bool = True, inventory: dict[str, Any] | None = None) -> dict[str, Any]:
    """Synthesize and stage OSS notice artifacts read-only under .nomos42_data/autopilot/staged_fixes/oss_notices/."""
    ws = Path(workspace_root).resolve()
    inv = inventory if inventory is not None else scan_oss_license_inventory(ws, commercial=commercial)
    artifacts = render_oss_notice_artifacts(inv)
    stage_root = ws / STAGED_SUBDIR
    entries: list[dict[str, str]] = []
    for target_rel, content in sorted(artifacts.items()):
        stage_name = hashlib.sha256(target_rel.encode("utf-8")).hexdigest()[:24] + ".txt"
        write_regular_file_atomic(stage_root / stage_name, content, root_boundary=stage_root)
        staged_sha = hashlib.sha256(content.encode("utf-8")).hexdigest()
        base_sha = _canonical_lf_sha256(ws / target_rel, ws)
        entries.append({
            "target_rel": target_rel, "stage_file": stage_name,
            "staged_sha256": staged_sha, "base_workspace_sha256": base_sha,
            "up_to_date": base_sha == staged_sha,
        })
    combined_staged_sha = hashlib.sha256(json.dumps([(e["target_rel"], e["staged_sha256"]) for e in entries], sort_keys=True).encode("utf-8")).hexdigest()
    manifest = {
        "schema": "compliahead.oss_notices_manifest.v2",
        "conformity": CONFORMITY_NOT_CLAIMED,
        "modifies_project_source": False,
        "source_inputs_sha256": inv["source_inputs_sha256"],
        "staged_bundle_sha256": combined_staged_sha,
        "coverage_cap_exceeded": bool(inv.get("coverage_cap_exceeded")),
        "case_collisions": list(inv.get("case_collisions") or []),
        "entries": entries,
    }
    write_regular_file_atomic(stage_root / MANIFEST_NAME, json.dumps(manifest, indent=2, sort_keys=True) + "\n", root_boundary=stage_root)
    return manifest


def evaluate_oss_attribution_blocker(workspace_root: Path, inventory: dict[str, Any] | None = None, *, commercial: bool = True) -> dict[str, Any]:
    """Return GATE_5_MISSING_OSS_ATTRIBUTION findings without modifying workspace files."""
    ws = Path(workspace_root).resolve()
    inv = inventory if inventory is not None else scan_oss_license_inventory(ws, commercial=commercial)
    reasons: list[str] = []
    if inv.get("coverage_cap_exceeded"):
        reasons.append("GATE_5_OSS_COVERAGE_CAP_EXCEEDED: Package scan hit resource budget.")
    if inv.get("case_collisions"):
        reasons.append(f"GATE_5_OSS_CASE_COLLISION: {', '.join(inv['case_collisions'])}")
    artifacts = render_oss_notice_artifacts(inv)
    missing = [rel for rel, content in sorted(artifacts.items()) if _canonical_lf_sha256(ws / rel, ws) != hashlib.sha256(content.encode("utf-8")).hexdigest()]
    vendored = [p for p in inv.get("packages", []) if p.get("ecosystem") == "vendored"]
    if vendored and missing:
        reasons.append(f"GATE_5_MISSING_OSS_ATTRIBUTION: Missing or stale notice/license copies ({', '.join(missing[:8])}).")
    for pkg in vendored:
        if pkg.get("skipped_unreadable"):
            reasons.append(f"GATE_5_UNREADABLE_LICENSE_FILE: {pkg.get('name')} ({', '.join(pkg['skipped_unreadable'][:3])})")
    for pkg in vendored:
        st = pkg.get("state")
        if st == RESTRICTED_BLOCKED:
            reasons.append(f"GATE_3_FORBIDDEN_LICENSE: {pkg.get('name')} ({pkg.get('elected_license') or pkg.get('declared_license')})")
        elif st == AMBIGUOUS_NEEDS_COUNSEL:
            reasons.append(f"GATE_5_LICENSE_CONFLICT_OR_AMBIGUOUS: {pkg.get('name')} ({pkg.get('reason')})")
        elif st == UNLICENSED_OR_CUSTOM_HOLD:
            reasons.append(f"GATE_5_UNLICENSED_OR_CUSTOM_HOLD: {pkg.get('name')} ({pkg.get('reason')})")
        elif pkg.get("apache_modified_files"):
            reasons.append(f"GATE_5_APACHE_MODIFIED_FILES: {pkg.get('name')} (Apache-2.0 §4(b) notice check)")
    return {"reasons": reasons, "missing_files": missing, "vendored_count": len(vendored), "inventory": inv}


def append_oss_notice_autofix(workspace_root: Path, items: list[dict[str, str]]) -> None:
    """Stage OSS notices read-only and append FIX_OSS_NOTICES when third-party packages/risks exist."""
    oss_inv = scan_oss_license_inventory(workspace_root)
    if oss_inv.get("packages") or oss_inv.get("case_collisions") or oss_inv.get("coverage_cap_exceeded"):
        stage_oss_notices(workspace_root, inventory=oss_inv)
        oss_md = render_oss_notice_artifacts(oss_inv).get("THIRD_PARTY_NOTICES.md", "")
        items.append({"fix_id": "FIX_OSS_NOTICES", "title": "Third-party OSS notices draft", "filename": "THIRD_PARTY_NOTICES.md",
                      "standard": "SPDX 3.0.1 & Apache-2.0 §4", "content": oss_md})


__all__ = [
    "MANIFEST_NAME", "STAGED_SUBDIR", "append_oss_notice_autofix", "evaluate_oss_attribution_blocker",
    "render_oss_notice_artifacts", "stage_oss_notices",
]
