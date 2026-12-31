"""Explicit human-controlled two-phase OSS notice preview & apply (dual-CAS + single-use step-up).

Never auto-writes workspace files in background mode, never grants standing leases, and never
silently auto-seals WORM FIM checkpoints. Conformity: NOT CLAIMED.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from apps.autopilot.oss_notice_synthesizer import MANIFEST_NAME, STAGED_SUBDIR, _canonical_lf_sha256, stage_oss_notices
from bootstrap.fs_atomic_writer import read_regular_file_bytes, write_regular_file_atomic
from engine.integrity_ledger import PersistentWormLedgerFIM
from engine.stepup_review import authorize_cli_governance_action, consume_stepup_ticket, tty_visible_text
from shields.oss_license_inventory import scan_oss_license_inventory
from shields.spdx_expression_ast import CONFORMITY_NOT_CLAIMED

inferred_anger_or_yelling: bool = False

_SAFE_TARGET_RE = re.compile(r"\A(?:THIRD_PARTY_NOTICES\.md|licenses/[a-z0-9_-]+/[a-z0-9._-]+-[0-9a-f]{6}/(?:LICENSE|NOTICE)\.txt)\Z")
_SAFE_STAGE_FILE_RE = re.compile(r"\A[0-9a-f]{24}\.txt\Z")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")


def _load_staged_manifest(ws: Path) -> dict[str, Any] | None:
    mp = ws / STAGED_SUBDIR / MANIFEST_NAME
    if not mp.is_file() or mp.is_symlink():
        return None
    try:
        doc = json.loads(mp.read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) and isinstance(doc.get("entries"), list) else None
    except (OSError, ValueError):
        return None


def _is_safe_target(target_rel: str) -> bool:
    return bool(_SAFE_TARGET_RE.fullmatch(target_rel)) and ".." not in target_rel


def preview_oss_notices(workspace_root: Path, *, commercial: bool = True) -> tuple[int, dict[str, Any]]:
    """Stage fresh OSS notices and return dual-CAS preview diffs without modifying project files."""
    ws = Path(workspace_root).resolve()
    manifest = stage_oss_notices(ws, commercial=commercial)
    diffs: list[dict[str, Any]] = []
    stage_root = ws / STAGED_SUBDIR
    for entry in manifest["entries"]:
        target_rel = str(entry["target_rel"])
        if not _is_safe_target(target_rel):
            return 400, {"error": f"INVALID_NOTICE_TARGET:{tty_visible_text(target_rel)}"}
        staged_txt = read_regular_file_bytes(stage_root / entry["stage_file"], boundary=stage_root, single_link=True, max_bytes=1024 * 1024).decode("utf-8")
        tp = ws / target_rel
        base_txt = ""
        if tp.is_file() and not tp.is_symlink():
            try:
                base_txt = read_regular_file_bytes(tp, boundary=ws, single_link=True, max_bytes=1024 * 1024).decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
            except (OSError, PermissionError, ValueError):
                return 400, {"error": f"UNREADABLE_OR_SYMLINK_TARGET:{tty_visible_text(target_rel)}"}
        diff_lines = list(difflib.unified_diff(
            base_txt.splitlines(), staged_txt.splitlines(),
            fromfile=target_rel if base_txt else "/dev/null", tofile=f"staged/{target_rel}", lineterm="",
        ))
        diffs.append({
            "target_rel": target_rel,
            "staged_sha256": entry["staged_sha256"],
            "base_workspace_sha256": entry["base_workspace_sha256"],
            "up_to_date": entry["up_to_date"],
            "unified_diff": "\n".join(tty_visible_text(ln) for ln in diff_lines[:500]),
            "diff_truncated": len(diff_lines) > 500,
        })
    return 200, {
        "ok": True, "conformity": CONFORMITY_NOT_CLAIMED, "modifies_project_source": False,
        "source_inputs_sha256": manifest["source_inputs_sha256"],
        "staged_bundle_sha256": manifest["staged_bundle_sha256"],
        "files": diffs,
    }


def apply_oss_notices(
    workspace_root: Path,
    *,
    expected_staged_bundle_sha256: str,
    expected_source_inputs_sha256: str,
    expected_bases: dict[str, str],
    ticket_id: str = "",
    commercial: bool = True,
) -> tuple[int, dict[str, Any]]:
    """Apply staged OSS notices only after dual-CAS, source freshness, and single-use step-up verification."""
    ws = Path(workspace_root).resolve()
    if not _HEX64_RE.fullmatch(expected_staged_bundle_sha256 or "") or not _HEX64_RE.fullmatch(expected_source_inputs_sha256 or ""):
        return 400, {"error": "DUAL_CAS_SHA256_REQUIRED"}
    manifest = _load_staged_manifest(ws)
    if manifest is None:
        return 409, {"error": "STAGED_OSS_NOTICES_MISSING"}
    if manifest.get("staged_bundle_sha256") != expected_staged_bundle_sha256:
        return 409, {"error": "STAGED_BUNDLE_CHANGED_SINCE_PREVIEW"}
    fresh_inv = scan_oss_license_inventory(ws, commercial=commercial)
    if fresh_inv["source_inputs_sha256"] != expected_source_inputs_sha256 or manifest.get("source_inputs_sha256") != expected_source_inputs_sha256:
        return 409, {"error": "SOURCE_INPUTS_CHANGED_SINCE_PREVIEW"}
    entries = manifest["entries"]
    recomputed_bundle = hashlib.sha256(json.dumps([(e.get("target_rel"), e.get("staged_sha256")) for e in entries], sort_keys=True).encode("utf-8")).hexdigest()
    if recomputed_bundle != expected_staged_bundle_sha256:
        return 409, {"error": "STAGED_MANIFEST_INTEGRITY_MISMATCH"}
    stage_root = ws / STAGED_SUBDIR
    for entry in entries:
        trel = str(entry.get("target_rel", ""))
        sfile = str(entry.get("stage_file", ""))
        if not _is_safe_target(trel) or not _SAFE_STAGE_FILE_RE.fullmatch(sfile):
            return 400, {"error": f"INVALID_NOTICE_TARGET:{tty_visible_text(trel)}"}
        if expected_bases.get(trel, "") != _canonical_lf_sha256(ws / trel, ws):
            return 409, {"error": "TARGET_CHANGED_SINCE_PREVIEW", "target_rel": trel}
    ledger = PersistentWormLedgerFIM(ws)
    diff_sha = hashlib.sha256(f"oss:notices:apply|{expected_staged_bundle_sha256}|{expected_source_inputs_sha256}".encode("utf-8")).hexdigest()
    try:
        tkt = authorize_cli_governance_action(ledger, f"Apply OSS notices ({len(entries)} files)", diff_sha, "apply-oss-notices", ticket_id)
    except PermissionError as exc:
        return 403, {"error": str(exc)}
    # Re-verify CAS & source freshness after step-up review to eliminate TOCTOU window.
    if scan_oss_license_inventory(ws, commercial=commercial)["source_inputs_sha256"] != expected_source_inputs_sha256:
        return 409, {"error": "SOURCE_INPUTS_CHANGED_SINCE_PREVIEW"}
    backup_root = ws / ".nomos42_data" / "autopilot" / "backups" / expected_staged_bundle_sha256[:12]
    written: list[str] = []
    for entry in entries:
        trel = str(entry["target_rel"])
        if expected_bases.get(trel, "") != _canonical_lf_sha256(ws / trel, ws):
            return 409, {"error": "TARGET_CHANGED_SINCE_PREVIEW", "target_rel": trel}
        staged_bytes = read_regular_file_bytes(stage_root / entry["stage_file"], boundary=stage_root, single_link=True, max_bytes=1024 * 1024)
        if hashlib.sha256(staged_bytes).hexdigest() != entry["staged_sha256"]:
            return 409, {"error": "STAGED_FILE_DIGEST_MISMATCH", "target_rel": trel}
        dest = ws / trel
        if dest.is_file() and not dest.is_symlink():
            old_bytes = read_regular_file_bytes(dest, boundary=ws, single_link=True, max_bytes=1024 * 1024)
            write_regular_file_atomic(backup_root / trel, old_bytes, root_boundary=backup_root)
        write_regular_file_atomic(dest, staged_bytes, root_boundary=ws)
        written.append(trel)
    consume_stepup_ticket(ledger, tkt, diff_sha, "apply-oss-notices")
    return 200, {
        "ok": True, "conformity": CONFORMITY_NOT_CLAIMED, "written": written,
        "backup_dir": str(backup_root.relative_to(ws).as_posix()),
        "staged_bundle_sha256": expected_staged_bundle_sha256,
        "fim_reseal_required": True,
    }


def cli_run_notices(argv: list[str] | None = None, workspace_root: Path | None = None) -> int:
    """CLI handler: compliahead notices {status,preview,apply}."""
    import argparse
    p = argparse.ArgumentParser(prog="compliahead notices")
    p.add_argument("action", choices=("status", "preview", "apply"))
    p.add_argument("--workspace", default=str(workspace_root or Path.cwd()))
    p.add_argument("--bundle-sha256", default="")
    p.add_argument("--source-sha256", default="")
    p.add_argument("--bases-json", default="")
    p.add_argument("--ticket", default="")
    args = p.parse_args(argv)
    ws = Path(args.workspace).resolve()
    if args.action in ("status", "preview"):
        code, body = preview_oss_notices(ws)
        if args.action == "status":
            body = {"ok": body.get("ok"), "source_inputs_sha256": body.get("source_inputs_sha256"),
                    "staged_bundle_sha256": body.get("staged_bundle_sha256"),
                    "pending_count": sum(1 for f in body.get("files", []) if not f.get("up_to_date"))}
        print(json.dumps(body, indent=2, sort_keys=True))
        return 0 if code == 200 else 2
    try:
        bases = json.loads(args.bases_json) if args.bases_json else {}
    except ValueError:
        print(json.dumps({"error": "INVALID_BASES_JSON"}, indent=2))
        return 2
    if not isinstance(bases, dict):
        print(json.dumps({"error": "INVALID_BASES_JSON"}, indent=2))
        return 2
    code, body = apply_oss_notices(ws, expected_staged_bundle_sha256=args.bundle_sha256,
                                   expected_source_inputs_sha256=args.source_sha256, expected_bases=bases, ticket_id=args.ticket)
    print(json.dumps(body, indent=2, sort_keys=True))
    return 0 if code == 200 else 2


__all__ = ["apply_oss_notices", "cli_run_notices", "preview_oss_notices"]
