"""Explicit human-controlled two-phase OSS notice preview & apply (dual-CAS + single-use step-up).

Never auto-writes workspace files in background mode, never grants standing leases, and never
silently auto-seals WORM FIM checkpoints. Conformity: NOT CLAIMED.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Any

from apps.autopilot.oss_notice_synthesizer import (
    MANIFEST_NAME, STAGED_SUBDIR, canonical_lf_sha256,
    render_oss_notice_artifacts, resolve_workspace_commercial_flag, stage_oss_notices,
)
from apps.autopilot.binder_organizer import binder_synthesis_lock
from apps.autopilot.service_manifests import _autopilot_dir
from bootstrap.fs_atomic_writer import read_regular_file_bytes, verify_no_symlink_ancestors, write_regular_file_atomic
from bootstrap.fs_file_lock import FileLockTimeout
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
    try:
        verify_no_symlink_ancestors(mp, boundary=ws)
        if not mp.is_file():
            return None
        doc = json.loads(read_regular_file_bytes(mp, boundary=ws, single_link=True, max_bytes=2 * 1024 * 1024).decode("utf-8"))
        entries = doc.get("entries") if isinstance(doc, dict) else None
        return doc if isinstance(entries, list) and all(isinstance(e, dict) for e in entries) else None
    except (OSError, ValueError):
        return None


def _is_safe_target(target_rel: str) -> bool:
    return bool(_SAFE_TARGET_RE.fullmatch(target_rel)) and ".." not in target_rel


def _resolve_workspace(workspace_root: Path) -> Path:
    raw_ws = Path(workspace_root)
    verify_no_symlink_ancestors(raw_ws)
    ws = raw_ws.resolve()
    if not ws.is_dir():
        raise ValueError("WORKSPACE_NOT_DIRECTORY")
    return ws


def _verify_inventory_match(ws: Path, comm: bool, expected_sha: str, manifest_sha: str | None = None) -> tuple[int, dict[str, Any]] | None:
    inv = scan_oss_license_inventory(ws, commercial=comm)
    if inv.get("coverage_cap_exceeded"):
        return 409, {"error": "OSS_COVERAGE_CAP_EXCEEDED"}
    if inv.get("case_collisions"):
        return 409, {"error": "OSS_CASE_COLLISION"}
    if inv["source_inputs_sha256"] != expected_sha or (manifest_sha is not None and manifest_sha != expected_sha):
        return 409, {"error": "SOURCE_INPUTS_CHANGED_SINCE_PREVIEW"}
    return None


def preview_oss_notices(workspace_root: Path, *, commercial: bool | None = None) -> tuple[int, dict[str, Any]]:
    """Stage fresh OSS notices and return dual-CAS preview diffs without modifying project files."""
    ws = _resolve_workspace(workspace_root)
    with binder_synthesis_lock(ws, _autopilot_dir(ws)):
        comm = resolve_workspace_commercial_flag(ws) if commercial is None else bool(commercial)
        manifest = stage_oss_notices(ws, commercial=comm)
        diffs: list[dict[str, Any]] = []
        stage_root = ws / STAGED_SUBDIR
        for entry in manifest["entries"]:
            target_rel = str(entry["target_rel"])
            if not _is_safe_target(target_rel):
                return 400, {"error": f"INVALID_NOTICE_TARGET:{tty_visible_text(target_rel)}"}
            staged_txt = read_regular_file_bytes(stage_root / entry["stage_file"], boundary=ws, single_link=True, max_bytes=1024 * 1024).decode("utf-8")
            tp = ws / target_rel
            base_txt = ""
            try:
                verify_no_symlink_ancestors(tp, boundary=ws)
                if tp.is_file():
                    base_txt = read_regular_file_bytes(tp, boundary=ws, single_link=True, max_bytes=1024 * 1024).decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
            except (OSError, ValueError):
                return 400, {"error": f"UNREADABLE_OR_SYMLINK_TARGET:{tty_visible_text(target_rel)}"}
            diff_lines = list(difflib.unified_diff(
                base_txt.splitlines(), staged_txt.splitlines(),
                fromfile=target_rel if base_txt else "/dev/null", tofile=f"staged/{target_rel}", lineterm="",
            ))
            diffs.append({
                "target_rel": target_rel, "staged_sha256": entry["staged_sha256"],
                "base_workspace_sha256": entry["base_workspace_sha256"], "up_to_date": entry["up_to_date"],
                "unified_diff": "\n".join(tty_visible_text(ln) for ln in diff_lines[:500]),
                "diff_truncated": len(diff_lines) > 500,
            })
    return 200, {
        "ok": True, "conformity": CONFORMITY_NOT_CLAIMED, "modifies_project_source": False,
        "source_inputs_sha256": manifest["source_inputs_sha256"],
        "staged_bundle_sha256": manifest["staged_bundle_sha256"], "files": diffs,
    }


def _status_readonly(workspace_root: Path, *, commercial: bool | None = None) -> tuple[int, dict[str, Any]]:
    ws = _resolve_workspace(workspace_root)
    comm = resolve_workspace_commercial_flag(ws) if commercial is None else bool(commercial)
    inv = scan_oss_license_inventory(ws, commercial=comm)
    arts = render_oss_notice_artifacts(inv)
    entries = [(rel, hashlib.sha256(txt.encode("utf-8")).hexdigest()) for rel, txt in sorted(arts.items())]
    bundle_sha = hashlib.sha256(json.dumps(entries, sort_keys=True).encode("utf-8")).hexdigest()
    pending = sum(1 for rel, sha in entries if canonical_lf_sha256(ws / rel, ws) != sha)
    return 200, {"ok": True, "source_inputs_sha256": inv["source_inputs_sha256"], "staged_bundle_sha256": bundle_sha, "pending_count": pending}


def apply_oss_notices(
    workspace_root: Path, *, expected_staged_bundle_sha256: str, expected_source_inputs_sha256: str,
    expected_bases: dict[str, str], ticket_id: str = "", commercial: bool | None = None,
) -> tuple[int, dict[str, Any]]:
    """Apply staged OSS notices atomically with dual-CAS, rollback, and single-use step-up verification."""
    ws = _resolve_workspace(workspace_root)
    if not _HEX64_RE.fullmatch(expected_staged_bundle_sha256 or "") or not _HEX64_RE.fullmatch(expected_source_inputs_sha256 or ""):
        return 400, {"error": "DUAL_CAS_SHA256_REQUIRED"}
    if not isinstance(expected_bases, dict):
        return 400, {"error": "INVALID_EXPECTED_BASES"}
    with binder_synthesis_lock(ws, _autopilot_dir(ws)):
        comm = resolve_workspace_commercial_flag(ws) if commercial is None else bool(commercial)
        manifest = _load_staged_manifest(ws)
        if manifest is None:
            return 409, {"error": "STAGED_OSS_NOTICES_MISSING"}
        if manifest.get("staged_bundle_sha256") != expected_staged_bundle_sha256:
            return 409, {"error": "STAGED_BUNDLE_CHANGED_SINCE_PREVIEW"}
        if (inv_err := _verify_inventory_match(ws, comm, expected_source_inputs_sha256, str(manifest.get("source_inputs_sha256", "")))) is not None:
            return inv_err
        entries = manifest["entries"]
        recomputed = hashlib.sha256(json.dumps([(e.get("target_rel"), e.get("staged_sha256")) for e in entries], sort_keys=True).encode("utf-8")).hexdigest()
        if recomputed != expected_staged_bundle_sha256:
            return 409, {"error": "STAGED_MANIFEST_INTEGRITY_MISMATCH"}
        stage_root = ws / STAGED_SUBDIR
        for entry in entries:
            trel, sfile = str(entry.get("target_rel", "")), str(entry.get("stage_file", ""))
            if not _is_safe_target(trel) or not _SAFE_STAGE_FILE_RE.fullmatch(sfile):
                return 400, {"error": f"INVALID_NOTICE_TARGET:{tty_visible_text(trel)}"}
            cur_base = canonical_lf_sha256(ws / trel, ws)
            if cur_base == "UNREADABLE_OR_SYMLINK":
                return 409, {"error": "TARGET_UNREADABLE_OR_SYMLINK", "target_rel": trel}
            if expected_bases.get(trel, "") != cur_base:
                return 409, {"error": "TARGET_CHANGED_SINCE_PREVIEW", "target_rel": trel}
        ledger = PersistentWormLedgerFIM(ws)
        diff_sha = hashlib.sha256(f"oss:notices:apply|{expected_staged_bundle_sha256}|{expected_source_inputs_sha256}".encode("utf-8")).hexdigest()
        try:
            tkt = authorize_cli_governance_action(ledger, f"Apply OSS notices ({len(entries)} files)", diff_sha, "apply-oss-notices", ticket_id)
        except PermissionError as exc:
            return 403, {"error": str(exc)}
        # Phase 1: re-verify freshness, read & validate all staged payloads and existing bases before any write.
        if (inv_err := _verify_inventory_match(ws, comm, expected_source_inputs_sha256)) is not None:
            return inv_err
        plan: list[tuple[str, bytes, bytes | None]] = []
        for entry in entries:
            trel = str(entry["target_rel"])
            dest = ws / trel
            cur_base = canonical_lf_sha256(dest, ws)
            if cur_base == "UNREADABLE_OR_SYMLINK":
                return 409, {"error": "TARGET_UNREADABLE_OR_SYMLINK", "target_rel": trel}
            if expected_bases.get(trel, "") != cur_base:
                return 409, {"error": "TARGET_CHANGED_SINCE_PREVIEW", "target_rel": trel}
            staged_bytes = read_regular_file_bytes(stage_root / entry["stage_file"], boundary=ws, single_link=True, max_bytes=1024 * 1024)
            if hashlib.sha256(staged_bytes).hexdigest() != entry["staged_sha256"]:
                return 409, {"error": "STAGED_FILE_DIGEST_MISMATCH", "target_rel": trel}
            old_bytes: bytes | None = None
            verify_no_symlink_ancestors(dest, boundary=ws)
            if dest.is_file():
                old_bytes = read_regular_file_bytes(dest, boundary=ws, single_link=True, max_bytes=1024 * 1024)
            plan.append((trel, staged_bytes, old_bytes))
        # Phase 2: unique backup root + atomic apply with rollback on any write or ticket-consume failure.
        backup_root = _autopilot_dir(ws) / "backups" / f"{expected_staged_bundle_sha256[:12]}-{time.time_ns()}"
        applied: list[tuple[str, bytes | None]] = []
        try:
            for trel, staged_bytes, old_bytes in plan:
                if old_bytes is not None:
                    write_regular_file_atomic(backup_root / trel, old_bytes, root_boundary=ws)
                write_regular_file_atomic(ws / trel, staged_bytes, root_boundary=ws)
                applied.append((trel, old_bytes))
            consume_stepup_ticket(ledger, tkt, diff_sha, "apply-oss-notices")
        except BaseException as exc:
            for trel, old_bytes in reversed(applied):
                try:
                    if old_bytes is None:
                        verify_no_symlink_ancestors(ws / trel, boundary=ws)
                        (ws / trel).unlink(missing_ok=True)
                    else:
                        write_regular_file_atomic(ws / trel, old_bytes, root_boundary=ws)
                except OSError:
                    pass
            if isinstance(exc, PermissionError):
                return 403, {"error": str(exc)}
            raise
    return 200, {
        "ok": True, "conformity": CONFORMITY_NOT_CLAIMED, "written": [t for t, _ in applied],
        "backup_dir": str(backup_root.relative_to(ws).as_posix()),
        "staged_bundle_sha256": expected_staged_bundle_sha256, "fim_reseal_required": True,
    }


def cli_run_notices(argv: list[str] | None = None, workspace_root: Path | None = None) -> int:
    """CLI handler: compliahead notices {status,preview,apply}."""
    p = argparse.ArgumentParser(prog="compliahead notices")
    p.add_argument("action", choices=("status", "preview", "apply"))
    p.add_argument("--workspace", default=str(workspace_root or Path.cwd()))
    p.add_argument("--bundle-sha256", default="")
    p.add_argument("--source-sha256", default="")
    p.add_argument("--bases-json", default="")
    p.add_argument("--ticket", default="")
    args = p.parse_args(argv)
    ws = Path(args.workspace)
    try:
        if args.action == "status":
            code, body = _status_readonly(ws)
        elif args.action == "preview":
            code, body = preview_oss_notices(ws)
        else:
            try:
                bases = json.loads(args.bases_json) if args.bases_json else {}
            except ValueError:
                bases = None
            if not isinstance(bases, dict):
                code, body = 400, {"error": "INVALID_BASES_JSON"}
            else:
                code, body = apply_oss_notices(ws, expected_staged_bundle_sha256=args.bundle_sha256,
                                               expected_source_inputs_sha256=args.source_sha256, expected_bases=bases, ticket_id=args.ticket)
    except (OSError, ValueError, sqlite3.Error, RuntimeError) as exc:
        code, body = 500, {"error": f"{type(exc).__name__}:{exc}"}
    print(json.dumps(body, indent=2, sort_keys=True))
    return 0 if code == 200 else 2


def _run_post_action(studio: Any, action: Any) -> Any:
    try:
        code, body = action()
    except PermissionError as exc:
        return studio._safe_json({"error": f"OSS_NOTICES_FORBIDDEN:{type(exc).__name__}"}, 403)
    except FileLockTimeout as exc:
        return studio._safe_json({"error": f"OSS_NOTICES_LOCK_TIMEOUT:{type(exc).__name__}"}, 503)
    except (OSError, sqlite3.Error, RuntimeError) as exc:
        return studio._safe_json({"error": f"OSS_NOTICES_UNAVAILABLE:{type(exc).__name__}"}, 503)
    except ValueError as exc:
        return studio._safe_json({"error": f"OSS_NOTICES_INVALID:{type(exc).__name__}"}, 400)
    return studio._safe_json(body, code)


def dispatch_oss_notices_post(studio: Any, ws: Path, route: str, payload: dict[str, Any]) -> Any:
    """Studio HTTP POST handler for /api/autopilot/oss-notices/{preview,apply}."""
    if route == "/api/autopilot/oss-notices/preview":
        return _run_post_action(studio, lambda: preview_oss_notices(ws))
    if route == "/api/autopilot/oss-notices/apply":
        raw_tid = payload.get("ticket_id", "")
        if not isinstance(raw_tid, str) or not raw_tid.strip():
            return studio._safe_json({"error": "STEPUP_TICKET_REQUIRED"}, 403)
        raw_bases = payload.get("expected_bases", {})
        if not isinstance(raw_bases, dict):
            return studio._safe_json({"error": "INVALID_EXPECTED_BASES"}, 400)
        return _run_post_action(
            studio,
            lambda: apply_oss_notices(
                ws, expected_staged_bundle_sha256=str(payload.get("expected_staged_bundle_sha256", "")),
                expected_source_inputs_sha256=str(payload.get("expected_source_inputs_sha256", "")),
                expected_bases=raw_bases, ticket_id=raw_tid.strip(),
            ),
        )
    return None


__all__ = ["apply_oss_notices", "cli_run_notices", "dispatch_oss_notices_post", "preview_oss_notices"]
