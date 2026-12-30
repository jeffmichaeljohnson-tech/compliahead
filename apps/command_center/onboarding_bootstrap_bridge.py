"""Symlink-safe directory listing and opt-in governance baseline init (`<= 300` LOC)."""

from __future__ import annotations

from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
from typing import TYPE_CHECKING, Any

from apps.autopilot.binder_organizer import binder_synthesis_lock
from apps.autopilot.os_service import render_os_service_manifests
from apps.autopilot.workspace_scope import load_saved_autopilot_settings
from apps.command_center.autopilot_detail_routes import level_revision, load_onboarding_draft, onboarding_draft_lock
from apps.command_center.initial_core_values import initial_core_values, verify_core_values_file
from apps.command_center.initial_git_hooks import create_hooks, hook_conflict, roll_back_hooks, verify_installed_hooks
from apps.command_center.policy_routes import questionnaire_scope
from apps.command_center.starter_policy_bridge import _validate_rel_path, create_starter_policy_file
from bootstrap.compliance_modes import check_mode_downgrade_allowed, normalize_compliance_mode
from bootstrap.covenant_core_values import sign_human_ai_covenant
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic
from bootstrap.project_installer import _build_project_charter
from bootstrap.recon_signatures import IGNORED_SCAN_DIRS
from engine.integrity_ledger import PersistentWormLedgerFIM, derive_fim_hmac_key

if TYPE_CHECKING:
    from apps.command_center.server import CommandCenterStudio

MAX_DIR_ENTRIES = 200
MAX_SCAN_ENTRIES = 2000
_POSIX_SCANDIR_FD = os.name == "posix"


def _has_existing_checkpoint_seal(ws: Path) -> bool:
    gov = ws / "governance"
    if any(os.path.lexists(gov / name) for name in (
        "AIMS_AND_GDPR_CHARTER.json", "HUMAN_AI_COMPLIANCE_COVENANT.json", "COVENANT_ACCOUNTABLE_HUMAN.json",
    )):
        return True
    db_path = ws / ".nomos42_data" / "worm_ledger.sqlite3"
    if not os.path.lexists(db_path):
        return False
    if db_path.is_symlink() or not db_path.is_file():
        return True
    try:
        with closing(sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True, timeout=5.0)) as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM worm_fim_checkpoints WHERE event_type != 'STUDIO_FIRST_SCAN';"
            ).fetchone()
            return bool(row and int(row[0]) > 0)
    except sqlite3.Error:
        return True


def list_project_directories(workspace_root: Path, prefix: str = "") -> dict[str, Any]:
    """List non-symlink immediate subdirectories inside `workspace_root` (skips dot-dirs except `.github`)."""
    rel = _validate_rel_path(prefix)
    root = Path(workspace_root).resolve()
    verify_no_symlink_ancestors(root)
    target = root if not rel else (root / rel)
    if rel:
        verify_no_symlink_ancestors(target, boundary=root)
    if _POSIX_SCANDIR_FD:
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        dir_fd = os.open(target, flags)
        ctx_iter = os.scandir(dir_fd)
    else:
        if target.is_symlink() or not target.is_dir():
            raise ValueError("INVALID_PREFIX")
        dir_fd = -1
        ctx_iter = os.scandir(target)
    dirs: list[str] = []
    scanned = 0
    truncated = False
    try:
        with ctx_iter as it:
            for entry in it:
                scanned += 1
                if scanned > MAX_SCAN_ENTRIES:
                    truncated = True
                    break
                name = entry.name
                if name in IGNORED_SCAN_DIRS or (name.startswith(".") and name != ".github"):
                    continue
                try:
                    if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                dirs.append(f"{rel}/{name}" if rel else name)
                if len(dirs) >= MAX_DIR_ENTRIES:
                    truncated = True
                    break
    finally:
        if dir_fd >= 0:
            os.close(dir_fd)
    dirs.sort()
    return {"ok": True, "prefix": rel, "dirs": dirs, "truncated": truncated}


def initialize_governance_baseline(
    studio: "CommandCenterStudio", payload: dict[str, Any], *, cli_answers: dict[str, Any] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Explicit opt-in Studio governance baseline init with fail-closed pre-checks and atomic rollback."""
    ws = Path(studio.workspace_root).resolve()
    try:
        verify_no_symlink_ancestors(ws)
    except PermissionError as exc:
        return studio._safe_json({"ok": False, "error": f"SYMLINK_WORKSPACE_FORBIDDEN:{exc}"}, 409)

    data_dir = ws / ".nomos42_data"
    if os.path.lexists(data_dir / "anchors" / "fim_authority_pub.json"):
        return studio._safe_json({"ok": False, "error": "AUTHORITY_ENROLLED_CLI_SEAL_REQUIRED"}, 409)
    if _has_existing_checkpoint_seal(ws):
        return studio._safe_json({"ok": False, "error": "GOVERNANCE_ALREADY_INITIALIZED"}, 409)

    raw_tier = payload.get("compliance_tier") or payload.get("compliance_mode") or "shield"
    try:
        tier = normalize_compliance_mode(raw_tier)
    except ValueError as exc:
        return studio._safe_json({"ok": False, "error": str(exc)}, 400)
    if tier == "skip":
        return studio._safe_json({"ok": False, "error": "COVENANT_REQUIRES_ENFORCED_TIER"}, 400)
    if (dg_err := check_mode_downgrade_allowed(ws, tier)):
        return studio._safe_json({"ok": False, "error": dg_err}, 403)

    conf = str(payload.get("covenant_confirmation") or "").strip()
    human_name = str(payload.get("accountable_human_name") or "").strip()
    human_email = str(payload.get("accountable_human_email") or "").strip()
    if conf != "I ACCEPT" or not human_name or not human_email or "@" not in human_email:
        return studio._safe_json({"ok": False, "error": "EXPLICIT_COVENANT_CONFIRMATION_AND_IDENTITY_REQUIRED"}, 400)

    saved = load_saved_autopilot_settings(ws)
    if not (saved.get("configured") is True and saved.get("watch_scope") == "all_files"):
        return studio._safe_json({"ok": False, "error": "FULL_WORKSPACE_SCOPE_REQUIRED"}, 409)

    install_hooks = payload.get("install_git_hooks", False)
    if type(install_hooks) is not bool:
        return studio._safe_json({"ok": False, "error": "INVALID_INSTALL_GIT_HOOKS"}, 400)
    git_dir = ws / ".git"
    git_hooks_installed = False
    git_hooks_skipped_reason = ""
    if install_hooks:
        if os.path.lexists(git_dir):
            if git_dir.is_symlink():
                return studio._safe_json({"ok": False, "error": "SYMLINK_GIT_DIR_FORBIDDEN"}, 409)
            if git_dir.is_file():
                git_hooks_skipped_reason = "GIT_WORKTREE_SKIPPED"
            elif not git_dir.is_dir():
                return studio._safe_json({"ok": False, "error": "INVALID_GIT_DIR"}, 409)
        else:
            git_hooks_skipped_reason = "NO_GIT_REPOSITORY"

    commercial = payload.get("commercial_publishing", saved.get("commercial_publishing", True))
    if type(commercial) is not bool:
        return studio._safe_json({"ok": False, "error": "INVALID_COMMERCIAL_PUBLISHING"}, 400)
    regions = list(saved.get("regions") or ["us"])
    surface = str(payload.get("surface") or "code_agents")
    # Only a local interactive caller supplies validated catalog answers. Never read them from HTTP payloads.
    q_scope = cli_answers or questionnaire_scope(regions, surface)
    fim_scope = "whole_tree" if tier == "emergency" else "governance_and_supply_chain"

    created_hooks = {}
    created_paths: list[Path] = []
    with binder_synthesis_lock(ws, ws / ".nomos42_data" / "autopilot"), onboarding_draft_lock(ws):
        if _has_existing_checkpoint_seal(ws):
            return studio._safe_json({"ok": False, "error": "GOVERNANCE_ALREADY_INITIALIZED"}, 409)
        if "level_revision" in payload:
            current = load_onboarding_draft(ws).get("compliance_mode_updated_ns")
            if payload["level_revision"] != level_revision(current):
                return studio._safe_json({"ok": False, "error": "LEVEL_CHANGED"}, 409)
        if install_hooks and not git_hooks_skipped_reason and (reason := hook_conflict(ws)):
            return studio._safe_json({"ok": False, "error": reason}, 409)
        try:
            cv_mode, cv_text, cv_sha = initial_core_values(ws, payload)
        except FileExistsError as exc:
            return studio._safe_json({"ok": False, "error": str(exc)}, 409)
        except ValueError as exc:
            return studio._safe_json({"ok": False, "error": str(exc)}, 400)
        try:
            ledger = PersistentWormLedgerFIM(ws)
            raw_k = (data_dir / "anchors" / "fim_session.key").read_bytes()
            hmac_key = derive_fim_hmac_key(raw_k[:32], raw_k[32:])

            gov_dir = ws / "governance"
            if os.path.lexists(gov_dir):
                verify_no_symlink_ancestors(gov_dir, boundary=ws)

            cv_path = gov_dir / "CORE_VALUES.md"
            if not os.path.lexists(cv_path):
                write_regular_file_atomic(cv_path, cv_text, root_boundary=ws)
                created_paths.append(cv_path)

            hook_digests: dict[str, str] = {}
            if install_hooks and not git_hooks_skipped_reason:
                manifests = render_os_service_manifests(ws, cpu_mode="balanced", watch_scope="all_files")
                hook_digests = create_hooks(ws, manifests, created_hooks)
                git_hooks_installed = True

            covenant_in = {
                "covenant_accepted": True,
                "project_mode": q_scope.get("project_mode", "BROWNFIELD"),
                "actor_role": q_scope.get("actor_role", "creator" if surface == "media_voice" else "developer"),
                "compliance_tier": tier,
                "regulatory_tracks": q_scope["regulatory_tracks"],
                "regional_industry_packs": q_scope["regional_industry_packs"],
                "publishing_surfaces": q_scope["publishing_surfaces"],
                "commercial_publishing": commercial,
                "core_values_mode": cv_mode,
                "core_values_sha256": cv_sha,
                "fim_scope": fim_scope,
                "git_hook_digests": hook_digests,
                "accessibility_neutrality": {"inferred_anger_or_yelling": False, "all_caps_neutral": True},
            }
            charter = _build_project_charter(covenant_in, target_root=ws)
            charter["commercial_publishing"] = commercial
            charter["accountable_human_name"] = human_name[:120]
            charter["accountable_human_email"] = human_email[:160]
            charter_path = gov_dir / "AIMS_AND_GDPR_CHARTER.json"
            if not os.path.lexists(charter_path):
                write_regular_file_atomic(charter_path, json.dumps(charter, indent=2, sort_keys=True) + "\n", root_boundary=ws)
                created_paths.append(charter_path)

            signed = sign_human_ai_covenant(covenant_in, hmac_key, workspace_root=ws)
            cov_path = gov_dir / "HUMAN_AI_COMPLIANCE_COVENANT.json"
            write_regular_file_atomic(cov_path, json.dumps(signed, indent=2, sort_keys=True) + "\n", root_boundary=ws)
            created_paths.append(cov_path)

            ident_path = gov_dir / "COVENANT_ACCOUNTABLE_HUMAN.json"
            ident_doc = {
                "accountable_human_name": human_name[:120],
                "accountable_human_email": human_email[:160],
                "covenant_payload_sha256": signed["covenant_payload_sha256"],
            }
            write_regular_file_atomic(ident_path, json.dumps(ident_doc, indent=2, sort_keys=True) + "\n", root_boundary=ws)
            created_paths.append(ident_path)

            verify_core_values_file(ws, cv_text.encode("utf-8"))
            if git_hooks_installed:
                verify_installed_hooks(ws, created_hooks)
            cp = ledger.create_checkpoint(event_type="STUDIO_GOVERNANCE_INIT")
        except Exception as exc:
            roll_back_hooks(ws, created_hooks)
            for p in reversed(created_paths):
                try:
                    if os.path.lexists(p) and not p.is_symlink():
                        p.unlink()
                except OSError:
                    pass
            return studio._safe_json({"ok": False, "error": f"GOVERNANCE_INIT_FAILED:{type(exc).__name__}"}, 500)

    return studio._safe_json({
        "ok": True,
        "status": "GOVERNANCE_INITIALIZED",
        "compliance_tier": tier,
        "fim_scope": fim_scope,
        "git_hooks_installed": git_hooks_installed,
        "git_hooks_skipped_reason": git_hooks_skipped_reason,
        "checkpoint_seq_no": cp.get("seq_no") if isinstance(cp, dict) else None,
        "conformity": "NOT CLAIMED",
    })


def dispatch_bridge_get(studio: "CommandCenterStudio", route: str, qs: dict[str, list[str]]) -> tuple[int, dict[str, str], bytes] | None:
    if route != "/api/autopilot/project-dirs":
        return None
    raw_pfx = qs.get("prefix") or []
    if len(raw_pfx) > 1:
        return studio._safe_json({"error": "DUPLICATE_PREFIX"}, 400)
    try:
        return studio._safe_json(list_project_directories(studio.workspace_root, str(raw_pfx[0]) if raw_pfx else ""))
    except (OSError, ValueError):
        return studio._safe_json({"error": "INVALID_PREFIX"}, 400)


def dispatch_bridge_post(studio: "CommandCenterStudio", route: str, payload: dict[str, Any]) -> tuple[int, dict[str, str], bytes] | None:
    if route == "/api/autopilot/initialize-governance":
        return initialize_governance_baseline(studio, payload)
    if route == "/api/autopilot/create-starter-policy":
        return create_starter_policy_file(studio, payload)
    return None


__all__ = [
    "create_starter_policy_file",
    "dispatch_bridge_get",
    "dispatch_bridge_post",
    "initialize_governance_baseline",
    "list_project_directories",
]
