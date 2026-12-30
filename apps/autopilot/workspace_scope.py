"""Validate folder selections, persist Studio scope and track changes within the selected roots."""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from apps.autopilot.service_manifests import ALLOWED_CPU_MODES
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic
from bootstrap.policy_monitor import policy_location, read_policy_document
from bootstrap.repo_recon import (
    _scan_directory_allowed, iter_scan_files, scan_target_project, selected_folder_parts, selected_folder_roots,
)

inferred_anger_or_yelling: bool = False

ALLOWED_REGIONS: tuple[str, ...] = ("us", "eu", "global")
ALLOWED_SCOPE_MODES: frozenset[str] = frozenset({"all_files", "workspace_only"})
MAX_SELECTED_FOLDERS = 64
MAX_FOLDER_PATH_CHARS = 512
DEFAULT_MAX_DIGEST_FILES = 20_000


class FolderScopeError(ValueError):
    """Raised when a selected folder violates workspace containment rules."""


def normalize_selected_folders(workspace_root: Path, raw: Any) -> list[str]:
    """Return de-duplicated `rel/dir/` entries or raise `FolderScopeError` (never truncates input)."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise FolderScopeError("SELECTED_FOLDERS_MUST_BE_LIST")
    if len(raw) > MAX_SELECTED_FOLDERS:
        raise FolderScopeError("TOO_MANY_SELECTED_FOLDERS")
    ws = Path(os.path.abspath(workspace_root))
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise FolderScopeError("FOLDER_ENTRY_MUST_BE_STRING")
        text = item.strip()
        if not text:
            continue
        if len(text) > MAX_FOLDER_PATH_CHARS:
            raise FolderScopeError("FOLDER_PATH_TOO_LONG")
        try:
            parts = selected_folder_parts(text)
        except ValueError as exc:
            raise FolderScopeError(str(exc)) from exc
        cand = ws.joinpath(*parts)
        try:
            verify_no_symlink_ancestors(ws)
            verify_no_symlink_ancestors(cand, boundary=ws)
        except PermissionError as exc:
            raise FolderScopeError("FOLDER_PATH_SYMLINK_REJECTED") from exc
        if os.path.lexists(cand) and not cand.is_dir():
            raise FolderScopeError("FOLDER_PATH_NOT_A_DIRECTORY")
        try:
            cand.resolve().relative_to(ws.resolve())
        except ValueError as exc:
            raise FolderScopeError("FOLDER_PATH_ESCAPES_WORKSPACE") from exc
        rel = "/".join(parts) + "/"
        if len(rel) > MAX_FOLDER_PATH_CHARS:
            raise FolderScopeError("FOLDER_PATH_TOO_LONG")
        if rel not in out:
            out.append(rel)
    return out


class ScanUnavailable(ValueError):
    """A current binder cannot be supplied for the selected scope."""
    def __init__(self, reason, changed_report=None):
        super().__init__(reason)
        self.changed_report = changed_report


def check_scan_folders(root: Path, folders: list[str]) -> None:
    """Validate each selection without reading files or creating directories."""
    for folder in folders:
        if not selected_folder_roots(root, [folder], _scan_directory_allowed):
            raise ScanUnavailable("FOLDER_UNAVAILABLE")


def _folder_ids(root, folders):
    check_scan_folders(root, folders)
    try:
        ids = [(st.st_dev, st.st_ino) for st in ((root / folder).lstat() for folder in folders)]
        return hashlib.sha256(json.dumps(ids).encode()).hexdigest() if ids else None
    except OSError as exc:
        raise ScanUnavailable("FOLDER_UNAVAILABLE") from exc


@contextmanager
def scan_attempt(root, summary_path, folders):
    """Under the binder lock, keep the last reports unavailable until a full write succeeds."""
    pending = summary_path.with_name(".scan_pending")
    write_regular_file_atomic(pending, "pending\n", root_boundary=root)
    original = _folder_ids(root, folders)
    yield original
    if _folder_ids(root, folders) != original:
        raise ScanUnavailable("FOLDER_UNAVAILABLE")
    pending.unlink()


def cached_scan(organizer):
    root, scope = organizer.workspace_root, organizer.scope
    check_grant(root, scope)
    if scope["mode"] == "workspace_only" and not organizer.selected_folders:
        missing = load_saved_autopilot_settings(root)["folders_unavailable"]
        return organizer._empty("FOLDER_UNAVAILABLE" if missing else "NO_FOLDERS")
    try:
        current = _folder_ids(root, organizer.selected_folders)
    except ScanUnavailable:
        return organizer._empty("FOLDER_UNAVAILABLE")
    path = organizer.summary_path
    verify_no_symlink_ancestors(path.parent, boundary=root)
    if os.path.lexists(path.with_name(".scan_pending")):
        return organizer._empty("SCAN_ERROR")
    summary = read_matching_summary(root, path, organizer.cache_key)
    if summary and (summary.pop("_folder_stamp", None) != current or summary.get("scan_scope") != scope):
        return organizer._empty("SCAN_ERROR")
    return summary or organizer._empty("WAITING_FOR_SCAN")


def require_exportable(summary):
    if summary.get("error") == "BINDER_CHANGED":
        raise ScanUnavailable("BINDER_CHANGED", summary.get("changed_report"))
    if summary["status"] == "WAITING_FOR_SCAN":
        raise ScanUnavailable("SCAN_REQUIRED")
    if summary["status"] == "FOLDER_UNAVAILABLE":
        raise ScanUnavailable("FOLDER_UNAVAILABLE")
    if summary["status"] not in ("SCAN_COMPLETE", "PARTIAL", "NO_FOLDERS"):
        raise ScanUnavailable("SCAN_UNCONFIRMED")


def normalize_regions(raw: Any) -> list[str]:
    """Return allowlisted region codes in canonical order (empty or missing input selects all regions)."""
    if not isinstance(raw, (list, tuple)) or not raw:
        return list(ALLOWED_REGIONS)
    picked = {str(r).strip().lower() for r in raw}
    clean = [r for r in ALLOWED_REGIONS if r in picked]
    return clean or list(ALLOWED_REGIONS)


def validate_regions(raw: Any) -> tuple[list[str] | None, str]:
    if not isinstance(raw, list) or not raw:
        return None, "INVALID_REGIONS:choose_at_least_one_market"
    picked: list[str] = []
    for item in raw:
        code = str(item).strip().lower()
        if code not in ALLOWED_REGIONS:
            return None, f"INVALID_REGION:{code[:24]}"
        if code not in picked:
            picked.append(code)
    return [r for r in ALLOWED_REGIONS if r in picked], ""


def first_scan_settings(ws: Path, payload: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Validate an explicit scan selection without falling back to broader access."""
    scope = payload.get("first_scope")
    cpu = payload.get("cpu_mode")
    if (set(payload) != {"cpu_mode", "first_scope"} or not isinstance(cpu, str) or cpu not in ALLOWED_CPU_MODES
            or not isinstance(scope, dict) or set(scope) != {"mode", "selected_folders", "regions"}
            or scope["mode"] not in ("workspace_only", "all_files")
            or not isinstance(scope["selected_folders"], list)
            or not isinstance(scope["regions"], list) or not scope["regions"]
            or any(not isinstance(code, str) or code not in ALLOWED_REGIONS for code in scope["regions"])):
        raise ValueError("Invalid scan selection")
    regions = normalize_regions(scope["regions"])
    folders = normalize_selected_folders(ws, scope["selected_folders"])
    if (len(folders) != len(scope["selected_folders"])
            or bool(folders) != (scope["mode"] == "workspace_only")
            or any(not (ws / folder).is_dir() for folder in folders)):
        raise ValueError("Invalid scan folders")
    check_scan_folders(ws, folders)
    return scope["mode"], {"selected_folders": folders, "regions": regions,
                           "always_on": False, "auto_stage_fixes": True}


def load_saved_autopilot_settings(workspace_root: Path) -> dict[str, Any]:
    """Load cpu_mode, watch_scope, regions, selected_folders and auto_stage_fixes from `autopilot_state.json`."""
    ws = Path(os.path.abspath(workspace_root))
    state_file = ws / ".nomos42_data" / "autopilot" / "autopilot_state.json"
    state: dict[str, Any] = {}
    state_missing = False
    try:
        verify_no_symlink_ancestors(ws)
        verify_no_symlink_ancestors(state_file, boundary=ws)
        state_mode = state_file.lstat().st_mode
    except FileNotFoundError:
        state_missing = True
    except OSError:
        pass
    else:
        if stat.S_ISREG(state_mode):
            try:
                loaded = json.loads(state_file.read_text(encoding="utf-8"))
                state = loaded if isinstance(loaded, dict) else {}
            except (OSError, ValueError):
                pass
    profile = state.get("onboarding_profile") if isinstance(state.get("onboarding_profile"), dict) else {}
    configured_scope = state.get("watch_scope")
    scope = configured_scope if isinstance(configured_scope, str) and configured_scope in ALLOWED_SCOPE_MODES else (
        "all_files" if state_missing else "workspace_only"
    )
    unavailable = False
    try:
        folders = normalize_selected_folders(ws, profile.get("selected_folders")) if scope == configured_scope else []
    except FolderScopeError:
        folders, unavailable = [], True
    cpu_mode = str(state.get("cpu_mode", "all_cores"))
    return {
        "cpu_mode": cpu_mode if cpu_mode in ALLOWED_CPU_MODES else "all_cores",
        "configured": not state_missing, "folders_unavailable": unavailable,
        "watch_scope": scope,
        "regions": normalize_regions(profile.get("regions")),
        "commercial_publishing": profile.get("commercial_publishing") is not False,
        "selected_folders": folders,
        "auto_stage_fixes": bool(profile.get("auto_stage_fixes", True)),
    }


def compute_scope_mtime_digest(
    workspace_root: Path,
    selected_folders: list[str] | None = None,
    watch_scope: str = "all_files",
    max_files: int = DEFAULT_MAX_DIGEST_FILES,
) -> str:
    """Bound ordinary metadata checks while still watching in-scope policy files."""
    limited = watch_scope != "all_files"
    ws = Path(os.path.abspath(workspace_root)) if limited else Path(workspace_root).resolve()
    roots = selected_folder_roots(ws, selected_folders or [], _scan_directory_allowed) if limited else [ws]
    digest = hashlib.sha256()
    limit = max(1, int(max_files))

    def unavailable(error):
        # A directory becoming unreadable or accessible can change coverage even when empty.
        digest.update(f"unavailable\0{error.errno}\0{error.filename}\n".encode("utf-8", "surrogateescape"))

    files = iter_scan_files(ws, roots, restricted=limited, on_error=unavailable, metadata_limit=limit)
    for count, (path, st) in enumerate(files, 1):
        rel = path.relative_to(ws).as_posix()
        digest.update(f"{rel}\0{st.st_mtime_ns}\0{st.st_ctime_ns}\0{st.st_size}\n".encode("utf-8", "surrogateescape"))
        if policy_location(rel) is not None:
            # Windows creation time can stay fixed across same-size edits.
            try:
                raw, _ = read_policy_document(path, ws, st)
            except (OSError, ValueError):
                digest.update(b"unreadable\0")
            else:
                digest.update(b"policy\0" + hashlib.sha256(raw).digest())
        if count == limit:
            digest.update(b"BOUNDED_FILE_COUNT_REACHED\n")
    return digest.hexdigest()


def apply_folder_scope(
    workspace_root: Path, recon: dict[str, Any], selected_folders: list[str] | None,
) -> dict[str, Any]:
    """Return a scoped scan, or annotate the supplied whole-project result when scope is None."""
    if selected_folders is None:
        return {**recon, "scan_scope": {"mode": "all_files", "selected_folders": []}}
    return scan_target_project(workspace_root, selected_folders=selected_folders)


def check_grant(ws: Path, scope: dict[str, Any]) -> None:
    saved = load_saved_autopilot_settings(ws)
    if saved["watch_scope"] == "workspace_only" and (
        scope["mode"] != "workspace_only" or not set(scope["selected_folders"]) <= set(saved["selected_folders"])
    ):
        raise PermissionError("SCAN_SCOPE_CHANGED")


def worker_settings(ws: Path, requested: str | None, was_configured: bool) -> dict[str, Any]:
    """Losing saved settings must not turn a configured worker into a whole-project scanner."""
    state = load_saved_autopilot_settings(ws)
    if was_configured and not state["configured"]:
        raise PermissionError("MONITORING_SETTINGS_UNAVAILABLE")
    if requested == "workspace_only":
        state["watch_scope"] = "workspace_only"
    return state


def scope_details(ws: Path, watch_scope: str, profile: dict[str, Any], cloud: list[str]) -> dict[str, Any]:
    roots = [str(ws)] if watch_scope == "all_files" else [
        str(ws / p) for p in normalize_selected_folders(ws, profile.get("selected_folders"))
    ]
    return {"watch_scope": watch_scope, "watched_roots": roots,
            "cloud_scopes": cloud, "openai_plugin_bridge_ready": False,
            "connections": {name: "selected" for name in cloud}}


def scan_evidence(recon, limited, total, verified, checks=()):
    evidence = {
        "files_seen": recon.get("files_seen"),
        "project_checks": list(checks),
        "text_files_read": recon.get("text_files_read"),
        "source_file_count": recon.get("source_file_count"),
        "media_count": len(recon.get("synthetic_media_files", [])),
        "policy_count": len(recon.get("policy_documents", [])),
        "unreadable_count": recon.get("unreadable_count"),
        "oversized_count": recon.get("oversized_count"),
        "verified_count": verified,
        "control_count": total,
    }
    evidence["result"] = scan_result(evidence, limited)
    return evidence


def project_checks_match(evidence):
    rows = evidence.get("project_checks")
    remaining = ["credentials", "privacy", "terms", "package", "media", "manifest"]
    fixed = {"credentials": "review", "package": "review", "manifest": "unknown"}
    if not isinstance(rows, list) or len(rows) > len(remaining) or (rows and not evidence["files_seen"]):
        return False
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"id", "state", "title", "evidence", "action"} or row["id"] not in remaining:
            return False
        remaining.remove(row["id"])
        if row["state"] not in ("review", "unknown", "observed") or fixed.get(row["id"], row["state"]) != row["state"]:
            return False
        for value in (row["title"], row["evidence"], row["action"]):
            if (not isinstance(value, str) or not value.replace("\ufeff", "").strip()
                    or len(value.encode("utf-16-le", "surrogatepass")) > 800):
                return False
    return ("media" not in remaining) == bool(evidence["media_count"])


def scan_result(evidence, limited):
    """Derive the label from scan coverage, including for saved drafts."""
    if evidence["unreadable_count"] or evidence["oversized_count"]:
        return "INCOMPLETE"
    if evidence["files_seen"] == 0:
        return "EMPTY"
    if limited:
        return "SELECTED_FOLDERS"
    if evidence["control_count"]:
        return "CONTROLS_CHECKED"
    return "PROJECT_CHECKS" if evidence["project_checks"] else "INVENTORY_ONLY"


def scan_limited_scope(ws: Path, scope: dict[str, Any]) -> tuple[dict, dict, dict, dict, dict]:
    recon = scan_target_project(ws, selected_folders=scope["selected_folders"])
    # The publication gate, ledger exporters and readiness oracle require whole-project access.
    deferred = {"status": "NOT_EVALUATED", "reason": "LIMITED_SCOPE"}
    detail = {
        "spdx": ("detected_manifests", "detected_licenses"),
        "gdpr-ropa": ("personal_data_handlers",),
        "eu-annex4": ("detected_ai_sdks", "detected_vector_dbs"),
        "oscal": ("source_file_count", "ci_workflows"),
    }
    exports = {kind: {**deferred, "scan_scope": scope, "observations": {k: recon[k] for k in fields}}
               for kind, fields in detail.items()}
    return recon, {**deferred, "allowed": False}, exports, deferred, deferred


def read_matching_summary(root: Path, summary_path: Path, cache_key: str) -> dict[str, Any] | None:
    verify_no_symlink_ancestors(summary_path.parent, boundary=root)
    if summary_path.is_file() and not summary_path.is_symlink():
        try:
            data = json.loads(summary_path.read_text(encoding="utf-8"))
            if (isinstance(data, dict) and data.get("cache_key") == cache_key and data.get("binder_deliverables")
                    and data.get("status") in ("SCAN_COMPLETE", "PARTIAL")):
                return data
        except (OSError, ValueError):
            pass
    return None

__all__ = [
    "check_grant", "read_matching_summary", "scan_limited_scope", "scan_evidence", "project_checks_match", "scope_details", "worker_settings",
    "ALLOWED_REGIONS", "EXCLUDED_WATCH_DIRS", "FolderScopeError", "apply_folder_scope",
    "compute_scope_mtime_digest", "load_saved_autopilot_settings", "normalize_regions",
    "normalize_selected_folders", "validate_regions",
    "first_scan_settings",
]
