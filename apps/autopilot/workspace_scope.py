"""
Workspace Folder Scope, Persisted Autopilot Settings & Recursive Change Digest (`apps/autopilot/workspace_scope.py`).

Validates onboarding `selected_folders` as normalized workspace-relative directories (no `..`,
no absolute escapes, no symlink components, never truncated), filters repository recon to the
selected scope, loads persisted onboarding settings from `autopilot_state.json`, and computes a
bounded recursive file mtime digest used by the 24/7 background worker.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors
from bootstrap.repo_recon import scan_target_project

inferred_anger_or_yelling: bool = False

ALLOWED_REGIONS: tuple[str, ...] = ("us", "eu", "global")
ALLOWED_SCOPE_MODES: frozenset[str] = frozenset({"all_files", "workspace_only"})
MAX_SELECTED_FOLDERS = 64
MAX_FOLDER_PATH_CHARS = 512
DEFAULT_MAX_DIGEST_FILES = 20_000
EXCLUDED_WATCH_DIRS: frozenset[str] = frozenset({".git", "node_modules", ".venv", ".nomos42_data", "__pycache__"})
_PATH_LIST_FIELDS: tuple[str, ...] = (
    "source_files",
    "detected_manifests",
    "deployment_configs",
    "synthetic_media_files",
    "signed_synthetic_media",
    "unsigned_synthetic_media",
    "license_files",
)
_UNION_FIELDS: tuple[str, ...] = ("detected_ai_sdks", "detected_vector_dbs", "personal_data_handlers", "detected_licenses")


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
    ws = Path(workspace_root).resolve()
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise FolderScopeError("FOLDER_ENTRY_MUST_BE_STRING")
        text = item.strip()
        if not text:
            continue
        if len(text) > MAX_FOLDER_PATH_CHARS:
            raise FolderScopeError("FOLDER_PATH_TOO_LONG")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
            raise FolderScopeError("FOLDER_PATH_CONTROL_CHAR")
        posix = text.replace("\\", "/")
        if posix.startswith(("/", "~")) or (len(posix) > 1 and posix[1] == ":"):
            raise FolderScopeError("FOLDER_PATH_MUST_BE_WORKSPACE_RELATIVE")
        parts = [p for p in posix.split("/") if p not in ("", ".")]
        if any(p == ".." for p in parts):
            raise FolderScopeError("FOLDER_PATH_TRAVERSAL_REJECTED")
        if not parts:
            raise FolderScopeError("FOLDER_PATH_EMPTY_AFTER_NORMALIZATION")
        cand = ws.joinpath(*parts)
        try:
            verify_no_symlink_ancestors(cand, boundary=ws)
        except PermissionError as exc:
            raise FolderScopeError("FOLDER_PATH_SYMLINK_REJECTED") from exc
        if os.path.lexists(cand) and not cand.is_dir():
            raise FolderScopeError("FOLDER_PATH_NOT_A_DIRECTORY")
        try:
            cand.resolve().relative_to(ws)
        except ValueError as exc:
            raise FolderScopeError("FOLDER_PATH_ESCAPES_WORKSPACE") from exc
        rel = "/".join(parts) + "/"
        if rel not in out:
            out.append(rel)
    return out


def normalize_regions(raw: Any) -> list[str]:
    """Return allowlisted region codes in canonical order (empty or missing input selects all regions)."""
    if not isinstance(raw, (list, tuple)) or not raw:
        return list(ALLOWED_REGIONS)
    picked = {str(r).strip().lower() for r in raw}
    clean = [r for r in ALLOWED_REGIONS if r in picked]
    return clean or list(ALLOWED_REGIONS)


def load_saved_autopilot_settings(workspace_root: Path) -> dict[str, Any]:
    """Load cpu_mode, watch_scope, regions, selected_folders and auto_stage_fixes from `autopilot_state.json`."""
    ws = Path(workspace_root).resolve()
    state_file = ws / ".nomos42_data" / "autopilot" / "autopilot_state.json"
    state: dict[str, Any] = {}
    if state_file.is_file() and not state_file.is_symlink():
        try:
            loaded = json.loads(state_file.read_text(encoding="utf-8"))
            state = loaded if isinstance(loaded, dict) else {}
        except (OSError, ValueError):
            state = {}
    profile = state.get("onboarding_profile") if isinstance(state.get("onboarding_profile"), dict) else {}
    try:
        folders = normalize_selected_folders(ws, profile.get("selected_folders"))
    except FolderScopeError:
        folders = []
    cpu_mode = str(state.get("cpu_mode", "all_cores"))
    scope = str(state.get("watch_scope", "all_files"))
    return {
        "cpu_mode": cpu_mode if cpu_mode in ("all_cores", "balanced") else "all_cores",
        "watch_scope": scope if scope in ALLOWED_SCOPE_MODES else "all_files",
        "regions": normalize_regions(profile.get("regions")),
        "selected_folders": folders,
        "auto_stage_fixes": bool(profile.get("auto_stage_fixes", True)),
    }


def _scope_roots(ws: Path, selected_folders: list[str], watch_scope: str) -> list[Path]:
    if watch_scope == "workspace_only" and selected_folders:
        return [ws.joinpath(*f.strip("/").split("/")) for f in selected_folders]
    return [ws]


def compute_scope_mtime_digest(
    workspace_root: Path,
    selected_folders: list[str] | None = None,
    watch_scope: str = "all_files",
    max_files: int = DEFAULT_MAX_DIGEST_FILES,
) -> str:
    """SHA-256 over (relative path, mtime_ns, size) of regular files in scope, bounded by `max_files`."""
    ws = Path(workspace_root).resolve()
    digest = hashlib.sha256()
    count = 0
    for root in _scope_roots(ws, list(selected_folders or []), watch_scope):
        if not root.is_dir() or root.is_symlink():
            digest.update(f"missing:{root}\n".encode("utf-8", "surrogateescape"))
            continue
        for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_WATCH_DIRS)
            for fname in sorted(filenames):
                fpath = os.path.join(dirpath, fname)
                try:
                    st = os.lstat(fpath)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                rel = os.path.relpath(fpath, ws)
                digest.update(f"{rel}\0{st.st_mtime_ns}\0{st.st_size}\n".encode("utf-8", "surrogateescape"))
                count += 1
                if count >= max(1, int(max_files)):
                    digest.update(b"BOUNDED_FILE_COUNT_REACHED\n")
                    return digest.hexdigest()
    return digest.hexdigest()


def _in_scope(rel_path: str, prefixes: tuple[str, ...]) -> bool:
    norm = str(rel_path).replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.startswith(prefixes)


def apply_folder_scope(workspace_root: Path, recon: dict[str, Any], selected_folders: list[str]) -> dict[str, Any]:
    """Restrict recon file lists to selected folders and recompute SDK/vector/PII detections per folder."""
    if not selected_folders:
        return {**recon, "scan_scope": {"mode": "all_files", "selected_folders": []}}
    ws = Path(workspace_root).resolve()
    prefixes = tuple(f.rstrip("/") + "/" for f in selected_folders)
    scoped: dict[str, Any] = dict(recon)
    for field in _PATH_LIST_FIELDS:
        vals = recon.get(field)
        if isinstance(vals, list):
            scoped[field] = [v for v in vals if isinstance(v, str) and _in_scope(v, prefixes)]
    exposures = recon.get("secret_exposures")
    if isinstance(exposures, list):
        scoped["secret_exposures"] = [
            e for e in exposures
            if isinstance(e, dict) and _in_scope(str(e.get("file") or e.get("path") or ""), prefixes)
        ]
    unions: dict[str, set[str]] = {field: set() for field in _UNION_FIELDS}
    for folder in selected_folders:
        sub = ws.joinpath(*folder.strip("/").split("/"))
        if not sub.is_dir() or sub.is_symlink():
            continue
        sub_recon = scan_target_project(sub)
        for field in _UNION_FIELDS:
            unions[field].update(str(x) for x in (sub_recon.get(field) or []))
    for field in _UNION_FIELDS:
        scoped[field] = sorted(unions[field])
    scoped["source_file_count"] = len(scoped.get("source_files") or [])
    scoped["scan_scope"] = {"mode": "workspace_only", "selected_folders": list(selected_folders)}
    return scoped


__all__ = [
    "ALLOWED_REGIONS",
    "EXCLUDED_WATCH_DIRS",
    "FolderScopeError",
    "apply_folder_scope",
    "compute_scope_mtime_digest",
    "load_saved_autopilot_settings",
    "normalize_regions",
    "normalize_selected_folders",
]
