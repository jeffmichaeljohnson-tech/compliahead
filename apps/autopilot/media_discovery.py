"""Local inventory of unmodified media in the saved project scope.

Only fingerprints and metadata hints are cached. Reading a replacement always
requires the current scope, a new file read and an exact fingerprint match.
"""
from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat

from apps.autopilot import media_index
from apps.autopilot.workspace_scope import MAX_FOLDER_PATH_CHARS, MAX_SELECTED_FOLDERS
from bootstrap.recon_signatures import IGNORED_SCAN_DIRS, SYNTHETIC_MEDIA_EXTENSIONS
from bootstrap.repo_recon import selected_folder_parts
from shields.redaction_primitives import SECRET_SCAN_REGEXES

MAX_FILE_BYTES = 128 * 1024 * 1024
MAX_SCAN_BYTES = 512 * 1024 * 1024
MAX_ENTRIES = 20_000
MAX_ITEMS = 4096
MAX_DEPTH = 32
_EXTENSIONS = (*SYNTHETIC_MEDIA_EXTENSIONS, ".jpg", ".jpeg", ".gif", ".webm", ".flac",
               ".ogg", ".m4a", ".aac", ".avif", ".heic", ".mkv", ".aif", ".aiff", ".tiff")
_EXCLUDED = IGNORED_SCAN_DIRS | {"private", "secrets", "credentials", "vendor", "generated",
                                "cache", "coverage", "out", "audit_binder", "tmp"}


def _allowed(name):
    return (bool(name) and name.isprintable() and name == name.strip() and not name.startswith((".", "~"))
            and not name.endswith(".") and name.casefold() not in _EXCLUDED
            and not any(c in name for c in "/\\:")
            and not any(pattern.search(name) for _, pattern in SECRET_SCAN_REGEXES))


@contextmanager
def _directory(base, parts):
    """Open one component at a time, relative to a pinned directory."""
    if isinstance(base, Path):
        from bootstrap.windows_workspace import directory
        with directory(base, parts) as current:
            yield current
        return
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or os.scandir not in os.supports_fd:
        raise PermissionError("Directory checks unavailable")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    fd = os.open("/", flags) if base is None else os.dup(base)
    try:
        device = os.fstat(fd).st_dev
        for part in parts:
            if not part or part in (".", "..") or "/" in part:
                raise ValueError("Invalid directory")
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            if base is not None and os.fstat(fd).st_dev != device:
                raise PermissionError("Different volume")
        yield fd
    finally:
        os.close(fd)


def _version(info):
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise PermissionError("Expected a regular project file")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _stat(parent, name):
    if isinstance(parent, Path):
        from bootstrap.windows_workspace import version
        return version(parent, name)
    return _version(os.stat(name, dir_fd=parent, follow_symlinks=False))


def _folder_stat(parent):
    return parent.lstat() if isinstance(parent, Path) else os.fstat(parent)


def _read_private(parent, name, version, limit):
    if isinstance(parent, Path):
        from bootstrap.windows_workspace import read
        return read(parent, name, version, limit, private=True)
    return _read(parent, name, version, limit)


def _read(parent, name, version, limit):
    if isinstance(parent, Path):
        from bootstrap.windows_workspace import read
        return read(parent, name, version, limit)
    if not 0 < version[2] <= limit or version[0] != os.fstat(parent).st_dev:
        raise ValueError("File outside supported limits")
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(fd, "rb", buffering=0) as source:
        if _version(os.fstat(fd)) != version:
            raise ValueError("File changed before read")
        data = source.read(version[2] + 1)
        if len(data) != version[2] or _version(os.fstat(fd)) != version or _stat(parent, name) != version:
            raise ValueError("File changed during read")
        return data


def _unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("Ambiguous saved settings")
    return data


def _grant(ws):
    try:
        with _directory(ws, (".nomos42_data", "autopilot")) as directory:
            name = "autopilot_state.json"
            version = _stat(directory, name)
            raw = _read(directory, name, version, 1024 * 1024)
    except FileNotFoundError:
        return (), None
    state = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    if not isinstance(state, dict):
        raise ValueError("Invalid project scope")
    if state.get("watch_scope") == "all_files":
        return ((),), version
    profile = state.get("onboarding_profile", {})
    if state.get("watch_scope") != "workspace_only" or not isinstance(profile, dict):
        raise ValueError("Missing project scope")
    folders = profile.get("selected_folders", [])
    if not isinstance(folders, list) or len(folders) > MAX_SELECTED_FOLDERS:
        raise ValueError("Invalid folder selection")
    roots = set()
    for folder in folders:
        if not isinstance(folder, str) or len(folder) > MAX_FOLDER_PATH_CHARS:
            raise ValueError("Invalid folder")
        parts = selected_folder_parts(folder)
        if len(parts) > MAX_DEPTH or not all(map(_allowed, parts)):
            raise ValueError("Unsupported folder")
        if parts:
            # As in onboarding, a selection that became a file or a link
            # invalidates the scope. A folder may still be awaiting creation.
            try:
                with _directory(ws, parts):
                    roots.add(parts)
            except FileNotFoundError:
                roots.add(parts)
    return tuple(sorted(p for p in roots if not any(p[:i] in roots for i in range(1, len(p))))), version


def _check(root, ws, grant):
    with _workspace(root) as current:
        if not os.path.samestat(_folder_stat(ws), _folder_stat(current)) or _grant(current) != grant:
            raise PermissionError("Project scope changed")


def _workspace(root):
    root = Path(root).absolute()
    if not root.name or root == Path.home():
        raise PermissionError("Choose a project folder")
    if os.name == "nt":
        from bootstrap.windows_storage import pinned_root
        return pinned_root(root)
    if root.anchor != "/":
        raise PermissionError("Choose a project folder")
    return _directory(None, root.parts[1:])


def read_asset(root: Path, path: str, digest: str) -> bytes:
    """Return the original bytes only for an in-scope, unchanged media file."""
    root = Path(root).absolute()
    if (not isinstance(path, str) or len(path) > 2048 or not path.casefold().endswith(_EXTENSIONS)
            or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest)):
        raise ValueError("Invalid media selection")
    parts = tuple(path.split("/"))
    if len(parts) > MAX_DEPTH + 1 or not all(map(_allowed, parts)):
        raise ValueError("Invalid media path")
    with _workspace(root) as ws:
        grant = _grant(ws)
        if not any(parts[:-1][:len(folder)] == folder for folder in grant[0]):
            raise PermissionError("Media outside current folder selection")
        with _directory(ws, parts[:-1]) as parent:
            name = parts[-1]
            version = _stat(parent, name)
            data = _read(parent, name, version, MAX_FILE_BYTES)
        if sha256(data).hexdigest() != digest:
            raise ValueError("Media changed")
        _check(root, ws, grant)
        with _directory(ws, parts[:-1]) as parent:
            if _stat(parent, name) != version:
                raise ValueError("Media moved")
        return data


def _inspect(data):
    from bootstrap.media_metadata import extract_metadata
    return sha256(data).hexdigest(), extract_metadata(data)


def _walk(ws, grant):
    """Yield a pinned parent and safe relative parts, or None for incomplete coverage."""
    pending = list(grant[0])
    entries = 0
    while pending:
        folder = pending.pop()
        try:
            with _directory(ws, folder) as parent, os.scandir(parent) as listing:
                for entry in listing:
                    entries += 1
                    if entries > MAX_ENTRIES:
                        yield None
                        return
                    if not _allowed(entry.name):
                        continue
                    parts = (*folder, entry.name)
                    try:
                        is_directory = entry.is_dir(follow_symlinks=False)
                    except OSError:
                        yield None
                        continue
                    if len("/".join(parts)) > 2048 or is_directory and len(parts) > MAX_DEPTH:
                        yield None
                    elif is_directory:
                        pending.append(parts)
                    else:
                        yield parent, parts
        except OSError:
            yield None


def _check_location(ws, grant, parent, folder):
    with _directory(ws, (".nomos42_data", "autopilot")) as settings:
        if _stat(settings, "autopilot_state.json") != grant[1]:
            raise PermissionError("Project scope changed")
    with _directory(ws, folder) as current:
        if not os.path.samestat(_folder_stat(current), _folder_stat(parent)):
            raise PermissionError("Folder moved")


def _assert_current(ws, versions):
    for path, version in versions:
        parts = path.split("/")
        with _directory(ws, parts[:-1]) as parent:
            if _stat(parent, parts[-1]) != version:
                raise PermissionError("Media or document changed")


def _inventory(ws, grant, previous, budget):
    from apps.autopilot.media_cache import prioritize
    items, cache = [], {}
    skipped = 0
    def eligible(parts):
        return parts[-1].casefold().endswith(_EXTENSIONS)

    for entry in prioritize(ws, _walk(ws, grant), budget.known, eligible, MAX_ITEMS):
        if entry is None:
            skipped += 1
            continue
        parent, parts = entry
        name = parts[-1]
        if not eligible(parts):
            continue
        if len(items) + len(budget.returning) >= MAX_ITEMS:
            skipped += 1
            continue
        try:
            version = _stat(parent, name)
            if not 0 < version[2] <= min(MAX_FILE_BYTES, MAX_SCAN_BYTES):
                skipped += 1
                continue
            path = "/".join(parts)
            key = path, version
            if key in previous:
                digest, metadata = previous[key]
            elif not budget.reserve(key):
                continue
            else:
                _check_location(ws, grant, parent, parts[:-1])
                digest, metadata = _inspect(_read(parent, name, version, MAX_FILE_BYTES))
                budget.completed(key)
            items.append(dict(path=path, digest=digest, metadata=deepcopy(metadata)))
            cache[key] = digest, metadata
        except (OSError, ValueError):
            skipped += 1
    return items, cache, skipped + budget.pending


def _current_media(cache, items):
    """Use a saved scan's keys, never a caller-supplied path, to resolve local files."""
    if not cache or len(items) > MAX_ITEMS:
        raise PermissionError("Refresh the media list")
    known = {(path, digest): (version, metadata) for (path, version), (digest, metadata) in cache.items()}
    selected = {}
    for item in items:
        key = item["path"], item["digest"]
        if key not in known or key[0] in selected:
            raise ValueError("Unknown or stale media")
        version, metadata = known[key]
        selected[key[0]] = (key[1], version, metadata.copy())
    return selected


def discover(root: Path, *, resume=False) -> dict:
    """Refresh local hints without creating files, sharing data or establishing rights."""
    root = Path(root).absolute()
    try:
        with _workspace(root) as ws:
            grant = _grant(ws)
            if not grant[0]:
                media_index.forget(root)
                return dict(status="inactive", items=[], skipped=0)
            with media_index.project(root, grant) as index:
                if resume:
                    index.resume(ws)
                budget = media_index.Budget(MAX_SCAN_BYTES, index.media_errors, known=index.known or frozenset())
                items, cache, skipped = _inventory(ws, grant, index.media, budget)
                _assert_current(ws, cache)
                _assert_current(ws, budget.returning)
                _check(root, ws, grant)
                index.media = cache
                index.awaiting = budget.returning
                index.media_errors = budget.retry_later()
                if not items:
                    index.documents = {}
                    index.document_errors = set()
            items.sort(key=lambda item: item["path"])
            result = dict(status="partial" if skipped else "ready", items=items, skipped=skipped)
            if budget.pending:
                result["pending"] = budget.pending
            if resume and budget.returning:
                result["awaiting"] = sorted(path for path, _ in budget.returning)
            return result
    except (OSError, ValueError, TypeError, RecursionError):
        media_index.forget(root)
        return dict(status="unavailable", items=[], skipped=0)
