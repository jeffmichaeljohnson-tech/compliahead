"""Quiescence settle tracker & strictly opt-in staging folder validator for 24/7 OSS monitoring.

Never probes ~/Downloads automatically. macOS TCC EPERM is reported distinctly without poisoning
project unreadable_count or crash-looping launchd. Conformity: NOT CLAIMED.
"""

from __future__ import annotations

import errno
import os
import stat
from pathlib import Path
from typing import Any

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors
from shields.oss_license_inventory import PARTIAL_SUFFIXES as PARTIAL_DOWNLOAD_SUFFIXES

inferred_anger_or_yelling: bool = False

LOCKFILE_NAMES = frozenset({"index.lock", "package-lock.json.tmp", "composer.lock.tmp"})
_IGNORED_WALK_DIRS = frozenset({".git", ".nomos42_data", ".compliahead_data", "__pycache__", "node_modules"})


def has_active_mutation_markers(root: Path) -> list[str]:
    """Return relative paths of partial-download or lock files indicating an in-progress write/clone."""
    ws = Path(root)
    if not ws.is_dir() or ws.is_symlink():
        return []
    markers: list[str] = []
    errors: list[OSError] = []
    for cur_root, dirs, files in os.walk(ws, onerror=errors.append):
        cur = Path(cur_root)
        if ".git" in dirs and (cur / ".git" / "index.lock").exists():
            try:
                markers.append((cur / ".git" / "index.lock").relative_to(ws).as_posix())
            except ValueError:
                markers.append(".git/index.lock")
        dirs[:] = [d for d in dirs if d not in _IGNORED_WALK_DIRS]
        for fname in files:
            low = fname.casefold()
            if fname.startswith("~$") or low.endswith(PARTIAL_DOWNLOAD_SUFFIXES) or low in LOCKFILE_NAMES:
                try:
                    markers.append((cur / fname).relative_to(ws).as_posix())
                except ValueError:
                    markers.append(fname)
                if len(markers) >= 32:
                    return sorted(dict.fromkeys(markers))
    if any(e.errno in (errno.EPERM, errno.EACCES) for e in errors):
        markers.append("TCC_ACCESS_DENIED")
    return sorted(dict.fromkeys(markers))


def fingerprint_directory_shallow(root: Path) -> tuple[tuple[str, int, int, int, int], ...]:
    """Compute bounded stat fingerprint (rel, dev, ino, size, mtime_ns) with error/truncation sentinels."""
    ws = Path(root)
    if not ws.is_dir() or ws.is_symlink():
        return ()
    rows: list[tuple[str, int, int, int, int]] = []
    errors: list[OSError] = []
    for cur_root, dirs, files in os.walk(ws, onerror=errors.append):
        cur = Path(cur_root)
        try:
            dst = os.lstat(cur)
            rows.append((cur.relative_to(ws).as_posix(), dst.st_dev, dst.st_ino, -1, dst.st_mtime_ns))
        except OSError as exc:
            errors.append(exc)
        dirs[:] = sorted(d for d in dirs if d not in _IGNORED_WALK_DIRS)
        for fname in sorted(files):
            fp = cur / fname
            try:
                st = os.lstat(fp)
            except OSError as exc:
                errors.append(exc)
                continue
            if stat.S_ISREG(st.st_mode):
                rows.append((fp.relative_to(ws).as_posix(), st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns))
            if len(rows) >= 5_000:
                rows.append(("__TRUNCATED__", 0, 0, len(rows), 0))
                return tuple(rows)
    if errors:
        rows.append(("__ERRORS__", 0, 0, len(errors), 0))
    return tuple(rows)


class QuiescenceTracker:
    """Requires N consecutive identical fingerprints with zero active lock/partial files before settling."""

    def __init__(self, required_stable_polls: int = 2) -> None:
        self.required_stable_polls = max(2, int(required_stable_polls))
        self._last_fp: tuple[Any, ...] | None = None
        self._stable_count: int = 0

    def observe(self, root: Path) -> dict[str, Any]:
        ws = Path(root)
        if not ws.is_dir() or ws.is_symlink():
            self._last_fp = None
            self._stable_count = 0
            return {"settled": False, "reason": "UNAVAILABLE", "markers": [], "stable_polls": 0}
        markers = has_active_mutation_markers(ws)
        if markers:
            self._last_fp = None
            self._stable_count = 0
            return {"settled": False, "reason": "ACTIVE_MUTATION_MARKERS", "markers": markers, "stable_polls": 0}
        fp = fingerprint_directory_shallow(ws)
        if any(row[0] in ("__TRUNCATED__", "__ERRORS__") for row in fp):
            self._last_fp = None
            self._stable_count = 0
            return {"settled": False, "reason": "INCOMPLETE_FINGERPRINT", "markers": [], "stable_polls": 0}
        if self._last_fp == fp:
            self._stable_count += 1
        else:
            self._last_fp = fp
            self._stable_count = 1
        settled = self._stable_count >= self.required_stable_polls
        return {"settled": settled, "reason": "SETTLED" if settled else "AWAITING_QUIESCENCE", "markers": [], "stable_polls": self._stable_count}


def validate_staging_intake_root(path: Path | str) -> dict[str, Any]:
    """Validate an explicitly user-selected staging folder without blocking or probing ~/Downloads implicitly."""
    raw = str(path or "").strip()
    if not raw:
        return {"ok": False, "status": "EMPTY_PATH", "tcc_denied": False}
    cand = Path(raw)
    is_junc = getattr(os.path, "isjunction", lambda _p: False)
    if cand.is_symlink() or (os.name == "nt" and is_junc(cand)):
        return {"ok": False, "status": "SYMLINK_FORBIDDEN", "tcc_denied": False}
    try:
        verify_no_symlink_ancestors(cand)
    except PermissionError:
        return {"ok": False, "status": "SYMLINK_FORBIDDEN", "tcc_denied": False}
    try:
        if os.name == "nt":
            with os.scandir(cand) as it:
                next(it, None)
        else:
            flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_DIRECTORY", 0)
            fd = os.open(cand, flags)
            try:
                if not stat.S_ISDIR(os.fstat(fd).st_mode):
                    return {"ok": False, "status": "NOT_A_DIRECTORY", "tcc_denied": False}
                with os.scandir(fd) as it:
                    next(it, None)
            finally:
                os.close(fd)
    except NotADirectoryError:
        return {"ok": False, "status": "NOT_A_DIRECTORY", "tcc_denied": False}
    except OSError as exc:
        tcc = exc.errno in (errno.EPERM, errno.EACCES)
        return {"ok": False, "status": "TCC_ACCESS_DENIED" if tcc else "UNAVAILABLE", "tcc_denied": tcc, "error": type(exc).__name__}
    return {"ok": True, "status": "READY", "tcc_denied": False, "path": str(cand.resolve())}


__all__ = [
    "PARTIAL_DOWNLOAD_SUFFIXES", "QuiescenceTracker", "fingerprint_directory_shallow",
    "has_active_mutation_markers", "validate_staging_intake_root",
]
