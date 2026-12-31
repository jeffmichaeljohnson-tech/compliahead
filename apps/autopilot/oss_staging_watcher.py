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

inferred_anger_or_yelling: bool = False

PARTIAL_DOWNLOAD_SUFFIXES = (".crdownload", ".part", ".partial", ".download", ".tmp")
LOCKFILE_NAMES = frozenset({"index.lock", "package-lock.json.tmp", ".yarn-integrity", "composer.lock.tmp"})


def has_active_mutation_markers(root: Path) -> list[str]:
    """Return relative paths of partial-download or lock files indicating an in-progress write/clone."""
    ws = Path(root)
    markers: list[str] = []
    if not ws.is_dir():
        return markers
    git_lock = ws / ".git" / "index.lock"
    if git_lock.exists():
        markers.append(".git/index.lock")
    errors: list[OSError] = []
    for cur_root, dirs, files in os.walk(ws, onerror=errors.append):
        cur = Path(cur_root)
        if ".git" in dirs and (cur / ".git" / "index.lock").exists():
            try:
                markers.append((cur / ".git" / "index.lock").relative_to(ws).as_posix())
            except ValueError:
                markers.append(".git/index.lock")
        dirs[:] = [d for d in dirs if d not in (".git", ".nomos42_data", ".compliahead_data", "__pycache__", "node_modules")]
        for fname in files:
            low = fname.lower()
            if fname.startswith("~$") or low.endswith(PARTIAL_DOWNLOAD_SUFFIXES) or fname in LOCKFILE_NAMES:
                try:
                    markers.append((cur / fname).relative_to(ws).as_posix())
                except ValueError:
                    markers.append(fname)
                if len(markers) >= 32:
                    return sorted(markers)
    if any(e.errno in (errno.EPERM, errno.EACCES) for e in errors):
        markers.append("TCC_ACCESS_DENIED")
    return sorted(markers)


def fingerprint_directory_shallow(root: Path) -> tuple[tuple[str, int, int, int, int], ...]:
    """Compute bounded stat fingerprint (rel, dev, ino, size, mtime_ns) without reading file contents."""
    ws = Path(root)
    rows: list[tuple[str, int, int, int, int]] = []
    if not ws.is_dir():
        return ()
    for cur_root, dirs, files in os.walk(ws):
        cur = Path(cur_root)
        dirs[:] = sorted(d for d in dirs if d not in (".git", ".nomos42_data", ".compliahead_data", "__pycache__", "node_modules"))
        for fname in sorted(files):
            fp = cur / fname
            try:
                st = os.lstat(fp)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                rows.append((fp.relative_to(ws).as_posix(), st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns))
            if len(rows) >= 5_000:
                return tuple(rows)
    return tuple(rows)


class QuiescenceTracker:
    """Requires N consecutive identical fingerprints with zero active lock/partial files before settling."""

    def __init__(self, required_stable_polls: int = 2) -> None:
        self.required_stable_polls = max(2, int(required_stable_polls))
        self._last_fp: tuple[Any, ...] | None = None
        self._stable_count: int = 0

    def observe(self, root: Path) -> dict[str, Any]:
        markers = has_active_mutation_markers(root)
        if markers:
            self._last_fp = None
            self._stable_count = 0
            return {"settled": False, "reason": "ACTIVE_MUTATION_MARKERS", "markers": markers, "stable_polls": 0}
        fp = fingerprint_directory_shallow(root)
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
    if cand.is_symlink():
        return {"ok": False, "status": "SYMLINK_FORBIDDEN", "tcc_denied": False}
    if os.name == "nt":
        try:
            with os.scandir(cand) as it:
                next(it, None)
        except OSError as exc:
            tcc = exc.errno in (errno.EPERM, errno.EACCES)
            return {"ok": False, "status": "TCC_ACCESS_DENIED" if tcc else "UNAVAILABLE", "tcc_denied": tcc, "error": type(exc).__name__}
        return {"ok": True, "status": "READY", "tcc_denied": False, "path": str(cand.resolve())}
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(cand, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISDIR(st.st_mode):
                return {"ok": False, "status": "NOT_A_DIRECTORY", "tcc_denied": False}
            with os.scandir(fd) as it:
                next(it, None)
        finally:
            os.close(fd)
    except OSError as exc:
        tcc = exc.errno in (errno.EPERM, errno.EACCES)
        return {"ok": False, "status": "TCC_ACCESS_DENIED" if tcc else "UNAVAILABLE", "tcc_denied": tcc, "error": type(exc).__name__}
    return {"ok": True, "status": "READY", "tcc_denied": False, "path": str(cand.resolve())}


__all__ = [
    "PARTIAL_DOWNLOAD_SUFFIXES", "QuiescenceTracker", "fingerprint_directory_shallow",
    "has_active_mutation_markers", "validate_staging_intake_root",
]
