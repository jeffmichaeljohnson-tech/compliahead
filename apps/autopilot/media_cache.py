"""Private local progress hints for a selected project.

The index only changes read order. A hint cannot provide a filename, content
fingerprint, permission, or credit. Current files still need a fresh check
in every process before the inventory can be ready.
"""
from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import stat

from apps.autopilot import media_discovery as media

NAME = "media-progress.bin"
_MAX = 8192
_WIDTH = 32
_LIMIT = (_MAX + 2) * _WIDTH
_FOLDER = (".nomos42_data", "autopilot")


def _hash(value):
    return sha256(json.dumps(value, separators=(",", ":")).encode()).digest()


def marker(key):
    return _hash(key)


def _prefix(ws, grant):
    info = media._folder_stat(ws)
    return _hash(("media-progress-1", info.st_dev, info.st_ino, grant))


def _existing(folder):
    if isinstance(folder, Path):
        from bootstrap.windows_workspace import private_version
        return private_version(folder, NAME)
    try:
        info = os.stat(NAME, dir_fd=folder, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError("Unexpected progress file")
    return media._version(info)


def load(ws, grant):
    """Read only a bounded set of opaque markers. Invalid input resumes cold."""
    if not grant[0]:
        return frozenset()
    try:
        with media._directory(ws, _FOLDER) as folder:
            version = _existing(folder)
            if not version:
                return frozenset()
            raw = media._read_private(folder, NAME, version, _LIMIT)
        if (len(raw) < 2 * _WIDTH or len(raw) % _WIDTH or raw[:_WIDTH] != _prefix(ws, grant)
                or sha256(raw[:-_WIDTH]).digest() != raw[-_WIDTH:]):
            return frozenset()
        return frozenset(raw[i:i + _WIDTH] for i in range(_WIDTH, len(raw) - _WIDTH, _WIDTH))
    except (OSError, ValueError):
        return frozenset()


def save(root, ws, grant, markers):
    """Atomically replace our own private hints using only pinned directories."""
    if not grant[0] or len(markers) > _MAX:
        return False
    payload = _prefix(ws, grant) + b"".join(sorted(markers))
    data = payload + sha256(payload).digest()
    try:
        with media._directory(ws, _FOLDER) as folder:
            old = _existing(folder)
            if not markers and old is None:
                return True
            if isinstance(folder, Path):
                from bootstrap.windows_workspace import save as save_private
                save_private(folder, NAME, data, old, lambda: media._check(root, ws, grant))
                return True
            temp = ".media-progress-" + secrets.token_hex(12)
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=folder)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
                    stream.flush()
                    identity = media._version(os.fstat(stream.fileno()))
                media._check(root, ws, grant)
                with media._directory(ws, _FOLDER) as current:
                    if (not os.path.samestat(os.fstat(current), os.fstat(folder)) or _existing(folder) != old
                            or media._stat(folder, temp) != identity):
                        return False
                os.replace(temp, NAME, src_dir_fd=folder, dst_dir_fd=folder)
                temp = None
            finally:
                if temp:
                    os.unlink(temp, dir_fd=folder)
        return True
    except (OSError, ValueError):
        # A storage error costs a future rescan. Only source checks determine readiness.
        return False


def prioritize(ws, entries, known, candidate, limit):
    """Check new versions first. Reopen previously seen folders under their original pins."""
    if not known:
        yield from entries
        return
    later = []
    for entry in entries:
        if entry is not None and len(later) < limit:
            parent, parts = entry
            if candidate(parts):
                try:
                    version = media._stat(parent, parts[-1])
                    if marker(("/".join(parts), version)) in known:
                        later.append((parts, version))
                        continue
                except OSError:
                    pass
        yield entry
    for parts, version in later:
        with media._directory(ws, parts[:-1]) as parent:
            if media._stat(parent, parts[-1]) != version:
                raise PermissionError("Previously indexed entry changed")
            yield parent, parts
