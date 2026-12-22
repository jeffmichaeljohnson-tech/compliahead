"""Bounded local choices and ZIP receipts, separate from the disposable scan cache."""
from contextlib import contextmanager
import json
import os
from pathlib import Path

from apps.autopilot import media_cache as cache, media_discovery as media
from bootstrap import correction_preferences as choices
from bootstrap.fs_file_lock import lock_fd

NAME = "correction-choices.json"
LIMIT = 300000


@contextmanager
def locked(folder, timeout=1):
    if isinstance(folder, Path):
        from bootstrap.windows_workspace import progress_lock
        with progress_lock(folder, timeout):
            yield
        return
    fd = os.open("media-summary.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
                 0o600, dir_fd=folder)
    try:
        info = os.fstat(fd)
        if media._version(info)[2] or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise PermissionError("Invalid progress lock")
        with lock_fd(fd, timeout_sec=timeout):
            if not os.path.samestat(os.fstat(fd), os.stat("media-summary.lock", dir_fd=folder, follow_symlinks=False)):
                raise PermissionError("Progress lock changed")
            yield
    finally:
        os.close(fd)


def read(folder):
    from apps.autopilot.media_progress import _version
    version = _version(folder, NAME)
    if version is None:
        return dict(choices={}, exports=[])
    raw = media._read_private(folder, NAME, version, LIMIT)
    result = json.loads(raw, object_pairs_hook=media._unique)
    if type(result) is not dict or result.pop("checksum", None) != cache.marker(sorted(result.items())).hex():
        raise ValueError("Damaged correction settings")
    choices.validate(result)
    return result


def save(root, ws, grant, folder, data):
    from apps.autopilot.media_progress import _save
    choices.validate(data)
    data["choices"] = dict(sorted(data["choices"].items()))
    if len(json.dumps(data)) + 100 > LIMIT:
        raise ValueError("Correction history too large")
    _save(root, ws, grant, folder, data, NAME)


def reconcile(root, ws, grant, folder, result, eligible):
    if result["state"] != "checked":
        return
    data = read(folder)
    before = cache.marker(data)
    choices.retire(data, result["history"], eligible)
    if cache.marker(data) != before:
        save(root, ws, grant, folder, data)
