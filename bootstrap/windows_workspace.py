"""Handle-backed reads for selected Windows projects and their private scan progress."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import stat

from bootstrap import windows_storage as storage
from bootstrap.fs_file_lock import lock_fd


@contextmanager
def directory(base: Path, parts):
    """The caller holds base open. Keep every additional component pinned."""
    with ExitStack() as stack:
        device = base.lstat().st_dev
        current = base
        for index, part in enumerate(parts):
            storage.validate_component(part)
            current /= part
            # The selected scope is itself read from the binder. Validate the
            # binder directory on reads as well as when provisioning it.
            binder = index == 1 and parts[0] == ".nomos42_data" and part == "autopilot"
            stack.enter_context(storage.native.pin(current, private=False if binder else None))
            if current.lstat().st_dev != device:
                raise PermissionError("Different volume")
        yield current


def _stamp(fd, path):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_dev != path.parent.lstat().st_dev
            or not os.path.samestat(info, path.lstat())):
        raise PermissionError("Expected an unchanged regular project file")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, storage.native.change_time(fd)


def _open(folder, name, private):
    storage.validate_component(name)
    path = folder / name
    if private:
        return storage.native.regular(path, os.O_RDONLY)
    return storage.native.source(path)


def version(folder, name, *, private=False):
    with _open(folder, name, private) as fd:
        return _stamp(fd, folder / name)


def read(folder, name, expected, limit, *, private=False):
    with _open(folder, name, private) as fd:
        path = folder / name
        before = _stamp(fd, path)
        if before != expected or not 0 < before[2] <= limit:
            raise ValueError("Unexpected project file or size")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(before[2] + 1)
        if len(data) != before[2] or _stamp(fd, path) != before:
            raise ValueError("File changed during read")
        return data


def read_relative(root, relative, limit):
    parts = relative.split("/")
    with storage.pinned_root(Path(root).absolute()) as base, directory(base, parts[:-1]) as parent:
        name = parts[-1]
        return read(parent, name, version(parent, name), limit)


@contextmanager
def progress_lock(folder, timeout):
    path = folder / "media-summary.lock"
    with storage.native.pin(folder, private=False), storage.native.regular(path, os.O_CREAT | os.O_RDWR) as fd:
        # msvcrt locks one byte and initializes it on first use.
        if os.fstat(fd).st_size > 1:
            raise PermissionError("Invalid progress lock")
        with lock_fd(fd, timeout_sec=timeout):
            if not os.path.samestat(os.fstat(fd), path.lstat()):
                raise PermissionError("Progress lock changed")
            yield


def private_version(folder, name):
    with storage.native.pin(folder, private=False):
        try:
            return version(folder, name, private=True)
        except FileNotFoundError:
            return None


def save(folder, name, payload, prior, check_scope):
    def confirm():
        check_scope()
        if private_version(folder, name) != prior:
            raise ValueError("Progress changed")

    with storage.native.pin(folder, private=False):
        storage.replace(folder, name, payload, before_replace=confirm)
