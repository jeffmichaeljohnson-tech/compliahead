"""Windows state transactions for private creator stores."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
import os
from pathlib import Path, PureWindowsPath
from uuid import uuid4

from bootstrap import windows_access as native
from bootstrap.fs_file_lock import lock_fd


def _validate_root(root: PureWindowsPath) -> None:
    if (not root.is_absolute() or len(root.drive) != 2 or not root.drive[0].isalpha()
            or any(p in (".", "..") or ":" in p or p.endswith((" ", ".")) for p in root.parts[1:])):
        raise PermissionError("Storage requires a local drive and unambiguous names")


@contextmanager
def metadata(root: Path, *, create: bool):
    _validate_root(PureWindowsPath(root))
    with ExitStack() as stack:
        for parent in (*reversed(root.parents), root):
            stack.enter_context(native.pin(parent))
        path = root / ".nomos42_data"
        if create:
            try:
                native.make_directory(path)
            except FileExistsError:
                pass
        try:
            stack.enter_context(native.pin(path, private=False))
        except FileNotFoundError:
            if create:
                raise
            raise FileNotFoundError(2, "Missing project metadata", path.name) from None
        yield path


def initialize_metadata(root: Path) -> None:
    """Create the protected parent before other project writers create children.

    Existing ACLs are validated in place. Never change permissions on an existing
    project or infer a private Windows ACL from a POSIX mkdir mode.
    """
    if os.name == "nt":
        with metadata(Path(os.path.abspath(root)), create=True):
            pass


@contextmanager
def creator_directory(root: Path, *, create: bool):
    with metadata(Path(os.path.abspath(root)), create=create) as base:
        folder = base / "creator"
        if create:
            try:
                native.make_directory(folder)
            except FileExistsError:
                pass
        # Other creator features may have made this directory earlier.
        # Require owner control here and protected user-only ACLs on preferences.
        with native.pin(folder, private=False):
            yield folder


@contextmanager
def directory(path: Path, *, create=False, initial=False):
    if create or initial:
        try:
            native.make_directory(path)
        except FileExistsError:
            if initial:
                raise
    try:
        with native.pin(path, private=True):
            yield path
    except Exception:
        if initial:
            try:
                path.rmdir()  # Only remove our own empty, unfinished directory.
            except OSError:
                pass
        raise


@contextmanager
def locked(path: Path, marker: Path, *, create: bool):
    """Only the first save may initialize a lock. Existing snapshots require one."""
    try:
        marker.lstat()
    except FileNotFoundError:
        if not create:
            yield False
            return
        initializing = True
    else:
        initializing = False
    with ExitStack() as stack:
        flags = os.O_RDWR | (os.O_CREAT if initializing else 0)
        try:
            fd = stack.enter_context(native.regular(path, flags))
        except FileNotFoundError:
            raise PermissionError("Missing private storage lock") from None
        # lock_fd can initialize a zero-length file on Windows. Check first.
        if not initializing and not os.fstat(fd).st_size:
            raise PermissionError("Uninitialized private storage lock")
        with lock_fd(fd):
            if initializing and not os.fstat(fd).st_size:
                if os.write(fd, b"\0") != 1:
                    raise OSError("Incomplete private storage lock")
            # Another initializer may have saved a snapshot while we waited.
            try:
                marker.lstat()
            except FileNotFoundError:
                if not initializing:
                    raise PermissionError("Missing private storage snapshot") from None
                present = False
            else:
                present = True
            yield present


def replace(directory: Path, name: str, payload: bytes) -> None:
    temporary = directory / f".{uuid4().hex}.tmp"
    created = False
    try:
        with native.regular(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL) as fd:
            created = True
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(payload)
                stream.flush()
            os.fsync(fd)
        os.replace(temporary, directory / name)
        created = False
    finally:
        if created:
            temporary.unlink(missing_ok=True)
