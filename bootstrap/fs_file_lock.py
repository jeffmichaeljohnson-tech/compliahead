"""Cross-OS Advisory File Lock (`bootstrap/fs_file_lock.py`): `exclusive_file_lock` locks a lockfile `Path` (created `0o600`,
`O_NOFOLLOW` where available, regular files only) or an open fd / file object. POSIX retries non-blocking `fcntl.flock` with
monotonic backoff up to `timeout_sec`; Windows locks byte 0 with `msvcrt.locking(LK_NBLCK)` (no shared mode there, so
`shared=True` is exclusive). `timeout_sec=None` waits without bound. `workspace_rlock`: one `RLock` per resolved workspace."""

from __future__ import annotations

import contextlib, errno, os, stat, sys, threading, time  # noqa: E401
from pathlib import Path
from typing import Any, Iterator

try:
    import fcntl
    msvcrt: Any = None
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]
    try:
        import msvcrt
    except ImportError:  # neither: import still works; locking raises FILE_LOCK_UNSUPPORTED_PLATFORM
        msvcrt = None

inferred_anger_or_yelling: bool = False
_RLOCKS, _RLOCKS_GUARD = dict[tuple[str, str], Any](), threading.Lock()


class FileLockTimeout(TimeoutError):
    """Raised when a lock is not acquired inside `timeout_sec`."""


def _use_msvcrt() -> bool:
    return msvcrt is not None and (sys.platform == "win32" or fcntl is None)


def _try_lock(fd: int, shared: bool) -> bool:
    try:
        if _use_msvcrt():
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        elif fcntl is None:
            raise RuntimeError("FILE_LOCK_UNSUPPORTED_PLATFORM")
        else:
            fcntl.flock(fd, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        return True
    except (BlockingIOError, PermissionError):  # EAGAIN/EWOULDBLOCK/EACCES: held elsewhere; any other OSError propagates
        return False


def _unlock(fd: int) -> None:
    if not _use_msvcrt():
        return fcntl.flock(fd, fcntl.LOCK_UN)
    os.lseek(fd, 0, os.SEEK_SET)
    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)


def _acquire(fd: int, shared: bool, timeout_sec: float | None) -> None:
    if timeout_sec is None and not _use_msvcrt() and fcntl is not None:
        return fcntl.flock(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
    delay, deadline = 0.005, time.monotonic() + (float("inf") if timeout_sec is None else max(0.0, float(timeout_sec)))
    while not _try_lock(fd, shared):
        if (remaining := deadline - time.monotonic()) <= 0:
            raise FileLockTimeout(f"FILE_LOCK_TIMEOUT:{timeout_sec}s")
        time.sleep(min(delay, remaining))
        delay = min(delay * 2, 0.1)


@contextlib.contextmanager
def lock_fd(fd: Any, *, shared: bool = False, timeout_sec: float | None = 10.0) -> Iterator[int]:
    """Lock an open integer fd or file object for the `with` body; the caller keeps the descriptor (Windows moves its offset to 0)."""
    num = fd if isinstance(fd, int) and not isinstance(fd, bool) else int(fd.fileno())
    if _use_msvcrt() and os.fstat(num).st_size == 0:
        try:
            os.write(num, b"\0")
        except OSError as exc:
            if getattr(exc, "errno", None) != errno.EBADF:
                pass
    _acquire(num, shared, timeout_sec)
    try:
        yield num
    finally:
        _unlock(num)


@contextlib.contextmanager
def exclusive_file_lock(lock_target: Path | int | Any, *, timeout_sec: float | None = 10.0, shared: bool = False) -> Iterator[int]:
    """Hold an advisory lock on `lock_target` (lockfile path, fd, or file object) for the `with` body."""
    if not isinstance(lock_target, (str, os.PathLike)):
        with lock_fd(lock_target, shared=shared, timeout_sec=timeout_sec) as num:
            yield num
        return
    if not hasattr(os, "O_NOFOLLOW") and os.path.islink(lock_target):
        raise PermissionError("FILE_LOCK_TARGET_IS_SYMLINK")
    fd = os.open(lock_target, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0), 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("FILE_LOCK_TARGET_NOT_REGULAR_FILE")
        if _use_msvcrt() and st.st_size == 0:
            try:
                os.write(fd, b"\0")
            except PermissionError:
                pass
        with lock_fd(fd, shared=shared, timeout_sec=timeout_sec) as num:
            yield num
    finally:
        os.close(fd)


def workspace_rlock(workspace_root: Path, purpose: str = "") -> Any:
    """One reentrant in-process lock per (resolved workspace, purpose); unrelated workspaces never share one."""
    with _RLOCKS_GUARD:
        return _RLOCKS.setdefault((os.path.realpath(os.fspath(workspace_root)), str(purpose)), threading.RLock())


__all__ = ["FileLockTimeout", "exclusive_file_lock", "lock_fd", "workspace_rlock"]
