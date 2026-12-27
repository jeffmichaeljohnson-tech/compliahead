"""
Atomic Symlink-Safe Regular File Writer & Non-Destructive Hook Merger (`bootstrap/fs_atomic_writer.py`).

Enforces RF-SEC-02 / F67 (zero symlinks across target and parent directory components),
atomic temp-file + fsync + os.replace writes, non-destructive Claude hook merging,
and pre-existing Git hook backup preservation.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

inferred_anger_or_yelling: bool = False
_DARWIN_OS_ROOT_FIRMLINKS: frozenset[str] = frozenset({"/var", "/tmp", "/etc"})


def verify_no_symlink_ancestors(target: Path, boundary: Path | None = None) -> None:
    """Verify neither `target` nor any path component within `boundary` is a symbolic link."""
    if boundary is not None:
        if os.path.lexists(boundary) and stat.S_ISLNK(os.lstat(boundary).st_mode):
            raise PermissionError(f"Refusing to traverse symlink boundary: {boundary}")
        stop_at = boundary.resolve()
        abs_target = Path(os.path.abspath(str(target)))
        abs_bound = Path(os.path.abspath(str(boundary)))
        try:
            rel_parts = abs_target.relative_to(abs_bound).parts
        except ValueError:
            rel_parts = abs_target.relative_to(stop_at).parts
        cur = stop_at
        for part in rel_parts:
            cur = cur / part
            if os.path.lexists(cur) and stat.S_ISLNK(os.lstat(cur).st_mode):
                raise PermissionError(f"Refusing to traverse or write through symlink component: {cur}")
        return

    cur = Path(os.path.abspath(str(target)))
    while True:
        if sys.platform == "darwin" and str(cur) in _DARWIN_OS_ROOT_FIRMLINKS:
            break
        try:
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                raise PermissionError(f"Refusing to traverse or write through symlink component: {cur}")
        except FileNotFoundError:
            pass
        if cur.parent == cur:
            break
        cur = cur.parent


def _win32_atomic_replace(tmp_path: Path, path: Path, root_boundary: Path | None) -> None:
    """Retry transient Win32 sharing/access violations (WinError 5/32) during atomic replace."""
    for attempt in range(1, 9):
        try:
            os.replace(tmp_path, path)
            return
        except PermissionError as exc:
            if getattr(exc, "winerror", None) not in (5, 32) or attempt == 8:
                raise
            time.sleep(0.02 * attempt)
            verify_no_symlink_ancestors(path, boundary=root_boundary)


def write_regular_file_atomic(
    path: Path,
    content: str | bytes | bytearray,
    executable: bool = False,
    root_boundary: Path | None = None,
) -> None:
    """Atomically write UTF-8 or raw bytes `content` to a regular file with 0o600/0o755 permissions and zero symlink traversal."""
    verify_no_symlink_ancestors(path, boundary=root_boundary)
    path.parent.mkdir(parents=True, exist_ok=True)
    verify_no_symlink_ancestors(path, boundary=root_boundary)
    mode = 0o755 if executable else 0o600
    fd, tmp_str = tempfile.mkstemp(prefix=f".{path.name}.tmp.", dir=str(path.parent))
    tmp_path = Path(tmp_str)
    try:
        data = bytes(content) if isinstance(content, (bytes, bytearray)) else content.encode("utf-8")
        os.write(fd, data)
        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        if not hasattr(os, "fchmod"):
            os.chmod(tmp_path, mode)
        verify_no_symlink_ancestors(path, boundary=root_boundary)
        if os.name == "nt":
            _win32_atomic_replace(tmp_path, path, root_boundary)
        else:
            os.replace(tmp_path, path)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def merge_claude_hook_settings(existing_path: Path, gate_cmd: str) -> dict[str, Any]:
    """Merge CompliAhead Bash PreToolUse publish-gate hook into existing `.claude/settings.json` non-destructively."""
    base: dict[str, Any] = {}
    if existing_path.exists():
        if existing_path.is_symlink():
            raise PermissionError(f"Refusing to read symlinked settings file: {existing_path}")
        try:
            loaded = json.loads(existing_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                base = dict(loaded)
        except (OSError, ValueError):
            base = {}

    hooks_root = base.get("hooks")
    if not isinstance(hooks_root, dict):
        hooks_root = {}
    pre_tool_list = hooks_root.get("PreToolUse")
    if not isinstance(pre_tool_list, list):
        pre_tool_list = []

    new_entry = {"matcher": "Bash", "hooks": [{"type": "command", "command": gate_cmd}]}
    already_present = False
    cleaned_list: list[Any] = []
    for item in pre_tool_list:
        if isinstance(item, dict) and item.get("matcher") == "Bash":
            sub_hooks = item.get("hooks")
            if isinstance(sub_hooks, list) and any(
                isinstance(h, dict) and "bootstrap/publish_gate.py" in str(h.get("command", ""))
                for h in sub_hooks
            ):
                if not already_present:
                    cleaned_list.append(new_entry)
                    already_present = True
                continue
        cleaned_list.append(item)
    if not already_present:
        cleaned_list.append(new_entry)

    hooks_root["PreToolUse"] = cleaned_list
    base["hooks"] = hooks_root
    return base


def backup_existing_git_hook(hook_path: Path, root_boundary: Path | None = None) -> Path | None:
    """Preserve any pre-existing non-CompliAhead git hook script to `<hook>.pre_compliahead`."""
    verify_no_symlink_ancestors(hook_path, boundary=root_boundary)
    if not hook_path.is_file():
        return None
    existing_txt = hook_path.read_text(encoding="utf-8", errors="replace")
    if "bootstrap/publish_gate.py" in existing_txt:
        return None
    backup_path = hook_path.with_name(f"{hook_path.name}.pre_compliahead")
    write_regular_file_atomic(backup_path, existing_txt, executable=True, root_boundary=root_boundary)
    return backup_path


EPHEMERAL_ROOTS: tuple[str, ...] = ("/tmp", "/private/tmp", "/var/folders", "/private/var/folders")


def is_inside_ephemeral_root(candidate: str, roots_in: tuple[str | Path, ...] | None = None) -> bool:
    """True when `candidate` or an existing ancestor is a temp root, by path string or by device+inode [W6-F09]."""
    if roots_in is None:
        roots_in = (*EPHEMERAL_ROOTS, str(Path(tempfile.gettempdir()).resolve()))
    roots = {os.path.normpath(str(r)) for r in roots_in}
    fold = str.casefold if sys.platform in ("darwin", "win32") else str
    cands = {fold(os.path.normpath(candidate)), fold(candidate)}
    if any(
        c == rf or any(c.startswith(rf.rstrip("/\\") + sep) for sep in (os.sep, "/"))
        for c in cands
        for r in roots
        for rf in (fold(r),)
    ):
        return True
    root_ids = set()
    for r in roots:
        try:
            st = os.stat(r)
        except OSError:
            continue
        root_ids.add((st.st_dev, st.st_ino))
    for anc in (Path(candidate), *Path(candidate).parents):
        try:
            st = os.stat(anc)
        except OSError:
            continue
        if (st.st_dev, st.st_ino) in root_ids:
            return True
    return False


def read_regular_file_bytes(
    path: Path,
    *,
    max_bytes: int,
    boundary: Path | None = None,
    single_link: bool = True,
    err_prefix: str = "INPUT",
) -> bytes:
    """Read a regular non-symlink, non-junction file safely with bounded size and Windows TOCTOU verification."""
    verify_no_symlink_ancestors(path, boundary=boundary)
    if not os.path.lexists(path):
        raise FileNotFoundError(f"{err_prefix}_MISSING")
    if hasattr(os.path, "isjunction") and os.path.isjunction(path):
        raise PermissionError(f"{err_prefix}_JUNCTION_REFUSED")
    lst = os.lstat(path)
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        raise PermissionError(f"{err_prefix}_NOT_REGULAR_FILE")
    if single_link and lst.st_nlink != 1:
        raise PermissionError(f"{err_prefix}_HARDLINK_REFUSED")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(path, flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise PermissionError(f"{err_prefix}_NOT_REGULAR_FILE")
        if single_link and fst.st_nlink != 1:
            raise PermissionError(f"{err_prefix}_HARDLINK_REFUSED")
        if not os.path.samestat(lst, fst):
            raise PermissionError(f"{err_prefix}_CHANGED_DURING_OPEN")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            raw = fh.read(max_bytes + 1)
    finally:
        os.close(fd)
    if len(raw) > max_bytes:
        raise ValueError(f"{err_prefix}_OVERSIZED")
    return raw
