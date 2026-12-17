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
