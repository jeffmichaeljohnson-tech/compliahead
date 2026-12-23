"""Local draft preferences. Only opaque identifiers, never rights or release grants."""
import json
import os
import re
import stat

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic
from bootstrap.fs_file_lock import exclusive_file_lock
from bootstrap.monitor_preferences import identity
from bootstrap.media_replacements import _revision


def binding(connections, account_key, files, scope, policy, originals):
    actor = identity(connections.source)
    user = os.getuid() if hasattr(os, "getuid") else str(os.path.expanduser("~"))
    return _revision("launch-preference-v1", str(connections.root.resolve()), user, actor,
                     account_key, files, scope, policy, originals)


def _valid(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value)


class Preferences:
    def __init__(self, root):
        self.root = root
        self.path = root / ".nomos42_data" / "creator" / "launch-preferences.json"

    def _read(self):
        verify_no_symlink_ancestors(self.path)
        try:
            info = self.path.lstat()
        except FileNotFoundError:
            return {}
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 300000:
            raise ValueError("Invalid preferences")
        with os.fdopen(os.open(self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)), "rb") as f:
            if not os.path.samestat(info, os.fstat(f.fileno())):
                raise ValueError("Preferences changed")
            data = json.loads(f.read(300001))
        if (type(data) is not dict or len(data) > 128 or
                any(not _valid(k) or type(v) is not list or not 1 <= len(v) <= 32
                    or not all(map(_valid, v)) for k, v in data.items())):
            raise ValueError("Invalid stored choices")
        return data

    def load(self, key):
        return self._read().get(key, [])

    def change(self, key, prior, selected):
        if not _valid(key) or type(selected) is not list or len(selected) > 32 or not all(map(_valid, selected)):
            raise ValueError("Invalid local choice")
        lock = self.path.with_suffix(".lock")
        verify_no_symlink_ancestors(lock)
        with exclusive_file_lock(lock, timeout_sec=1) as fd:
            if os.fstat(fd).st_nlink != 1:
                raise ValueError("Invalid preference lock")
            current = self._read()
            if current.get(key, []) != prior:
                raise ValueError("Refresh launch review")
            current.pop(key, None)
            if selected:
                current[key] = selected
            if len(current) > 128:
                del current[next(iter(current))]
            write_regular_file_atomic(self.path, json.dumps(current, separators=(",", ":")),
                                      root_boundary=self.root)
