"""Only a digest of the selected local monitoring context is remembered."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic


def identity(source):
    values = tuple(getattr(source, name, None)
                   for name in ("monitor_host_id", "monitor_project", "monitor_actor"))
    if all(type(value) is str and value.strip() == value and 0 < len(value) <= 256 for value in values):
        return values
    return None


def binding(root, source, selection):
    context = identity(source)
    if context is None or not selection:
        return None
    values = ("destination-monitor-v1", str(root.resolve()), context, selection)
    return hashlib.sha256(json.dumps(values).encode()).hexdigest()


class MonitorPreferences:
    def __init__(self, root):
        self.root = root
        self.path = root / ".nomos42_data" / "creator" / "monitor.preference"

    def load(self):
        verify_no_symlink_ancestors(self.path)
        try:
            info = self.path.lstat()
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 64:
            raise ValueError("Invalid monitoring preference")
        with os.fdopen(os.open(self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)), "rb") as file:
            if not os.path.samestat(info, os.fstat(file.fileno())):
                raise ValueError("Monitoring preference changed")
            digest = file.read(65)
        if digest == b"off":
            return None
        if not re.fullmatch(b"[0-9a-f]{64}", digest):
            raise ValueError("Invalid monitoring preference")
        return digest.decode("ascii")

    def save(self, digest):
        if digest is not None and not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError("Invalid monitoring preference")
        if digest is None and self.load() is None:
            return
        verify_no_symlink_ancestors(self.path)
        write_regular_file_atomic(self.path, digest or "off", root_boundary=self.root)
