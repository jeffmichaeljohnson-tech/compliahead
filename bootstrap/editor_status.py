"""Process-local MCP observations for Studio. No credentials, project data or release authority."""
from __future__ import annotations

from hashlib import sha256
import os
from pathlib import Path
import re
import stat
import tempfile

from bootstrap.runtime_status import VERSION

try:
    import fcntl
except ImportError:
    fcntl = None

HOSTS = ("codex", "cursor", "grok", "windsurf")
MANUAL_MCP_HOSTS = ("claude", "vscode", "antigravity")
STATUS = "compliahead_readiness_status"
_EVENT = re.compile(r"(codex|cursor|grok|windsurf)-(listed|responded|unavailable)-[a-z0-9_]{8,32}")


def _directory(project, create):
    """Keep empty session markers in the user's temporary area, outside the project."""
    if fcntl is None or not hasattr(os, "O_NOFOLLOW"):
        raise OSError("No local observation support")
    project = Path(project).resolve(strict=True)
    identity = project.stat()
    uid = os.getuid()
    key = sha256(f"{uid}/{VERSION}/{identity.st_dev}/{identity.st_ino}/{project}".encode()).hexdigest()[:32]
    folder = Path(tempfile.gettempdir()).resolve() / f"compliahead-{uid}-{key}"
    if project in folder.parents:
        raise OSError("Temporary area inside project")
    if create:
        folder.mkdir(mode=0o700, exist_ok=True)
    info = folder.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
        raise PermissionError("Private directory required")
    return folder


def observations(project):
    """Only count a marker while its exclusive process lock remains held."""
    states = dict.fromkeys(HOSTS, "unobserved")
    try:
        folder = _directory(project, False)
    except FileNotFoundError:
        return states
    except (ValueError, OSError):
        return dict.fromkeys(HOSTS, "unknown")
    try:
        with os.scandir(folder) as entries:
            for index, entry in enumerate(entries):
                if index >= 128:
                    raise OSError("Observation limit")
                match = _EVENT.fullmatch(entry.name)
                if not match:
                    continue
                try:
                    fd = os.open(entry.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                except FileNotFoundError:
                    continue
                try:
                    info = os.fstat(fd)
                    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid()
                            or info.st_size or info.st_mode & 0o077):
                        raise OSError("Unexpected marker")
                    try:
                        fcntl.flock(fd, fcntl.LOCK_NB | fcntl.LOCK_SH)
                    except BlockingIOError:
                        host, state = match.groups()
                        if states[host] == "unobserved" or state == "unavailable" or (
                                states[host] == "listed" and state == "responded"):
                            states[host] = state
                finally:
                    os.close(fd)
        return states
    except OSError:
        return dict.fromkeys(HOSTS, "unknown")


class EditorSession:
    """Observe successful stdio replies only. Client-supplied names never establish identity."""
    def __init__(self, project, host):
        self.project = project
        self.host = host if host in HOSTS else None
        self.marker = None
        self.state = ""

    def close(self):
        self.state = ""
        if self.marker is not None:
            try:
                self.marker.close()
            except OSError:
                pass
            self.marker = None

    def _set(self, state):
        if self.state == state:
            return
        self.close()
        try:
            folder = _directory(self.project, True)
            self.marker = tempfile.NamedTemporaryFile(dir=folder, prefix=f"{self.host}-{state}-")
            fcntl.flock(self.marker.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.state = state
        except (ValueError, OSError):
            self.close()

    def observe(self, request, reply):
        if not self.host or not isinstance(request, dict) or not isinstance(reply, dict):
            return
        method = request.get("method")
        result = reply.get("result") or {}
        if method == "initialize":
            self.close()
            if result.get("serverInfo", {}).get("version") == VERSION:
                self.state = "initialized"
        elif self.state and method == "tools/list":
            if STATUS not in {t["name"] for t in result.get("tools", [])}:
                self._set("unavailable")
            elif self.state == "initialized":
                self._set("listed")
        elif self.state in ("listed", "responded", "unavailable") and method == "tools/call":
            params = request.get("params")
            if not isinstance(params, dict) or params.get("name") != STATUS:
                return
            summary = result.get("structuredContent", {}).get("policy_review", {})
            ok = result.get("isError") is False and summary.get("runtime") == dict(status="available", version=VERSION)
            self._set("responded" if ok else "unavailable")
