"""Observe a separate local worker and manage explicit macOS sign-in choices."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import plistlib
import stat
import sys
import threading
import time

from apps.autopilot import os_service as service
from apps.autopilot.workspace_scope import _folder_ids, load_saved_autopilot_settings
from bootstrap.editor_status import _directory
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic
from bootstrap.fs_file_lock import exclusive_file_lock, FileLockTimeout, lock_fd

_CHANGES = threading.Lock()


def scope_id(root, mode, folders):
    info = root.stat()
    values = [str(root), info.st_dev, info.st_ino, mode, folders if mode == "workspace_only" else []]
    return sha256(json.dumps(values).encode()).hexdigest()


@dataclass(frozen=True)
class WorkerScan:
    """Keep the successful scan tied to the settings the worker actually used."""
    mode: str = ""
    scope: str = ""
    folder_stamp: str | None = None
    regions: tuple[str, ...] = ()
    stage_fixes: bool = False
    epoch: int | None = None

    @classmethod
    def capture(cls, organizer, epoch):
        root, mode, folders = organizer.workspace_root, organizer.watch_scope, organizer.selected_folders
        return cls(mode, scope_id(root, mode, folders), organizer.scan_folder_stamp,
                   tuple(organizer.regions), organizer.auto_stage_fixes, epoch)

    def current_epoch(self, root):
        """Check saved settings and folder identities without walking project files."""
        if self.epoch is None:
            return None
        try:
            saved = load_saved_autopilot_settings(root)
            folders = saved["selected_folders"] if self.mode == "workspace_only" else []
            if (saved["configured"] and self.mode == saved["watch_scope"]
                    and self.scope == scope_id(root, self.mode, folders)
                    and self.regions == tuple(saved["regions"])
                    and self.stage_fixes == saved["auto_stage_fixes"]
                    and self.folder_stamp == _folder_ids(root, folders)):
                return self.epoch
        except (OSError, ValueError, RecursionError):
            return None
        return None


def current_scope(root):
    saved = load_saved_autopilot_settings(root)
    if not saved["configured"]:
        return ""
    return scope_id(root, saved["watch_scope"], saved["selected_folders"])


def _private(fd):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
            or info.st_mode & 0o077 or info.st_size > 1024):
        raise PermissionError("Invalid worker marker")


@contextmanager
def worker_session(root):
    """Only the daemon holds this lock. A previous run's file never establishes liveness."""
    if os.name != "posix":
        yield lambda worker: None
        return
    directory = _directory(root, True)
    path = directory / "worker.lock"
    with exclusive_file_lock(path, timeout_sec=0) as fd:
        _private(fd)
        started = time.time_ns()
        os.ftruncate(fd, 0)
        os.write(fd, str(started).encode())
        last = None

        def publish(status):
            nonlocal last
            beat = status["last_heartbeat_epoch"]
            if beat == last:
                return
            data = dict(started=started, beat=beat, scan=status["last_successful_scan_epoch"],
                        error=bool(status["last_error"]), scope=status.get("cycle_scope", ""))
            write_regular_file_atomic(directory / "worker.json", json.dumps(data), root_boundary=directory)
            last = beat
        yield publish


def _read_marker(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        _private(fd)
        return json.loads(os.read(fd, 1025))
    finally:
        os.close(fd)


def observed(root):
    """Only share coarse state, never a process ID, path or exception detail."""
    if os.name != "posix":
        return "unobserved"
    try:
        folder = _directory(root, False)
        fd = os.open(folder / "worker.lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return "unobserved"
    except (OSError, ValueError):
        return "unknown"
    try:
        _private(fd)
        try:
            with lock_fd(fd, timeout_sec=0, shared=True):
                return "unobserved"
        except FileLockTimeout:
            pass
        started = int(os.read(fd, 128))
        now = int(time.time())
        if not 0 < started <= time.time_ns():
            return "unknown"
        pending = "starting" if now - started // 10**9 <= 60 else "stale"
        try:
            data = _read_marker(folder / "worker.json")
        except FileNotFoundError:
            return pending
        if data["started"] != started:
            return pending
        beat, scan = data["beat"], data["scan"]
        if type(beat) is not int or type(data["error"]) is not bool:
            return "unknown"
        if not beat:
            return pending
        if not 0 <= now - beat <= 60 or beat < started // 10**9:
            return "stale"
        if data["error"]:
            return "error"
        if not data["scope"] or data["scope"] != current_scope(root):
            return "scope_changed"
        if scan is None:
            return "waiting"
        return "running" if type(scan) is int and started // 10**9 <= scan <= beat else "unknown"
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return "unknown"
    finally:
        os.close(fd)


def login_path():
    return Path.home() / "Library" / "LaunchAgents" / (service.LAUNCH_AGENT_LABEL + ".plist")


def belongs_to(root, path):
    """A shared user label must never replace or remove another project's login item."""
    verify_no_symlink_ancestors(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 65536 or info.st_uid != os.getuid():
        return False
    try:
        item = plistlib.loads(path.read_bytes())
        args = item["ProgramArguments"]
        index = args.index("--workspace")
        return (item["Label"] == service.LAUNCH_AGENT_LABEL and item["WorkingDirectory"] == str(root)
                and args[index - 2:index] == ["autopilot", "daemon"] and args[index + 1] == str(root))
    except (ValueError, TypeError, KeyError, IndexError, AttributeError, plistlib.InvalidFileException):
        return False


def options(root, saved, state, runtime):
    from bootstrap.runtime_status import project_scope
    activity = observed(root)
    mode = state.get("os_registration_mode")
    recorded = mode in ("MACOS_LAUNCHAGENT_LOADED", "MACOS_LAUNCHAGENT_WRITTEN")
    reason = ""
    if sys.platform != "darwin":
        reason = "platform"
    elif service.os_registration_block_reason(root):
        reason = "location"
    elif not recorded:
        if runtime != "available":
            reason = "runtime"
        elif project_scope(root, saved) == "unset":
            reason = "scope"
        elif activity != "unobserved":
            reason = "external"
        elif os.path.lexists(login_path()):
            reason = "occupied"
    action = None if reason else "stop" if recorded else "start"
    revision = sha256(json.dumps([current_scope(root), mode, action, state.get("installed_at_epoch")]).encode()).hexdigest()
    return dict(activity=activity, action=action, reason=reason, revision=revision)


def change(root, payload):
    from apps.autopilot.binder_organizer import binder_synthesis_lock, deregister_background_worker
    from bootstrap.runtime_status import installation
    with _CHANGES, binder_synthesis_lock(root, root / ".nomos42_data" / "autopilot"):
        state = service.get_autopilot_service_state(root)
        saved = load_saved_autopilot_settings(root)
        choice = options(root, saved, state, installation()[0])
        action = choice["action"]
        if not action or payload != {"action": action, "revision": choice["revision"]}:
            raise ValueError("Refresh the background choice")
        if action == "start":
            result = service.install_persistent_os_services(
                root, cpu_mode=saved["cpu_mode"], watch_scope=saved["watch_scope"],
                cloud_scopes=state["cloud_scopes"], onboarding_profile=state.get("onboarding_profile"))
            if not result["os_registration_confirmed"]:
                raise ValueError("Sign-in item not confirmed")
        else:
            result = service.uninstall_persistent_os_services(root)
            if result.get("host_service_skipped") or result["installed"]:
                raise ValueError("Removal not confirmed")
    deregister_background_worker(root)
    return {"status": "registered" if action == "start" else "removed"}


def response(studio, payload):
    try:
        return studio._safe_json(change(studio.workspace_root, payload))
    except (OSError, ValueError, TypeError, KeyError, RecursionError, RuntimeError):
        return studio._safe_json({"error": "Recheck your project and login item before retrying."}, 409)


def run_daemon(ws, raw_ws, args):
    """Keep a single worker active while its original workspace and scope remain available."""
    from apps.autopilot.binder_organizer import (
        background_worker_status, deregister_background_worker, get_or_create_background_worker,
    )

    os.umask(0o077)
    ident = service._dir_identity(ws)
    try:
        with worker_session(ws) as publish:
            if args.id:
                for _ in range(25):
                    if current_scope(ws) == args.id and service._load_raw_state(ws).get("installed") is True:
                        break
                    time.sleep(0.2)
                else:
                    return 0
            worker = get_or_create_background_worker(ws, cpu_mode=args.cpu_mode, auto_start=True,
                                                      watch_scope=args.watch_scope, external_scope=args.id)
            while True:
                if ident is None or raw_ws.is_symlink() or service._dir_identity(ws) != ident:
                    sys.stdout.write(json.dumps({"ok": False, "status": "WORKSPACE_MISSING_CLEAN_EXIT"}) + "\n")
                    return 0
                if args.id and (current_scope(ws) != args.id or service._load_raw_state(ws).get("installed") is not True):
                    return 0
                if not worker.is_running():
                    return 1
                publish(background_worker_status(ws))
                time.sleep(2.0)
    except PermissionError as exc:
        if getattr(exc, "errno", None) in (1, 13):  # errno.EPERM / errno.EACCES (macOS TCC)
            sys.stdout.write(json.dumps({"ok": False, "status": "TCC_ACCESS_DENIED"}) + "\n")
            return 0
        raise
    except (KeyboardInterrupt, FileLockTimeout):
        return 0
    finally:
        deregister_background_worker(ws)
