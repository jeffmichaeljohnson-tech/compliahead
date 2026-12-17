"""
Cross-Platform Persistent OS Background Service Installer (`apps/autopilot/os_service.py`).

Generates and installs persistent login background daemons (`LaunchAgent` on macOS,
`systemd --user` on Linux, Task Scheduler XML on Windows), global/workspace pre-push
Git hooks, All-Files / Full Disk Access status probes, and multi-core CPU allocation.
Manifest rendering lives in `apps/autopilot/service_manifests.py` (re-exported here).
Host registration is refused for disabled or temporary paths (`os_registration_block_reason`, [W6-F09]).
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from apps.autopilot.service_manifests import (
    ALLOWED_CLOUD_SCOPES,
    ALLOWED_CPU_MODES,
    ALLOWED_WATCH_SCOPES,
    EPHEMERAL_ROOTS,
    LAUNCH_AGENT_LABEL,
    MACOS_FULL_DISK_URI,
    _autopilot_dir,
    _validate_workspace_path,
    is_inside_ephemeral_root,
    render_os_service_manifests,
    select_service_python,
)
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic

inferred_anger_or_yelling: bool = False

_DEFAULT_CLOUD_SCOPES: list[str] = ["github_readonly_pr", "cloud_infra_readonly", "openai_zk_sync"]
_REG_BLOCKED = "EPHEMERAL_OR_DISABLED_OS_REGISTRATION_BLOCKED"
_CODE_ROOT = Path(__file__).resolve().parents[2]


def _ephemeral_roots() -> tuple[Path, ...]:
    """Folders the OS or a test harness may delete at any time (`tempfile`, `/tmp`, macOS `/var/folders`)."""
    return tuple({Path(q) for p in (*EPHEMERAL_ROOTS, tempfile.gettempdir()) for q in (p, os.path.realpath(p))})


def _code_entries() -> list[Path]:
    """The code copy and the interpreter a rendered manifest would launch [W6-F09]."""
    cli = _CODE_ROOT / "compliahead"
    try:
        return [_CODE_ROOT, Path(select_service_python(cli.is_file() and not cli.is_symlink()))]
    except ValueError:
        return [_CODE_ROOT]


def os_registration_block_reason(workspace_root: Path, cli_path: Path | None = None) -> str:
    """Return why no persistent login item may point at this workspace or this code copy, or "" when one may.

    A login item outlives the process that wrote it. If its workspace or its code lives in a throwaway folder
    (a test's `TemporaryDirectory`, an agent scratchpad), launchd keeps relaunching a target that no longer
    exists. That is how a test run on 2026-11-01 left a crash-looping `org.compliahead.autopilot` behind.
    `COMPLIAHEAD_DISABLE_OS_REGISTER=1/true/yes/on` turns OS registration (and removal) off for any path.
    Paths are checked as given and resolved, case-folded on macOS/Windows and by device+inode ancestry."""
    if os.environ.get("COMPLIAHEAD_DISABLE_OS_REGISTER", "").strip().lower() in ("1", "true", "yes", "on"):
        return "OS_REGISTER_DISABLED"
    roots = tuple(str(r) for r in _ephemeral_roots())
    code = [cli_path] if cli_path is not None else _code_entries()
    for label, path in (("WORKSPACE", workspace_root), *(("CODE", c) for c in code)):
        if any(is_inside_ephemeral_root(f(path), roots) for f in (str, os.path.abspath, os.path.realpath)):
            return f"EPHEMERAL_{label}_PATH"
    return ""


def _workspace_dir_reason(workspace_root: Path) -> str:
    raw = Path(workspace_root)
    return f"WORKSPACE_SYMLINK_OR_NOT_DIRECTORY {raw}" if raw.is_symlink() or not raw.is_dir() else ""


def assert_os_registration_permitted(workspace_root: Path, cli_path: Path | None = None) -> None:
    """Raise `PermissionError` when a host login-service write (LaunchAgent, systemd --user, schtasks) is refused."""
    reason = _workspace_dir_reason(workspace_root) or os_registration_block_reason(workspace_root, cli_path)
    if reason:
        raise PermissionError(f"{_REG_BLOCKED}: {reason}")


def _dir_identity(path: Path) -> tuple[int, int] | None:
    """(device, inode) of a real directory, or None. A folder deleted and re-created at the same path gets a new one."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino) if stat.S_ISDIR(st.st_mode) else None


def detect_host_capabilities(workspace_root: Path) -> dict[str, Any]:
    """Probe CPU core count, OS service manager, and macOS Full Disk Access readability."""
    ws = _validate_workspace_path(workspace_root)
    total_cores = max(1, int(os.cpu_count() or 4))
    fda_readable = False
    if sys.platform == "darwin":
        tcc_probe = Path.home() / "Library" / "Safari"
        try:
            if tcc_probe.exists():
                os.listdir(tcc_probe)
                fda_readable = True
        except OSError:
            fda_readable = False
        service_kind = "macos_launch_agent"
    elif sys.platform.startswith("linux"):
        service_kind = "linux_systemd_user"
    elif sys.platform == "win32":
        service_kind = "windows_task_scheduler"
    else:
        service_kind = "posix_background_daemon"

    return {
        "platform": sys.platform, "service_manager": service_kind, "cpu_cores_total": total_cores,
        "cpu_cores_balanced": max(1, total_cores // 2), "macos_full_disk_uri": MACOS_FULL_DISK_URI,
        "macos_full_disk_granted": fda_readable, "workspace_root": str(ws), "home_projects_hint": str(Path.home()),
    }


def persist_autopilot_state(workspace_root: Path, state: dict[str, Any]) -> dict[str, Any]:
    """Atomically write `autopilot_state.json` (regular file, no symlink traversal) and return the state."""
    ws = _validate_workspace_path(workspace_root)
    verify_no_symlink_ancestors(ws)
    write_regular_file_atomic(_autopilot_dir(ws) / "autopilot_state.json", json.dumps(state, indent=2, sort_keys=True) + "\n", root_boundary=ws)
    return state


def _load_raw_state(ws: Path) -> dict[str, Any]:
    state_file = _autopilot_dir(ws) / "autopilot_state.json"
    if state_file.is_file() and not state_file.is_symlink():
        try:
            loaded = json.loads(state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return loaded if isinstance(loaded, dict) else {}
    return {}


def install_persistent_os_services(
    workspace_root: Path, *, cpu_mode: str = "all_cores", watch_scope: str = "all_files", cloud_scopes: list[str] | None = None,
    onboarding_profile: dict[str, Any] | None = None, dry_os_register: bool = False,
) -> dict[str, Any]:
    """Write persistent OS service manifests, register login daemon when permitted, and record state."""
    if not dry_os_register and _workspace_dir_reason(workspace_root):  # before any write: a missing dir would be created
        raise PermissionError(f"{_REG_BLOCKED}: {_workspace_dir_reason(workspace_root)}")
    ws = _validate_workspace_path(workspace_root)
    verify_no_symlink_ancestors(ws)
    if cpu_mode not in ALLOWED_CPU_MODES:
        raise ValueError(f"Unsupported cpu_mode: {cpu_mode}")
    if watch_scope not in ALLOWED_WATCH_SCOPES:
        raise ValueError(f"Unsupported watch_scope: {watch_scope}")

    clean_cloud = [s for s in (cloud_scopes or []) if isinstance(s, str) and s in ALLOWED_CLOUD_SCOPES]
    caps = detect_host_capabilities(ws)
    allocated_cores = caps["cpu_cores_total"] if cpu_mode == "all_cores" else caps["cpu_cores_balanced"]
    if onboarding_profile is None:
        prior = _load_raw_state(ws).get("onboarding_profile")
        onboarding_profile = prior if isinstance(prior, dict) else {}

    base = _autopilot_dir(ws)
    svc_dir, hooks_dir, logs_dir = base / "services", base / "git-hooks", base / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)

    manifests = render_os_service_manifests(ws, cpu_mode=cpu_mode, watch_scope=watch_scope)
    plist_local = svc_dir / f"{LAUNCH_AGENT_LABEL}.plist"
    systemd_local = svc_dir / "compliahead-autopilot.service"
    win_local = svc_dir / "CompliAheadAutopilotTask.xml"
    pre_push_local, pre_commit_local = hooks_dir / "pre-push", hooks_dir / "pre-commit"

    write_regular_file_atomic(plist_local, manifests["macos_launchagent_plist"], root_boundary=ws)
    write_regular_file_atomic(systemd_local, manifests["linux_systemd_unit"], root_boundary=ws)
    write_regular_file_atomic(win_local, manifests["windows_task_xml"], root_boundary=ws)
    write_regular_file_atomic(pre_push_local, manifests["git_pre_push_hook"], executable=True, root_boundary=ws)
    write_regular_file_atomic(pre_commit_local, manifests["git_pre_push_hook"], executable=True, root_boundary=ws)

    blocked = "" if dry_os_register else os_registration_block_reason(ws)
    os_registration_mode = "DRY_RUN_VERIFIED" if dry_os_register else (f"REFUSED_{blocked}" if blocked else "WORKSPACE_DAEMON_ACTIVE")
    os_plist_installed_path = str(plist_local)

    if not dry_os_register and not blocked and sys.platform == "darwin":
        user_agents = Path.home() / "Library" / "LaunchAgents"
        user_plist = user_agents / f"{LAUNCH_AGENT_LABEL}.plist"
        try:
            if user_agents.is_symlink() or user_plist.is_symlink():
                os_registration_mode = "REFUSED_LAUNCHAGENT_PATH_IS_SYMLINK"
            elif user_plist.exists() and not user_plist.is_file():
                # A folder at the plist path is the manual block used after the 2026-11-01 crash loop; leave it.
                os_registration_mode = "REFUSED_LAUNCHAGENT_PATH_NOT_A_FILE"
            else:
                user_agents.mkdir(parents=True, exist_ok=True)
                write_regular_file_atomic(user_plist, manifests["macos_launchagent_plist"])
                os_plist_installed_path = str(user_plist)
                uid_arg = f"gui/{getattr(os, 'getuid', lambda: 0)()}"
                subprocess.run(["/bin/launchctl", "bootout", uid_arg, str(user_plist)], capture_output=True, timeout=5, check=False)
                boot = subprocess.run(["/bin/launchctl", "bootstrap", uid_arg, str(user_plist)], capture_output=True, timeout=5, check=False)
                os_registration_mode = "MACOS_LAUNCHAGENT_LOADED" if boot.returncode == 0 else "MACOS_LAUNCHAGENT_WRITTEN"
        except OSError:
            os_registration_mode = "IN_PROCESS_DAEMON_AND_STAGED_LAUNCHAGENT"

    watched_roots = [str(ws), *([str(Path.home())] if watch_scope == "all_files" else [])]
    state = {
        "installed": True,
        "installed_at_epoch": int(time.time()),
        "service_label": LAUNCH_AGENT_LABEL,
        "os_registration_mode": os_registration_mode,
        "service_manifest_path": os_plist_installed_path,
        "staged_manifests": {"macos_plist": str(plist_local), "linux_systemd": str(systemd_local),
                             "windows_task": str(win_local), "git_pre_push": str(pre_push_local)},
        "cpu_mode": cpu_mode,
        "allocated_cpu_cores": allocated_cores,
        "total_cpu_cores": caps["cpu_cores_total"],
        "watch_scope": watch_scope,
        "watched_roots": watched_roots,
        "cloud_scopes": clean_cloud,
        "openai_plugin_bridge_ready": "openai_zk_sync" in clean_cloud,
        "macos_full_disk_uri": MACOS_FULL_DISK_URI,
        "macos_full_disk_granted": caps["macos_full_disk_granted"],
        "onboarding_profile": dict(onboarding_profile),
    }
    return persist_autopilot_state(ws, state)


def get_autopilot_service_state(workspace_root: Path) -> dict[str, Any]:
    """Load persisted Autopilot service state or return clean default capabilities."""
    ws = _validate_workspace_path(workspace_root)
    caps = detect_host_capabilities(ws)
    loaded = _load_raw_state(ws)
    if loaded:
        loaded["macos_full_disk_granted"] = caps["macos_full_disk_granted"]
        return loaded
    return {
        "installed": False,
        "service_label": LAUNCH_AGENT_LABEL,
        "os_registration_mode": "NOT_INSTALLED",
        "cpu_mode": "all_cores",
        "allocated_cpu_cores": caps["cpu_cores_total"],
        "total_cpu_cores": caps["cpu_cores_total"],
        "watch_scope": "all_files",
        "watched_roots": [str(ws)],
        "cloud_scopes": list(_DEFAULT_CLOUD_SCOPES),
        "openai_plugin_bridge_ready": True,
        "macos_full_disk_uri": MACOS_FULL_DISK_URI,
        "macos_full_disk_granted": caps["macos_full_disk_granted"],
    }


def uninstall_persistent_os_services(workspace_root: Path, *, dry_os_register: bool = False) -> dict[str, Any]:
    """Disable persistent OS background daemon and record uninstalled state."""
    host_block = "" if dry_os_register else os_registration_block_reason(workspace_root)
    ws = _validate_workspace_path(workspace_root)
    # A throwaway workspace never installed the user's login item, so it must not remove it either.
    if not dry_os_register and not host_block and sys.platform == "darwin":
        user_plist = Path.home() / "Library" / "LaunchAgents" / f"{LAUNCH_AGENT_LABEL}.plist"
        try:
            if user_plist.is_file() and not user_plist.is_symlink():
                subprocess.run(["/bin/launchctl", "bootout", f"gui/{getattr(os, 'getuid', lambda: 0)()}", str(user_plist)], capture_output=True, timeout=5, check=False)
                user_plist.unlink(missing_ok=True)
        except OSError:
            pass
    state = get_autopilot_service_state(ws)
    state["installed"], state["os_registration_mode"] = False, "STOPPED"
    if host_block:
        state["host_service_skipped"] = host_block
    if _autopilot_dir(ws).exists():
        persist_autopilot_state(ws, state)
    return state


def cli_run_autopilot(argv: list[str] | None = None) -> int:
    """CLI entrypoint for `./compliahead autopilot <install|status|run-once|daemon|uninstall|binder|fix-preview|apply-fix>`."""
    from apps.autopilot.binder_organizer import AutopilotOrganizer, deregister_background_worker, get_or_create_background_worker

    p = argparse.ArgumentParser(prog="compliahead autopilot")
    p.add_argument("action", nargs="?", default="status", choices=("install", "status", "run-once", "daemon", "uninstall", "binder", "fix-preview", "apply-fix"))
    p.add_argument("--id", default="")
    p.add_argument("--sha", default="")
    p.add_argument("--workspace", default=".")
    p.add_argument("--cpu-mode", default="all_cores", choices=tuple(sorted(ALLOWED_CPU_MODES)))
    p.add_argument("--watch-scope", default="all_files", choices=tuple(sorted(ALLOWED_WATCH_SCOPES)))
    p.add_argument("--dry-os", action="store_true")
    args = p.parse_args(argv)

    if args.action == "daemon":
        raw_ws = Path(args.workspace)
        if raw_ws.is_symlink() or not raw_ws.is_dir():
            # Exit 0 so launchd (`KeepAlive.SuccessfulExit = false`) and systemd (`Restart=on-failure`) stop relaunching.
            sys.stderr.write(f"compliahead autopilot daemon: WORKSPACE_MISSING {raw_ws}; exiting so the login item stops restarting\n")
            sys.stdout.write(json.dumps({"ok": False, "status": "WORKSPACE_MISSING_CLEAN_EXIT"}, sort_keys=True) + "\n")
            return 0
    ws = _validate_workspace_path(Path(args.workspace))
    if args.action in ("binder", "fix-preview", "apply-fix"):
        from apps.autopilot.binder_inspection import apply_single_fix, build_fix_preview, inspect_deliverable

        organizer = AutopilotOrganizer.from_saved_state(ws)
        if args.action == "fix-preview":
            code, out = build_fix_preview(organizer, args.id)
        elif args.action == "apply-fix":
            code, out = apply_single_fix(organizer, args.id, args.sha)
        elif args.id:
            code, out = inspect_deliverable(organizer, args.id)
        else:
            code, out = 200, organizer.get_cached_or_build_summary()
        sys.stdout.write(json.dumps(out, indent=2, sort_keys=True) + "\n")
        return 0 if code == 200 else 1
    if args.action == "install":
        try:
            st = install_persistent_os_services(Path(args.workspace), cpu_mode=args.cpu_mode, watch_scope=args.watch_scope, cloud_scopes=list(_DEFAULT_CLOUD_SCOPES), dry_os_register=args.dry_os)
        except PermissionError as exc:
            sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True) + "\n")
            return 2
        summary = AutopilotOrganizer.from_saved_state(ws, cpu_mode=args.cpu_mode).build_full_audit_binder()
        sys.stdout.write(json.dumps({"service": st, "binder": summary}, indent=2, sort_keys=True) + "\n")
        return 0
    if args.action == "run-once":
        summary = AutopilotOrganizer.from_saved_state(ws, cpu_mode=args.cpu_mode).build_full_audit_binder()
        sys.stdout.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
        return 0
    if args.action == "uninstall":
        deregister_background_worker(ws)
        sys.stdout.write(json.dumps(uninstall_persistent_os_services(Path(args.workspace), dry_os_register=args.dry_os), indent=2, sort_keys=True) + "\n")
        return 0
    if args.action == "daemon":
        os.umask(0o077)
        ident = _dir_identity(ws)
        worker = get_or_create_background_worker(ws, cpu_mode=args.cpu_mode, auto_start=True, watch_scope=args.watch_scope)
        try:
            while True:
                if ident is None or raw_ws.is_symlink() or _dir_identity(ws) != ident:
                    # Deleted, or deleted and re-created: either way not the folder this login item was set up for.
                    deregister_background_worker(ws)
                    sys.stderr.write(f"compliahead autopilot daemon: WORKSPACE_GONE_OR_REPLACED {ws}; exiting cleanly\n")
                    sys.stdout.write(json.dumps({"ok": False, "status": "WORKSPACE_MISSING_CLEAN_EXIT"}, sort_keys=True) + "\n")
                    return 0
                if not worker.is_running():
                    # Non-zero so launchd / systemd restart it; a clean exit is reserved for "workspace gone".
                    sys.stderr.write("compliahead autopilot daemon: WORKER_STOPPED_UNEXPECTEDLY; exiting 1 for a restart\n")
                    return 1
                time.sleep(2.0)
        except KeyboardInterrupt:
            deregister_background_worker(ws)
            return 0

    sys.stdout.write(json.dumps(get_autopilot_service_state(ws), indent=2, sort_keys=True) + "\n")
    return 0


__all__ = [
    "ALLOWED_CLOUD_SCOPES", "ALLOWED_CPU_MODES", "ALLOWED_WATCH_SCOPES", "LAUNCH_AGENT_LABEL", "MACOS_FULL_DISK_URI",
    "assert_os_registration_permitted", "cli_run_autopilot", "detect_host_capabilities", "get_autopilot_service_state",
    "install_persistent_os_services", "os_registration_block_reason", "persist_autopilot_state",
    "render_os_service_manifests", "uninstall_persistent_os_services",
]
