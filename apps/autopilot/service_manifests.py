"""
Persistent OS Service Manifest Renderers (`apps/autopilot/service_manifests.py`).

Deterministically renders the macOS LaunchAgent plist, Linux `systemd --user` unit, Windows
Task Scheduler XML, and Git pre-push hook used by the 24/7 Autopilot daemon.
"""

from __future__ import annotations

import html
import os
import plistlib
import shlex
import stat
import sys
import tempfile
from pathlib import Path

inferred_anger_or_yelling: bool = False

LAUNCH_AGENT_LABEL = "org.compliahead.autopilot"
MACOS_FULL_DISK_URI = "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
ALLOWED_CPU_MODES: frozenset[str] = frozenset({"all_cores", "balanced"})
ALLOWED_WATCH_SCOPES: frozenset[str] = frozenset({"all_files", "workspace_only"})
ALLOWED_CLOUD_SCOPES: frozenset[str] = frozenset(
    {"github_readonly_pr", "cloud_infra_readonly", "openai_zk_sync"}
)


HOMEBREW_PYTHON = "/opt/homebrew/bin/python3"


def _reject_ctrl(value: str, field: str) -> str:
    if any(ch in value for ch in ("\x00", "\n", "\r")):
        raise ValueError(f"INVALID_CONTROL_CHAR_IN_{field.upper()}")
    return value


def _usable_interpreter(candidate: object) -> str | None:
    """Return `candidate` unresolved when it is an absolute, control-free path whose target is an executable regular file."""
    if not isinstance(candidate, str) or not candidate or not os.path.isabs(candidate):
        return None
    try:
        _reject_ctrl(candidate, "python_executable")
        st = os.stat(candidate)
    except (ValueError, OSError):
        return None
    if not stat.S_ISREG(st.st_mode) or not os.access(candidate, os.X_OK):
        return None
    return candidate


def select_service_python(use_script: bool) -> str:
    """Pick the daemon interpreter (`P0-4`).

    Script mode keeps the pinned Homebrew interpreter. Module mode (wheel installed into a virtualenv) prefers the
    running `sys.executable` *without* resolving it: resolving `.venv/bin/python3` to its base interpreter skips
    `pyvenv.cfg`, so `-m bootstrap.cli_main` would fail with `ModuleNotFoundError` under launchd/systemd.
    """
    if not use_script:
        venv_py = _usable_interpreter(sys.executable)
        if venv_py is not None:
            return venv_py
    if _usable_interpreter(HOMEBREW_PYTHON) is not None:
        return HOMEBREW_PYTHON
    fallback = _usable_interpreter(sys.executable)
    if fallback is None:
        raise ValueError("NO_USABLE_PYTHON_EXECUTABLE")
    return fallback


def _validate_workspace_path(workspace_root: Path) -> Path:
    raw = str(workspace_root)
    if any(ch in raw for ch in ("\x00", "\n", "\r")):
        raise ValueError("INVALID_CONTROL_CHAR_IN_WORKSPACE_PATH")
    ws = workspace_root.resolve()
    if any(ch in str(ws) for ch in ("\x00", "\n", "\r")):
        raise ValueError("INVALID_CONTROL_CHAR_IN_WORKSPACE_PATH")
    return ws


EPHEMERAL_ROOTS: tuple[str, ...] = ("/tmp", "/private/tmp", "/var/folders", "/private/var/folders")


def is_inside_ephemeral_root(candidate: str, roots_in: tuple[str | Path, ...] | None = None) -> bool:
    """True when `candidate` or an existing ancestor is a temp root, by path string or by device+inode [W6-F09].

    `roots_in` defaults to `EPHEMERAL_ROOTS` plus `tempfile.gettempdir()`. The string match is case-folded on
    macOS/Windows; the device+inode walk also catches case variants and firmlinked aliases of an existing root.
    """
    if roots_in is None:
        roots_in = (*EPHEMERAL_ROOTS, str(Path(tempfile.gettempdir()).resolve()))
    roots = {os.path.normpath(str(r)) for r in roots_in}
    fold = str.casefold if sys.platform in ("darwin", "win32") else str
    cands = {fold(os.path.normpath(candidate)), fold(candidate)}
    if any(c == rf or any(c.startswith(rf.rstrip("/\\") + sep) for sep in (os.sep, "/")) for c in cands for r in roots for rf in (fold(r),)):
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


def _autopilot_dir(workspace_root: Path) -> Path:
    return _validate_workspace_path(workspace_root) / ".nomos42_data" / "autopilot"


def render_os_service_manifests(
    workspace_root: Path,
    cpu_mode: str = "all_cores",
    watch_scope: str = "all_files",
    *,
    force_module_mode: bool = False,
) -> dict[str, str]:
    """Render deterministic macOS LaunchAgent, Linux systemd, Windows Task XML, and Git hook manifests."""
    if cpu_mode not in ALLOWED_CPU_MODES:
        raise ValueError(f"Unsupported cpu_mode: {cpu_mode}")
    if watch_scope not in ALLOWED_WATCH_SCOPES:
        raise ValueError(f"Unsupported watch_scope: {watch_scope}")

    ws = _validate_workspace_path(workspace_root)
    repo_root = Path(__file__).resolve().parents[2]
    cli_path = repo_root / "compliahead"
    gate_py = repo_root / "bootstrap" / "publish_gate.py"
    use_script = cli_path.is_file() and not cli_path.is_symlink() and not force_module_mode
    py_bin = select_service_python(use_script)
    entry_args = [str(cli_path)] if use_script else ["-m", "bootstrap.cli_main"]
    gate_args = [str(gate_py)] if (gate_py.is_file() and not force_module_mode) else ["-m", "bootstrap.publish_gate"]
    nice_val = 2 if cpu_mode == "all_cores" else 10
    log_dir = _autopilot_dir(ws) / "logs"

    plist_dict = {
        "Label": LAUNCH_AGENT_LABEL,
        "ProgramArguments": [
            str(py_bin), "-I", *entry_args, "autopilot", "daemon",
            "--workspace", str(ws), "--cpu-mode", cpu_mode, "--watch-scope", watch_scope,
        ],
        "RunAtLoad": True,
        # Restart after a crash, but not after a clean exit (the daemon exits 0 when its workspace is gone).
        "KeepAlive": {"SuccessfulExit": False},
        "ProcessType": "Adaptive",
        "Nice": nice_val,
        "ThrottleInterval": 30,  # at most one relaunch every 30 s if something still goes wrong
        "WorkingDirectory": str(ws),
        "StandardOutPath": str(log_dir / "autopilot.out.log"),
        "StandardErrorPath": str(log_dir / "autopilot.err.log"),
        "EnvironmentVariables": {
            "PYTHONSAFEPATH": "1",
            "PYTHONNOUSERSITE": "1",
            "COMPLIAHEAD_ROOT": str(ws),
        },
    }
    plist_xml = plistlib.dumps(plist_dict, sort_keys=True).decode("utf-8")

    entry_sh = " ".join(shlex.quote(a) for a in entry_args)
    exec_cmd = (
        f"{shlex.quote(str(py_bin))} -I {entry_sh} "
        f"autopilot daemon --workspace {shlex.quote(str(ws))} "
        f"--cpu-mode {shlex.quote(cpu_mode)} --watch-scope {shlex.quote(watch_scope)}"
    )
    ws_systemd = str(ws).replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    exec_systemd = exec_cmd.replace("%", "%%").replace("$", "$$")  # systemd specifier + env-var expansion
    systemd_unit = (
        "[Unit]\nDescription=CompliAhead 24/7 Autonomous Compliance & Audit Organizer\nAfter=default.target\n\n"
        f'[Service]\nType=simple\nEnvironment=PYTHONSAFEPATH=1\nEnvironment=PYTHONNOUSERSITE=1\n'
        f'WorkingDirectory="{ws_systemd}"\nNice={nice_val}\nExecStart={exec_systemd}\nRestart=on-failure\nRestartSec=5\n\n'
        "[Install]\nWantedBy=default.target\n"
    )

    ws_win = str(ws).rstrip("\\") if len(str(ws)) > 3 else str(ws)
    entry_win = f'"{cli_path}"' if use_script else "-m bootstrap.cli_main"
    esc_py = html.escape(str(py_bin), quote=True)
    esc_args = html.escape(
        f'-I {entry_win} autopilot daemon --workspace "{ws_win}" --cpu-mode {cpu_mode} --watch-scope {watch_scope}',
        quote=True,
    )
    win_xml = (
        '<?xml version="1.0" encoding="UTF-16"?>\n'
        '<Task version="1.4" xmlns="https://schemas.microsoft.com/windows/2004/02/mit/task">\n'
        "  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>\n"
        "  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"
        "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"
        "<RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure></Settings>\n"
        f'  <Actions Context="Author"><Exec><Command>{esc_py}</Command>'
        f"<Arguments>{esc_args}</Arguments></Exec></Actions>\n"
        "</Task>\n"
    )

    gate_sh = " ".join(shlex.quote(a) for a in gate_args)
    py_env = f"PYTHONPATH={shlex.quote(str(repo_root))} " if use_script else ""
    git_hook = (
        "#!/bin/sh\nset -eu\n"
        f"{py_env}{shlex.quote(str(py_bin))} -I "
        f"{gate_sh} --project-root {shlex.quote(str(ws))} --git-hook pre-push\n"
    )

    return {
        "macos_launchagent_plist": plist_xml,
        "linux_systemd_unit": systemd_unit,
        "windows_task_xml": win_xml,
        "git_pre_push_hook": git_hook,
    }


__all__ = [
    "ALLOWED_CLOUD_SCOPES",
    "ALLOWED_CPU_MODES",
    "ALLOWED_WATCH_SCOPES",
    "LAUNCH_AGENT_LABEL",
    "MACOS_FULL_DISK_URI",
    "is_inside_ephemeral_root",
    "render_os_service_manifests",
    "select_service_python",
]
