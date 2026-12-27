"""Non-Git terminal publish shims (`bootstrap/publish_shims.py`).

Installs opt-in POSIX wrapper scripts in `<workspace>/.nomos42_data/publish_shims` so
non-Git release CLIs (`vercel`, `netlify`, `wrangler`, `npm`, `cargo`, `twine`, `gh`,
`docker`, `supabase`, `youtube-upload`, `vsce`, `ovsx`, etc.) pass through the same
`evaluate_project_publish_readiness()` gate before invoking the real binary.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Sequence

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic  # noqa: E402
from bootstrap.publish_gate import evaluate_project_publish_readiness  # noqa: E402

inferred_anger_or_yelling: bool = False

SHIM_MARKER = "# COMPLIAHEAD_PUBLISH_SHIM_V1"
DEFAULT_SHIM_TOOLS: tuple[str, ...] = (
    "vercel", "netlify", "wrangler", "npm", "pnpm", "yarn", "bun", "cargo",
    "twine", "poetry", "uv", "flit", "gh", "docker", "supabase", "youtube-upload",
    "vsce", "ovsx",
)


def default_shim_dir(workspace_root: Path) -> Path:
    return Path(workspace_root).resolve() / ".nomos42_data" / "publish_shims"


def _strip_dir_from_path(env_path: str, exclude_dir: Path | None) -> str:
    if exclude_dir is None:
        return env_path
    ex = exclude_dir.resolve()
    kept: list[str] = []
    for entry in env_path.split(os.pathsep):
        if not entry:
            continue
        try:
            if Path(entry).resolve() == ex:
                continue
        except OSError:
            pass
        kept.append(entry)
    return os.pathsep.join(kept)


def resolve_real_binary(tool_name: str, *, exclude_dir: Path | None = None, env_path: str | None = None) -> str | None:
    """Resolve `tool_name` on `PATH`, strictly skipping `exclude_dir` and symlinks pointing into it."""
    if not tool_name or "/" in tool_name or "\\" in tool_name or "\x00" in tool_name:
        return None
    ex = exclude_dir.resolve() if exclude_dir is not None else None
    raw_path = os.environ.get("PATH", "") if env_path is None else env_path
    for entry in raw_path.split(os.pathsep):
        if not entry:
            continue
        cand_dir = Path(entry)
        try:
            if ex is not None and cand_dir.resolve() == ex:
                continue
        except OSError:
            continue
        cand = cand_dir / tool_name
        if not cand.exists():
            continue
        try:
            resolved = cand.resolve()
            if ex is not None and (resolved == ex or ex in resolved.parents):
                continue
            if resolved.is_file() and os.access(resolved, os.X_OK):
                return str(cand)
        except OSError:
            continue
    return None


def _is_marked_shim(path: Path) -> bool:
    try:
        st = path.lstat()
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size > 16_384:
        return False
    try:
        return SHIM_MARKER in path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False


def _reject_bad_path(raw: str, label: str) -> None:
    if not raw or not raw.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"INVALID_{label}_PATH")


def _checked_shim_target(ws: Path, shim_dir: Path | None) -> tuple[Path, Path]:
    """Validate unresolved `shim_dir` and its ancestors against symlinks before resolving."""
    if shim_dir is not None:
        _reject_bad_path(str(shim_dir), "SHIM_DIR")
    raw_target = Path(shim_dir) if shim_dir is not None else default_shim_dir(ws)
    verify_no_symlink_ancestors(raw_target, boundary=ws if shim_dir is None else None)
    if raw_target.is_symlink():
        raise PermissionError("SHIM_DIR_SYMLINK_REJECTED")
    return raw_target, raw_target.resolve()


def _validated_workspace_and_shim_dir(workspace_root: Path, shim_dir: Path | None, *, require_dir: bool = False) -> tuple[Path, Path, Path]:
    """Validate unresolved `workspace_root` & `shim_dir` against control chars and symlinks."""
    _reject_bad_path(str(workspace_root), "WORKSPACE")
    raw_ws = Path(workspace_root)
    verify_no_symlink_ancestors(raw_ws)
    ws = raw_ws.resolve()
    if require_dir and not ws.is_dir():
        raise FileNotFoundError(f"WORKSPACE_NOT_DIRECTORY:{ws}")
    raw_target, target = _checked_shim_target(ws, shim_dir)
    return ws, raw_target, target


def install_publish_shims(
    workspace_root: Path,
    *,
    shim_dir: Path | None = None,
    tools: Sequence[str] = DEFAULT_SHIM_TOOLS,
) -> dict[str, Any]:
    """Atomically write POSIX executable publish shims, `activate.sh`, and `manifest.json`."""
    ws, _, target = _validated_workspace_and_shim_dir(workspace_root, shim_dir, require_dir=True)
    target.mkdir(parents=True, exist_ok=True)
    self_script = str(Path(__file__).resolve())
    py_exe = sys.executable
    written: list[str] = []
    for tool in tools:
        if not tool or tool in (".", "..", "activate.sh", "manifest.json") or any(c in tool for c in ("/", "\\", "\x00", "\n", "\r")) or tool.startswith("-"):
            raise ValueError(f"INVALID_SHIM_TOOL_NAME:{tool!r}")
        shim_path = target / tool
        body = (
            "#!/bin/sh\n"
            f"{SHIM_MARKER}\n"
            f"exec {shlex.quote(py_exe)} -I -B {shlex.quote(self_script)} "
            f"exec --shim-dir {shlex.quote(str(target))} --workspace {shlex.quote(str(ws))} -- {shlex.quote(tool)} \"$@\"\n"
        )
        write_regular_file_atomic(shim_path, body, executable=True, root_boundary=target)
        written.append(tool)
    activate = (
        "#!/bin/sh\n"
        f"{SHIM_MARKER}\n"
        f"export PATH={shlex.quote(str(target))}:$PATH\n"
    )
    write_regular_file_atomic(target / "activate.sh", activate, root_boundary=target)
    os.chmod(target / "activate.sh", 0o644)
    manifest = {
        "schema": "compliahead-publish-shims-v1",
        "workspace_root": str(ws),
        "shim_dir": str(target),
        "tools": written,
        "manifest_sha256": hashlib.sha256(",".join(written).encode("utf-8")).hexdigest(),
    }
    write_regular_file_atomic(target / "manifest.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n", root_boundary=target)
    return {"installed": True, "shim_dir": str(target), "tools": written, "activate_script": str(target / "activate.sh")}


def uninstall_publish_shims(workspace_root: Path, *, shim_dir: Path | None = None) -> dict[str, Any]:
    """Remove only CompliAhead-marked shims, marked `activate.sh`, and `manifest.json`."""
    _, raw_target, target = _validated_workspace_and_shim_dir(workspace_root, shim_dir)
    if not raw_target.is_dir():
        return {"uninstalled": True, "removed": [], "preserved": []}
    removed: list[str] = []
    preserved: list[str] = []
    for entry in sorted(target.iterdir()):
        if entry.name == "manifest.json" and entry.is_file() and not entry.is_symlink():
            entry.unlink()
            removed.append(entry.name)
        elif _is_marked_shim(entry):
            entry.unlink()
            removed.append(entry.name)
        else:
            preserved.append(entry.name)
    return {"uninstalled": True, "shim_dir": str(target), "removed": removed, "preserved": preserved}


def publish_shims_status(workspace_root: Path, *, shim_dir: Path | None = None) -> dict[str, Any]:
    try:
        ws, _, target = _validated_workspace_and_shim_dir(workspace_root, shim_dir)
    except PermissionError as exc:
        raw_target = Path(shim_dir) if shim_dir is not None else Path(workspace_root)
        return {"installed": False, "shim_dir": str(raw_target), "installed_tools": [], "path_active": False, "error": str(exc) or "SYMLINK_REJECTED"}
    tools = sorted(p.name for p in target.iterdir() if p.name != "activate.sh" and _is_marked_shim(p)) if target.is_dir() else []
    path_entries = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    active = False
    for entry in path_entries:
        try:
            if Path(entry).resolve() == target:
                active = True
                break
        except OSError:
            continue
    return {"installed": bool(tools), "shim_dir": str(target), "installed_tools": tools, "path_active": active}


def exec_shimmed_command(
    argv: Sequence[str],
    *,
    workspace_root: Path,
    shim_dir: Path | None = None,
    dry_run: bool = False,
) -> tuple[int, dict[str, Any]]:
    """Gate a wrapped CLI command via `evaluate_project_publish_readiness()` before executing the real binary."""
    cmd_args = list(argv)
    if cmd_args and cmd_args[0] == "--":
        cmd_args = cmd_args[1:]
    if not cmd_args or not cmd_args[0] or "/" in cmd_args[0] or "\\" in cmd_args[0]:
        return 2, {"allowed": False, "error": "INVALID_SHIM_COMMAND"}
    ws, _, sdir = _validated_workspace_and_shim_dir(workspace_root, shim_dir)
    cmd_line = shlex.join(cmd_args)
    gate = evaluate_project_publish_readiness(ws, command_line=cmd_line)
    if gate.get("is_publishing_command") and not gate.get("allowed"):
        report = {
            "blocked": True,
            "command": cmd_line,
            "compliance_tier": gate.get("compliance_tier"),
            "blocking_reasons": gate.get("blocking_reasons", []),
            "remediations": gate.get("remediations", []),
        }
        sys.stderr.write(json.dumps(report, indent=2) + "\n")
        return 2, report
    stripped_path = _strip_dir_from_path(os.environ.get("PATH", ""), sdir)
    real_bin = resolve_real_binary(cmd_args[0], exclude_dir=sdir, env_path=stripped_path)
    if real_bin is None:
        return 127, {"blocked": False, "error": f"REAL_BINARY_NOT_FOUND:{cmd_args[0]}", "command": cmd_line}
    if dry_run:
        return 0, {"blocked": False, "dry_run": True, "resolved_binary": real_bin, "command": cmd_line, "gate": gate}
    env = dict(os.environ)
    env["PATH"] = stripped_path
    proc = subprocess.run([real_bin, *cmd_args[1:]], env=env, check=False)
    return int(proc.returncode), {"blocked": False, "resolved_binary": real_bin, "returncode": int(proc.returncode)}


def cli_run_publish_shims(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(prog="compliahead publish-shims")
    sub = parser.add_subparsers(dest="action", required=True)
    raw_env = os.environ.get("COMPLIAHEAD_ROOT", "")
    default_ws = raw_env if raw_env.strip() else "."
    for name in ("install", "uninstall", "status"):
        p = sub.add_parser(name)
        p.add_argument("--workspace", default=default_ws)
        p.add_argument("--shim-dir", default="")
        if name == "install":
            p.add_argument("--tools", nargs="*", default=None)
    pe = sub.add_parser("exec")
    pe.add_argument("--workspace", default=default_ws)
    pe.add_argument("--shim-dir", default="")
    pe.add_argument("--dry-run", action="store_true")
    pe.add_argument("cmd", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    if not args.workspace or not args.workspace.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in args.workspace):
        sys.stderr.write("INVALID_WORKSPACE_PATH\n")
        return 2
    if args.shim_dir and (not args.shim_dir.strip() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in args.shim_dir)):
        sys.stderr.write("INVALID_SHIM_DIR_PATH\n")
        return 2
    ws, sdir = Path(args.workspace), (Path(args.shim_dir) if args.shim_dir else None)
    if args.action == "install":
        tools = DEFAULT_SHIM_TOOLS if args.tools is None else args.tools
        print(json.dumps(install_publish_shims(ws, shim_dir=sdir, tools=tools), indent=2))
        return 0
    if args.action == "uninstall":
        print(json.dumps(uninstall_publish_shims(ws, shim_dir=sdir), indent=2))
        return 0
    if args.action == "status":
        print(json.dumps(publish_shims_status(ws, shim_dir=sdir), indent=2))
        return 0
    rc, rep = exec_shimmed_command(args.cmd, workspace_root=ws, shim_dir=sdir, dry_run=bool(args.dry_run))
    if rc != 0 and not rep.get("blocked"):
        sys.stderr.write(json.dumps(rep) + "\n")
    return rc


if __name__ == "__main__":
    raise SystemExit(cli_run_publish_shims())
