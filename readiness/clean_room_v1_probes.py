"""CompliAhead Wave-6 clean-room wheel probes (`readiness/clean_room_v1_probes.py`), driven by `readiness/clean_room_smoke.py`.

`extract_wheel_preserving_modes` checks every member before writing any (symlinks and other special types, absolute or `..` paths and
escapes are refused), then unpacks and gives `0o755` to each regular member whose `(external_attr >> 16) & 0o111` is set; no member
mode is ever copied, so setuid, setgid and sticky bits never reach the disk. `run_wave6_wheel_probes` then checks the unpacked tree:
- bridge modes, once the wheel marks any member executable (the Wave-6 `build_release_distributions.py`): every bridge script is
  executable in the wheel and `0o755` on disk, and no unpacked path carries a setuid, setgid or sticky bit;
- `export-binder --synthetic-tsa` then `verify-binder`, once the wheel ships `bootstrap/cli_binder_export.py`;
- `status` on an uninitialized directory (`UNINITIALIZED`, exit 1, nothing written), once the wheel's core commands know the state;
- MCP `compliahead_status` with no workspace variable, once the wheel's MCP server carries its `site-packages` guard: it answers and
  writes no `.nomos42_data` into the unpacked tree;
- zero source-repo residue over the probe window (`source_tree_state` before and after). `Conformity: NOT CLAIMED`.
"""

from __future__ import annotations

import configparser
import fnmatch
import json
import os
import stat
import subprocess
import zipfile
from pathlib import Path
from typing import Any, Callable

inferred_anger_or_yelling: bool = False

BRIDGE_GLOBS = ("compliahead_mcp/*.py", "platforms/*_plugin/scripts/*.py", "bootstrap/cli_main.py")
EXEC_MODE, SPECIAL_BITS = 0o755, stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX
_STATUS_CALL = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "compliahead_status", "arguments": {}}}
Launch = Callable[..., subprocess.CompletedProcess]


def _is_regular(zi: zipfile.ZipInfo) -> bool:
    kind = stat.S_IFMT(zi.external_attr >> 16)
    return not zi.is_dir() and kind in (0, stat.S_IFREG)  # 0: the archiver recorded no file type


def is_executable_member(zi: zipfile.ZipInfo) -> bool:
    return _is_regular(zi) and bool((zi.external_attr >> 16) & 0o111)


def check_wheel_members(zf: zipfile.ZipFile, dest: Path) -> None:
    """Raise `PermissionError` on the first unsafe member; nothing is written."""
    root = dest.resolve()
    for zi in zf.infolist():
        kind = stat.S_IFMT(zi.external_attr >> 16)
        if kind == stat.S_IFLNK:
            raise PermissionError(f"WHEEL_SYMLINK_MEMBER_REJECTED:{zi.filename}")
        if not (zi.is_dir() or _is_regular(zi)) or (zi.is_dir() and kind not in (0, stat.S_IFDIR)):
            raise PermissionError(f"WHEEL_SPECIAL_MEMBER_REJECTED:{zi.filename}")
        rel_member = Path(zi.filename)
        if rel_member.is_absolute() or ".." in rel_member.parts:
            raise PermissionError(f"WHEEL_PATH_TRAVERSAL_REJECTED:{zi.filename}")
        target = (root / rel_member).resolve()
        if target != root and root not in target.parents:
            raise PermissionError(f"WHEEL_EXTRACT_ESCAPE_REJECTED:{zi.filename}")


def extract_wheel_preserving_modes(wheel_path: Path, dest: Path) -> list[str]:
    """Unpack after `check_wheel_members`; returns the members given `0o755`."""
    with zipfile.ZipFile(wheel_path, "r") as zf:
        check_wheel_members(zf, dest)
        zf.extractall(dest)
        executable = [zi.filename for zi in zf.infolist() if is_executable_member(zi)]
    for name in executable:
        os.chmod(dest / name, EXEC_MODE)  # symlink members were refused above
    return executable


def bridge_mode_errors(wheel_path: Path, pkgs: Path) -> list[str]:
    """Empty while the wheel marks nothing executable (pre-Wave-6 builder); afterwards every bridge is `0o755` and no path is special."""
    with zipfile.ZipFile(wheel_path, "r") as zf:
        members = [zi for zi in zf.infolist() if _is_regular(zi)]
    executable = {zi.filename for zi in members if is_executable_member(zi)}
    if not executable:
        return []
    bridges = [zi.filename for zi in members if any(fnmatch.fnmatchcase(zi.filename, g) for g in BRIDGE_GLOBS)]
    errors = [f"WHEEL_BRIDGE_NOT_EXECUTABLE:{n}" for n in bridges if n not in executable]
    for name in sorted(executable):
        fp = pkgs / name
        mode = stat.S_IMODE(fp.lstat().st_mode) if os.path.lexists(fp) else -1
        if not fp.is_file() or fp.is_symlink() or (os.name != "nt" and mode != EXEC_MODE):
            errors.append(f"WHEEL_UNPACKED_MODE:{name}:{oct(mode)}")
    errors += [f"WHEEL_SPECIAL_MODE_BITS:{p.relative_to(pkgs).as_posix()}" for p in sorted(pkgs.rglob("*")) if p.lstat().st_mode & SPECIAL_BITS]
    return errors


def console_entry(pkgs: Path) -> str:
    eps = sorted(pkgs.glob("*.dist-info/entry_points.txt"))
    cfg = configparser.ConfigParser()
    try:
        cfg.read_string(eps[0].read_text(encoding="utf-8") if len(eps) == 1 else "")
    except (configparser.Error, UnicodeDecodeError):
        return ""
    return cfg.get("console_scripts", "compliahead", fallback="").strip()


def _json(proc: subprocess.CompletedProcess) -> Any:
    try:
        return json.loads(proc.stdout)
    except (TypeError, ValueError):
        return None


def _wheel_text(pkgs: Path, rel: str) -> str:
    fp = pkgs / rel
    return fp.read_text(encoding="utf-8", errors="replace") if fp.is_file() and not fp.is_symlink() else ""


def binder_errors(pkgs: Path, ext_repo: Path, base: Path, env: dict[str, str], launch: Launch, entry: str) -> list[str]:
    out = base / "wave6_probe_out" / "binder.zip"
    out.parent.mkdir(parents=True, exist_ok=True)
    run_env = {**env, "COMPLIAHEAD_ROOT": str(ext_repo)}
    exp = launch("entry", entry, "export-binder", "--output", str(out), "--synthetic-tsa", cwd=ext_repo, env=run_env)
    doc = _json(exp)
    if exp.returncode != 0 or not isinstance(doc, dict) or doc.get("rehearsal_synthetic_tsa") is not True or doc.get("conformity") != "NOT CLAIMED":
        return [f"WHEEL_EXPORT_BINDER_FAILED:{exp.returncode}:{(exp.stderr or exp.stdout or '').strip()[-300:]}"]
    ver = launch("entry", entry, "verify-binder", str(out), cwd=ext_repo, env=run_env)
    vdoc = _json(ver)
    ok = (ver.returncode == 0 and isinstance(vdoc, dict) and vdoc.get("integrity_ok") is True and vdoc.get("conformity_claimed") is not True
          and isinstance(vdoc.get("rfc3161_timestamp"), dict) and vdoc["rfc3161_timestamp"].get("ok") is True)  # parity with ORACLE_12
    return [] if ok else [f"WHEEL_VERIFY_BINDER_FAILED:{ver.returncode}"]


def uninitialized_status_errors(base: Path, env: dict[str, str], launch: Launch, entry: str) -> list[str]:
    fresh = base / "wave6_uninitialized"
    fresh.mkdir(parents=True, exist_ok=True)
    proc = launch("entry", entry, "status", cwd=fresh, env={**env, "COMPLIAHEAD_ROOT": str(fresh)})
    doc = _json(proc)
    ok = (proc.returncode == 1 and isinstance(doc, dict) and doc.get("status") == "UNINITIALIZED"
          and "WORKSPACE_NOT_BOOTSTRAPPED" in (doc.get("alerts") or []) and os.listdir(fresh) == [])
    return [] if ok else [f"WHEEL_UNINITIALIZED_STATUS_FAILED:{proc.returncode}:{sorted(os.listdir(fresh))}"]


def mcp_status_errors(pkgs: Path, base: Path, env: dict[str, str], launch: Launch, mcp_module: str, handshake: str) -> list[str]:
    fresh = base / "wave6_mcp_cwd"
    fresh.mkdir(parents=True, exist_ok=True)
    clean_env = {k: v for k, v in env.items() if k not in ("COMPLIAHEAD_ROOT", "NOMOS_WORKSPACE_ROOT")}
    proc = launch("mcp", mcp_module, cwd=fresh, env=clean_env, stdin=handshake + json.dumps(_STATUS_CALL) + "\n")
    try:
        replies = {r.get("id"): r for r in (json.loads(line) for line in proc.stdout.splitlines() if line.strip())}
    except (ValueError, AttributeError):
        replies = {}
    result = replies.get(3, {}).get("result") if isinstance(replies.get(3), dict) else None
    answered = isinstance(result, dict) and result.get("isError") is not True  # a tool-level error result is not an answer
    errors = [] if proc.returncode == 0 and answered else [f"WHEEL_MCP_STATUS_FAILED:{proc.returncode}"]
    return errors + ([f"WHEEL_SITE_PACKAGES_POLLUTED:{pkgs.name}/.nomos42_data"] if os.path.lexists(pkgs / ".nomos42_data") else [])


def run_wave6_wheel_probes(wheel_path: Path, pkgs: Path, ext_repo: Path, base: Path, env: dict[str, str], launch: Launch,
                           source_state: Callable[[], dict[str, tuple[int, int, int]]], mcp_module: str, handshake: str) -> dict[str, Any]:
    """Each probe runs only once its Wave-6 change is in the unpacked wheel; `errors` is empty when all that ran passed."""
    before, entry, ran = source_state(), console_entry(pkgs), ["bridge_modes"]
    errors = bridge_mode_errors(wheel_path, pkgs)
    if entry and (pkgs / "bootstrap" / "cli_binder_export.py").is_file():
        ran.append("export_binder")
        errors += binder_errors(pkgs, ext_repo, base, env, launch, entry)
    if entry and "WORKSPACE_NOT_BOOTSTRAPPED" in _wheel_text(pkgs, "bootstrap/cli_core_commands.py"):
        ran.append("uninitialized_status")
        errors += uninitialized_status_errors(base, env, launch, entry)
    if "site-packages" in _wheel_text(pkgs, "compliahead_mcp/nomos_mcp_server.py"):
        ran.append("mcp_site_packages_guard")
        errors += mcp_status_errors(pkgs, base, env, launch, mcp_module, handshake)
    after = source_state()
    residue = sorted({rel for rel, _ in before.items() ^ after.items()})
    return {"probes_run": ran, "source_residue": residue, "errors": errors + ([f"WAVE6_PROBE_SOURCE_RESIDUE:{residue}"] if residue else [])}


__all__ = ["BRIDGE_GLOBS", "bridge_mode_errors", "check_wheel_members", "console_entry", "extract_wheel_preserving_modes",
           "is_executable_member", "run_wave6_wheel_probes"]
