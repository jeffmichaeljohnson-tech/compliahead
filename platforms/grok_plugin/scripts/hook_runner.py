#!/usr/bin/env python3
"""
Fail-closed lifecycle hook runner for the CompliAhead xAI Grok Build plugin (`platforms/grok_plugin/scripts/hook_runner.py`).

Delegates every phase to `platforms.codex_plugin.scripts.hook_runner.run_hook_event`, which applies the full
pre-tool write/edit/symlink/lease/shell/PolicyGate/publish checks. When that runtime is absent, it falls back to
`scripts/hooks/pre_tool_gate.py` and `scripts/hooks/stop_gate.py`. A `pre-tool` event is blocked (exit 2) when
stdin is malformed, when no gate can be loaded, or when any gate raises.
"""

from __future__ import annotations

import importlib, importlib.util, json, os, re, subprocess, sys
from pathlib import Path
from typing import Any

inferred_anger_or_yelling: bool = False
MAX_HOOK_STDIN_BYTES = 262_144
GATE_TIMEOUT_SEC = 14
PHASES: frozenset[str] = frozenset({"session-start", "prompt-submit", "pre-tool", "post-tool", "stop"})
DELEGATE_MODULE = "platforms.codex_plugin.scripts.hook_runner"
DELEGATE_STANDALONE_STATUS = "STANDALONE_PLUGIN_AWAITING_LOCAL_RUNTIME"
DIRECT_PATH_KEYS: tuple[str, ...] = ("file_path", "notebook_path", "path", "Path", "TargetFile")
PATCH_KEYS: tuple[str, ...] = ("patch", "diff", "input")
SHELL_PATH_TOKEN_RE = re.compile(r"[^\s'\"<>|;&=()`]+")


def _block(reason: str) -> tuple[int, dict[str, Any]]:
    return 2, {"continue": False, "decision": "block", "reason": reason}


def _part_below_root(path: Path | str, root_real: Path) -> str | None:
    """Part of `path` below the runtime root, or `None`; ancestors match by (device, inode), so case, `..`, `//` and symlink spellings count."""
    real, ident = Path(os.path.realpath(path)), lambda p: ((st := os.stat(p)).st_dev, st.st_ino)
    root_id = ident(root_real)
    return next((real.relative_to(a).as_posix() for a in (real, *real.parents) if os.path.exists(a) and ident(a) == root_id), None)


def _root_shell_command(payload: dict[str, Any], root: Path) -> str:
    """Shell command from outside the root with each path that resolves inside it made absolute; `""` if none does and it is not named."""
    tool_in = payload.get("tool_input")
    command = str(tool_in.get("command") or "") if isinstance(tool_in, dict) else ""
    root_real, cwd_real = Path(os.path.realpath(root)), Path(os.path.realpath(str(payload.get("cwd") or root)))
    hits: list[str] = []

    def absolute(m: re.Match[str]) -> str:
        tok = m.group(0)
        rel = _part_below_root(cwd_real / os.path.expanduser(tok), root_real) if "/" in tok or tok.startswith("~") else None
        if rel is None:
            return tok
        hits.append(tok)
        return (root_real / rel).as_posix()

    rewritten = SHELL_PATH_TOKEN_RE.sub(absolute, command)
    named = any(n.casefold() in command.casefold() for n in {str(root), str(root_real)} if n.rstrip("/"))
    return rewritten if hits or named else ""


def _runtime_root_at(cand: Any) -> Path | None:
    anc = Path(cand)
    return anc if anc.is_dir() and not os.path.islink(anc) and (anc / "engine" / "policy_gate.py").is_file() and not os.path.islink(anc / "engine") else None


def find_runtime_root(start: Path | None = None, cwd: str | Path | None = None) -> Path | None:
    """Nearest regular directory holding `engine/policy_gate.py`, searched in order: `start`/`__file__`, `COMPLIAHEAD_ROOT`, `cwd`, installed `engine`."""
    here = Path(start or __file__).resolve()
    candidates: list[Any] = [here, *here.parents]
    env_root = os.environ.get("COMPLIAHEAD_ROOT", "").strip()
    if env_root and os.path.isabs(env_root) and not os.path.islink(env_root):
        candidates.append(env_root)
    if cwd:
        cwd_abs = Path(os.path.realpath(cwd))
        candidates += [cwd_abs, *cwd_abs.parents]
    for cand in candidates:
        if (found := _runtime_root_at(cand)) is not None:
            return found
    try:
        spec = importlib.util.find_spec("engine")
    except (ImportError, ValueError):
        spec = None
    for loc in (spec.submodule_search_locations or []) if spec else []:
        if (found := _runtime_root_at(Path(loc).parent)) is not None:
            return found
    return None


def read_hook_stdin(stream: Any = None) -> tuple[dict[str, Any], str]:
    """Return `(payload, error_code)` from a bounded JSON-object read of stdin."""
    src = sys.stdin if stream is None else stream
    if src is None or (hasattr(src, "isatty") and src.isatty()):
        return {}, "EMPTY_HOOK_STDIN"
    raw = src.read(MAX_HOOK_STDIN_BYTES + 1)
    if len(raw) > MAX_HOOK_STDIN_BYTES:
        return {}, "OVERSIZED_HOOK_STDIN"
    if not raw.strip():
        return {}, "EMPTY_HOOK_STDIN"
    try:
        parsed = json.loads(raw)
    except (ValueError, RecursionError):
        return {}, "MALFORMED_HOOK_STDIN"
    return (parsed, "") if isinstance(parsed, dict) else ({}, "NON_OBJECT_HOOK_STDIN")


def _run_script_gate(root: Path, rel_script: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Run a repository gate script in isolated mode; any non-zero exit or unreadable result blocks."""
    script = root / rel_script
    if not script.is_file() or os.path.islink(script):
        return _block(f"CompliAhead Grok gate unavailable: {rel_script}")
    proc = subprocess.run([sys.executable, "-I", str(script)], input=json.dumps(payload), capture_output=True, text=True, timeout=GATE_TIMEOUT_SEC, cwd=str(root), check=False)
    detail, decision = (proc.stdout or proc.stderr or "").strip(), ""
    for line in reversed(proc.stdout.splitlines()):
        try:
            parsed = json.loads(line)
        except ValueError:
            continue
        decision = str(parsed.get("decision", "")) if isinstance(parsed, dict) else "UNREADABLE"
        break
    if proc.returncode != 0 or decision not in ("", "allow", "approve"):
        return _block(f"CompliAhead Grok gate blocked ({rel_script}): {detail[:400] or proc.returncode}")
    return 0, {"continue": True, "gate": rel_script}


def anchor_payload_to_root(payload: dict[str, Any], root: Path) -> tuple[Path, dict[str, Any], str]:
    """Return `(workspace, payload, error)`. Protected paths are measured from the runtime root, never from `cwd`."""
    cwd_raw = str(payload.get("cwd") or "")
    root_real, cwd_real = Path(os.path.realpath(root)), Path(os.path.realpath(cwd_raw)) if cwd_raw else Path(os.path.realpath(root))
    tool_in = payload.get("tool_input")
    if cwd_real != root_real and root_real not in cwd_real.parents:
        targets = [str(tool_in.get(k) or "").replace("\\", "/").strip() for k in DIRECT_PATH_KEYS] if isinstance(tool_in, dict) else []
        err = "TARGET_INSIDE_RUNTIME_ROOT_FROM_OUTSIDE_CWD" if any(t and _part_below_root(cwd_real / os.path.expanduser(t), root_real) is not None for t in targets) else ""
        return Path(cwd_raw), payload, err
    if cwd_real == root_real or not isinstance(tool_in, dict):
        return root, payload, ""
    anchored = dict(tool_in)
    for key in DIRECT_PATH_KEYS:
        val = anchored.get(key)
        if isinstance(val, str) and val.strip() and not os.path.isabs(val.replace("\\", "/").strip()):
            anchored[key] = str(cwd_real / val.replace("\\", "/").strip())
    if not any(anchored.get(k) for k in DIRECT_PATH_KEYS) and any(anchored.get(k) for k in PATCH_KEYS):
        return root, payload, "PATCH_FROM_SUBDIRECTORY_CWD_UNSUPPORTED"
    return root, {**payload, "tool_input": anchored}, ""


def dispatch_hook_event(phase: str, payload: dict[str, Any], root: Path | None) -> tuple[int, dict[str, Any]]:
    """Route one Grok lifecycle phase to the CompliAhead runtime; `pre-tool` fails closed on every error path."""
    if phase not in PHASES:
        return 0, {"continue": True, "status": f"UNKNOWN_PHASE_IGNORED:{phase[:40]}"}
    if root is None:
        return _block("CompliAhead Grok Pre-Tool Gate failed closed: RUNTIME_ROOT_NOT_FOUND") if phase == "pre-tool" else (0, {"continue": True, "status": "STANDALONE_PLUGIN_AWAITING_LOCAL_RUNTIME"})
    workspace, payload, anchor_error = anchor_payload_to_root(payload, root)
    if phase == "pre-tool" and anchor_error:
        return _block(f"CompliAhead Grok Pre-Tool Gate failed closed: {anchor_error}")
    try:
        delegate = importlib.import_module(DELEGATE_MODULE)
    except Exception as exc:  # noqa: BLE001
        if phase in ("pre-tool", "stop"):
            return _run_script_gate(root, f"scripts/hooks/{'pre_tool' if phase == 'pre-tool' else 'stop'}_gate.py", payload)
        return 0, {"continue": True, "status": f"DELEGATE_UNAVAILABLE:{type(exc).__name__}"}
    try:
        code, resp = delegate.run_hook_event(phase, payload, workspace)
    except BaseException as exc:  # noqa: BLE001
        return _block(f"CompliAhead Grok Pre-Tool Gate failed closed: {type(exc).__name__}: {exc}") if phase == "pre-tool" else (0, {"continue": True, "status": f"HOOK_ERROR:{type(exc).__name__}"})
    if phase == "pre-tool" and isinstance(resp, dict) and resp.get("status") == DELEGATE_STANDALONE_STATUS:
        return _run_script_gate(root, "scripts/hooks/pre_tool_gate.py", payload)
    if phase == "pre-tool" and (not isinstance(resp, dict) or (code == 0 and resp.get("continue") is not True)):
        return _block("CompliAhead Grok Pre-Tool Gate failed closed: MALFORMED_DELEGATE_RESPONSE")
    if phase == "pre-tool" and code == 0 and workspace != root and (rooted := _root_shell_command(payload, root)):
        try:
            code2, resp2 = delegate.run_hook_event(phase, {**payload, "cwd": str(root), "tool_input": {**payload["tool_input"], "command": rooted}}, root)
        except BaseException as exc:  # noqa: BLE001
            return _block(f"CompliAhead Grok Pre-Tool Gate failed closed: {type(exc).__name__}: {exc}")
        if code2 != 0 or not isinstance(resp2, dict) or resp2.get("continue") is not True:
            return (2, resp2) if isinstance(resp2, dict) and code2 == 2 else _block("CompliAhead Grok Pre-Tool Gate failed closed: ROOT_RECHECK_BLOCKED")
    return int(code), resp if isinstance(resp, dict) else {"continue": True}


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    while sys.path and sys.path[0] in ("", "."):
        sys.path.pop(0)
    args = list(sys.argv[1:] if argv is None else argv)
    phase = args[0].strip().lower() if args else "session-start"
    try:
        payload, stdin_error = read_hook_stdin()
        root = find_runtime_root(cwd=str(payload.get("cwd") or "") or None)
        if root is not None and str(root) not in sys.path:
            sys.path.insert(0, str(root))
        code, resp = _block(f"CompliAhead Grok Pre-Tool Gate failed closed: {stdin_error}") if (phase == "pre-tool" and stdin_error) else dispatch_hook_event(phase, payload, root)
    except BaseException as exc:  # noqa: BLE001
        code, resp = _block(f"CompliAhead Grok Pre-Tool Gate failed closed: {type(exc).__name__}") if phase == "pre-tool" else (0, {"continue": True, "status": f"HOOK_ERROR:{type(exc).__name__}"})
    sys.stdout.write(json.dumps(resp, sort_keys=True) + "\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
