#!/usr/bin/env python3
"""
Fail-Closed Category B Signing / Notarization Ceremony Executor (`scripts/execute_signing_plan.py`, `[W6-F07]`).

Reads a JSON plan `{"artifact_root": "/abs/dir", "steps": [{"argv": [...], "inputs": [...]}, ...]}`. Each `argv` item has no
control or format character (C0/C1, TAB, ESC, DEL, bidi controls) and no shell chaining token; the argv matches one
`ARGV_SHAPES` shape; every path argument is absolute, normalised, link-free in every component and inside
`artifact_root`, which must sit at or under the workspace's `release-dist/` (RR6-07, `scripts/signing_plan_workspace.py`);
every `inputs` path is an existing regular, single-link file with no symlink along it.
`--dry-run` (default) validates and prints the plan digest and the confirmation token; no command runs. `--apply` prints
the resolved `artifact_root` and every step's full argv, reads a typed `EXEC-SIGN-<PLAN_SHA8>` from `/dev/tty` (`CONIN$`
on Windows), re-validates the plan bytes, then runs each step with `shell=False` and only `minimal_env()` (HOME and TMPDIR
in a fresh executor-made scratch directory, RR6-09), stopping at the first non-zero exit code.
Conformity: NOT CLAIMED.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json, os, posixpath, re  # noqa: E401
import stat
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Any, Callable, TextIO

inferred_anger_or_yelling: bool = False

PYTHON_BIN = "/opt/homebrew/bin/python3"
CODESIGN, XCRUN, PRODUCTSIGN = "/usr/bin/codesign", "/usr/bin/xcrun", "/usr/bin/productsign"
# Absolute-path forms of what category_b_desktop_notarize.py emits (Wave-7 INT-W6-03/RR6-07/RR6-08/RR6-10).
# Notary credentials: only `--keychain-profile <name>`, a bare keychain item name (VALUE_PATTERNS; no "/", no path).
_Shape = tuple[tuple[str, ...], frozenset[str], frozenset[str], frozenset[str], int]
_F = frozenset
ARGV_SHAPES: dict[str, tuple[_Shape, ...]] = {
    CODESIGN: (((), _F({"--force", "--timestamp"}), _F({"--sign", "--options", "--entitlements"}), _F({"--sign", "--timestamp"}), 1),
               ((), _F({"--verify", "--deep", "--strict", "--verbose", "--verbose=2"}), _F(), _F({"--verify"}), 1)),
    XCRUN: ((("notarytool", "submit"), _F({"--wait"}), _F({"--keychain-profile"}), _F({"--keychain-profile"}), 1),
            (("stapler", "staple"), _F(), _F(), _F(), 1), (("stapler", "validate"), _F(), _F(), _F(), 1)),
    PRODUCTSIGN: (((), _F({"--timestamp"}), _F({"--sign"}), _F({"--sign"}), 2),),
}
VALUE_PATTERNS: dict[str, re.Pattern[str]] = {"--options": re.compile(r"runtime"), "--keychain-profile": re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")}
PATH_VALUE_FLAGS: frozenset[str] = frozenset({"--entitlements"})
BAD_CHAR_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})  # C0/C1 incl. TAB/ESC/DEL; Cf incl. U+202A-202E, U+2066-2069
ALLOWED_BINARIES: frozenset[str] = frozenset({*ARGV_SHAPES, PYTHON_BIN})
REPO_ROOT = Path(__file__).resolve().parents[1]
_WS_SPEC = importlib.util.spec_from_file_location("_signing_plan_workspace", Path(__file__).resolve().with_name("signing_plan_workspace.py"))
if _WS_SPEC is None or _WS_SPEC.loader is None:  # loaded by file path, so no sys.path entry can substitute it
    raise ImportError("SIGNING_PLAN_WORKSPACE_MODULE_MISSING")
_ws = importlib.util.module_from_spec(_WS_SPEC)
_WS_SPEC.loader.exec_module(_ws)
ARTIFACT_PARENT = REPO_ROOT / _ws.ARTIFACT_PARENT_NAME
minimal_env = _ws.minimal_env
# Repo scripts (relative to REPO_ROOT) a step may run as `python3 -I <abs path> ...`. No in-repo planner emits a
# python3 step today, so the set is empty and every python3 step is refused; add a script here only by review.
ALLOWED_PY_SCRIPTS: frozenset[str] = frozenset()
SHELL_CHAIN_TOKENS: tuple[str, ...] = (";", "&", "|", "`", "$(", ">", "<", "\n", "\r")
MAX_PLAN_BYTES = 1 << 20
MAX_STEPS = 64


class PlanError(ValueError):
    """Raised when the signing plan or one of its steps fails validation."""


def _is_link_free(path: str) -> bool:
    """True when the absolute, normalised `path` equals its realpath and matches exact disk case."""
    return os.path.isabs(path) and os.path.normpath(path) == path and os.path.realpath(path) == path and _ws.has_exact_disk_case(path)


def _read_regular_file(path: Path, field: str, *, require_single_link: bool) -> bytes:
    raw = str(path)
    if not raw or "\x00" in raw:
        raise PlanError(f"INVALID_{field}_PATH")
    try:
        st = os.lstat(raw)
    except OSError as exc:
        raise PlanError(f"{field}_MISSING: {raw}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise PlanError(f"{field}_IS_SYMLINK: {raw}")
    if not stat.S_ISREG(st.st_mode):
        raise PlanError(f"{field}_NOT_REGULAR_FILE: {raw}")
    if require_single_link and st.st_nlink != 1:
        raise PlanError(f"{field}_HARDLINKED: {raw}")
    if field != "PLAN":
        if not _is_link_free(os.path.normpath(os.path.abspath(raw))):
            raise PlanError(f"{field}_PATH_HAS_SYMLINK_COMPONENT: {raw}")
        return b""
    if st.st_size > MAX_PLAN_BYTES:
        raise PlanError("PLAN_TOO_LARGE")
    with os.fdopen(os.open(raw, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)), "rb") as fh:
        return fh.read(MAX_PLAN_BYTES + 1)


def _validate_argv(argv: object, index: int, root: str = "") -> list[str]:
    if not isinstance(argv, list) or not argv:
        raise PlanError(f"STEP_{index}_ARGV_NOT_NONEMPTY_LIST")
    for item in argv:
        if not isinstance(item, str) or not item:
            raise PlanError(f"STEP_{index}_ARGV_ITEM_NOT_NONEMPTY_STRING")
        if "\x00" in item:
            raise PlanError(f"STEP_{index}_ARGV_NUL_BYTE")
        if any(tok in item for tok in SHELL_CHAIN_TOKENS):
            raise PlanError(f"STEP_{index}_ARGV_SHELL_CHAIN_TOKEN")
        if any(unicodedata.category(c) in BAD_CHAR_CATEGORIES for c in item):
            raise PlanError(f"STEP_{index}_ARGV_CONTROL_OR_FORMAT_CHARACTER: {json.dumps(item)[:80]}")
    for item in argv[1:]:  # absolute paths passed directly must have no link along them, exact case, and no second hard link
        if os.path.isabs(item):
            if not _is_link_free(os.path.normpath(item)):
                raise PlanError(f"STEP_{index}_ARGV_PATH_IS_SYMLINK: {item}")
            if os.path.lexists(item) and stat.S_ISREG((st := os.lstat(item)).st_mode) and st.st_nlink != 1:
                raise PlanError(f"STEP_{index}_ARGV_PATH_HARDLINKED: {item}")
    head = argv[0]
    if head not in ALLOWED_BINARIES or (posixpath.normpath(head) if head.startswith("/") else os.path.normpath(head)) != head:
        raise PlanError(f"STEP_{index}_BINARY_NOT_ALLOWLISTED: {head}")
    if os.path.lexists(head) and not _ws.has_exact_disk_case(head):
        raise PlanError(f"STEP_{index}_BINARY_CASE_VARIANT_REFUSED: {head}")
    if head == PYTHON_BIN:  # an interpreter runs anything: only `-I` plus one reviewed repo script, never -c / -m / stdin
        if len(argv) < 3 or argv[1] != "-I" or argv[2].startswith("-"):
            raise PlanError(f"STEP_{index}_PYTHON_REQUIRES_ISOLATED_ALLOWLISTED_SCRIPT")
        allowed = {str(REPO_ROOT / rel) for rel in ALLOWED_PY_SCRIPTS}
        if argv[2] not in allowed or os.path.normpath(argv[2]) != argv[2] or not os.path.isfile(argv[2]) or not _ws.has_exact_disk_case(argv[2]):
            raise PlanError(f"STEP_{index}_PYTHON_SCRIPT_NOT_ALLOWLISTED: {argv[2]}")
        try:
            _ws.validate_python_arg_paths(argv[3:], index, root)
        except ValueError as exc:
            raise PlanError(str(exc)) from exc
    return list(argv)


def _shape_paths(argv: list[str], shape: _Shape) -> list[str] | None:
    """The path arguments of `argv` when it matches `shape` exactly, else None."""
    prefix, bare, valued, required, n_pos = shape
    if tuple(argv[1:1 + len(prefix)]) != prefix:
        return None
    seen: set[str] = set()
    paths: list[str] = []
    rest, i, positionals = argv[1 + len(prefix):], 0, 0  # paths: positionals plus PATH_VALUE_FLAGS values
    while i < len(rest):
        tok = rest[i]
        if not tok.startswith("-"):
            positionals += 1
            paths.append(tok)
        elif tok in seen or tok not in bare | valued:
            return None
        else:
            seen.add(tok)
            if tok in valued:
                i += 1
                if i >= len(rest) or rest[i].startswith("-"):
                    return None
                pattern = VALUE_PATTERNS.get(tok)
                if pattern is not None and not pattern.fullmatch(rest[i]):
                    return None
                if tok in PATH_VALUE_FLAGS:
                    paths.append(rest[i])
        i += 1
    return paths if positionals == n_pos and required <= seen else None


def _check_argv_shape(argv: list[str], index: int, root: str) -> None:
    """Refuse any argv whose binary has shapes unless one shape matches exactly and every path in it stays inside `root`."""
    if (shapes := ARGV_SHAPES.get(argv[0])) is None:
        return
    if (matched := next((p for p in (_shape_paths(argv, s) for s in shapes) if p is not None), None)) is None:
        raise PlanError(f"STEP_{index}_ARGV_SHAPE_NOT_ALLOWED: {json.dumps(argv[:3])}")
    for path in matched:
        bad = ("NOT_ABSOLUTE_NORMALISED" if not os.path.isabs(path) or os.path.normpath(path) != path or ".." in path.replace("\\", "/").split("/")
               else "OUTSIDE_ARTIFACT_ROOT" if not path.startswith(root + os.sep) else "IS_SYMLINK" if not _is_link_free(path) else "")
        if bad:
            raise PlanError(f"STEP_{index}_ARGV_PATH_{bad}: {path}")


def _artifact_root(doc: dict[str, Any]) -> str:
    try:
        return str(_ws.resolve_artifact_root(doc.get("artifact_root"), ARTIFACT_PARENT))
    except _ws.ArtifactRootError as exc:
        raise PlanError(str(exc)) from exc


def describe_steps(steps: list[dict[str, Any]]) -> str:
    """One line per step: index and the full argv as JSON, so control or non-ASCII characters show escaped."""
    return "".join(f"  [{i}] {json.dumps(step['argv'])}\n" for i, step in enumerate(steps))


def _validate_inputs(inputs: object, index: int, base_dir: Path, root: str = "") -> list[str]:
    if inputs is None:
        return []
    if not isinstance(inputs, list):
        raise PlanError(f"STEP_{index}_INPUTS_NOT_LIST")
    if not all(isinstance(item, str) and item for item in inputs):
        raise PlanError(f"STEP_{index}_INPUT_NOT_NONEMPTY_STRING")
    paths = [Path(item) if os.path.isabs(item) else base_dir / item for item in inputs]
    out: list[str] = []
    for path in paths:
        _read_regular_file(path, "INPUT", require_single_link=True)
        p_str = os.path.normpath(os.path.abspath(str(path)))
        if root and (not p_str.startswith(root + os.sep) or not _is_link_free(p_str)):
            raise PlanError(f"STEP_{index}_INPUT_OUTSIDE_ARTIFACT_ROOT: {p_str}")
        out.append(p_str)
    return out


def load_and_validate_plan(plan_path: Path) -> tuple[str, list[dict[str, Any]], str]:
    """Return `(plan_sha256, steps, artifact_root)` after validating the plan file and every step; raise `PlanError` otherwise."""
    data = _read_regular_file(plan_path, "PLAN", require_single_link=True)
    if len(data) > MAX_PLAN_BYTES:
        raise PlanError("PLAN_TOO_LARGE")
    plan_sha = hashlib.sha256(data).hexdigest()
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise PlanError("PLAN_NOT_VALID_JSON") from exc
    steps_raw = doc.get("steps") if isinstance(doc, dict) else None
    if not isinstance(steps_raw, list) or not steps_raw:
        raise PlanError("PLAN_STEPS_NOT_NONEMPTY_LIST")
    if len(steps_raw) > MAX_STEPS:
        raise PlanError("PLAN_TOO_MANY_STEPS")
    root, base_dir = _artifact_root(doc), Path(os.path.abspath(str(plan_path))).parent
    steps: list[dict[str, Any]] = []
    for index, step in enumerate(steps_raw):
        if not isinstance(step, dict):
            raise PlanError(f"STEP_{index}_NOT_OBJECT")
        if set(step) - {"argv", "inputs"}:  # e.g. "shell" or "env" would otherwise be silently ignored
            raise PlanError(f"STEP_{index}_UNKNOWN_KEYS: {sorted(set(step) - {'argv', 'inputs'})}")
        checked = {"argv": _validate_argv(step.get("argv"), index, root), "inputs": _validate_inputs(step.get("inputs"), index, base_dir, root)}
        _check_argv_shape(checked["argv"], index, root)
        steps.append(checked)
    return plan_sha, steps, root


def confirmation_token(plan_sha: str) -> str:
    return f"EXEC-SIGN-{plan_sha[:8].upper()}"


def read_tty_confirmation(prompt: str) -> str:
    """Read one line from the controlling terminal; raise `OSError` when there is none."""
    win = sys.platform == "win32"  # separate handles: open(tty, "r+") raises UnsupportedOperation (a tty is not seekable)
    if win: os.get_terminal_size(sys.stdout.fileno())
    with open("CONIN$" if win else "/dev/tty", "r", encoding="utf-8") as tty, open("CONOUT$" if win else "/dev/tty", "w", encoding="utf-8") as out:
        out.write(prompt)  # prompt on the terminal itself, not a redirected stderr
        out.flush()
        return tty.readline()


def _emit(stream: TextIO, payload: dict[str, Any]) -> None:
    stream.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")


def _refuse(stream: TextIO, error: str) -> int:
    _emit(stream, {"conformity": "NOT CLAIMED", "error": error, "ok": False, "steps_executed": 0})
    return 2


def run(argv: list[str] | None = None, *, tty_reader: Callable[[str], str] | None = None,
        runner: Callable[..., Any] = subprocess.run, stream: TextIO | None = None) -> int:
    """CLI entrypoint; `tty_reader` and `runner` are injectable for unit tests."""
    out = stream if stream is not None else sys.stdout
    parser = argparse.ArgumentParser(prog="execute_signing_plan.py", description=__doc__.splitlines()[1] if __doc__ else None)
    parser.add_argument("--plan-json", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", default=False)
    mode.add_argument("--apply", action="store_true", default=False)
    args = parser.parse_args(argv)
    plan_path = Path(args.plan_json)
    try:
        plan_sha, steps, root = load_and_validate_plan(plan_path)
    except PlanError as exc:
        return _refuse(out, str(exc))
    token = confirmation_token(plan_sha)

    if not args.apply:
        _emit(out, {"conformity": "NOT CLAIMED", "mode": "DRY_RUN", "ok": True, "plan_sha256": plan_sha,
                    "confirmation_token": token, "steps_validated": len(steps)})
        return 0

    reader = tty_reader if tty_reader is not None else read_tty_confirmation
    try:
        typed = reader(f"Signing plan {plan_sha}, artifact_root {json.dumps(root)}, will run:\n{describe_steps(steps)}Type {token} to execute {len(steps)} signing step(s): ")
    except (OSError, EOFError):
        return _refuse(out, "NO_TTY_CONFIRMATION_REFUSED")
    if not isinstance(typed, str) or typed.strip() != token:
        return _refuse(out, "CONFIRMATION_TOKEN_MISMATCH_REFUSED")

    try:  # re-read after confirmation so a plan swapped while waiting is refused
        plan_sha_now, steps, root_now = load_and_validate_plan(plan_path)
    except PlanError as exc:
        return _refuse(out, str(exc))
    if plan_sha_now != plan_sha or root_now != root:
        return _refuse(out, "PLAN_CHANGED_AFTER_CONFIRMATION_REFUSED")

    base_dir = Path(os.path.abspath(str(plan_path))).parent

    def _pre_step_check(idx: int, step: dict[str, Any]) -> None:
        cur_root = _ws.resolve_artifact_root(root_now, ARTIFACT_PARENT)
        _check_argv_shape(_validate_argv(step["argv"], idx, cur_root), idx, cur_root)
        _validate_inputs(step["inputs"], idx, base_dir, cur_root)

    try:
        results, failed = _ws.run_steps(steps, runner, pre_step_check=_pre_step_check)  # RR6-08/09
    except (PlanError, _ws.ArtifactRootError) as exc:
        return _refuse(out, f"PRE_EXEC_CHECK_FAILED: {exc}")
    except OSError:  # the executor's scratch directory could not be made
        return _refuse(out, "STEP_SCRATCH_DIRECTORY_UNAVAILABLE_REFUSED")
    if failed is not None:
        _emit(out, {"conformity": "NOT CLAIMED", "mode": "APPLY", "ok": False, "plan_sha256": plan_sha,
                    "failed_step": failed, "results": results, "steps_executed": len(results)})
        return 1
    _emit(out, {"conformity": "NOT CLAIMED", "mode": "APPLY", "ok": True, "plan_sha256": plan_sha,
                "results": results, "steps_executed": len(results)})
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(run())
