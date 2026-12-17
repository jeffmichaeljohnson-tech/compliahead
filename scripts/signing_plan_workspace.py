"""
Artifact-root and step-environment rules for `scripts/execute_signing_plan.py` (`[W6-F07]`, re-review RR6-07 and RR6-09).

RR6-07: `resolve_artifact_root` accepts only an existing directory, given as its own absolute, normalised, link-free
realpath, at or under the workspace's `release-dist/` directory (gitignored; `compliahead-release.yml` stages its uploads
there), which must itself be link-free. So the root is never the workspace itself, `.nomos42_data`, `.git`,
`governance`, HOME, `/Users`, `/private`, `/System/Volumes/Data` or any path outside the workspace.
RR6-09: `make_scratch` creates a fresh owner-only directory under the fixed `/tmp` (never the caller's TMPDIR, which
`tempfile` would otherwise read), and `minimal_env` points HOME and TMPDIR inside it, so no caller value reaches a step;
`run_steps` runs the confirmed steps with that environment and removes the scratch directory afterwards.
Conformity: NOT CLAIMED.
"""

from __future__ import annotations

import os
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Any, Callable

ARTIFACT_PARENT_NAME = "release-dist"
# Defence in depth: the containment rule already excludes these, and the check stays if that rule is ever loosened.
REFUSED_ROOTS: frozenset[str] = frozenset({"/", "/Users", "/private", "/System/Volumes/Data", "/tmp", "/private/tmp", "/var", "/private/var"})
def _default_win32_scratch_parent() -> str:
    cand = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "Temp")
    return os.path.realpath(cand) if os.path.isdir(cand) else tempfile.gettempdir()


SCRATCH_PARENT = "/tmp" if os.name != "nt" else _default_win32_scratch_parent()
STEP_PATH = "/usr/bin:/bin"


class ArtifactRootError(ValueError):
    """Raised when a plan's `artifact_root` is not an allowed directory."""


def _refuse(reason: str) -> ArtifactRootError:
    return ArtifactRootError(f"PLAN_ARTIFACT_ROOT_INVALID: {reason}")


def has_exact_disk_case(path: str) -> bool:
    """True when every existing component of `path` matches exact directory case (no case-colliding siblings)."""
    if not path or not os.path.isabs(path):
        return False
    cur = Path(path).anchor or "/"
    for part in Path(path).parts[1:]:
        nxt = os.path.join(cur, part)
        try:
            entries = os.listdir(cur)
        except OSError:
            return False
        if not os.path.lexists(nxt):
            if any(e.casefold() == part.casefold() for e in entries):
                return False
            break
        if part not in entries:
            return False
        cur = nxt
    return True


def resolve_artifact_root(raw: object, artifact_parent: Path) -> str:
    """Return `raw` when it is a link-free, exact-case, 0700 directory at or under `artifact_parent`; raise otherwise."""
    if not isinstance(raw, str) or not raw or "\x00" in raw or not os.path.isabs(raw):
        raise _refuse("NOT_AN_ABSOLUTE_PATH_STRING")
    if os.path.normpath(raw) != raw:
        raise _refuse(f"NOT_NORMALISED_OR_HAS_SYMLINK_COMPONENT: {raw!r}")
    if not has_exact_disk_case(raw):
        raise _refuse(f"CASE_VARIANT_REFUSED: {raw!r}")
    resolved = os.path.realpath(raw)
    if resolved != raw:
        raise _refuse(f"NOT_NORMALISED_OR_HAS_SYMLINK_COMPONENT: {raw!r} resolves to {resolved!r}")
    if not os.path.isdir(resolved):
        raise _refuse(f"NOT_AN_EXISTING_DIRECTORY: {resolved!r}")
    if resolved in REFUSED_ROOTS or resolved == os.path.realpath(os.path.expanduser("~")):
        raise _refuse(f"SYSTEM_OR_HOME_DIRECTORY: {resolved!r}")
    if os.name == "posix":
        st = os.lstat(resolved)
        if st.st_uid != os.getuid() or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            raise _refuse(f"ARTIFACT_ROOT_NOT_OWNER_ONLY_0700: {resolved!r} mode={oct(stat.S_IMODE(st.st_mode))}")
    parent = str(artifact_parent)
    if not os.path.isabs(parent) or os.path.realpath(parent) != parent:
        raise _refuse(f"RELEASE_DIST_HAS_SYMLINK_COMPONENT: {parent!r}")
    if not has_exact_disk_case(parent):
        raise _refuse(f"CASE_VARIANT_REFUSED: {parent!r}")
    if resolved != parent and not resolved.startswith(parent + os.sep):
        raise _refuse(f"OUTSIDE_WORKSPACE_RELEASE_DIST: {resolved!r} is not under {parent!r}")
    return resolved


def make_scratch() -> str:
    """Create a fresh 0700 directory under `/tmp` with 0700 `home` and `tmp` subdirectories; return its realpath."""
    scratch = os.path.realpath(tempfile.mkdtemp(prefix="compliahead_sign_", dir=SCRATCH_PARENT))
    for sub in ("home", "tmp"):
        os.mkdir(os.path.join(scratch, sub), 0o700)
    return scratch


def minimal_env(scratch: str) -> dict[str, str]:
    """The only environment a step gets (RR6-03, RR6-09): PATH fixed, HOME and TMPDIR inside the executor's own scratch."""
    return {"PATH": STEP_PATH, "HOME": os.path.join(scratch, "home"), "TMPDIR": os.path.join(scratch, "tmp")}


def remove_scratch(scratch: str) -> None:
    shutil.rmtree(scratch, ignore_errors=True)


def validate_python_arg_paths(args: list[str], index: int, root: str) -> None:
    """Refuse python3 script args that look like paths unless they are normalised, link-free, exact-case and inside `root`."""
    for arg in args:
        if arg.startswith("/") or "/" in arg or "\\" in arg or ".." in arg.replace("\\", "/").split("/"):
            if (not root or not os.path.isabs(arg) or os.path.normpath(arg) != arg or not arg.startswith(root + os.sep)
                    or os.path.realpath(arg) != arg or not has_exact_disk_case(arg)):
                raise ValueError(f"STEP_{index}_PYTHON_ARG_PATH_INVALID: {arg}")
            if os.path.lexists(arg) and stat.S_ISREG((st := os.lstat(arg)).st_mode) and st.st_nlink != 1:
                raise ValueError(f"STEP_{index}_PYTHON_ARG_PATH_INVALID: {arg}")


def run_steps(
    steps: list[dict[str, Any]],
    runner: Callable[..., Any],
    *,
    pre_step_check: Callable[[int, dict[str, Any]], None] | None = None,
) -> tuple[list[dict[str, Any]], int | None]:
    """Run each step with `shell=False` and only `minimal_env(scratch)`; stop at the first non-zero exit code.

    Returns `(results, failed_index_or_None)`. The scratch directory is removed afterwards; an `OSError` while making it
    propagates before any step runs.
    """
    scratch = make_scratch()
    results: list[dict[str, Any]] = []
    try:
        for index, step in enumerate(steps):
            if pre_step_check is not None:
                pre_step_check(index, step)
            entry: dict[str, Any] = {"index": index, "argv0": step["argv"][0]}
            try:
                code = int(getattr(runner(step["argv"], shell=False, check=False, env=minimal_env(scratch)), "returncode", 1))
            except OSError as exc:  # e.g. binary absent on this host
                code, entry["error"] = 127, type(exc).__name__
            entry["returncode"] = code
            results.append(entry)
            if code != 0:
                return results, index
        return results, None
    finally:
        remove_scratch(scratch)


__all__ = ["ARTIFACT_PARENT_NAME", "ArtifactRootError", "has_exact_disk_case", "make_scratch", "minimal_env", "remove_scratch", "resolve_artifact_root", "run_steps", "validate_python_arg_paths"]
