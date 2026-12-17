"""
Staged `win32` owner-TTY patch for protected `engine/stepup_review.py` and `nomos` (`patches/staged/stepup_review_v23_win32_tty.py`).

`engine/` and `nomos` are WORM-protected, so this lane does not edit them. The two pure functions below return source an
owner step-up ceremony may apply (`scripts/apply_win32_protected_locks.py --apply`): the single hardcoded
`open("/dev/tty", ...)` becomes `open("CONIN$" if sys.platform == "win32" else "/dev/tty", ...)`. POSIX behaviour is
unchanged. Each transform refuses unknown source shapes, requires a top-level `import sys`, AST-validates its output,
enforces the 380-line ceiling, and is idempotent (a second application returns its input unchanged).
"""

from __future__ import annotations

import ast

inferred_anger_or_yelling: bool = False

OLD_OPEN = 'open("/dev/tty", '
NEW_OPEN = 'open("CONIN$" if sys.platform == "win32" else "/dev/tty", '
OLD_TTY_CHK = "    if not sys.stdin.isatty():\n"
NEW_TTY_CHK = "    if not _is_console_tty():\n"
TTY_HELPER_ANCHOR = "def authorize_cli_governance_action("
TTY_HELPER_FN = (
    "def _is_console_tty() -> bool:\n"
    "    if not sys.stdin.isatty():\n"
    "        return False\n"
    '    if sys.platform != "win32":\n'
    "        return True\n"
    "    try:\n"
    "        os.get_terminal_size(sys.stdout.fileno())\n"
    "        return True\n"
    "    except (OSError, ValueError):\n"
    "        return False\n\n\n"
)
_BROKEN_TTY_HELPER_FN = TTY_HELPER_FN.replace(OLD_TTY_CHK, NEW_TTY_CHK, 1)
MAX_TARGET_LOC = 380


def _imports_sys(tree: ast.Module) -> bool:
    """A top-level `import sys` that binds the name `sys` (`import sys as s` would leave the patched `sys.platform` unbound)."""
    return any(isinstance(node, ast.Import) and any(a.name == "sys" and a.asname in (None, "sys") for a in node.names) for node in tree.body)


def _transform_tty_open(src: str, label: str) -> str:
    if not isinstance(src, str):
        raise ValueError(f"{label}_SOURCE_NOT_TEXT")
    tree = ast.parse(src)
    old_count, new_count = src.count(OLD_OPEN), src.count(NEW_OPEN)
    if old_count == 0 and new_count == 1:
        return src
    if old_count != 1 or new_count != 0:
        raise ValueError(f"{label}_TTY_OPEN_UNEXPECTED:{old_count}:{new_count}")
    if not _imports_sys(tree):
        raise ValueError(f"{label}_SYS_IMPORT_MISSING")
    out = src.replace(OLD_OPEN, NEW_OPEN)
    ast.parse(out)
    if len(out.splitlines()) > MAX_TARGET_LOC:
        raise ValueError(f"{label}_LOC_EXCEEDS_{MAX_TARGET_LOC}")
    return out


def transform_stepup_review_win32_tty(src: str) -> str:
    """Return `engine/stepup_review.py` source whose step-up prompt reads `CONIN$` on win32 and verifies a real console TTY."""
    out = _transform_tty_open(src, "STEPUP_REVIEW")
    if _BROKEN_TTY_HELPER_FN in out:
        out = out.replace(_BROKEN_TTY_HELPER_FN, "", 1)
    if TTY_HELPER_FN not in out and OLD_TTY_CHK in out and NEW_TTY_CHK not in out and TTY_HELPER_ANCHOR in out:
        out = out.replace(OLD_TTY_CHK, NEW_TTY_CHK, 1).replace(TTY_HELPER_ANCHOR, TTY_HELPER_FN + TTY_HELPER_ANCHOR, 1)
    ast.parse(out)
    if len(out.splitlines()) > MAX_TARGET_LOC:
        raise ValueError(f"STEPUP_REVIEW_LOC_EXCEEDS_{MAX_TARGET_LOC}")
    return out


def transform_nomos_win32_tty(src: str) -> str:
    """Return `nomos` CLI source whose approve/reject prompt reads `CONIN$` on win32; `ValueError` (or `SyntaxError`) otherwise."""
    return _transform_tty_open(src, "NOMOS_CLI")


__all__ = ["MAX_TARGET_LOC", "NEW_OPEN", "NEW_TTY_CHK", "OLD_OPEN", "OLD_TTY_CHK", "TTY_HELPER_FN", "transform_nomos_win32_tty", "transform_stepup_review_win32_tty"]
