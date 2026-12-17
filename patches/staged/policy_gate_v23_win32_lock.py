"""
Staged `win32` lock patch for protected `engine/policy_gate.py` (`patches/staged/policy_gate_v23_win32_lock.py`).

`engine/` is WORM-protected, so this lane does not edit it. `render_win32_safe_policy_gate(src)` returns patched source
an owner step-up ceremony may apply: the bare `import fcntl` becomes a guarded import with an `msvcrt` fallback, and
`_transition_lock` locks byte 0 with `msvcrt.locking` (and unlocks before close) when `fcntl` is absent. POSIX
behaviour is unchanged. The engine keeps zero `bootstrap` imports. Refuses unknown source shapes; idempotent.
"""

from __future__ import annotations

import ast

inferred_anger_or_yelling: bool = False

MARKER = "# win32-safe transition lock (policy_gate_v23_win32_lock)"
MAX_ENGINE_LOC = 380
_EDITS: tuple[tuple[str, str], ...] = (
    ("import fcntl\n", f"try:  {MARKER}\n    import fcntl\nexcept ImportError:  # win32\n    fcntl = None  # type: ignore[assignment]\n    import errno, msvcrt\n"),
    ("            fcntl.flock(fd, fcntl.LOCK_EX)\n            yield\n        finally:\n            os.close(fd)\n",
     "            if fcntl is not None:\n                fcntl.flock(fd, fcntl.LOCK_EX)\n            else:\n                while True:  # LK_LOCK retries for ~10 s per call\n"
     "                    try:\n                        os.lseek(fd, 0, os.SEEK_SET)\n                        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)\n"
     "                        break\n                    except OSError as exc:  # EDEADLOCK/EACCES: still held; others propagate\n"
     "                        if exc.errno not in (getattr(errno, \"EDEADLOCK\", errno.EDEADLK), errno.EACCES):\n                            raise\n"
     "            yield\n        finally:\n"
     "            try:\n                if fcntl is None:\n                    os.lseek(fd, 0, os.SEEK_SET)\n                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)\n"
     "            finally:\n                os.close(fd)\n"),
)


def render_win32_safe_policy_gate(src: str) -> str:
    """Return `engine/policy_gate.py` source with the `win32` guard applied; raise `ValueError` on any unexpected shape."""
    if not isinstance(src, str):
        raise ValueError("POLICY_GATE_SOURCE_NOT_TEXT")
    if MARKER in src:
        return src
    if src.count("fcntl") != 3:  # `import fcntl` + `fcntl.flock(fd, fcntl.LOCK_EX)`; any other use needs review
        raise ValueError(f"POLICY_GATE_FCNTL_USES_UNEXPECTED:{src.count('fcntl')}")
    out = src
    for old, new in _EDITS:
        if out.count(old) != 1:
            raise ValueError("POLICY_GATE_ANCHOR_NOT_UNIQUE")
        out = out.replace(old, new)
    ast.parse(out)
    if len(out.splitlines()) > MAX_ENGINE_LOC:
        raise ValueError(f"POLICY_GATE_LOC_EXCEEDS_{MAX_ENGINE_LOC}")
    return out


__all__ = ["MARKER", "render_win32_safe_policy_gate"]
