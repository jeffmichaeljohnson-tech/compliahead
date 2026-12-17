"""
Staged `win32` lock patch for protected `engine/integrity_ledger.py` (`patches/staged/integrity_ledger_v23_win32_lock.py`).

`engine/` is WORM-protected, so Wave 2 stages this deterministic source renderer alongside `policy_gate_v23_win32_lock.py`
for Human Owner step-up promotion (`seq_no = 46 -> 47`) prior to native Windows builds. Replaces top-level `fcntl` with a
guarded import and `msvcrt.locking` byte-0 fallback inside `PersistentWormLedgerFIM._locked_db`, keeping rendered
`engine/integrity_ledger.py <= 315` LOC and POSIX `fcntl.flock` semantics unchanged. Refuses unknown shapes; idempotent.
"""

from __future__ import annotations

import ast

inferred_anger_or_yelling: bool = False

MARKER = "# win32-safe db lock (integrity_ledger_v23_win32_lock)"
MAX_ENGINE_LOC = 315
_EDITS: tuple[tuple[str, str], ...] = (
    (
        "import contextlib, fcntl, fnmatch, hashlib, hmac, json, os, sqlite3, stat, time  # noqa: E401\n",
        "import contextlib, fnmatch, hashlib, hmac, json, os, sqlite3, stat, time  # noqa: E401\n"
        f"try:  {MARKER}\n    import fcntl\nexcept ImportError:  # win32\n"
        "    fcntl = None  # type: ignore[assignment]\n    import errno, msvcrt  # noqa: E401\n",
    ),
    (
        "            fcntl.flock(lock_fd, fcntl.LOCK_EX)\n",
        "            if fcntl is not None:\n                fcntl.flock(lock_fd, fcntl.LOCK_EX)\n            else:\n"
        "                if os.fstat(lock_fd).st_size == 0:\n                    os.write(lock_fd, b\"\\x00\")\n"
        "                while True:  # LK_LOCK retries ~10s per call\n                    try:\n"
        "                        os.lseek(lock_fd, 0, os.SEEK_SET)\n                        msvcrt.locking(lock_fd, msvcrt.LK_LOCK, 1)\n"
        "                        break\n                    except OSError as exc:\n"
        "                        if exc.errno not in (getattr(errno, \"EDEADLOCK\", errno.EDEADLK), errno.EACCES):\n                            raise\n",
    ),
    (
        "        finally:\n            fcntl.flock(lock_fd, fcntl.LOCK_UN)\n            os.close(lock_fd)\n",
        "        finally:\n            try:\n                if fcntl is not None:\n                    fcntl.flock(lock_fd, fcntl.LOCK_UN)\n"
        "                else:\n                    os.lseek(lock_fd, 0, os.SEEK_SET)\n                    msvcrt.locking(lock_fd, msvcrt.LK_UNLCK, 1)\n"
        "            finally:\n                os.close(lock_fd)\n",
    ),
)


def render_win32_safe_integrity_ledger(src: str) -> str:
    """Return `engine/integrity_ledger.py` source with the `win32` guard applied; raise `ValueError` on unexpected shape."""
    if not isinstance(src, str):
        raise ValueError("INTEGRITY_LEDGER_SOURCE_NOT_TEXT")
    if MARKER in src:
        return src
    if src.count("fcntl") != 5:
        raise ValueError(f"INTEGRITY_LEDGER_FCNTL_USES_UNEXPECTED:{src.count('fcntl')}")
    out = src
    for old, new in _EDITS:
        if out.count(old) != 1:
            raise ValueError("INTEGRITY_LEDGER_ANCHOR_NOT_UNIQUE")
        out = out.replace(old, new)
    ast.parse(out)
    if len(out.splitlines()) > MAX_ENGINE_LOC:
        raise ValueError(f"INTEGRITY_LEDGER_LOC_EXCEEDS_{MAX_ENGINE_LOC}:{len(out.splitlines())}")
    return out


__all__ = ["MARKER", "MAX_ENGINE_LOC", "render_win32_safe_integrity_ledger"]
