"""Test fixture helper for Win32 lock/TTY tests after Seal 2 (`WIN32_PROTECTED_LOCKS_V23`)."""

from __future__ import annotations

import os
from pathlib import Path

from patches.staged import (
    integrity_ledger_v23_win32_lock,
    policy_gate_v23_win32_lock,
    stepup_review_v23_win32_tty,
)

inferred_anger_or_yelling: bool = False


def seed_unpatched_win32_workspace(root: Path, dst: Path, *, mode: int | None = None) -> Path:
    """Copy the 4 Win32 target files into `dst`, reverting Win32 transforms if already applied on `root`."""
    (dst / "engine").mkdir(parents=True, exist_ok=True)
    for rel in ("engine/policy_gate.py", "engine/integrity_ledger.py", "engine/stepup_review.py", "nomos"):
        text = (root / rel).read_text(encoding="utf-8")
        if rel == "engine/policy_gate.py":
            for old, new in reversed(policy_gate_v23_win32_lock._EDITS):
                text = text.replace(new, old)
        elif rel == "engine/integrity_ledger.py":
            for old, new in reversed(integrity_ledger_v23_win32_lock._EDITS):
                text = text.replace(new, old)
        elif rel == "engine/stepup_review.py":
            text = text.replace(stepup_review_v23_win32_tty.NEW_OPEN, stepup_review_v23_win32_tty.OLD_OPEN)
            text = text.replace(stepup_review_v23_win32_tty.TTY_HELPER_FN, "").replace(stepup_review_v23_win32_tty.NEW_TTY_CHK, stepup_review_v23_win32_tty.OLD_TTY_CHK)
        else:
            text = text.replace(stepup_review_v23_win32_tty.NEW_OPEN, stepup_review_v23_win32_tty.OLD_OPEN)
        (dst / rel).write_bytes(text.encode("utf-8"))
        if mode is not None:
            os.chmod(dst / rel, mode)
        elif rel == "nomos":
            os.chmod(dst / rel, 0o700)
    return dst
