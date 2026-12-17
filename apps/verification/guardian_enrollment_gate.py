"""
Guardian Enrollment Step-Up Gate (`apps/verification/guardian_enrollment_gate.py`).

Every guardian key, the first one included, is pinned only after a human approves a step-up ticket
bound to the SHA-256 of that key's DER bytes at a physical TTY (`compliahead approve`). Without this
gate, the first loopback client to POST `/api/enroll-guardian` on an empty store became the guardian,
and could then pass the quorum and approve tickets itself. Decision of 2026-10-31.

The ledger cannot expire or reject a ticket, so the cap on pending enrollment tickets counts only those spooled in
the last `ENROLLMENT_TICKET_WINDOW_NS`: it limits the rate, and unapproved tickets cannot block enrollment for good.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import os
import re
import shlex
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

from apps.verification.guardian_keystore import extract_p256_spki_coordinates
from engine.integrity_ledger import PersistentWormLedgerFIM

inferred_anger_or_yelling: bool = False

ENROLLMENT_SEMANTIC_TARGET = "enroll-guardian"
MAX_PENDING_ENROLLMENT_TICKETS = 8
ENROLLMENT_TICKET_WINDOW_NS = 15 * 60 * 1_000_000_000
_UNSAFE_TTY_CHARS = re.compile(r"[^A-Za-z0-9_.:=+/-]")
_LAUNCHER = Path(__file__).resolve().parents[2] / "compliahead"


def _is_posix_runtime() -> bool:
    return os.name == "posix"


def _approve_python_executable() -> str:
    """Return `sys.executable`, preferring a sibling `python3[.Y]` on POSIX when invoked as `python` or `Python`."""
    exe = sys.executable
    if not exe or not _is_posix_runtime():
        return exe
    p = Path(exe)
    if not p.is_absolute() or p.name.casefold() != "python":
        return exe
    search_dirs: list[tuple[Path, bool]] = [(p.parent, False)]
    prefix_bin = Path(sys.prefix) / "bin"
    if p.name == "Python" and prefix_bin.is_dir() and prefix_bin != p.parent:
        search_dirs.append((prefix_bin, True))
    names = (f"python{sys.version_info.major}.{sys.version_info.minor}", f"python{sys.version_info.major}")
    resolved_prefix = Path(sys.prefix).resolve()
    for d, allow_prefix_match in search_dirs:
        for name in names:
            cand = d / name
            try:
                if not (cand.is_file() and os.access(cand, os.X_OK)):
                    continue
                if os.path.samefile(cand, p) or (allow_prefix_match and cand.resolve().is_relative_to(resolved_prefix)):
                    return str(cand)
            except OSError:
                continue
    return exe


def approve_command(workspace_root: Path, ticket_id: str) -> str:
    """The command a human runs at a physical TTY to approve `ticket_id`; a checkout puts no `compliahead` on PATH.

    `ticket_id` can come from a challenge URL, so it is quoted: the line is pasted into a shell.
    """
    py = _approve_python_executable()
    argv = [py, "-I", str(_LAUNCHER)] if py and _LAUNCHER.is_file() else ["compliahead"]
    return f"COMPLIAHEAD_ROOT={shlex.quote(str(workspace_root))} {shlex.join(argv)} approve {shlex.quote(ticket_id)}"


def _approved_for_enrollment(ledger: PersistentWormLedgerFIM, ticket_id: str, key_sha256: str) -> bool:
    """`is_ticket_approved` checks the key hash and an HMAC over the target, not which target; require ours.

    Any loopback client of the REST gateway can spool a ticket with any hash and target, so a ticket a human
    approved for another purpose must not enroll a key. A failed read refuses.
    """
    if not ledger.is_ticket_approved(ticket_id, key_sha256):
        return False
    try:
        with contextlib.closing(sqlite3.connect(str(ledger.db_path), timeout=15.0)) as conn:
            row = conn.execute("SELECT semantic_target FROM stepup_approval_spool WHERE ticket_id = ?;", (ticket_id,)).fetchone()
    except sqlite3.Error:
        return False
    return bool(row) and str(row[0]).strip().casefold() == ENROLLMENT_SEMANTIC_TARGET


def guardian_key_sha256(public_key_spki_pem: str) -> str:
    """Validate the P-256 SPKI PEM, curve point included, and return the SHA-256 of its DER bytes."""
    extract_p256_spki_coordinates(public_key_spki_pem, check_curve_point=True)
    body = "".join(ln.strip() for ln in public_key_spki_pem.strip().splitlines()[1:-1])
    return hashlib.sha256(base64.b64decode(body, validate=True)).hexdigest()


def require_enrollment_approval(
    workspace_root: Path, credential_id: str, key_sha256: str, ticket_id: str, now_ns: int | None = None
) -> tuple[int, dict[str, Any]] | None:
    """Return None when `ticket_id` is approved for this key; otherwise the refusal naming the ticket to approve."""
    ledger = PersistentWormLedgerFIM(workspace_root)
    if ticket_id and _approved_for_enrollment(ledger, ticket_id, key_sha256):
        return None
    pending = [t for t in ledger.list_pending_tickets() if t["semantic_target"] == ENROLLMENT_SEMANTIC_TARGET]
    ticket = next((t["ticket_id"] for t in pending if t["diff_sha256"] == key_sha256), "")
    if not ticket:
        cutoff = (time.time_ns() if now_ns is None else now_ns) - ENROLLMENT_TICKET_WINDOW_NS
        recent = sum(1 for t in pending if int(t["created_ns"]) >= cutoff)
        if recent >= MAX_PENDING_ENROLLMENT_TICKETS:
            window_s = ENROLLMENT_TICKET_WINDOW_NS // 1_000_000_000
            return 429, {"error": "TOO_MANY_PENDING_ENROLLMENT_TICKETS", "pending_in_window": recent, "window_s": window_s}
        shown_id = _UNSAFE_TTY_CHARS.sub("?", credential_id)[:64]
        summary = f"Enroll guardian credential '{shown_id}' with P-256 key DER SHA-256 {key_sha256}."
        ticket = ledger.spool_stepup_ticket(summary, key_sha256, ENROLLMENT_SEMANTIC_TARGET)
    return 403, {
        "error": "GUARDIAN_ENROLLMENT_STEPUP_REQUIRED",
        "stepup_ticket_id": ticket,
        "semantic_target": ENROLLMENT_SEMANTIC_TARGET,
        "public_key_sha256": key_sha256,
        "approve_command": approve_command(workspace_root, ticket),
        "next_step": (
            "Run approve_command in a terminal, check its Diff SHA-256 equals public_key_sha256, "
            f"type {ENROLLMENT_SEMANTIC_TARGET} when asked, then enroll again."
        ),
    }


__all__ = [
    "ENROLLMENT_SEMANTIC_TARGET",
    "ENROLLMENT_TICKET_WINDOW_NS",
    "MAX_PENDING_ENROLLMENT_TICKETS",
    "approve_command",
    "guardian_key_sha256",
    "require_enrollment_approval",
]
