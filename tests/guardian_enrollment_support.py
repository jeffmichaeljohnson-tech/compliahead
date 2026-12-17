"""Test support: stand in for the human who approves a guardian enrollment ticket at the TTY."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Callable
from unittest import mock

from engine.integrity_ledger import PersistentWormLedgerFIM

Post = Callable[[dict[str, Any]], tuple[int, dict[str, Any]]]


def enroll_with_tty_approval(post: Post, workspace: Path, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """POST once, approve the spooled ticket as `compliahead approve` would, then POST again carrying it."""
    code, body = post(payload)
    if code != 403 or "stepup_ticket_id" not in body:
        return code, body
    ticket = str(body["stepup_ticket_id"])
    with mock.patch("engine.stepup_review._now_ns", side_effect=lambda: time.time_ns() + 2_000_000_000):
        PersistentWormLedgerFIM(Path(workspace)).approve_stepup_ticket(ticket, str(body["semantic_target"]), 2000.0)
    return post({**payload, "stepup_ticket_id": ticket})
