"""
Nomos-42 Step-Up Ticket Review, ScopedWriteLease, Authority Enrollment & GDPR Art. 17 Vault Helpers (`engine/stepup_review.py`).
Extracted so `engine/integrity_ledger.py` remains well below 380 LOC while preserving lazy-import Phase-8 bundle compatibility.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import secrets
import sqlite3
import sys
import time
import unicodedata
from typing import Any, Callable

from engine.ledger_verify import (
    AUTHORITY_ENROLLED_EVENT,
    LEASE_VALID,
    authority_message,
    canonical_json,
    lease_message,
    normalize_authority_pub,
    safe_chmod_if_needed,
    sign_with_authority,
    verify_authority_sig,
    write_authority_pub,
)

STEPUP_CLOSE_VERBS: dict[str, str] = {"APPROVE": "APPROVED", "REJECT": "REJECTED"}
TTY_ESCAPED_CATEGORIES: frozenset[str] = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp", "Zs"})


def _now_ns() -> int:
    return time.time_ns()


def tty_visible_text(value: object) -> str:
    """Render `value` for a terminal: backslash and every escaped-category code point become `\\xNN`/`\\uNNNN`/`\\UNNNNNNNN`."""
    out: list[str] = []
    for ch in str(value):
        cp = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == " " or unicodedata.category(ch) not in TTY_ESCAPED_CATEGORIES:
            out.append(ch)
        elif cp <= 0xFF:
            out.append(f"\\x{cp:02x}")
        elif cp <= 0xFFFF:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(f"\\U{cp:08x}")
    return "".join(out)


def _stepup_fields(verb: str, ticket_id: str, diff_sha256: object, semantic_target: object) -> tuple[str, str]:
    target_cf = str(semantic_target).strip().casefold()
    return f"{verb}|{ticket_id}|{diff_sha256}|{target_cf}", target_cf


def verify_stepup_sig(
    hmac_key: bytes, pub: dict[str, str] | None, verb: str, ticket_id: str, diff_sha256: object, semantic_target: object, sig_hex: object,
) -> bool:
    body, target_cf = _stepup_fields(verb, ticket_id, diff_sha256, semantic_target)
    exp = hmac.new(hmac_key, body.encode("utf-8"), hashlib.sha256).hexdigest()
    sig = str(sig_hex or "")
    if pub is None:
        return hmac.compare_digest(sig, exp)
    if len(sig) != 194 or sig[64] != ":" or not hmac.compare_digest(sig[:64], exp):
        return False
    msg = authority_message("STEPUP", pub.get("key_id", ""), verb, ticket_id, diff_sha256, target_cf)
    return verify_authority_sig(pub, msg, sig[65:])


def close_pending_stepup_ticket(
    conn: sqlite3.Connection,
    hmac_key: bytes,
    ticket_id: str,
    typed_token: str,
    dwell_ms: float | None,
    verb: str,
    pub: dict[str, str] | None = None,
    signer: Callable[[bytes], str] | None = None,
) -> tuple[str, str, float]:
    new_status = STEPUP_CLOSE_VERBS[verb]
    if dwell_ms is not None and (isinstance(dwell_ms, bool) or not isinstance(dwell_ms, (int, float)) or not math.isfinite(dwell_ms) or float(dwell_ms) < 1500.0):
        raise PermissionError("RF-APP-06_DWELL_TOO_SHORT: Minimum 1500ms human review dwell required")
    row = conn.execute("SELECT created_ns, diff_sha256, semantic_target, status FROM stepup_approval_spool WHERE ticket_id = ?;", (ticket_id,)).fetchone()
    if not row or row[3] != "PENDING":
        raise ValueError(f"Ticket {ticket_id} missing or not PENDING")
    spool_age_ms = (_now_ns() - int(row[0])) / 1_000_000.0
    effective_dwell = min(float(dwell_ms), spool_age_ms) if dwell_ms is not None else spool_age_ms
    if not math.isfinite(effective_dwell) or effective_dwell < 1500.0:
        raise PermissionError("RF-APP-06_DWELL_TOO_SHORT: Minimum 1500ms ledger spool age required")
    if not hmac.compare_digest(typed_token.strip().casefold(), str(row[2]).strip().casefold()):
        raise PermissionError("RF-APP-06_SEMANTIC_TOKEN_MISMATCH")
    body, target_cf = _stepup_fields(verb, ticket_id, row[1], row[2])
    sig = hmac.new(hmac_key, body.encode("utf-8"), hashlib.sha256).hexdigest()
    if pub is not None:
        sig = f"{sig}:{sign_with_authority(pub, signer, authority_message('STEPUP', pub.get('key_id', ''), verb, ticket_id, row[1], target_cf))}"
    conn.execute("BEGIN IMMEDIATE;")
    cur = conn.execute("UPDATE stepup_approval_spool SET status = ?, approval_sig_hex = ? WHERE ticket_id = ? AND status = 'PENDING';", (new_status, sig, ticket_id))
    if cur.rowcount != 1:
        conn.execute("ROLLBACK;")
        raise ValueError(f"Ticket {ticket_id} missing or not PENDING")
    conn.execute("COMMIT;")
    return sig, new_status, effective_dwell


def is_ticket_approved_in_spool(conn: sqlite3.Connection, hmac_key: bytes, ticket_id: str, diff_sha256: str, pub: dict[str, str] | None = None) -> bool:
    row = conn.execute("SELECT diff_sha256, semantic_target, status, approval_sig_hex FROM stepup_approval_spool WHERE ticket_id = ?;", (ticket_id,)).fetchone()
    if not row or row[2] != "APPROVED" or not row[3] or row[0] != diff_sha256:
        return False
    return verify_stepup_sig(hmac_key, pub, "APPROVE", ticket_id, row[0], row[1], row[3])


def is_diff_approved_in_spool(conn: sqlite3.Connection, hmac_key: bytes, diff_sha256: str, semantic_target: str, pub: dict[str, str] | None = None) -> bool:
    rows = conn.execute("SELECT ticket_id, diff_sha256, semantic_target, approval_sig_hex FROM stepup_approval_spool WHERE diff_sha256 = ? AND status = 'APPROVED';", (diff_sha256,)).fetchall()
    target_cf = semantic_target.strip().casefold()
    return any(sig_hex and str(sem_t).strip().casefold() == target_cf and verify_stepup_sig(hmac_key, pub, "APPROVE", tkt_id, d_sha, sem_t, sig_hex) for tkt_id, d_sha, sem_t, sig_hex in rows)


def has_existing_checkpoint_seal(ledger: Any) -> bool:
    if ledger.anchor_path.exists():
        return True
    with ledger._locked_db() as conn:
        return conn.execute("SELECT 1 FROM worm_fim_checkpoints LIMIT 1;").fetchone() is not None


def _is_ticket_approved_for_target(ledger: Any, ticket_id: str, diff_sha256: str, semantic_target: str) -> bool:
    if not ledger.is_ticket_approved(ticket_id, diff_sha256):
        return False
    with ledger._locked_db() as conn:
        row = conn.execute("SELECT semantic_target FROM stepup_approval_spool WHERE ticket_id = ?;", (ticket_id,)).fetchone()
    return bool(row and hmac.compare_digest(str(row[0]).strip().casefold(), semantic_target.strip().casefold()))


def _is_console_tty() -> bool:
    if not sys.stdin.isatty():
        return False
    if sys.platform != "win32":
        return True
    try:
        os.get_terminal_size(sys.stdout.fileno())
        return True
    except (OSError, ValueError):
        return False


def _assert_ticket_not_consumed(ledger: Any, ticket_id: str) -> None:
    """Reject already-consumed step-up tickets without burning valid tickets on failed attempts."""
    with ledger._locked_db() as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS stepup_ticket_consumptions ("
            "ticket_id TEXT PRIMARY KEY, consumed_ns INTEGER NOT NULL, diff_sha256 TEXT NOT NULL, semantic_target TEXT NOT NULL);"
        )
        if conn.execute("SELECT 1 FROM stepup_ticket_consumptions WHERE ticket_id = ?;", (ticket_id,)).fetchone() is not None:
            raise PermissionError(f"NOMOS_STEPUP_TICKET_REPLAY_BLOCKED [{tty_visible_text(ticket_id)}]: Ticket already consumed")


def consume_stepup_ticket(ledger: Any, ticket_id: str, diff_sha256: str, semantic_target: str) -> None:
    """Atomically record single-use consumption of an approved step-up ticket after the protected action succeeds."""
    with ledger._locked_db() as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS stepup_ticket_consumptions ("
            "ticket_id TEXT PRIMARY KEY, consumed_ns INTEGER NOT NULL, diff_sha256 TEXT NOT NULL, semantic_target TEXT NOT NULL);"
        )
        conn.execute("BEGIN IMMEDIATE;")
        if conn.execute("SELECT 1 FROM stepup_ticket_consumptions WHERE ticket_id = ?;", (ticket_id,)).fetchone() is not None:
            conn.execute("ROLLBACK;")
            raise PermissionError(f"NOMOS_STEPUP_TICKET_REPLAY_BLOCKED [{tty_visible_text(ticket_id)}]: Ticket already consumed")
        conn.execute(
            "INSERT INTO stepup_ticket_consumptions (ticket_id, consumed_ns, diff_sha256, semantic_target) VALUES (?, ?, ?, ?);",
            (ticket_id, _now_ns(), diff_sha256, semantic_target),
        )
        conn.execute("COMMIT;")


def authorize_cli_governance_action(ledger: Any, action_summary: str, diff_sha256: str, semantic_target: str, ticket_id: str = "") -> str:
    clean_tkt = ticket_id.strip()
    if clean_tkt:
        if _is_ticket_approved_for_target(ledger, clean_tkt, diff_sha256, semantic_target):
            _assert_ticket_not_consumed(ledger, clean_tkt)
            return clean_tkt
        raise PermissionError(f"NOMOS_STEPUP_TICKET_INVALID [{tty_visible_text(clean_tkt)}]: Ticket not approved for this CLI action")
    tkt_id = ledger.spool_stepup_ticket(action_summary, diff_sha256, semantic_target)
    if not _is_console_tty():
        raise PermissionError(f"NOMOS_TTY_STEPUP_REQUIRED [{tkt_id}]: Approve via './nomos approve {tkt_id}' at physical TTY")
    try:
        tty_in = open("CONIN$" if sys.platform == "win32" else "/dev/tty", "r", encoding="utf-8")
    except OSError as exc:
        raise PermissionError(f"NOMOS_TTY_STEPUP_REQUIRED [{tkt_id}]: Approve via './nomos approve {tkt_id}' at physical TTY ({exc})") from exc
    with tty_in:
        t = {k: tty_visible_text(v) for k, v in (("ticket_id", tkt_id), ("action_summary", action_summary), ("diff_sha256", diff_sha256), ("semantic_target", semantic_target))}
        sys.stdout.write(f"Step-Up Ticket: {t['ticket_id']}\nAction: {t['action_summary']}\nDiff SHA-256: {t['diff_sha256']}\nSemantic Target: {t['semantic_target']}\n")
        t0 = time.monotonic_ns()
        sys.stdout.write("Review above >= 1.5s, then type Semantic Target at physical TTY to confirm: ")
        sys.stdout.flush()
        typed = tty_in.readline().strip()
    ledger.approve_stepup_ticket(tkt_id, typed, (time.monotonic_ns() - t0) / 1_000_000.0)
    return tkt_id


def enroll_authority_on_ledger(ledger: Any, schema_sql: str, pub_doc: dict[str, Any], signer: Callable[[bytes], str]) -> dict[str, Any]:
    if ledger.authority_pub is not None or os.path.lexists(ledger.authority_pub_path):
        raise PermissionError("NOMOS_AUTHORITY_ALREADY_ENROLLED")
    pub = normalize_authority_pub(pub_doc)
    sign_with_authority(pub, signer, authority_message("ENROLL", pub["key_id"], ledger.workspace_root.as_posix()))
    with ledger._locked_db() as conn:
        sealed = conn.execute("SELECT 1 FROM worm_fim_checkpoints LIMIT 1;").fetchone() is not None
    if (sealed or ledger.anchor_path.exists()) and (alerts := ledger.verify_and_self_heal(auto_restore=False, fast_path=False)):
        raise PermissionError(f"NOMOS_AUTHORITY_ENROLL_REQUIRES_CLEAN_LEDGER: {alerts}")
    state, globs = ledger.get_active_lease_state()
    lease = json.loads(ledger.lease_path.read_text(encoding="utf-8")) if state == LEASE_VALID else None
    with ledger._locked_db() as conn:
        conn.executescript("BEGIN IMMEDIATE; DROP TRIGGER IF EXISTS trg_stepup_valid_transition;" + schema_sql + "COMMIT;")
    write_authority_pub(ledger.authority_pub_path, pub)
    prior_signer, ledger.authority_pub, ledger.authority_signer = ledger.authority_signer, pub, signer
    try:
        anchor = ledger.create_checkpoint(f"{AUTHORITY_ENROLLED_EVENT}:{pub['key_id']}")
    except BaseException:
        ledger.authority_pub_path.unlink(missing_ok=True)
        ledger.authority_pub, ledger.authority_signer = None, prior_signer
        raise
    if lease is not None:
        ledger.set_scoped_write_lease(globs, str(lease.get("label", "")), int(lease["expires_epoch"]) - int(time.time()))
    return anchor


def grant_scoped_write_lease(ledger: Any, allowed_globs: list[str], label: str, ttl_seconds: int = 7200) -> dict[str, Any]:
    data = {"label": label, "allowed_globs": sorted(set(allowed_globs)), "expires_epoch": int(time.time()) + ttl_seconds}
    payload: dict[str, Any] = dict(data)
    if ledger.authority_pub is not None:
        payload["lease_p256_sig"] = sign_with_authority(ledger.authority_pub, ledger.authority_signer, lease_message(ledger.authority_pub, data))
    payload["lease_hmac"] = hmac.new(ledger._hmac_key, canonical_json(payload), hashlib.sha256).hexdigest()
    ledger.lease_path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    safe_chmod_if_needed(ledger.lease_path, 0o600)
    ledger.append_audit_event("LEAD_GOVERNOR", "SCOPED_LEASE_GRANTED", {"label": label, "globs": payload["allowed_globs"]})
    return payload


def revoke_scoped_write_lease(ledger: Any) -> None:
    if ledger.lease_path.exists():
        ledger.lease_path.unlink()
        ledger.append_audit_event("LEAD_GOVERNOR", "SCOPED_LEASE_CLEARED", {})


def insert_stepup_ticket(ledger: Any, action_summary: str, diff_sha256: str, semantic_target: str) -> str:
    tkt_id = f"TKT-{secrets.token_hex(6).upper()}"
    with ledger._locked_db() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        conn.execute("INSERT INTO stepup_approval_spool (ticket_id, created_ns, action_summary, diff_sha256, semantic_target, status, approval_sig_hex) VALUES (?, ?, ?, ?, ?, 'PENDING', NULL);", (tkt_id, time.time_ns(), action_summary, diff_sha256, semantic_target))
        conn.execute("COMMIT;")
    return tkt_id


def store_subject_dek_in_vault(ledger: Any, subject_id: str, dek_bytes: bytes | None = None) -> bytes:
    key = dek_bytes or secrets.token_bytes(32)
    with ledger._locked_db() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        conn.execute("INSERT OR REPLACE INTO subject_dek_vault (subject_id, dek_bytes, created_ns) VALUES (?, ?, ?);", (subject_id, key, time.time_ns()))
        conn.execute("COMMIT;")
    return key


def shred_subject_dek_in_vault(ledger: Any, subject_id: str) -> None:
    with ledger._locked_db() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        conn.execute("UPDATE subject_dek_vault SET dek_bytes = zeroblob(32) WHERE subject_id = ?;", (subject_id,))
        conn.execute("DELETE FROM subject_dek_vault WHERE subject_id = ?;", (subject_id,))
        conn.execute("COMMIT;")
        if ledger.active_journal_mode == "WAL":
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        conn.execute("VACUUM;")
        tip = conn.execute("SELECT seq_no, chain_hash, merkle_root FROM worm_fim_checkpoints ORDER BY seq_no DESC LIMIT 1;").fetchone()
    if tip:
        ledger._write_signed_anchor(tip[0], tip[1], tip[2])
    ledger.append_audit_event("GDPR_CONTROLLER", "GDPR_ART17_DEK_SHREDDED", {"subject_ref_sha256": hashlib.sha256(subject_id.encode("utf-8")).hexdigest()[:16]})
