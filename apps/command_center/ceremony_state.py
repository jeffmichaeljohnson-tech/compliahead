"""
OS Layer Live Release Ceremony State (`apps/command_center/ceremony_state.py`).

`GET /api/os-layer/snapshot` reports the live WORM anchor (`seq_no`, `merkle_root`, `chain_tip_hash`),
the active write lease, `tty_visible_text`-sanitized pending step-up tickets, the governance profile and
workspace drift from `verify_and_self_heal(auto_restore=False, fast_path=True)`.
`POST /api/os-layer/verify-release-snapshot` recomputes that state and answers `409`
`ARTIFACT_OR_POLICY_CHANGED` when the anchor, the Merkle root or the workspace file hashes moved during
review. `POST /api/os-layer/authorize-release` enforces purpose-bound (`PUBLISH_RELEASE`, empty `ticket_id`)
passkey/companion verification with monotonic TTL, HMAC Covenant binding, clean snapshot, and atomic consume.
`W3-GAP-01`: a companion receipt on a challenge minted after the first seal must be digest-pinned (`403
CEREMONY_UNPINNED_COMPANION_CHALLENGE`), and a pinned digest must equal the live workspace digest (`409 CEREMONY_DIGEST_MISMATCH`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import stat
import time
from collections import OrderedDict
from pathlib import Path
from typing import TYPE_CHECKING, Any

from apps.command_center.autopilot_detail_routes import (
    load_covenant_status,
    resolve_existing_fim_key_path,
)
from apps.command_center.passkey_routes import verify_hardware_passkey_post  # noqa: F401
from apps.verification.portal_server import CHALLENGE_TTL_SECONDS
from engine.integrity_ledger import PersistentWormLedgerFIM, derive_fim_hmac_key
from engine.policy_gate import PolicyGate
from engine.stepup_review import tty_visible_text

if TYPE_CHECKING:
    from apps.command_center.server import CommandCenterStudio

inferred_anger_or_yelling: bool = False

SNAPSHOT_ROUTE = "/api/os-layer/snapshot"
VERIFY_ROUTE = "/api/os-layer/verify-release-snapshot"
AUTHORIZE_ROUTE = "/api/os-layer/authorize-release"
CHANGED_CODE = "ARTIFACT_OR_POLICY_CHANGED"
MAX_LISTED = 25
MAX_CONSUMED_RELEASE_CHALLENGES = 500
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_LEDGER_ERRORS = (OSError, ValueError, PermissionError, KeyError, TypeError, RuntimeError, sqlite3.Error)


def _read_anchor(anchor_path: Path) -> dict[str, Any] | None:
    if not anchor_path.is_file() or anchor_path.is_symlink():
        return None
    try:
        data = json.loads(anchor_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or type(data.get("seq_no")) is not int or data["seq_no"] < 0:
        return None
    if not all(isinstance(data.get(k), str) and _HEX64.match(data[k]) for k in ("merkle_root", "chain_tip_hash")):
        return None
    return data


def _ticket_summary(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "ticket_id": tty_visible_text(row.get("ticket_id", ""))[:64],
        "created_ns": int(row.get("created_ns") or 0),
        "action_summary": tty_visible_text(row.get("action_summary", ""))[:240],
        "semantic_target": tty_visible_text(row.get("semantic_target", ""))[:96],
        "diff_sha256_prefix": tty_visible_text(row.get("diff_sha256", ""))[:16],
    }


def _workspace_digest(ledger: PersistentWormLedgerFIM) -> str:
    records = ledger._scan_workspace_records()
    files = sorted((rec["rel_path"], rec["sha256"]) for rec in records.values() if rec.get("kind") == "FILE")
    return hashlib.sha256(json.dumps(files, separators=(",", ":")).encode("utf-8")).hexdigest()


def _checkpoint_count(ledger: PersistentWormLedgerFIM) -> int:
    with ledger._locked_db() as conn:
        return int(conn.execute("SELECT COUNT(*) FROM worm_fim_checkpoints;").fetchone()[0])


def _governance_profile(workspace_root: Path, ledger: PersistentWormLedgerFIM) -> tuple[str | None, str]:
    try:
        return PolicyGate(workspace_root, ledger).get_active_profile(), "VERIFIED"
    except _LEDGER_ERRORS as exc:
        return None, f"UNAVAILABLE:{type(exc).__name__}"


def build_live_snapshot(workspace_root: Path) -> dict[str, Any]:
    """Collect live anchor, lease, ticket, profile and drift state without sealing or restoring anything."""
    data_dir = workspace_root / ".nomos42_data"
    anchor = _read_anchor(data_dir / "anchors" / "fim_anchor.json")
    out: dict[str, Any] = {
        "anchor_present": anchor is not None,
        "seq_no": anchor["seq_no"] if anchor else None,
        "merkle_root": anchor["merkle_root"] if anchor else None,
        "chain_tip_hash": anchor["chain_tip_hash"] if anchor else None,
        "sealed_checkpoint_count": 0,
        "active_write_lease": [],
        "pending_stepup_tickets": [],
        "pending_stepup_ticket_count": 0,
        "active_governance_profile": None,
        "governance_profile_status": "UNAVAILABLE:NO_LEDGER",
        "workspace_drift": True,
        "drift_alerts": ["RED_FLAG_LEDGER_MISSING"],
        "workspace_digest": None,
        "conformity_claimed": False,
        "timestamp_ns": time.time_ns(),
    }
    if not (data_dir / "worm_ledger.sqlite3").is_file():
        return out
    try:
        ledger = PersistentWormLedgerFIM(workspace_root)
        tickets = ledger.list_pending_tickets()
        out["sealed_checkpoint_count"] = _checkpoint_count(ledger)
        lease_state, lease_globs = ledger.get_active_lease_state()
        out["active_write_lease"] = [tty_visible_text(g) for g in lease_globs]
    except _LEDGER_ERRORS as exc:
        out["drift_alerts"] = [f"RED_FLAG_LEDGER_UNREADABLE:{type(exc).__name__}"]
        out["governance_profile_status"] = "UNAVAILABLE:LEDGER_UNREADABLE"
        return out
    lease_alerts = ["RED_FLAG_INVALID_OR_EXPIRED_WRITE_LEASE"] if lease_state == "LEASE_INVALID_OR_EXPIRED" else []
    out["pending_stepup_ticket_count"] = len(tickets)
    out["pending_stepup_tickets"] = [_ticket_summary(t) for t in tickets[:MAX_LISTED]]
    out["active_governance_profile"], out["governance_profile_status"] = _governance_profile(workspace_root, ledger)
    try:
        alerts = ledger.verify_and_self_heal(auto_restore=False, fast_path=True)
        out["workspace_digest"] = _workspace_digest(ledger)
    except _LEDGER_ERRORS as exc:
        alerts = [f"RED_FLAG_DRIFT_CHECK_FAILED:{type(exc).__name__}"]
    merged_alerts = lease_alerts + [a for a in alerts if a not in lease_alerts]
    out["workspace_drift"] = bool(merged_alerts)
    out["drift_alerts"] = [tty_visible_text(a)[:240] for a in merged_alerts[:MAX_LISTED]]
    return out


def _parse_expectations(payload: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    seq = payload.get("expected_seq_no")
    root = payload.get("expected_merkle_root")
    digest = payload.get("expected_workspace_digest")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        return None, "expected_seq_no must be a non-negative integer"
    if not isinstance(root, str) or not _HEX64.match(root):
        return None, "expected_merkle_root must be 64 lowercase hex characters"
    if digest is not None and (not isinstance(digest, str) or not _HEX64.match(digest)):
        return None, "expected_workspace_digest must be 64 lowercase hex characters when present"
    return {"seq_no": seq, "merkle_root": root, "workspace_digest": digest}, ""


def verify_release_snapshot(workspace_root: Path, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Compare review-time expectations against freshly recomputed live state."""
    expected, err = _parse_expectations(payload)
    if expected is None:
        return 400, {"allowed": False, "code": "INVALID_EXPECTED_SNAPSHOT", "detail": err}
    anchor_path = workspace_root / ".nomos42_data" / "anchors" / "fim_anchor.json"
    before = _read_anchor(anchor_path)
    live = build_live_snapshot(workspace_root)
    reasons: list[str] = []
    if not live["anchor_present"]:
        reasons.append("WORM_ANCHOR_MISSING")
    else:
        if live["seq_no"] != expected["seq_no"]:
            reasons.append("SEQ_NO_CHANGED")
        if live["merkle_root"] != expected["merkle_root"]:
            reasons.append("MERKLE_ROOT_CHANGED")
        if before != _read_anchor(anchor_path):
            reasons.append("ANCHOR_CHANGED_DURING_VERIFY")
    if live["workspace_drift"]:
        reasons.append("WORKSPACE_DRIFT")
    if expected["workspace_digest"] is None:
        if live["active_write_lease"]:
            reasons.append("WORKSPACE_DIGEST_REQUIRED_UNDER_ACTIVE_LEASE")
    elif live["workspace_digest"] != expected["workspace_digest"]:
        reasons.append("WORKSPACE_DIGEST_CHANGED")
    if reasons:
        return 409, {
            "allowed": False,
            "code": CHANGED_CODE,
            "reasons": reasons,
            "drift_alerts": live["drift_alerts"],
            "live_seq_no": live["seq_no"],
            "live_merkle_root": live["merkle_root"],
            "conformity_claimed": False,
        }
    return 200, {
        "allowed": True,
        "verified_merkle_root": live["merkle_root"],
        "seq_no": live["seq_no"],
        "chain_tip_hash": live["chain_tip_hash"],
        "workspace_digest": live["workspace_digest"],
        "pending_stepup_ticket_count": live["pending_stepup_ticket_count"],
        "conformity_claimed": False,
    }


def _consumed_release_store(portal: Any) -> OrderedDict[str, float]:
    store = getattr(portal, "_release_consumed_challenges", None)
    if not isinstance(store, OrderedDict):
        store = OrderedDict()
        setattr(portal, "_release_consumed_challenges", store)
    return store


def _refuse_release(code: str, status: int = 403) -> tuple[str, int, dict[str, Any]]:
    return "", status, {"allowed": False, "code": code, "error": code}


def _evaluate_release_challenge(
    portal: Any, ch_id: str, now_mono: float, ttl_sec: float
) -> tuple[str, int, dict[str, Any]]:
    consumed = _consumed_release_store(portal)
    if ch_id in consumed:
        return _refuse_release("CHALLENGE_ALREADY_CONSUMED_FOR_RELEASE")
    ch = portal.active_challenges.get(ch_id)
    if ch is not None:
        if str(ch.get("semantic_target", "")) != "PUBLISH_RELEASE" or bool(str(ch.get("ticket_id", "")).strip()):
            return _refuse_release("CHALLENGE_PURPOSE_MISMATCH")
        if ch.get("passkey_verified") is True:
            if (now_mono - float(ch.get("issued_monotonic", 0.0))) > ttl_sec:
                return _refuse_release("CHALLENGE_EXPIRED")
            return "HARDWARE_WEBAUTHN", 200, {}
    outcome = portal.handoff.get_outcome(ch_id)
    if (
        outcome is not None
        and outcome.get("status") == "VERIFIED"
        and "CAMERALESS" not in str(outcome.get("liveness_tier", "")).upper()
    ):
        if str(outcome.get("semantic_target", "")) != "PUBLISH_RELEASE" or bool(str(outcome.get("ticket_id", "")).strip()):
            return _refuse_release("CHALLENGE_PURPOSE_MISMATCH")
        v_mono = outcome.get("verified_monotonic")
        if isinstance(v_mono, bool) or not isinstance(v_mono, (int, float)) or not (0.0 <= (now_mono - float(v_mono)) <= ttl_sec):
            return _refuse_release("CHALLENGE_EXPIRED")
        return "COMPANION_QUORUM_VERIFIED", 200, {}
    return _refuse_release("PASSKEY_OR_COMPANION_VERIFICATION_REQUIRED")


def _pinned_digest_refusal(portal: Any, ch_id: str, mode: str, payload: dict[str, Any], live: str) -> tuple[int, dict[str, Any]] | None:
    """W3-GAP-01: a sealed-mint companion receipt, or any release whose caller sets `require_pinned_digest` (any value but
    false, 0 or null), must be digest-pinned; a pinned digest must equal the live workspace digest."""
    ch, outcome = portal.active_challenges.get(ch_id) or {}, portal.handoff.get_outcome(ch_id) or {}
    pinned_outcome = mode == "COMPANION_QUORUM_VERIFIED" and outcome.get("diff_sha256_server_pinned") is True
    pinned = str((outcome if pinned_outcome else ch if mode == "HARDWARE_WEBAUTHN" else {}).get("diff_sha256") or "")
    sealed_receipt = mode == "COMPANION_QUORUM_VERIFIED" and outcome.get("kind") == "companion_receipt" and outcome.get("sealed_at_mint") is True
    is_pinned = pinned_outcome or bool(pinned)
    if not is_pinned and (sealed_receipt or payload.get("require_pinned_digest") not in (None, False)):
        return _refuse_release("CEREMONY_UNPINNED_COMPANION_CHALLENGE")[1:]
    if is_pinned and not hmac.compare_digest(pinned.lower().encode("utf-8"), live.lower().encode("utf-8")):
        return _refuse_release("CEREMONY_DIGEST_MISMATCH", 409)[1:]
    return None


def authorize_release_ceremony(studio: "CommandCenterStudio", payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Verify purpose-bound passkey/companion challenge, HMAC Covenant, and clean WORM snapshot (`CLAUDE-P24-02`, `[F-03]`, `[F-06]`)."""
    ch_id = str(payload.get("challenge_b64url", "")).strip()
    if not ch_id:
        return 400, {"allowed": False, "code": "CHALLENGE_REQUIRED", "error": "CHALLENGE_REQUIRED"}
    portal = studio.portal
    with portal._challenges_lock:
        assurance_mode, chk_code, chk_err = _evaluate_release_challenge(portal, ch_id, time.monotonic(), CHALLENGE_TTL_SECONDS)
        if chk_code != 200:
            return chk_code, chk_err

    cov = load_covenant_status(studio.workspace_root)
    if not cov.get("signed"):
        return 403, {
            "allowed": False,
            "code": "COVENANT_SIGNATURE_REQUIRED",
            "error": "COVENANT_SIGNATURE_REQUIRED",
            "covenant_reason": cov.get("verification_reason", "UNSIGNED"),
        }

    snap_code, snap_body = verify_release_snapshot(studio.workspace_root, payload)
    if snap_code != 200:
        return snap_code, snap_body

    key_path = resolve_existing_fim_key_path(studio.workspace_root)
    try:  # missing, symlinked, non-regular, unreadable or wrong-length key: one refusal
        raw_k = key_path.read_bytes() if stat.S_ISREG(os.lstat(key_path).st_mode) else b""  # lstat: a symlink is not S_ISREG
    except OSError:
        raw_k = b""
    if len(raw_k) != 64:
        return 503, {"allowed": False, "code": "FIM_KEY_UNAVAILABLE", "error": "FIM_KEY_UNAVAILABLE"}
    hmac_key = derive_fim_hmac_key(raw_k[:32], raw_k[32:])

    with portal._challenges_lock:
        now_mono = time.monotonic()
        assurance_mode, re_code, re_err = _evaluate_release_challenge(portal, ch_id, now_mono, CHALLENGE_TTL_SECONDS)
        if re_code != 200:
            return re_code, re_err
        pin_refusal = _pinned_digest_refusal(portal, ch_id, assurance_mode, payload, str(snap_body.get("workspace_digest") or ""))
        if pin_refusal is not None:
            return pin_refusal
        consumed = _consumed_release_store(portal)
        consumed[ch_id] = now_mono
        # A marker leaves only once its outcome is past TTL too, so eviction cannot re-open a still-cached VERIFIED outcome.
        while len(consumed) > MAX_CONSUMED_RELEASE_CHALLENGES and now_mono - next(iter(consumed.values())) > 2 * CHALLENGE_TTL_SECONDS:
            consumed.popitem(last=False)
        portal.active_challenges.pop(ch_id, None)

    receipt_payload = {
        "assurance_mode": assurance_mode,
        "challenge_b64url": ch_id,
        "covenant_payload_sha256": cov["covenant_payload_sha256"],
        "seq_no": snap_body["seq_no"],
        "verified_merkle_root": snap_body["verified_merkle_root"],
        "workspace_digest": snap_body["workspace_digest"],
    }
    canonical = json.dumps(receipt_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_hmac = hmac.new(hmac_key, canonical, hashlib.sha256).hexdigest()
    return 200, {
        **snap_body,
        "assurance_mode": assurance_mode,
        "covenant_payload_sha256": cov["covenant_payload_sha256"],
        "server_receipt_hmac_sha256": sig_hmac,
    }


def dispatch_ceremony_get(studio: "CommandCenterStudio", route: str) -> tuple[int, dict[str, str], bytes] | None:
    if route == SNAPSHOT_ROUTE:
        return studio._safe_json(build_live_snapshot(studio.workspace_root))
    return None


def dispatch_ceremony_post(
    studio: "CommandCenterStudio", route: str, payload: dict[str, Any]
) -> tuple[int, dict[str, str], bytes] | None:
    if route == VERIFY_ROUTE:
        code, body = verify_release_snapshot(studio.workspace_root, payload)
        return studio._safe_json(body, code)
    if route == AUTHORIZE_ROUTE:
        code, body = authorize_release_ceremony(studio, payload)
        return studio._safe_json(body, code)
    return None


__all__ = [
    "AUTHORIZE_ROUTE", "CHANGED_CODE", "SNAPSHOT_ROUTE", "VERIFY_ROUTE", "authorize_release_ceremony", "build_live_snapshot",
    "dispatch_ceremony_get", "dispatch_ceremony_post", "verify_hardware_passkey_post", "verify_release_snapshot",
]
