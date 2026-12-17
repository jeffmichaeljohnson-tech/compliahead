"""
Verification Portal Enrollment, Quorum & Companion Receipt POST Routes (`apps/verification/portal_verify_routes.py`).

Extracted from `apps/verification/portal_server.py` so every module stays comfortably below the 380-LOC ceiling
while enforcing single-challenge multi-route non-replay (`[F-03]`) and outcome purpose/TTL metadata binding.
`/api/companion-receipt` (alias `/api/companion-optical`) unwraps `optical_token` (`CA1.`) or `zk_relay_envelope`
before popping the challenge, and binds a ticket-bound challenge to its pending step-up ticket's `diff_sha256`.
`mint_pinned_challenge` backs `GET /api/challenge?diff_sha256=` and `GET /api/challenge/optical-qr`.
"""

from __future__ import annotations

import hmac
import json
import re
import sqlite3
import time
import urllib.parse
from typing import Any

from apps.verification.biometric_quorum_engine import verify_multimodal_human_quorum
from apps.verification.cameraless_quorum import LIVENESS_PATH_CAMERALESS, verify_cameraless_quorum
from apps.verification.companion_receipt_verifier import verify_companion_receipt
from apps.verification.guardian_enrollment_gate import approve_command, guardian_key_sha256, require_enrollment_approval
from apps.verification.portal_handoff_routes import _optical_view, unwrap_companion_submission
from engine.integrity_ledger import PersistentWormLedgerFIM

inferred_anger_or_yelling: bool = False

_HEX64_RE: re.Pattern[str] = re.compile(r"[0-9a-f]{64}")
_LEDGER_ERRORS = (OSError, RuntimeError, ValueError, sqlite3.Error)


def _ticket_diff(portal: Any, ticket_id: str, ledger_cls: Any) -> str | None:
    """"" without a ticket or a ledger; the PENDING ticket's digest; None if not PENDING. A malformed digest raises (ledger error)."""
    if not ticket_id or not (portal._data_dir() / "worm_ledger.sqlite3").is_file():
        return ""
    got = next((r["diff_sha256"] for r in ledger_cls(portal.workspace_root).list_pending_tickets() if r["ticket_id"] == ticket_id), None)
    if got is not None and not (isinstance(got, str) and _HEX64_RE.fullmatch(got)):
        raise ValueError("TICKET_DIFF_SHA256_MALFORMED")
    return got


def mint_pinned_challenge(
    portal: Any, qs: dict[str, list[str]], resp_headers: dict[str, str], ledger_cls: Any = PersistentWormLedgerFIM
) -> tuple[int, dict[str, str], bytes]:
    """Mint via `/api/challenge`, pin `diff_sha256` (the pending ticket's, else `?diff_sha256=`), add `CA1P.` QR on `optical=1`."""
    json_hdrs = {**resp_headers, "Content-Type": "application/json"}
    want = str((qs.get("diff_sha256") or [""])[0])
    if want and not _HEX64_RE.fullmatch(want):
        return 400, json_hdrs, b'{"error":"INVALID_DIFF_SHA256"}'
    inner = urllib.parse.urlencode({k: qs[k][0] for k in ("semantic_target", "ticket_id") if qs.get(k)})
    status, hdrs, body = portal.dispatch_request("GET", f"/api/challenge?{inner}")
    if status != 200:
        return status, hdrs, body
    out = json.loads(body)
    ch, refusal = out["challenge"], ""
    try:
        ticket_diff = _ticket_diff(portal, str(ch.get("ticket_id", "")).strip(), ledger_cls)
    except _LEDGER_ERRORS as exc:
        ticket_diff, refusal = "", f"LEDGER_UNAVAILABLE:{type(exc).__name__}"
    refusal = refusal or ("TICKET_NOT_PENDING" if ticket_diff is None else "")
    if ticket_diff and want and not hmac.compare_digest(ticket_diff, want):
        refusal = "DIFF_SHA256_TICKET_MISMATCH"
    with portal._challenges_lock:  # a refused mint is withdrawn; a pinned one is pinned where the receipt pops it
        live = portal.active_challenges.pop(ch["challenge_b64url"], None) if refusal else portal.active_challenges.get(ch["challenge_b64url"])
        if live is not None and not refusal and (ticket_diff or want):
            live["diff_sha256"] = ch["diff_sha256"] = ticket_diff or want
    if refusal := refusal or ("" if live is not None else "CHALLENGE_EVICTED"):
        return (503 if refusal.startswith("LEDGER") else 409), json_hdrs, json.dumps({"error": refusal}).encode("utf-8")
    if str((qs.get("optical") or [""])[0]) == "1":
        out["optical"] = _optical_view(portal, ch["challenge_b64url"], {k: v for k, v in ch.items() if k != "confirm_code"})
    return 200, hdrs, json.dumps(out).encode("utf-8")


def _pop_unconsumed_challenge(portal: Any, ch_id: str) -> dict[str, Any] | None:
    with portal._challenges_lock:
        existing = portal.active_challenges.get(ch_id)
        if existing is None or existing.get("passkey_consumed") or existing.get("passkey_verified"):
            return None
        return portal.active_challenges.pop(ch_id, None)


def _refuse_receipt(status: int, reason: str, json_hdrs: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
    return status, json_hdrs, json.dumps({"receipt_verified": False, "reason": reason[:160], "worm_ticket_approved": False}).encode("utf-8")


def _handle_companion_receipt(
    portal: Any, payload: dict[str, Any], json_hdrs: dict[str, str], challenge_ttl_sec: float, ledger_cls: Any = PersistentWormLedgerFIM
) -> tuple[int, dict[str, str], bytes]:
    receipt, unwrap_status, unwrap_reason = unwrap_companion_submission(portal, payload)
    if receipt is None:
        return _refuse_receipt(unwrap_status, unwrap_reason, json_hdrs)
    # Pinned before the pop, so a guardian-store failure leaves the challenge unconsumed.
    try:
        portal._pin_guardians_beside_ledger()
    except (OSError, ValueError) as exc:
        return _refuse_receipt(503, f"GUARDIAN_STORE_UNAVAILABLE:{type(exc).__name__}", json_hdrs)
    ch_id = str(receipt.get("challenge_b64url", ""))
    with portal._challenges_lock:
        peek = dict(portal.active_challenges.get(ch_id) or {})
    try:  # looked up before the pop, so a ledger failure leaves the challenge unconsumed
        ticket_diff = _ticket_diff(portal, str(peek.get("ticket_id", "")).strip(), ledger_cls) if peek else ""
    except _LEDGER_ERRORS as exc:
        return _refuse_receipt(503, f"LEDGER_UNAVAILABLE:{type(exc).__name__}", json_hdrs)
    ticket_diff = ticket_diff or ""  # no PENDING row: nothing this receipt could approve, so it stays unbound
    if ticket_diff and peek.get("diff_sha256") and not hmac.compare_digest(str(peek["diff_sha256"]), ticket_diff):
        return _refuse_receipt(409, "DIFF_SHA256_TICKET_MISMATCH", json_hdrs)
    challenge = _pop_unconsumed_challenge(portal, ch_id)
    if challenge is None:
        return 400, json_hdrs, b'{"receipt_verified":false,"reason":"UNKNOWN_OR_REPLAYED_CHALLENGE"}'
    if ticket_diff and not challenge.get("diff_sha256"):
        challenge["diff_sha256"] = ticket_diff
    portal.handoff.discard_pairing_secret(ch_id)
    elapsed_s = time.monotonic() - float(challenge.get("issued_monotonic", 0.0))
    if elapsed_s > challenge_ttl_sec:
        return 403, json_hdrs, b'{"receipt_verified":false,"reason":"CHALLENGE_EXPIRED"}'
    result = verify_companion_receipt(receipt, challenge, portal.guardian_store, elapsed_s * 1000.0)
    portal.handoff.record_outcome(ch_id, "companion_receipt", bool(result["receipt_verified"]), str(result.get("reason", "")), semantic_target=str(challenge.get("semantic_target", "")),
                                  ticket_id=str(challenge.get("ticket_id", "")).strip(), diff_sha256=str(result.get("diff_sha256", "")),
                                  diff_sha256_server_pinned=result.get("diff_sha256_server_pinned") is True, sealed_at_mint=challenge.get("sealed_at_mint") is True)
    return (200 if result["receipt_verified"] else 403), json_hdrs, json.dumps(result).encode("utf-8")


def _handle_enroll_guardian(portal: Any, payload: dict[str, Any], json_hdrs: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
    cred_id = str(payload.get("credential_id", "")).strip()
    pub_pem = str(payload.get("public_key_spki_pem", ""))
    if not cred_id or not pub_pem:
        return 400, json_hdrs, b'{"error":"INVALID_GUARDIAN_ENROLLMENT"}'
    stepup_tkt = str(payload.get("stepup_ticket_id", "")).strip()
    try:
        refusal = require_enrollment_approval(portal.workspace_root, cred_id, guardian_key_sha256(pub_pem), stepup_tkt)
    except ValueError as exc:
        return 400, json_hdrs, json.dumps({"error": f"INVALID_GUARDIAN_ENROLLMENT:{exc}"}).encode("utf-8")
    except (RuntimeError, OSError) as exc:
        return 503, json_hdrs, json.dumps({"error": f"LEDGER_UNAVAILABLE:{type(exc).__name__}"}).encode("utf-8")
    if refusal is not None:
        return refusal[0], json_hdrs, json.dumps(refusal[1]).encode("utf-8")
    try:
        portal._pin_guardians_beside_ledger()
        rec = portal.guardian_store.enroll_guardian(
            credential_id=cred_id, public_key_spki_pem=pub_pem,
            guardian_label=str(payload.get("guardian_label", "Enrolled Hardware Biometric Key")), check_curve_point=True,
        )
    except ValueError as exc:
        return 400, json_hdrs, json.dumps({"error": f"INVALID_GUARDIAN_ENROLLMENT:{exc}"}).encode("utf-8")
    except OSError as exc:
        return 503, json_hdrs, json.dumps({"error": f"GUARDIAN_STORE_UNAVAILABLE:{type(exc).__name__}"}).encode("utf-8")
    return 200, json_hdrs, json.dumps({"enrolled": rec["credential_id"], "attestation_verified": False}).encode("utf-8")


def _handle_verify_quorum(
    portal: Any,
    hdrs: dict[str, str],
    payload: dict[str, Any],
    json_hdrs: dict[str, str],
    challenge_ttl_sec: float,
    ledger_cls: Any = PersistentWormLedgerFIM,
) -> tuple[int, dict[str, str], bytes]:
    ch_id = str(payload.get("challenge_b64url", ""))
    challenge = _pop_unconsumed_challenge(portal, ch_id)
    if challenge is None:
        return 400, json_hdrs, b'{"quorum_verified":false,"reason":"UNKNOWN_OR_REPLAYED_CHALLENGE"}'
    elapsed_s = time.monotonic() - float(challenge.get("issued_monotonic", 0.0))
    if elapsed_s > challenge_ttl_sec:
        return 403, json_hdrs, b'{"quorum_verified":false,"reason":"CHALLENGE_EXPIRED"}'

    ticket_id = str(challenge.get("ticket_id", "")).strip()
    semantic_target = str(challenge.get("semantic_target", ""))
    server_elapsed_ms = elapsed_s * 1000.0
    min_dwell = float(challenge.get("min_dwell_ms", 1500.0))
    if ticket_id and server_elapsed_ms < min_dwell:
        body = {
            "quorum_verified": False,
            "failed_gate": "SERVER_MONOTONIC_DWELL_GATE",
            "reason": f"SERVER_MONOTONIC_DWELL_BELOW_MINIMUM:{server_elapsed_ms:.1f}<{min_dwell}ms",
        }
        return 403, json_hdrs, json.dumps(body).encode("utf-8")

    norm_hdrs = {str(k).lower(): str(v) for k, v in hdrs.items()}
    sub_copy = dict(payload)
    telem = dict(sub_copy.get("client_telemetry")) if isinstance(sub_copy.get("client_telemetry"), dict) else {}
    if "user-agent" in norm_hdrs and not telem.get("user_agent"):
        telem["user_agent"] = norm_hdrs["user-agent"]
    sub_copy["client_telemetry"] = telem

    cameraless = sub_copy.get("liveness_path") == LIVENESS_PATH_CAMERALESS
    if cameraless:
        verdict = verify_cameraless_quorum(sub_copy, challenge, portal.rp_id, portal.origin, portal.guardian_store, server_elapsed_ms)
    else:
        verdict = verify_multimodal_human_quorum(
            submission=sub_copy, challenge=challenge, expected_rp_id=portal.rp_id, expected_origin=portal.origin, guardian_store=portal.guardian_store
        )
    detail = str(verdict.get("reason", ""))
    if cameraless:
        detail = "report only; no ticket approved" + (f"; {detail}" if detail else "")
    pin = str(challenge.get("diff_sha256") or "")  # a pinned quorum challenge carries its digest to the release ceremony (W3-GAP-01)
    portal.handoff.record_outcome(ch_id, "quorum", bool(verdict["quorum_verified"]), detail, str(verdict.get("liveness_tier", "")), semantic_target=semantic_target,
                                  ticket_id=ticket_id, diff_sha256=pin, diff_sha256_server_pinned=bool(pin), sealed_at_mint=challenge.get("sealed_at_mint") is True)
    db_file = portal._data_dir() / "worm_ledger.sqlite3"
    verdict["worm_ticket_approved"] = False
    if cameraless:
        verdict["ticket_approval"] = "REPORT_ONLY_CAMERALESS"
        if ticket_id:
            verdict["approve_command"] = approve_command(portal.workspace_root, ticket_id)
    if verdict["quorum_verified"] and ticket_id and db_file.is_file() and not cameraless:
        ledger = ledger_cls(portal.workspace_root)
        effective_dwell = min(float(verdict["human_dwell_ms"]), server_elapsed_ms)
        verdict["worm_ticket_approved_sig"] = ledger.approve_stepup_ticket(ticket_id, semantic_target, effective_dwell)
        verdict["worm_ticket_approved"] = True
    verdict["server_elapsed_ms"] = round(server_elapsed_ms, 1)
    verdict["server_dwell_enforced"] = bool(ticket_id)
    verdict["advisory_only"] = not ticket_id or cameraless
    return (200 if verdict["quorum_verified"] else 403), json_hdrs, json.dumps(verdict).encode("utf-8")


def dispatch_portal_verify_post(
    portal: Any,
    route: str,
    hdrs: dict[str, str],
    payload: dict[str, Any],
    resp_headers: dict[str, str],
    challenge_ttl_sec: float,
    ledger_cls: Any = PersistentWormLedgerFIM,
) -> tuple[int, dict[str, str], bytes] | None:
    json_hdrs = {**resp_headers, "Content-Type": "application/json"}
    if route == "/api/enroll-guardian":
        return _handle_enroll_guardian(portal, payload, json_hdrs)
    if route == "/api/verify-quorum":
        return _handle_verify_quorum(portal, hdrs, payload, json_hdrs, challenge_ttl_sec, ledger_cls=ledger_cls)
    if route in ("/api/companion-receipt", "/api/companion-optical"):
        return _handle_companion_receipt(portal, payload, json_hdrs, challenge_ttl_sec, ledger_cls=ledger_cls)
    return None


__all__ = ["dispatch_portal_verify_post", "mint_pinned_challenge"]
