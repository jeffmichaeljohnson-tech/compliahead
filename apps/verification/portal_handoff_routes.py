"""
Verification Portal Cross-Device Handoff (`apps/verification/portal_handoff_routes.py`).

`?challenge_id=` peek so a device opening a QR link joins the challenge that was already minted, a status
endpoint the Studio polls, and `.pkpass` download. A peek never consumes the challenge. All links carry the
portal's loopback origin: another device reaches them only over a port forward.

`?challenge_id=<id>&optical=1` adds the zero-LAN `CA1P.` ISO/IEC 18004 pairing QR (no new GET path, so the
Studio's `_PORTAL_GET_ROUTES` allowlist forwards it unchanged) and a per-challenge pairing secret for the
blind-relay envelope. `confirm_code` is stripped from every peek. `unwrap_companion_submission` is the return
leg: it turns a `CA1.` optical token or a relay envelope back into the 7-key receipt before any challenge pop.
`GET /api/challenge/optical-qr` (and a mint with `?diff_sha256=`) mints a digest-pinned challenge plus its QR.
"""

from __future__ import annotations

import json
import secrets
import threading
import time
from collections import OrderedDict
from typing import Any

from apps.verification.optical_receipt_handoff import decode_optical_companion_token, encode_optical_pairing_challenge_qr
from cloud.zk_companion_relay import (
    AUTHENTICITY_REFUSALS,
    CompanionEnvelopeReplayCache,
    envelope_challenge_id,
    open_companion_receipt_envelope,
)

inferred_anger_or_yelling: bool = False

MAX_TRACKED_OUTCOMES = 500
MAX_CACHED_PASSES = 16
PKPASS_CONTENT_TYPE = "application/vnd.apple.pkpass"


class HandoffState:
    """Bounded in-memory outcomes and minted pass bytes for one portal process."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.outcomes: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.passes: OrderedDict[str, bytes] = OrderedDict()
        self.pairing_secrets: OrderedDict[str, str] = OrderedDict()
        self.envelope_replay_cache = CompanionEnvelopeReplayCache()

    def pairing_secret(self, challenge_b64url: str, create: bool = False) -> str | None:
        """16-byte base64url secret shared only over the optical QR; the blind relay never holds it."""
        with self._lock:
            found = self.pairing_secrets.get(challenge_b64url)
            if found is None and create:
                found = secrets.token_urlsafe(16)
                self.pairing_secrets[challenge_b64url] = found
                while len(self.pairing_secrets) > MAX_TRACKED_OUTCOMES:
                    self.pairing_secrets.popitem(last=False)
            return found

    def discard_pairing_secret(self, challenge_b64url: str) -> None:
        with self._lock:
            self.pairing_secrets.pop(challenge_b64url, None)

    def record_outcome(
        self,
        challenge_b64url: str,
        kind: str,
        verified: bool,
        detail: str,
        tier: str = "",
        semantic_target: str = "",
        ticket_id: str = "",
        diff_sha256: str = "",
        diff_sha256_server_pinned: bool = False,
        sealed_at_mint: bool = False,
    ) -> None:
        with self._lock:
            self.outcomes[challenge_b64url] = {
                "status": "VERIFIED" if verified else "REFUSED",
                "kind": kind,
                "detail": detail[:160],
                "liveness_tier": tier,
                "verified_monotonic": time.monotonic(),
                "semantic_target": str(semantic_target or ""),
                "ticket_id": str(ticket_id or ""),
                "diff_sha256": str(diff_sha256 or ""),
                "diff_sha256_server_pinned": diff_sha256_server_pinned is True,
                "sealed_at_mint": sealed_at_mint is True,
            }
            while len(self.outcomes) > MAX_TRACKED_OUTCOMES:
                self.outcomes.popitem(last=False)

    def get_outcome(self, challenge_b64url: str) -> dict[str, Any] | None:
        with self._lock:
            out = self.outcomes.get(challenge_b64url)
            return dict(out) if out is not None else None

    def store_pass(self, serial: str, data: bytes) -> None:
        with self._lock:
            self.passes[serial] = data
            while len(self.passes) > MAX_CACHED_PASSES:
                self.passes.popitem(last=False)

    def get_pass(self, serial: str) -> bytes | None:
        with self._lock:
            return self.passes.get(serial)


def unwrap_companion_submission(portal: Any, payload: dict[str, Any]) -> tuple[dict[str, Any] | None, int, str]:
    """Return (receipt, 200, "") or (None, status, reason) for a raw, `CA1.` optical, or relay-envelope submission."""
    has_token, has_env = "optical_token" in payload, "zk_relay_envelope" in payload
    if has_token and has_env:
        return None, 400, "AMBIGUOUS_COMPANION_WRAPPER"
    if has_token:
        try:
            return decode_optical_companion_token(payload["optical_token"]), 200, ""
        except ValueError as exc:
            return None, 400, f"MALFORMED_OPTICAL_TOKEN:{exc}"
    if not has_env:
        return payload, 200, ""
    envelope = payload["zk_relay_envelope"]
    try:
        ch_id = envelope_challenge_id(envelope)
    except ValueError as exc:
        return None, 400, f"MALFORMED_ZK_RELAY_ENVELOPE:{exc}"
    with portal._challenges_lock:
        active = ch_id in portal.active_challenges
    if not active:
        return None, 400, "UNKNOWN_OR_REPLAYED_CHALLENGE"
    secret = portal.handoff.pairing_secret(ch_id)
    if not secret:
        return None, 403, "ZK_RELAY_PAIRING_SECRET_UNKNOWN"
    try:
        return open_companion_receipt_envelope(envelope, secret, replay_cache=portal.handoff.envelope_replay_cache), 200, ""
    except ValueError as exc:
        return None, (403 if str(exc) in AUTHENTICITY_REFUSALS else 400), f"ZK_RELAY_ENVELOPE_REFUSED:{exc}"


def _optical_view(portal: Any, cid: str, joined: dict[str, Any]) -> dict[str, Any]:
    """Pairing QR with the relay secret when it fits (V6-L, or V9-L once `diff_sha256` is pinned); else without it."""
    secret = portal.handoff.pairing_secret(cid, create=True) or ""
    try:
        return {**encode_optical_pairing_challenge_qr(joined, secret), "zk_relay_pairing": True}
    except ValueError:
        portal.handoff.discard_pairing_secret(cid)
    try:
        return {**encode_optical_pairing_challenge_qr(joined), "zk_relay_pairing": False}
    except ValueError as exc:
        return {"error": str(exc)[:160], "zk_relay_pairing": False}


def dispatch_handoff_get(
    portal: Any, route: str, qs: dict[str, list[str]], resp_headers: dict[str, str]
) -> tuple[int, dict[str, str], bytes] | None:
    json_hdrs = {**resp_headers, "Content-Type": "application/json"}
    if route == "/api/challenge/optical-qr":
        route, qs = "/api/challenge", {**qs, "optical": ["1"]}
    if route == "/api/challenge" and not qs.get("challenge_id") and (qs.get("diff_sha256") or (qs.get("optical") or [""])[0] == "1"):
        from apps.verification.portal_verify_routes import mint_pinned_challenge  # lazy: that module imports this one
        return mint_pinned_challenge(portal, qs, resp_headers)
    if route == "/api/challenge" and qs.get("challenge_id"):
        cid = str(qs["challenge_id"][0])[:128]
        with portal._challenges_lock:
            challenge = portal.active_challenges.get(cid)
        if challenge is None:
            return 404, json_hdrs, b'{"error":"UNKNOWN_OR_CONSUMED_CHALLENGE"}'
        # A joining device gets the candidates but not the answer, which only the minting screen shows.
        joined = {k: v for k, v in challenge.items() if k != "confirm_code"}
        body_out: dict[str, Any] = {"challenge": joined, "csrf_token": portal.csrf_token, "joined_existing_challenge": True}
        if str((qs.get("optical") or [""])[0]) == "1":
            body_out["optical"] = _optical_view(portal, cid, joined)
        return 200, json_hdrs, json.dumps(body_out).encode("utf-8")
    if route == "/api/challenge-status":
        cid = str((qs.get("challenge_id") or [""])[0])[:128]
        outcome = portal.handoff.get_outcome(cid)
        if outcome is not None:
            body: dict[str, Any] = {"challenge_id": cid, **outcome}
        else:
            with portal._challenges_lock:
                pending = cid in portal.active_challenges
            body = {"challenge_id": cid, "status": "PENDING" if pending else "UNKNOWN"}
        return 200, json_hdrs, json.dumps(body).encode("utf-8")
    if route == "/api/wallet-pass.pkpass":
        serial = str((qs.get("serial") or [""])[0])[:64]
        data = portal.handoff.get_pass(serial)
        if data is None:
            return 404, json_hdrs, b'{"error":"UNKNOWN_PASS_SERIAL"}'
        safe_name = "".join(c for c in serial if c.isalnum() or c == "-") or "compliance"
        return (
            200,
            {**resp_headers, "Content-Type": PKPASS_CONTENT_TYPE, "Content-Disposition": f'attachment; filename="{safe_name}.pkpass"'},
            data,
        )
    return None


__all__ = ["HandoffState", "MAX_CACHED_PASSES", "MAX_TRACKED_OUTCOMES", "PKPASS_CONTENT_TYPE", "dispatch_handoff_get", "unwrap_companion_submission"]
