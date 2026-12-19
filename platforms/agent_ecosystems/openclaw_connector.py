"""
Nomos-42 OpenClaw (`ClawHub`) & Telegram Mini-App Approval Connector (`openclaw_connector.py`).
- Evaluates OpenClaw tool invocations via PolicyGate.
- Cryptographically verifies Telegram WebApp `initData` (`HMAC-SHA256("WebAppData", bot_token)`)
  with anti-replay `auth_date` window enforcement before approving spooled step-up tickets.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Iterable

from engine import ScanContext, WORKSPACE_ROOT
from engine.integrity_ledger import PersistentWormLedgerFIM
from engine.policy_gate import PolicyGate


class OpenClawGovernanceConnector:
    """OpenClaw runtime tool-call interceptor and Telegram Mini-App step-up verifier."""

    MAX_REPLAY_CACHE: int = 1024

    def __init__(
        self,
        workspace_root: Path | None = None,
        *,
        allowed_telegram_user_ids: Iterable[int | str] | None = None,
    ) -> None:
        self.workspace_root = Path(workspace_root or WORKSPACE_ROOT).resolve()
        self.ledger = PersistentWormLedgerFIM(self.workspace_root)
        self.gate = PolicyGate(self.workspace_root, self.ledger)
        self.skill_manifest_path = Path(__file__).resolve().parent / "clawhub_skill.yaml"
        self.mini_app_path = Path(__file__).resolve().parent / "telegram_mini_app.html"
        self._consumed_init_hashes: dict[str, int] = {}
        self._replay_lock = threading.Lock()
        self.allowed_telegram_user_ids: frozenset[str] | None = (
            frozenset(str(uid).strip() for uid in allowed_telegram_user_ids if str(uid).strip())
            if allowed_telegram_user_ids is not None
            else None
        )

    @staticmethod
    def canonical_init_data_digest(init_data_query: str) -> str:
        """Order/encoding-invariant replay digest: SHA-256(sorted data_check_string | lowercase hash)."""
        parsed = dict(urllib.parse.parse_qsl(init_data_query, keep_blank_values=True))
        provided_hash = str(parsed.pop("hash", "")).strip().lower()
        check_string = "\n".join(f"{k}={parsed[k]}" for k in sorted(parsed))
        return hashlib.sha256(f"{check_string}|{provided_hash}".encode("utf-8")).hexdigest()

    def verify_telegram_operator(self, init_data_query: str, bot_token: str, *, now_epoch: int | None = None) -> dict[str, str]:
        """Verify `initData` HMAC + freshness and enforce the optional Telegram `user.id` allowlist."""
        claims = self.verify_telegram_webapp_init_data(init_data_query, bot_token, now_epoch=now_epoch)
        if self.allowed_telegram_user_ids is not None:
            try:
                user_obj = json.loads(claims.get("user", "") or "{}")
            except ValueError as exc:
                raise PermissionError("TELEGRAM_INITDATA_INVALID_USER_JSON") from exc
            user_id = str(user_obj.get("id", "")).strip() if isinstance(user_obj, dict) else ""
            if not user_id or user_id not in self.allowed_telegram_user_ids:
                raise PermissionError("TELEGRAM_USER_NOT_ALLOWLISTED")
        return claims

    @staticmethod
    def verify_telegram_webapp_init_data(
        init_data_query: str,
        bot_token: str,
        *,
        max_age_seconds: int = 300,
        now_epoch: int | None = None,
    ) -> dict[str, str]:
        """Verify Telegram Mini-App `initData` per official WebAppData HMAC-SHA256 specification."""
        pairs = urllib.parse.parse_qsl(str(init_data_query or ""), keep_blank_values=True)
        if len({k for k, _ in pairs}) != len(pairs):
            raise PermissionError("TELEGRAM_INITDATA_DUPLICATE_KEYS")
        parsed = dict(pairs)
        provided_hash = parsed.pop("hash", "")
        if not provided_hash or not bot_token:
            raise PermissionError("TELEGRAM_INITDATA_MISSING_HASH_OR_TOKEN")
        try:
            auth_date = int(parsed.get("auth_date", "0") or "0")
        except ValueError as exc:
            raise PermissionError("TELEGRAM_INITDATA_INVALID_AUTH_DATE") from exc
        now_val = int(time.time()) if now_epoch is None else int(now_epoch)
        age = now_val - auth_date
        if auth_date <= 0 or age < -60 or age > max_age_seconds:
            raise PermissionError("TELEGRAM_INITDATA_EXPIRED_AUTH_DATE")
        data_check_string = "\n".join(f"{k}={parsed[k]}" for k in sorted(parsed))
        secret_key = hmac.new(b"WebAppData", bot_token.encode("utf-8"), hashlib.sha256).digest()
        expected_hash = hmac.new(secret_key, data_check_string.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(provided_hash.encode("utf-8", "surrogatepass"), expected_hash.encode("utf-8", "surrogatepass")):
            raise PermissionError("TELEGRAM_INITDATA_INVALID_HMAC")
        return parsed

    def intercept_openclaw_tool(
        self,
        capability: str,
        command_or_content: str,
        *,
        target_path: str = "",
        delegation_depth: int = 0,
    ) -> dict[str, Any]:
        ctx = ScanContext(
            action_type="OPENCLAW_TOOL",
            tool_name=capability,
            target_path=target_path,
            content_text=command_or_content,
            actor_id="openclaw:agent",
            delegation_depth=delegation_depth,
        )
        dec = self.gate.evaluate_context(ctx)
        ticket_id = ""
        if dec.requires_stepup:
            diff_sha = hashlib.sha256(f"{capability}|{target_path}|{command_or_content}".encode("utf-8")).hexdigest()
            ticket_id = self.ledger.spool_stepup_ticket(dec.stepup_reason, diff_sha, dec.semantic_target)
        return {
            "allowed": dec.allowed,
            "requires_stepup": dec.requires_stepup,
            "ticket_id": ticket_id,
            "semantic_target": dec.semantic_target,
            "finding_codes": [f.code for f in dec.findings],
        }

    def approve_via_telegram_mini_app(
        self,
        *,
        init_data_query: str,
        bot_token: str,
        ticket_id: str,
        typed_token: str,
        dwell_ms: float,
        now_epoch: int | None = None,
    ) -> dict[str, Any]:
        if isinstance(dwell_ms, bool):
            raise PermissionError("TELEGRAM_NON_FINITE_DWELL_MS")
        dwell_f = float(dwell_ms)
        if not math.isfinite(dwell_f):
            raise PermissionError("TELEGRAM_NON_FINITE_DWELL_MS")
        verified_claims = self.verify_telegram_operator(init_data_query, bot_token, now_epoch=now_epoch)
        replay_digest = self.canonical_init_data_digest(init_data_query)
        with self._replay_lock:
            if replay_digest in self._consumed_init_hashes:
                raise PermissionError("TELEGRAM_INITDATA_REPLAY_DETECTED")
            sig = self.ledger.approve_stepup_ticket(ticket_id, typed_token, dwell_f)
            while len(self._consumed_init_hashes) >= self.MAX_REPLAY_CACHE:
                del self._consumed_init_hashes[next(iter(self._consumed_init_hashes))]
            self._consumed_init_hashes[replay_digest] = int(time.time()) if now_epoch is None else int(now_epoch)
        return {
            "status": "APPROVED",
            "ticket_id": ticket_id,
            "telegram_user": verified_claims.get("user", "verified_operator"),
            "approval_sig_hex": sig,
        }

def _cli_main() -> int:
    import json
    import os
    os.umask(0o077)
    print(json.dumps({"connector": "openclaw", "conformity": "NOT CLAIMED"}))
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli_main())
