"""
Nomos-42 Anti-Self-DoS Vendor Compliance API Ingestor (`vendor_compliance_api_ingestor.py` — `F36`).
- Polls / normalizes external AI vendor compliance feeds (OpenAI Compliance API, Anthropic Audit API,
  AWS CloudTrail Bedrock, Google Cloud Audit Logs) under a strict Token-Bucket Rate Limiter,
  exponential backoff with full jitter, `Retry-After` circuit breaker, and HTTPS-only transport check.
"""

from __future__ import annotations

import datetime
import email.utils
import hashlib
import math
import random
import re
import threading
import urllib.parse
from typing import Any


ALLOWED_VENDOR_COMPLIANCE_HOSTS: frozenset[str] = frozenset(
    {
        "api.openai.com",
        "api.anthropic.com",
        "bedrock-runtime.amazonaws.com",
        "cloudtrail.amazonaws.com",
        "logging.googleapis.com",
    }
)

_RETRY_AFTER_INT_RE = re.compile(r"\A[0-9]+\Z")


class TokenBucketRateGovernor:
    """Deterministic token-bucket rate governor preventing F36 self-DoS on vendor APIs."""

    MAX_RETRY_AFTER_SEC: float = 300.0

    def __init__(self, capacity: float = 10.0, refill_per_sec: float = 1.0) -> None:
        if isinstance(capacity, bool) or isinstance(refill_per_sec, bool):
            raise ValueError("TokenBucketRateGovernor rejects boolean numeric arguments")
        cap_f = float(capacity)
        ref_f = float(refill_per_sec)
        if not (math.isfinite(cap_f) and math.isfinite(ref_f)):
            raise ValueError("TokenBucketRateGovernor requires finite capacity and refill rate")
        self._lock = threading.RLock()
        self.capacity = max(1.0, cap_f)
        self.refill_per_sec = max(0.01, ref_f)
        self.tokens = self.capacity
        self.last_refill_sec = 0.0
        self.circuit_open_until_sec = 0.0

    def try_acquire(self, now_sec: float, cost: float = 1.0) -> dict[str, Any]:
        if isinstance(now_sec, bool) or isinstance(cost, bool):
            raise ValueError("TokenBucketRateGovernor rejects boolean numeric arguments")
        now_f = float(now_sec)
        cost_f = float(cost)
        if not (math.isfinite(now_f) and math.isfinite(cost_f)) or cost_f <= 0.0:
            raise ValueError("TokenBucketRateGovernor requires finite timestamp and strictly positive cost")
        with self._lock:
            if now_f < self.circuit_open_until_sec:
                return {
                    "allowed": False,
                    "reason": "F36_CIRCUIT_BREAKER_COOLING_DOWN",
                    "retry_in_sec": round(self.circuit_open_until_sec - now_f, 3),
                }
            if self.last_refill_sec > 0.0 and now_f > self.last_refill_sec:
                elapsed = now_f - self.last_refill_sec
                self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_per_sec)
            self.last_refill_sec = max(self.last_refill_sec, now_f)
            if self.tokens < cost_f:
                deficit = cost_f - self.tokens
                return {
                    "allowed": False,
                    "reason": "F36_TOKEN_BUCKET_THROTTLED",
                    "retry_in_sec": round(deficit / self.refill_per_sec, 3),
                }
            self.tokens -= cost_f
            return {"allowed": True, "remaining_tokens": round(self.tokens, 3)}

    @classmethod
    def _parse_retry_after_seconds(cls, header_val: str, now_f: float) -> float | None:
        if not isinstance(header_val, str):
            return None
        stripped = header_val.strip()
        if not stripped:
            return None
        if _RETRY_AFTER_INT_RE.fullmatch(stripped):
            return min(cls.MAX_RETRY_AFTER_SEC, float(int(stripped)))
        try:
            dt = email.utils.parsedate_to_datetime(stripped)
        except (TypeError, ValueError, IndexError, OverflowError):
            return None
        if dt is None:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        delta = dt.timestamp() - now_f
        return round(max(0.0, min(cls.MAX_RETRY_AFTER_SEC, delta)), 3)

    def record_http_429_or_503(
        self,
        now_sec: float,
        *,
        attempt: int,
        retry_after_header: str = "",
        deterministic_jitter_seed: int | None = None,
    ) -> float:
        """Apply integer or RFC 9110 HTTP-date `Retry-After` or full-jitter backoff without shortening active cooldown."""
        if isinstance(now_sec, bool) or isinstance(attempt, bool) or not isinstance(attempt, int):
            raise ValueError("Invalid backoff arguments")
        now_f = float(now_sec)
        if not math.isfinite(now_f):
            raise ValueError("Non-finite timestamp in record_http_429_or_503")
        parsed_wait = self._parse_retry_after_seconds(retry_after_header, now_f)
        if parsed_wait is not None:
            wait_sec = parsed_wait
        else:
            cap = min(60.0, float(2 ** max(0, min(attempt, 6))))
            rng = random.Random(deterministic_jitter_seed) if deterministic_jitter_seed is not None else random
            wait_sec = round(rng.uniform(0.5, max(1.0, cap)), 3)
        with self._lock:
            self.circuit_open_until_sec = max(self.circuit_open_until_sec, now_f + wait_sec)
        return wait_sec


class VendorComplianceAPIIngestor:
    """Validates endpoints, enforces F36 rate budgets, and normalizes vendor compliance audit records."""

    MAX_BATCH_EVENTS: int = 1000

    def __init__(self, governor: TokenBucketRateGovernor | None = None) -> None:
        self.governor = governor or TokenBucketRateGovernor(capacity=5.0, refill_per_sec=0.5)

    @staticmethod
    def validate_vendor_endpoint(endpoint_url: str) -> str:
        if not isinstance(endpoint_url, str) or any(ch in endpoint_url for ch in ("\r", "\n", "\x00", "\\")):
            raise PermissionError("S15_MALFORMED_VENDOR_ENDPOINT")
        parsed = urllib.parse.urlparse(endpoint_url)
        if parsed.scheme.lower() != "https":
            raise PermissionError(f"S15_TLS_REQUIRED_FOR_VENDOR_INGEST:{endpoint_url}")
        if parsed.username or parsed.password or parsed.fragment or "@" in parsed.netloc:
            raise PermissionError(f"S15_USERINFO_OR_FRAGMENT_FORBIDDEN:{endpoint_url}")
        if parsed.port not in (None, 443):
            raise PermissionError(f"S15_NON_STANDARD_TLS_PORT_FORBIDDEN:{parsed.port}")
        host = (parsed.hostname or "").lower()
        if host not in ALLOWED_VENDOR_COMPLIANCE_HOSTS:
            raise PermissionError(f"S15_UNPINNED_VENDOR_COMPLIANCE_HOST:{host}")
        return host

    def ingest_batch(
        self,
        *,
        endpoint_url: str,
        raw_events: list[dict[str, Any]],
        now_sec: float,
    ) -> dict[str, Any]:
        host = self.validate_vendor_endpoint(endpoint_url)
        if not isinstance(raw_events, list) or len(raw_events) > self.MAX_BATCH_EVENTS:
            raise ValueError("F36_INGEST_BATCH_SIZE_EXCEEDED")
        for ev in raw_events:
            if not isinstance(ev, dict):
                raise ValueError("F36_INVALID_VENDOR_EVENT_OBJECT")

        permit = self.governor.try_acquire(now_sec, cost=1.0)
        if not permit["allowed"]:
            return {"ingested": 0, "throttled": True, **permit}

        normalized = []
        for ev in raw_events:
            ev_id = str(ev.get("id") or ev.get("eventID") or "unknown")
            user_ident = ev.get("userIdentity") or {}
            ident_arn = user_ident.get("arn", "vendor:actor") if isinstance(user_ident, dict) else "vendor:actor"
            actor = str(ev.get("actor") or ident_arn)
            digest = hashlib.sha256(f"{host}|{ev_id}|{actor}".encode("utf-8")).hexdigest()
            normalized.append(
                {
                    "vendor_host": host,
                    "external_event_id": ev_id,
                    "actor": actor,
                    "measured_access_log_hash": digest,
                }
            )
        return {"ingested": len(normalized), "throttled": False, "records": normalized}
