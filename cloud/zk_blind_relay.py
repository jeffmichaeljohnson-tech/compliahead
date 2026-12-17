"""
CompliAhead Zero-Knowledge Blind Ciphertext Relay (`cloud/zk_blind_relay.py`).

Extracted from `cloud/zk_local_bridge.py` to enforce <= 380 LOC modularity and thread-safe
(`threading.RLock`) write-token binding, persistent replay tombstones, and DoS-proof eviction.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import re
import secrets
import threading
import time
from typing import Any

inferred_anger_or_yelling: bool = False

ZK_AEAD_ALG: str = "ECDH-P256-HKDF-AES256-CTR-HMAC-SHA256"
ALLOWED_ENVELOPE_KEYS: frozenset[str] = frozenset(
    {"v", "alg", "session_id", "seq_no", "iv_b64url", "ciphertext_b64url", "tag_b64url"}
)
REQUIRED_ENVELOPE_KEYS: frozenset[str] = frozenset(
    {"session_id", "seq_no", "iv_b64url", "ciphertext_b64url", "tag_b64url"}
)

_SAFE_ID_RE: re.Pattern[str] = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_\-]{0,127}\Z")
_B64URL_RE: re.Pattern[str] = re.compile(r"\A[A-Za-z0-9_\-]+\Z")
_SECRET_LEAK_RE: re.Pattern[str] = re.compile(
    r"(?:sk-[A-Za-z0-9_\-]{12,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|Bearer\s+\S+|PRIVATE" + r"\x20KEY)"
)


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64url_decode_strict(encoded: str) -> bytes:
    if not isinstance(encoded, str) or not encoded or not _B64URL_RE.fullmatch(encoded) or len(encoded) % 4 == 1:
        raise ValueError("INVALID_B64URL_ENCODING")
    raw = base64.urlsafe_b64decode((encoded + ("=" * ((4 - (len(encoded) % 4)) % 4))).encode("ascii"))
    if b64url_encode(raw) != encoded:
        raise ValueError("NON_CANONICAL_B64URL")
    return raw


def validate_zk_session_id(session_id: str) -> str:
    if not isinstance(session_id, str) or not _SAFE_ID_RE.fullmatch(session_id):
        raise ValueError("INVALID_ZK_SESSION_ID")
    if _SECRET_LEAK_RE.search(session_id):
        raise ValueError("SECRET_TOKEN_IN_SESSION_ID")
    return session_id


def _hash_write_token(token: str) -> str:
    if not isinstance(token, str) or not token:
        return ""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _coerce_finite_ts(now: float | None) -> float:
    if now is None:
        return time.time()
    if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(float(now)):
        raise ValueError("INVALID_RELAY_TIMESTAMP")
    return float(now)


class ZeroKnowledgeBlindRelay:
    """Cloud-side blind ciphertext relay storing ONLY opaque E2EE envelopes with persistent replay tombstones."""

    MAX_SESSIONS: int = 256
    MAX_TOMBSTONES: int = 4096
    MAX_SEQ_JUMP: int = 1024
    ENVELOPE_TTL_SEC: float = 600.0

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._sessions: dict[str, dict[str, Any]] = {}
        self._high_water_seq: dict[str, dict[str, Any]] = {}

    def _get_tombstone(self, sid: str) -> tuple[int, str]:
        entry = self._high_water_seq.get(sid)
        if entry is None:
            return 0, ""
        if isinstance(entry, int):
            return int(entry), ""
        return int(entry.get("seq_no", 0)), str(entry.get("write_token_sha256") or "")

    def _record_high_water(self, sid: str, seq_no: int, write_token_sha256: str = "") -> None:
        prev_seq, prev_wtok_sha = self._get_tombstone(sid)
        merged_seq = max(prev_seq, int(seq_no))
        merged_sha = prev_wtok_sha or write_token_sha256
        if sid in self._high_water_seq:
            del self._high_water_seq[sid]
        self._high_water_seq[sid] = {"seq_no": merged_seq, "write_token_sha256": merged_sha}
        while len(self._high_water_seq) > self.MAX_TOMBSTONES:
            del self._high_water_seq[next(iter(self._high_water_seq))]

    def _evict_expired(self, now_ts: float) -> None:
        for sid in [k for k, v in self._sessions.items() if (now_ts - float(v["updated_at"])) >= self.ENVELOPE_TTL_SEC]:
            rec = self._sessions[sid]
            self._record_high_water(sid, int(rec["last_seq_no"]), str(rec.get("write_token_sha256") or ""))
            del self._sessions[sid]

    def _ensure_capacity_for_new(self) -> None:
        while len(self._sessions) >= self.MAX_SESSIONS:
            oldest = next(iter(self._sessions))
            rec = self._sessions[oldest]
            self._record_high_water(oldest, int(rec["last_seq_no"]), str(rec.get("write_token_sha256") or ""))
            del self._sessions[oldest]

    def register_session(
        self,
        session_id: str,
        now: float | None = None,
        *,
        require_write_token: bool = False,
        write_token: str = "",
    ) -> dict[str, Any]:
        ts, sid = _coerce_finite_ts(now), validate_zk_session_id(session_id)
        provided_sha = _hash_write_token(write_token)
        with self._lock:
            self._evict_expired(ts)
            prev_seq, tomb_wtok_sha = self._get_tombstone(sid)
            if sid not in self._sessions:
                if tomb_wtok_sha:
                    if not provided_sha or not hmac.compare_digest(provided_sha, tomb_wtok_sha):
                        raise ValueError("SESSION_WRITE_TOKEN_MISMATCH")
                    self._ensure_capacity_for_new()
                    self._sessions[sid] = {
                        "last_seq_no": prev_seq,
                        "updated_at": ts,
                        "envelope": None,
                        "write_token_sha256": tomb_wtok_sha,
                    }
                    self._record_high_water(sid, prev_seq, tomb_wtok_sha)
                    return {"registered": True, "session_id": sid, "last_seq_no": prev_seq}
                if sid in self._high_water_seq and require_write_token:
                    raise ValueError("SESSION_ALREADY_REGISTERED")
                self._ensure_capacity_for_new()
                minted_wtok = secrets.token_urlsafe(24) if require_write_token else ""
                wtok_sha = _hash_write_token(minted_wtok) if minted_wtok else provided_sha
                self._sessions[sid] = {
                    "last_seq_no": prev_seq,
                    "updated_at": ts,
                    "envelope": None,
                    "write_token_sha256": wtok_sha,
                }
                self._record_high_water(sid, prev_seq, wtok_sha)
                out: dict[str, Any] = {"registered": True, "session_id": sid, "last_seq_no": prev_seq}
                if minted_wtok:
                    out["write_token"] = minted_wtok
                return out

            existing_sha = str(self._sessions[sid].get("write_token_sha256") or tomb_wtok_sha)
            if existing_sha:
                if not provided_sha or not hmac.compare_digest(provided_sha, existing_sha):
                    raise ValueError("SESSION_WRITE_TOKEN_MISMATCH")
            elif require_write_token:
                raise ValueError("SESSION_ALREADY_REGISTERED")
            self._sessions[sid]["updated_at"] = ts
            return {"registered": True, "session_id": sid, "last_seq_no": int(self._sessions[sid]["last_seq_no"])}

    def push_encrypted_envelope(
        self, envelope: dict[str, Any], now: float | None = None, *, write_token: str = ""
    ) -> dict[str, Any]:
        ts = _coerce_finite_ts(now)
        if not isinstance(envelope, dict):
            raise ValueError("ENVELOPE_OBJECT_REQUIRED")
        forbidden_keys = set(envelope.keys()) - ALLOWED_ENVELOPE_KEYS
        if forbidden_keys:
            raise ValueError(f"PLAINTEXT_OR_FORBIDDEN_RELAY_KEYS_REJECTED:{sorted(forbidden_keys)}")
        if not REQUIRED_ENVELOPE_KEYS.issubset(envelope.keys()):
            raise ValueError("INCOMPLETE_ENCRYPTED_ENVELOPE")
        sid, seq_no = validate_zk_session_id(envelope["session_id"]), envelope["seq_no"]
        if not isinstance(seq_no, int) or isinstance(seq_no, bool) or seq_no < 1:
            raise ValueError("INVALID_ENVELOPE_SEQ_NO")
        iv = b64url_decode_strict(envelope["iv_b64url"])
        ct = b64url_decode_strict(envelope["ciphertext_b64url"])
        tag = b64url_decode_strict(envelope["tag_b64url"])
        if len(iv) != 16 or len(tag) != 32 or not (2 <= len(ct) <= 16_384):
            raise ValueError("INVALID_CIPHERTEXT_DIMENSIONS")

        provided_sha = _hash_write_token(write_token)
        with self._lock:
            self._evict_expired(ts)
            min_allowed, tomb_wtok_sha = self._get_tombstone(sid)
            existing = self._sessions.get(sid)
            expected_sha = str(existing.get("write_token_sha256") or "") if existing else tomb_wtok_sha
            if not expected_sha and tomb_wtok_sha:
                expected_sha = tomb_wtok_sha
            if expected_sha and (not provided_sha or not hmac.compare_digest(provided_sha, expected_sha)):
                raise ValueError("SESSION_WRITE_TOKEN_MISMATCH")
            if existing is not None and not expected_sha and provided_sha:
                raise PermissionError("SESSION_WRITE_TOKEN_TAKEOVER_BLOCKED")
            floor_seq = max(min_allowed, int(existing["last_seq_no"]) if existing else 0)
            if seq_no <= floor_seq:
                raise ValueError(f"REPLAY_ATTACK_BLOCKED:seq_no={seq_no}")
            if seq_no > floor_seq + self.MAX_SEQ_JUMP:
                raise ValueError(f"SEQ_NO_JUMP_EXCEEDED:seq_no={seq_no}>max={floor_seq + self.MAX_SEQ_JUMP}")
            if existing is None:
                self._ensure_capacity_for_new()
            opaque_copy = {
                "v": int(envelope.get("v", 1)),
                "alg": str(envelope.get("alg", ZK_AEAD_ALG)),
                "session_id": sid,
                "seq_no": seq_no,
                "iv_b64url": envelope["iv_b64url"],
                "ciphertext_b64url": envelope["ciphertext_b64url"],
                "tag_b64url": envelope["tag_b64url"],
            }
            active_sha = expected_sha or provided_sha
            self._sessions[sid] = {
                "last_seq_no": seq_no,
                "updated_at": ts,
                "envelope": opaque_copy,
                "write_token_sha256": active_sha,
            }
            self._record_high_water(sid, seq_no, active_sha)
            return {"accepted": True, "session_id": sid, "seq_no": seq_no, "zero_source_code_retention": True}

    def poll_encrypted_envelope(self, session_id: str, now: float | None = None) -> dict[str, Any] | None:
        ts, sid = _coerce_finite_ts(now), validate_zk_session_id(session_id)
        with self._lock:
            self._evict_expired(ts)
            rec = self._sessions.get(sid)
            return dict(rec["envelope"]) if (rec and rec.get("envelope") is not None) else None
