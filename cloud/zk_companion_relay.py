"""
CompliAhead End-to-End Encrypted Companion Receipt Envelope (`cloud/zk_companion_relay.py`).

Owns the 7-key `COMPLIAHEAD-COMPANION-V1` receipt shape contract (`apps/verification` imports it; `cloud` keeps
no import edge into `apps`) and the blind-relay envelope keyed by a pairing secret that travels only over the
portal's optical `CA1P.` QR: HKDF-SHA256 -> AES-256-CTR + HMAC-SHA256 Encrypt-then-MAC (`hmac.compare_digest`
before decrypting), 16 KiB cap, nonce replay cache. The opt-in relay client is outbound-only through
`cloud.https_transport_guard` (public DNS name, dial-time address pinning, TLS >= 1.2, no env proxy, no redirects), paced
by `TokenBucketRateGovernor`. An opened envelope proves only possession
of the pairing secret; `verify_companion_receipt` still judges the receipt, and nothing here approves a ticket.
"""

from __future__ import annotations

import hmac
import json
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from typing import Any

from cloud.https_transport_guard import HttpsTransportSecurityError, build_safe_https_opener, validate_public_https_url
from cloud.vendor_compliance_api_ingestor import TokenBucketRateGovernor
from cloud.zk_blind_relay import b64url_decode_strict, b64url_encode
from cloud.zk_crypto import aes256_ctr_crypt, compute_aead_tag, hkdf_sha256

inferred_anger_or_yelling: bool = False

COMPANION_RECEIPT_STR_KEYS: tuple[str, ...] = ("challenge_b64url", "credential_id", "ticket_id", "diff_sha256", "signature_b64url")
COMPANION_RECEIPT_INT_KEYS: tuple[str, ...] = ("selected_code", "dwell_ms")
COMPANION_RECEIPT_KEYS: frozenset[str] = frozenset(COMPANION_RECEIPT_STR_KEYS + COMPANION_RECEIPT_INT_KEYS)
MAX_RECEIPT_FIELD_CHARS = 512
COMPANION_ENVELOPE_ALG = "COMPLIAHEAD-COMPANION-ENV-V1-HKDF-SHA256-AES256-CTR-HMAC-SHA256"
COMPANION_ENVELOPE_VERSION = 1
MAX_ENVELOPE_BYTES = 16 * 1024
NONCE_BYTES = 16
REPLAY_TTL_SECONDS = 300.0
MAX_REPLAY_ENTRIES = 4096
ENVELOPE_KEYS: frozenset[str] = frozenset({"v", "alg", "challenge_b64url", "nonce_b64url", "ciphertext_b64url", "tag_b64url"})
_ENVELOPE_STR_KEYS: tuple[str, ...] = ("alg", "challenge_b64url", "nonce_b64url", "ciphertext_b64url", "tag_b64url")
# Refusals a caller reports as 403 (authenticity) rather than 400 (shape).
AUTHENTICITY_REFUSALS: frozenset[str] = frozenset({"ENVELOPE_AUTH_TAG_MISMATCH", "ENVELOPE_REPLAYED", "ENVELOPE_CHALLENGE_MISMATCH"})


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("COMPANION_JSON_DUPLICATE_KEY")
        out[key] = value
    return out


def _reject_constant(name: str) -> Any:
    raise ValueError("COMPANION_JSON_NON_FINITE_NUMBER")


def strict_json_object(raw: bytes) -> dict[str, Any]:
    """One UTF-8 JSON object: no duplicate keys, no NaN/Infinity, no unbounded nesting or digit strings."""
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant)
    except UnicodeDecodeError as exc:
        raise ValueError("COMPANION_JSON_NOT_UTF8") from exc
    except RecursionError as exc:
        raise ValueError("COMPANION_JSON_TOO_DEEP") from exc
    except ValueError as exc:
        own = str(exc).startswith("COMPANION_JSON_")
        raise ValueError(str(exc) if own else "COMPANION_JSON_INVALID") from exc
    if not isinstance(obj, dict):
        raise ValueError("COMPANION_JSON_NOT_OBJECT")
    return obj


def validate_companion_receipt_shape(receipt: Any) -> dict[str, Any]:
    """Exactly the 7 receipt keys with `str` / plain-`int` types, returned key-sorted; values stay unjudged."""
    if not isinstance(receipt, dict):
        raise ValueError("COMPANION_RECEIPT_NOT_OBJECT")
    keys = set(receipt)
    if keys != COMPANION_RECEIPT_KEYS:
        missing = ",".join(sorted(COMPANION_RECEIPT_KEYS - keys))
        extra = ",".join(sorted(str(k)[:32] for k in keys - COMPANION_RECEIPT_KEYS))[:120]
        raise ValueError(f"COMPANION_RECEIPT_KEYS_MISMATCH:missing={missing}:extra={extra}")
    for key in COMPANION_RECEIPT_STR_KEYS:
        if not isinstance(receipt[key], str) or len(receipt[key]) > MAX_RECEIPT_FIELD_CHARS:
            raise ValueError(f"COMPANION_RECEIPT_FIELD_NOT_STRING:{key}")
    for key in COMPANION_RECEIPT_INT_KEYS:
        if not isinstance(receipt[key], int) or isinstance(receipt[key], bool) or not -(2**63) <= receipt[key] < 2**63:
            raise ValueError(f"COMPANION_RECEIPT_FIELD_NOT_PLAIN_INT:{key}")
    return {key: receipt[key] for key in sorted(COMPANION_RECEIPT_KEYS)}


class CompanionEnvelopeReplayCache:
    """Bounded, TTL-expiring record of nonces from envelopes that already authenticated."""

    def __init__(self, ttl_seconds: float = REPLAY_TTL_SECONDS, max_entries: int = MAX_REPLAY_ENTRIES) -> None:
        self._lock = threading.Lock()
        self._seen: OrderedDict[str, float] = OrderedDict()
        self.ttl_seconds = float(ttl_seconds)
        self.max_entries = max(1, int(max_entries))

    def check_and_record(self, nonce_b64url: str) -> bool:
        """True when the nonce is new (and is now recorded); False on a replay inside the TTL."""
        now = time.monotonic()
        with self._lock:
            while self._seen and now - next(iter(self._seen.values())) > self.ttl_seconds:
                self._seen.popitem(last=False)
            if nonce_b64url in self._seen:
                return False
            self._seen[nonce_b64url] = now
            while len(self._seen) > self.max_entries:
                self._seen.popitem(last=False)
            return True


def _decode_pairing_secret(pairing_secret_b64: Any) -> bytes:
    try:
        secret = b64url_decode_strict(pairing_secret_b64)
    except ValueError as exc:
        raise ValueError("PAIRING_SECRET_INVALID") from exc
    if len(secret) < 16:
        raise ValueError("PAIRING_SECRET_TOO_SHORT")
    return secret


def _keys_and_aad(secret: bytes, nonce: bytes, challenge: str) -> tuple[bytes, bytes, bytes]:
    info = b"compliahead-companion-envelope-v1|" + challenge.encode("utf-8")
    okm = hkdf_sha256(secret, salt=nonce, info=info, length=64)
    return okm[:32], okm[32:], f"{COMPANION_ENVELOPE_ALG}|v{COMPANION_ENVELOPE_VERSION}|{challenge}".encode("utf-8")


def seal_companion_receipt_envelope(receipt_dict: dict[str, Any], pairing_secret_b64: str, *, nonce: bytes | None = None) -> dict[str, Any]:
    """Envelope-encrypt one 7-key receipt; its cleartext `challenge_b64url` is bound into the MAC as AAD."""
    receipt = validate_companion_receipt_shape(receipt_dict)
    challenge = receipt["challenge_b64url"]
    if not challenge or len(challenge) > 128:
        raise ValueError("ENVELOPE_CHALLENGE_INVALID")
    secret = _decode_pairing_secret(pairing_secret_b64)
    iv = secrets.token_bytes(NONCE_BYTES) if nonce is None else bytes(nonce)
    if len(iv) != NONCE_BYTES:
        raise ValueError("ENVELOPE_NONCE_INVALID")
    enc_key, mac_key, aad = _keys_and_aad(secret, iv, challenge)
    ciphertext = aes256_ctr_crypt(json.dumps(receipt, separators=(",", ":"), ensure_ascii=True).encode("utf-8"), enc_key, iv)
    envelope = {
        "v": COMPANION_ENVELOPE_VERSION,
        "alg": COMPANION_ENVELOPE_ALG,
        "challenge_b64url": challenge,
        "nonce_b64url": b64url_encode(iv),
        "ciphertext_b64url": b64url_encode(ciphertext),
        "tag_b64url": b64url_encode(compute_aead_tag(mac_key, aad, iv, ciphertext)),
    }
    if len(json.dumps(envelope)) > MAX_ENVELOPE_BYTES:
        raise ValueError("ENVELOPE_TOO_LARGE")
    return envelope


def envelope_challenge_id(envelope_dict: Any) -> str:
    """The cleartext challenge id a portal uses to look up the pairing secret before opening."""
    challenge = envelope_dict.get("challenge_b64url") if isinstance(envelope_dict, dict) else None
    if not isinstance(challenge, str) or not challenge or len(challenge) > 128:
        raise ValueError("ENVELOPE_MALFORMED")
    return challenge


def open_companion_receipt_envelope(
    envelope_dict: Any, pairing_secret_b64: str, *, replay_cache: CompanionEnvelopeReplayCache | None = None
) -> dict[str, Any]:
    """Check shape, authenticate (constant time), refuse replays, decrypt, and return the 7-key receipt."""
    if not isinstance(envelope_dict, dict) or set(envelope_dict) != ENVELOPE_KEYS:
        raise ValueError("ENVELOPE_MALFORMED")
    if not all(isinstance(envelope_dict[k], str) for k in _ENVELOPE_STR_KEYS):
        raise ValueError("ENVELOPE_MALFORMED")
    if sum(len(envelope_dict[k]) for k in _ENVELOPE_STR_KEYS) > MAX_ENVELOPE_BYTES:
        raise ValueError("ENVELOPE_TOO_LARGE")
    version = envelope_dict["v"]
    if isinstance(version, bool) or version != COMPANION_ENVELOPE_VERSION or envelope_dict["alg"] != COMPANION_ENVELOPE_ALG:
        raise ValueError("ENVELOPE_UNSUPPORTED_ALGORITHM")
    challenge = envelope_challenge_id(envelope_dict)
    try:
        iv, ciphertext, tag = (b64url_decode_strict(envelope_dict[k]) for k in ("nonce_b64url", "ciphertext_b64url", "tag_b64url"))
    except ValueError as exc:
        raise ValueError("ENVELOPE_MALFORMED") from exc
    if len(iv) != NONCE_BYTES or len(tag) != 32 or not ciphertext:
        raise ValueError("ENVELOPE_MALFORMED")
    enc_key, mac_key, aad = _keys_and_aad(_decode_pairing_secret(pairing_secret_b64), iv, challenge)
    if not hmac.compare_digest(tag, compute_aead_tag(mac_key, aad, iv, ciphertext)):
        raise ValueError("ENVELOPE_AUTH_TAG_MISMATCH")
    if replay_cache is not None and not replay_cache.check_and_record(envelope_dict["nonce_b64url"]):
        raise ValueError("ENVELOPE_REPLAYED")
    receipt = validate_companion_receipt_shape(strict_json_object(aes256_ctr_crypt(ciphertext, enc_key, iv)))
    if receipt["challenge_b64url"] != challenge:
        raise ValueError("ENVELOPE_CHALLENGE_MISMATCH")
    return receipt


def validate_relay_url(relay_url: str) -> str:
    """`cloud.https_transport_guard` policy with no query: public `https://` DNS name, port 443, no credentials or fragment."""
    try:
        return validate_public_https_url(str(relay_url or "").strip()).rstrip("/")
    except HttpsTransportSecurityError as exc:
        raise ValueError(f"ZK_RELAY_URL_MUST_BE_HTTPS:{exc}") from exc


class CompanionRelayClient:
    """Opt-in outbound-only relay client: POST an envelope, GET the envelope stored for a challenge."""

    def __init__(self, relay_url: str, *, enabled: bool = False, governor: TokenBucketRateGovernor | None = None, timeout_sec: float = 10.0) -> None:
        self.enabled = enabled is True
        self.relay_url = validate_relay_url(relay_url)
        self.governor = governor or TokenBucketRateGovernor(capacity=5.0, refill_per_sec=0.5)
        self.timeout_sec = max(1.0, min(30.0, float(timeout_sec)))
        self._lock = threading.Lock()
        self._attempt = 0
        self._opener = build_safe_https_opener()  # ProxyHandler({}): *_PROXY env vars are ignored; redirects refused

    def _request(self, method: str, challenge: str, body: bytes | None) -> dict[str, Any]:
        if not self.enabled:
            raise PermissionError("ZK_RELAY_CLIENT_DISABLED")
        now = time.monotonic()
        gate = self.governor.try_acquire(now)
        if not gate.get("allowed"):
            return {"sent": False, "reason": str(gate.get("reason", "")), "retry_in_sec": gate.get("retry_in_sec")}
        url = validate_relay_url(f"{self.relay_url}/v1/companion-envelopes/{urllib.parse.quote(challenge, safe='')}")
        req = urllib.request.Request(url, data=body, method=method, headers={"Content-Type": "application/json"})
        try:
            with self._opener.open(req, timeout=self.timeout_sec) as resp:
                raw, status = resp.read(MAX_ENVELOPE_BYTES + 1), int(resp.status)
        except urllib.error.HTTPError as exc:
            exc.close()
            if exc.code not in (429, 503):
                return {"sent": False, "reason": f"ZK_RELAY_HTTP_{exc.code}"}
            with self._lock:
                self._attempt += 1
                attempt = self._attempt
            retry_after = str(exc.headers.get("Retry-After", "")) if exc.headers else ""
            wait = self.governor.record_http_429_or_503(now, attempt=attempt, retry_after_header=retry_after)
            return {"sent": False, "reason": f"ZK_RELAY_HTTP_{exc.code}", "retry_in_sec": wait}
        except HttpsTransportSecurityError as exc:
            return {"sent": False, "reason": f"ZK_RELAY_REFUSED:{exc}"}
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return {"sent": False, "reason": f"ZK_RELAY_UNREACHABLE:{type(exc).__name__}"}
        with self._lock:
            self._attempt = 0
        if len(raw) > MAX_ENVELOPE_BYTES:
            return {"sent": False, "reason": "ZK_RELAY_REPLY_TOO_LARGE"}
        return {"sent": True, "status": status, "body": raw}

    def post_envelope(self, envelope_dict: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(envelope_dict, separators=(",", ":")).encode("utf-8")
        if len(body) > MAX_ENVELOPE_BYTES:
            raise ValueError("ENVELOPE_TOO_LARGE")
        out = self._request("POST", envelope_challenge_id(envelope_dict), body)
        out.pop("body", None)
        return out

    def fetch_envelope(self, challenge_b64url: str) -> dict[str, Any]:
        out = self._request("GET", envelope_challenge_id({"challenge_b64url": challenge_b64url}), None)
        raw = out.pop("body", None)
        if out.get("sent") and isinstance(raw, bytes):
            try:
                out["envelope"] = strict_json_object(raw)
            except ValueError as exc:
                return {"sent": False, "reason": f"ZK_RELAY_REPLY_INVALID:{exc}"}
        return out


__all__ = [
    "AUTHENTICITY_REFUSALS", "COMPANION_ENVELOPE_ALG", "COMPANION_RECEIPT_KEYS", "CompanionEnvelopeReplayCache",
    "CompanionRelayClient", "MAX_ENVELOPE_BYTES", "envelope_challenge_id", "open_companion_receipt_envelope",
    "seal_companion_receipt_envelope", "strict_json_object", "validate_companion_receipt_shape", "validate_relay_url",
]
