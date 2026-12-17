"""
Fail-Closed P-256 Statutory Delta Feed (`cloud/statutory_delta_feed.py`).

A `COMPLIAHEAD-STATUTORY-DELTA-V1` bundle is a JSON object carrying `bundle_sequence`, `issued_at`, `deltas`,
`signer_key_id` and `signature` (`r:s`, 64-hex each). The signed message is
`COMPLIAHEAD-STATUTORY-DELTA-V1\\n` + RFC 8785 JCS of the bundle without `signature`, verified with
`engine.p256_verify.verify_p256_sha256` against a caller-pinned key set. `bundle_sequence` must be strictly greater
than the staged sequence (rollback and replay are refused). Verified bundles are staged under
`.nomos42_data/statutory_deltas/` with `O_NOFOLLOW` and mode `0o600` under a cross-OS `bootstrap.fs_file_lock`. Fetching
is opt-in, must pass `cloud.https_transport_guard`, and goes through an injectable transport; nothing here applies a
delta to any policy.
"""

from __future__ import annotations

import http.client
import json
import os
import secrets
import stat
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable

from arena.jcs_and_tsa import canonicalize_rfc8785_strict
from bootstrap.fs_file_lock import exclusive_file_lock
from cloud.https_transport_guard import HttpsTransportSecurityError, safe_https_request, validate_public_https_url
from cloud.vendor_compliance_api_ingestor import TokenBucketRateGovernor
from engine.p256_verify import p256_key_id, verify_p256_sha256

inferred_anger_or_yelling: bool = False

BUNDLE_FORMAT = "COMPLIAHEAD-STATUTORY-DELTA-V1"
MAX_BUNDLE_BYTES = 4 * 1024 * 1024
STAGING_REL = Path(".nomos42_data") / "statutory_deltas"
SEQUENCE_FILE = "CURRENT_SEQUENCE.json"
_REQUIRED = ("format", "bundle_sequence", "issued_at", "deltas", "signer_key_id", "signature")

Transport = Callable[[str, dict[str, str], float], tuple[int, dict[str, str], bytes]]


class StatutoryDeltaError(ValueError):
    """Raised for any bundle that fails parsing, pinning, signature, sequence, or staging checks."""


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise StatutoryDeltaError("STATUTORY_DELTA_DUPLICATE_JSON_KEY")
        out[key] = val
    return out


def parse_bundle(raw: bytes) -> dict[str, Any]:
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_BUNDLE_BYTES:
        raise StatutoryDeltaError("STATUTORY_DELTA_SIZE_INVALID")
    try:
        doc = json.loads(bytes(raw).decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except (UnicodeDecodeError, ValueError) as exc:
        if isinstance(exc, StatutoryDeltaError):
            raise
        raise StatutoryDeltaError("STATUTORY_DELTA_UNPARSEABLE") from exc
    if not isinstance(doc, dict):
        raise StatutoryDeltaError("STATUTORY_DELTA_NOT_OBJECT")
    return doc


def signing_message(bundle: dict[str, Any]) -> bytes:
    body = {k: v for k, v in bundle.items() if k != "signature"}
    return (BUNDLE_FORMAT + "\n" + canonicalize_rfc8785_strict(body)).encode("utf-8")


def verify_bundle(bundle: dict[str, Any], trusted_keys: dict[str, dict[str, str]], current_sequence: int) -> dict[str, Any]:
    """Fail-closed verification. `trusted_keys` maps pinned key_id -> {"qx", "qy"}; an empty pin set verifies nothing."""
    missing = [k for k in _REQUIRED if k not in bundle]
    if missing:
        raise StatutoryDeltaError(f"STATUTORY_DELTA_FIELDS_MISSING:{','.join(missing)}")
    if bundle["format"] != BUNDLE_FORMAT:
        raise StatutoryDeltaError("STATUTORY_DELTA_FORMAT_INVALID")
    if type(current_sequence) is not int or current_sequence < 0:
        raise StatutoryDeltaError("STATUTORY_DELTA_CURRENT_SEQUENCE_INVALID")
    seq = bundle["bundle_sequence"]
    if type(seq) is not int or seq < 1:
        raise StatutoryDeltaError("STATUTORY_DELTA_SEQUENCE_INVALID")
    if not isinstance(bundle["deltas"], list) or not isinstance(bundle["issued_at"], str):
        raise StatutoryDeltaError("STATUTORY_DELTA_BODY_INVALID")
    key_id = bundle["signer_key_id"]
    pin = trusted_keys.get(key_id) if isinstance(key_id, str) else None
    if not isinstance(pin, dict):
        raise StatutoryDeltaError("STATUTORY_DELTA_SIGNER_NOT_PINNED")
    try:
        if p256_key_id(str(pin.get("qx", "")), str(pin.get("qy", ""))) != key_id:
            raise StatutoryDeltaError("STATUTORY_DELTA_PIN_KEY_ID_MISMATCH")
    except ValueError as exc:
        raise StatutoryDeltaError("STATUTORY_DELTA_PIN_MALFORMED") from exc
    sig = bundle["signature"]
    if not isinstance(sig, str) or sig.count(":") != 1:
        raise StatutoryDeltaError("STATUTORY_DELTA_SIGNATURE_MALFORMED")
    r_hex, s_hex = sig.split(":")
    try:
        msg = signing_message(bundle)
    except (TypeError, ValueError) as exc:
        raise StatutoryDeltaError("STATUTORY_DELTA_NOT_JCS_CANONICALIZABLE") from exc
    if not verify_p256_sha256(pin["qx"], pin["qy"], msg, r_hex, s_hex):
        raise StatutoryDeltaError("STATUTORY_DELTA_SIGNATURE_INVALID")
    if seq <= current_sequence:
        raise StatutoryDeltaError(f"STATUTORY_DELTA_ROLLBACK_REJECTED:{seq}<={current_sequence}")
    return {"verified": True, "bundle_sequence": seq, "signer_key_id": key_id, "delta_count": len(bundle["deltas"])}


def _staging_dir(workspace_root: Path) -> Path:
    """Create `.nomos42_data/statutory_deltas` (0o700), refusing any symlinked component; the leaf is forced to 0o700."""
    root = Path(workspace_root).resolve()
    cur = root
    for part in STAGING_REL.parts:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            os.mkdir(cur, 0o700)
            st = os.lstat(cur)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise StatutoryDeltaError("STATUTORY_DELTA_STAGING_PATH_NOT_A_DIRECTORY")
    os.chmod(cur, 0o700)
    return cur


def _write_private(path: Path, data: bytes, *, exclusive: bool) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    target = path if exclusive else path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    fd = os.open(target, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if not exclusive:
            os.replace(target, path)
    except BaseException:
        os.unlink(target)  # O_EXCL guarantees this call created `target`
        raise


def read_current_sequence(workspace_root: Path) -> int:
    path = Path(workspace_root).resolve() / STAGING_REL / SEQUENCE_FILE
    if not os.path.lexists(path):
        return 0
    if stat.S_ISLNK(os.lstat(path).st_mode):
        raise StatutoryDeltaError("STATUTORY_DELTA_SEQUENCE_FILE_SYMLINK")
    try:
        seq = json.loads(path.read_text(encoding="utf-8")).get("bundle_sequence")
    except (OSError, ValueError, AttributeError) as exc:
        raise StatutoryDeltaError("STATUTORY_DELTA_SEQUENCE_FILE_UNREADABLE") from exc
    if type(seq) is not int or seq < 0:
        raise StatutoryDeltaError("STATUTORY_DELTA_SEQUENCE_FILE_INVALID")
    return seq


def _staged_high_water(stage: Path) -> int:
    """Highest sequence among staged `delta_<12 digits>.json` files, so deleting the sequence file cannot reopen rollback."""
    seqs = [int(p.name[6:18]) for p in stage.glob("delta_*.json") if len(p.name) == 23 and p.name[6:18].isdigit() and p.name[6:18].isascii()]
    return max(seqs, default=0)


def verify_and_stage_bundle(raw: bytes, workspace_root: Path, trusted_keys: dict[str, dict[str, str]]) -> dict[str, Any]:
    """Verify one raw bundle under an exclusive staging lock and stage its JCS form; a failed write removes what it created."""
    bundle = parse_bundle(raw)
    stage = _staging_dir(workspace_root)
    with exclusive_file_lock(stage / ".lock", timeout_sec=None):
        current = max(read_current_sequence(workspace_root), _staged_high_water(stage))
        result = verify_bundle(bundle, trusted_keys, current)
        seq = result["bundle_sequence"]
        bundle_path = stage / f"delta_{seq:012d}.json"
        try:
            _write_private(bundle_path, canonicalize_rfc8785_strict(bundle).encode("utf-8"), exclusive=True)
            _write_private(stage / SEQUENCE_FILE, (json.dumps({"bundle_sequence": seq, "signer_key_id": result["signer_key_id"]}, sort_keys=True) + "\n").encode("utf-8"), exclusive=False)
        except FileExistsError as exc:
            raise StatutoryDeltaError("STATUTORY_DELTA_ALREADY_STAGED") from exc
        except OSError as exc:
            raise StatutoryDeltaError(f"STATUTORY_DELTA_STAGING_WRITE_FAILED:{type(exc).__name__}") from exc
    return {**result, "staged_path": str(bundle_path.relative_to(Path(workspace_root).resolve()))}


class StatutoryDeltaFetcher:
    """Opt-in `https://` fetcher; disabled by default and rate-governed by `F36`."""

    def __init__(
        self,
        feed_url: str,
        trusted_keys: dict[str, dict[str, str]],
        *,
        enabled: bool = False,
        transport: Transport | None = None,
        governor: TokenBucketRateGovernor | None = None,
        clock: Callable[[], float] | None = None,
        timeout_sec: float = 15.0,
    ) -> None:
        self.feed_url = _guard_feed_url(feed_url)
        self.trusted_keys = dict(trusted_keys)
        self.enabled = bool(enabled)
        self.transport = transport or _default_https_get
        self.governor = governor or TokenBucketRateGovernor(capacity=2.0, refill_per_sec=0.05)
        self.clock = clock or time.monotonic
        self.timeout_sec = float(timeout_sec)

    def fetch_and_stage(self, workspace_root: Path) -> dict[str, Any]:
        if not self.enabled:
            raise StatutoryDeltaError("STATUTORY_DELTA_FETCHER_DISABLED: construct with enabled=True to opt in")
        gate = self.governor.try_acquire(self.clock())
        if not gate.get("allowed"):
            raise StatutoryDeltaError(f"{gate.get('reason')}:retry_in_sec={gate.get('retry_in_sec')}")
        try:
            status, _headers, body = self.transport(self.feed_url, {"Accept": "application/json"}, self.timeout_sec)
        except (OSError, http.client.HTTPException) as exc:
            raise StatutoryDeltaError(f"STATUTORY_DELTA_TRANSPORT_FAILED:{type(exc).__name__}") from exc
        if status != 200:
            raise StatutoryDeltaError(f"STATUTORY_DELTA_HTTP_STATUS:{status}")
        return verify_and_stage_bundle(body, workspace_root, self.trusted_keys)


def _guard_feed_url(url: str) -> str:
    """`cloud.https_transport_guard` policy, reported as `StatutoryDeltaError`."""
    parsed = urllib.parse.urlparse(str(url))
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise StatutoryDeltaError("STATUTORY_DELTA_FEED_URL_NOT_HTTPS")
    try:
        return validate_public_https_url(url)
    except HttpsTransportSecurityError as exc:
        raise StatutoryDeltaError(f"STATUTORY_DELTA_FEED_URL_REFUSED:{exc}") from exc


def _default_https_get(url: str, headers: dict[str, str], timeout: float) -> tuple[int, dict[str, str], bytes]:
    try:
        status, hdrs, body = safe_https_request(_guard_feed_url(url), headers=headers, timeout=timeout, max_bytes=MAX_BUNDLE_BYTES)
    except HttpsTransportSecurityError as exc:
        raise StatutoryDeltaError(f"STATUTORY_DELTA_TRANSPORT_REFUSED:{exc}") from exc
    if len(body) > MAX_BUNDLE_BYTES:
        raise StatutoryDeltaError("STATUTORY_DELTA_SIZE_INVALID")
    return status, hdrs, body


__all__ = [
    "BUNDLE_FORMAT",
    "StatutoryDeltaError",
    "StatutoryDeltaFetcher",
    "parse_bundle",
    "read_current_sequence",
    "signing_message",
    "verify_and_stage_bundle",
    "verify_bundle",
]
