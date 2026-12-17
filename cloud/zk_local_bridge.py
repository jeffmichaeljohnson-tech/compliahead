"""
CompliAhead Tier B Zero-Knowledge Cloud-to-Local E2EE Bridge (`cloud/zk_local_bridge.py`).
Connects Cloud MCP Apps (`chatgpt.com/apps` & `claude.ai/directory`) to the local sovereign SQLite
WORM ledger via P-256 ECDH, RFC 5869 HKDF-SHA256, and pure-stdlib Encrypt-then-HMAC-SHA256 (`AES-256-CTR`),
with envelope-encrypted local session keystores (`fim_secret.key`) and cryptographic key-shredding.
"""

from __future__ import annotations

import hmac
import json
import math
import os
import re
import secrets
import sys
import time
from pathlib import Path
from typing import Any

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic  # noqa: E402
from bootstrap.publish_gate import compute_project_tree_sha256, evaluate_project_publish_readiness  # noqa: E402
from cloud.zk_blind_relay import (  # noqa: E402
    ALLOWED_ENVELOPE_KEYS,
    REQUIRED_ENVELOPE_KEYS,
    ZK_AEAD_ALG,
    ZeroKnowledgeBlindRelay,
    b64url_decode_strict as _b64url_decode_strict,
    b64url_encode as _b64url_encode,
    validate_zk_session_id as _validate_session_id,
)
from cloud.zk_bridge_cli import build_pairing_deep_link, cli_run_zk_bridge  # noqa: E402
from cloud.zk_crypto import (  # noqa: E402
    aes256_ctr_crypt,
    compute_aead_tag as _compute_aead_tag,
    decrypt_keystore_private_key,
    derive_p256_ecdh_shared_key,
    generate_p256_ephemeral_keypair,
    hkdf_sha256,
)
from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from engine.policy_gate import PolicyGate  # noqa: E402

inferred_anger_or_yelling: bool = False
_AEAD_INFO: bytes = b"compliahead-zk-aead-subkeys-v1"

ALLOWED_ATTESTATION_KEYS: frozenset[str] = frozenset({
    "session_id", "seq_no", "timestamp_ns", "workspace_tree_sha256", "worm_merkle_root",
    "worm_seq_no", "readiness_score_pct", "allowed", "blocking_gate_ids", "profile",
})
REQUIRED_ATTESTATION_KEYS: frozenset[str] = frozenset({"workspace_tree_sha256", "allowed", "readiness_score_pct"})

_HEX64_RE: re.Pattern[str] = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_SAFE_ID_RE: re.Pattern[str] = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_\-]{0,127}\Z")
_SAFE_GATE_RE: re.Pattern[str] = re.compile(r"\A[A-Za-z0-9_.\-:]{1,64}\Z")
_CODE_SNIPPET_MARKERS: tuple[str, ...] = ("def ", "class ", "import ", "function ", "const ", "return ", "async ", "lambda ", "=>")
_SECRET_LEAK_RE: re.Pattern[str] = re.compile(
    r"(?:sk-[A-Za-z0-9_\-]{12,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|Bearer\s+\S+|PRIVATE" + r"\x20KEY)"
)
_BIDI_CHARS: frozenset[str] = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200b\u200c\u200d\u200e\u200f\u061c\ufeff")


def _default_workspace_root() -> Path:
    env_ws = os.environ.get("COMPLIAHEAD_ROOT", "").strip()
    if env_ws:
        return Path(env_ws).resolve()
    return ROOT if (ROOT / "governance" / "CORE-VALUES-MASTER.md").is_file() else Path.cwd().resolve()


def _resolve_anchors_dir(ws_path: Path) -> Path:
    use_ca = (ws_path / ".compliahead_data").is_dir() and not (ws_path / ".nomos42_data").exists()
    return (ws_path / (".compliahead_data" if use_ca else ".nomos42_data")) / "anchors"


def _load_or_create_fim_secret(ws_path: Path, *, create_if_missing: bool = True) -> bytes:
    secret_path = _resolve_anchors_dir(ws_path) / "fim_secret.key"
    verify_no_symlink_ancestors(secret_path, boundary=ws_path)
    if secret_path.exists():
        if secret_path.is_symlink() or not secret_path.is_file():
            raise PermissionError("FIM_SECRET_KEY_SYMLINK_REJECTED")
        raw = secret_path.read_bytes()
        if len(raw) < 16:
            raise ValueError("FIM_SECRET_KEY_TOO_SHORT")
        return raw
    if not create_if_missing:
        raise FileNotFoundError("FIM_SECRET_KEY_MISSING")
    seed = secrets.token_bytes(32)
    write_regular_file_atomic(secret_path, seed, executable=False, root_boundary=ws_path)
    return seed


def load_paired_private_key_pem(workspace_root: Path, session_id: str) -> str:
    """Load and decrypt a paired session private key from its `0o600` envelope-encrypted keystore."""
    ws_path, sid = Path(workspace_root).resolve(), _validate_session_id(session_id)
    ks_file = _resolve_anchors_dir(ws_path) / f"zk_pair_{sid}.json"
    verify_no_symlink_ancestors(ks_file, boundary=ws_path)
    if not ks_file.is_file() or ks_file.is_symlink():
        raise FileNotFoundError(f"KEYSTORE_NOT_FOUND:{sid}")
    record = json.loads(ks_file.read_text(encoding="utf-8"))
    return decrypt_keystore_private_key(
        record.get("encrypted_private_key"), _load_or_create_fim_secret(ws_path, create_if_missing=False), sid
    )


def shred_paired_keystore(workspace_root: Path, session_id: str) -> dict[str, Any]:
    """Perform cryptographic key-shredding (zero-overwrite + fsync + unlink) on `zk_pair_{sid}.json`."""
    ws_path, sid = Path(workspace_root).resolve(), _validate_session_id(session_id)
    ks_file = _resolve_anchors_dir(ws_path) / f"zk_pair_{sid}.json"
    verify_no_symlink_ancestors(ks_file, boundary=ws_path)
    if ks_file.is_symlink():
        raise PermissionError("KEYSTORE_SYMLINK_REJECTED")
    if not ks_file.exists():
        return {"status": "KEYSTORE_SHREDDED", "session_id": sid, "shredded": False}
    size = max(64, ks_file.stat().st_size)
    fd = os.open(str(ks_file), os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.write(fd, b"\x00" * size)
        os.fsync(fd)
    finally:
        os.close(fd)
    ks_file.unlink()
    return {"status": "KEYSTORE_SHREDDED", "session_id": sid, "shredded": True}


def _inspect_string_no_leakage(field_name: str, val: str) -> None:
    if len(val) > 128:
        raise ValueError(f"ATTESTATION_STRING_TOO_LONG:{field_name}:{len(val)}>128")
    if "/" in val or "\\" in val or ".." in val:
        raise ValueError(f"RAW_FILE_PATH_LEAKAGE_BLOCKED:{field_name}")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch in _BIDI_CHARS for ch in val):
        raise ValueError(f"CONTROL_OR_BIDI_CHAR_BLOCKED:{field_name}")
    lowered = val.casefold()
    if any(m in val or m in lowered for m in _CODE_SNIPPET_MARKERS):
        raise ValueError(f"SOURCE_CODE_SNIPPET_LEAKAGE_BLOCKED:{field_name}")
    if _SECRET_LEAK_RE.search(val):
        raise ValueError(f"SECRET_CREDENTIAL_LEAKAGE_BLOCKED:{field_name}")


def verify_zero_source_code_leakage(attestation: dict[str, Any]) -> dict[str, Any]:
    """Validate zero-knowledge attestation schema, rejecting missing core keys, paths, code snippets, secrets, and NaN/Inf."""
    if not isinstance(attestation, dict) or not attestation:
        raise ValueError("INVALID_ATTESTATION_OBJECT")
    extra_keys = set(attestation.keys()) - ALLOWED_ATTESTATION_KEYS
    if extra_keys:
        raise ValueError(f"FORBIDDEN_ATTESTATION_KEYS:{sorted(extra_keys)}")
    missing_core = REQUIRED_ATTESTATION_KEYS - set(attestation.keys())
    if missing_core:
        raise ValueError(f"MISSING_CORE_ATTESTATION_KEYS:{sorted(missing_core)}")
    sanitized: dict[str, Any] = {}
    for key, val in attestation.items():
        if isinstance(val, str):
            _inspect_string_no_leakage(key, val)
        if key == "session_id":
            sanitized[key] = _validate_session_id(val)
        elif key in ("seq_no", "timestamp_ns", "worm_seq_no"):
            if not isinstance(val, int) or isinstance(val, bool) or val < 0:
                raise ValueError(f"INVALID_NON_NEGATIVE_INT:{key}")
            sanitized[key] = int(val)
        elif key in ("workspace_tree_sha256", "worm_merkle_root"):
            if not isinstance(val, str) or not _HEX64_RE.fullmatch(val):
                raise ValueError(f"INVALID_SHA256_DIGEST:{key}")
            sanitized[key] = val.lower()
        elif key == "readiness_score_pct":
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)) or not (0.0 <= float(val) <= 100.0):
                raise ValueError("NON_FINITE_OR_OUT_OF_RANGE_READINESS_SCORE")
            sanitized[key] = float(val)
        elif key == "allowed":
            if not isinstance(val, bool):
                raise ValueError("INVALID_ALLOWED_BOOLEAN")
            sanitized[key] = val
        elif key == "blocking_gate_ids":
            if not isinstance(val, (list, tuple)) or len(val) > 64 or any(not isinstance(i, str) for i in val):
                raise ValueError("INVALID_BLOCKING_GATE_IDS")
            for item in val:
                _inspect_string_no_leakage(key, item)
                if not _SAFE_GATE_RE.fullmatch(item):
                    raise ValueError(f"UNSAFE_GATE_ID:{item}")
            sanitized[key] = list(val)
        elif key == "profile":
            if not isinstance(val, str) or not _SAFE_ID_RE.fullmatch(val) or len(val) > 32:
                raise ValueError("INVALID_PROFILE_IDENTIFIER")
            sanitized[key] = val
    return sanitized


def derive_ecdh_shared_key(priv_pem: str, peer_pub_pem: str, session_id: str) -> bytes:
    """Derive a 256-bit session AEAD key via P-256 ECDH (`prime256v1` OID + SPKI transcript pinned)."""
    return derive_p256_ecdh_shared_key(priv_pem, peer_pub_pem, _validate_session_id(session_id))


def _canonical_aad(version: int, alg: str, session_id: str, seq_no: int) -> bytes:
    return json.dumps({"alg": alg, "seq_no": seq_no, "session_id": session_id, "v": version}, sort_keys=True, separators=(",", ":")).encode("utf-8")


def seal_zk_attestation_envelope(attestation: dict[str, Any], aead_key: bytes, session_id: str, seq_no: int = 1) -> dict[str, Any]:
    """Validate zero-code-leakage attestation and seal into an Encrypt-then-HMAC-SHA256 E2EE envelope."""
    clean_att, sid = verify_zero_source_code_leakage(attestation), _validate_session_id(session_id)
    if not isinstance(seq_no, int) or isinstance(seq_no, bool) or seq_no < 1:
        raise ValueError("INVALID_ENVELOPE_SEQ_NO")
    if "session_id" in clean_att and clean_att["session_id"] != sid:
        raise ValueError("INNER_OUTER_SESSION_ID_MISMATCH")
    if "seq_no" in clean_att and clean_att["seq_no"] != seq_no:
        raise ValueError("INNER_OUTER_SEQ_NO_MISMATCH")
    if not isinstance(aead_key, (bytes, bytearray)) or len(aead_key) != 32:
        raise ValueError("INVALID_AEAD_KEY_LENGTH")
    iv = secrets.token_bytes(16)
    subkeys = hkdf_sha256(bytes(aead_key), salt=iv, info=_AEAD_INFO, length=64)
    plaintext = json.dumps(clean_att, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ciphertext = aes256_ctr_crypt(plaintext, subkeys[:32], iv)
    tag = _compute_aead_tag(subkeys[32:], _canonical_aad(1, ZK_AEAD_ALG, sid, seq_no), iv, ciphertext)
    return {
        "v": 1, "alg": ZK_AEAD_ALG, "session_id": sid, "seq_no": seq_no,
        "iv_b64url": _b64url_encode(iv), "ciphertext_b64url": _b64url_encode(ciphertext), "tag_b64url": _b64url_encode(tag),
    }


def open_zk_attestation_envelope(
    envelope: dict[str, Any], aead_key: bytes, expected_session_id: str | None = None, min_seq_no: int = 1
) -> dict[str, Any]:
    """Verify constant-time AEAD tag before decrypting and re-verifying zero-knowledge attestation."""
    if not isinstance(aead_key, (bytes, bytearray)) or len(aead_key) != 32:
        raise ValueError("INVALID_AEAD_KEY_LENGTH")
    if not isinstance(envelope, dict):
        raise ValueError("AEAD_AUTH_TAG_MISMATCH")
    target = envelope["envelope"] if isinstance(envelope.get("envelope"), dict) else envelope
    if not REQUIRED_ENVELOPE_KEYS.issubset(target.keys()) or not set(target.keys()).issubset(ALLOWED_ENVELOPE_KEYS):
        raise ValueError("AEAD_AUTH_TAG_MISMATCH")
    env_sid, env_seq, env_ver, env_alg = target.get("session_id"), target.get("seq_no"), target.get("v", 1), target.get("alg", ZK_AEAD_ALG)
    if (
        not isinstance(env_sid, str) or not isinstance(env_seq, int) or isinstance(env_seq, bool)
        or not isinstance(env_ver, int) or isinstance(env_ver, bool) or not isinstance(env_alg, str)
    ):
        raise ValueError("AEAD_AUTH_TAG_MISMATCH")
    try:
        iv, ciphertext, tag = _b64url_decode_strict(target["iv_b64url"]), _b64url_decode_strict(target["ciphertext_b64url"]), _b64url_decode_strict(target["tag_b64url"])
    except ValueError as exc:
        raise ValueError("AEAD_AUTH_TAG_MISMATCH") from exc
    if len(iv) != 16 or len(tag) != 32 or not (2 <= len(ciphertext) <= 16_384) or env_ver != 1 or env_alg != ZK_AEAD_ALG:
        raise ValueError("AEAD_AUTH_TAG_MISMATCH")

    subkeys = hkdf_sha256(bytes(aead_key), salt=iv, info=_AEAD_INFO, length=64)
    expected_tag = _compute_aead_tag(subkeys[32:], _canonical_aad(env_ver, env_alg, env_sid, env_seq), iv, ciphertext)
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("AEAD_AUTH_TAG_MISMATCH")
    if expected_session_id is not None and not hmac.compare_digest(env_sid, str(expected_session_id)):
        raise ValueError("SESSION_ID_BINDING_MISMATCH")
    if env_seq < int(min_seq_no):
        raise ValueError(f"REPLAY_SEQ_NO_REJECTED:{env_seq}<{min_seq_no}")

    plaintext = aes256_ctr_crypt(ciphertext, subkeys[:32], iv)
    try:
        decoded = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("CORRUPTED_ATTESTATION_JSON") from exc
    verified = verify_zero_source_code_leakage(decoded)
    if "session_id" in verified and verified["session_id"] != env_sid:
        raise ValueError("INNER_OUTER_SESSION_ID_MISMATCH")
    if "seq_no" in verified and verified["seq_no"] != env_seq:
        raise ValueError("INNER_OUTER_SEQ_NO_MISMATCH")
    return verified


def build_local_zk_attestation(workspace_root: Path | None = None, session_id: str = "local_status", seq_no: int = 1) -> dict[str, Any]:
    """Build a verified zero-source-code attestation summary from local sovereign WORM state."""
    ws = Path(workspace_root or _default_workspace_root()).resolve()
    ledger = PersistentWormLedgerFIM(ws)
    anchor = json.loads(ledger.anchor_path.read_text(encoding="utf-8")) if ledger.anchor_path.is_file() else {}
    readiness = evaluate_project_publish_readiness(ws)
    profile = PolicyGate(ws, ledger).get_active_profile() if (ws / "governance" / "AIMS_AND_GDPR_CHARTER.json").is_file() else "shield"
    merkle = str(anchor.get("merkle_root") or ("0" * 64))
    gates = [str(r).split(":", 1)[0].strip()[:64] for r in readiness.get("blocking_reasons", [])[:16] if str(r).strip()]
    return verify_zero_source_code_leakage({
        "session_id": session_id, "seq_no": int(seq_no), "timestamp_ns": time.time_ns(),
        "workspace_tree_sha256": compute_project_tree_sha256(ws),
        "worm_merkle_root": merkle if _HEX64_RE.fullmatch(merkle) else ("0" * 64),
        "worm_seq_no": max(0, int(anchor.get("seq_no") or 0)),
        "readiness_score_pct": float(readiness.get("readiness_score_pct", 0.0)),
        "allowed": bool(readiness.get("allowed", False)), "blocking_gate_ids": gates, "profile": profile,
    })


__all__ = [
    "ZeroKnowledgeBlindRelay",
    "build_local_zk_attestation",
    "build_pairing_deep_link",
    "cli_run_zk_bridge",
    "derive_ecdh_shared_key",
    "generate_p256_ephemeral_keypair",
    "load_paired_private_key_pem",
    "open_zk_attestation_envelope",
    "seal_zk_attestation_envelope",
    "shred_paired_keystore",
    "verify_zero_source_code_leakage",
]

if __name__ == "__main__":
    raise SystemExit(cli_run_zk_bridge())
