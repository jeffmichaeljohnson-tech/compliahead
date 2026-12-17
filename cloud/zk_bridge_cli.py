"""
CompliAhead Tier B Zero-Knowledge Bridge Pairing URI & CLI Runner (`cloud/zk_bridge_cli.py`).

Extracted from `cloud/zk_local_bridge.py` with exclusive cross-OS `bootstrap.fs_file_lock` serialization (`[F-08]`)
around `zk_pair_<sid>.json` existence verification and atomic persistence.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sys
import threading
import time
from pathlib import Path
from typing import Any

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic
from bootstrap.fs_file_lock import exclusive_file_lock
from cloud.zk_blind_relay import ZeroKnowledgeBlindRelay, validate_zk_session_id as _validate_session_id
from cloud.zk_crypto import (
    EphemeralP256KeyPair,
    encrypt_keystore_private_key,
    extract_verified_p256_spki_der,
    generate_p256_ephemeral_keypair,
)

inferred_anger_or_yelling: bool = False

_HEX64_RE: re.Pattern[str] = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_PAIR_LOCK = threading.Lock()


def build_pairing_deep_link(session_id: str, client_pub_pem: str) -> str:
    """Build `compliahead://pair?session_id=<id>&pub_sha256=<hex>` zero-knowledge pairing URI."""
    sid = _validate_session_id(session_id)
    extract_verified_p256_spki_der(client_pub_pem)
    pub_sha = hashlib.sha256(client_pub_pem.strip().encode("utf-8")).hexdigest()
    return f"compliahead://pair?session_id={sid}&pub_sha256={pub_sha}"


def _persist_paired_keystore_locked(
    ws_path: Path, actual_sid: str, peer_pub_sha: str, replace_existing: bool
) -> dict[str, Any]:
    from cloud.zk_local_bridge import _load_or_create_fim_secret, _resolve_anchors_dir

    zk_dir = _resolve_anchors_dir(ws_path)
    key_store_file = zk_dir / f"zk_pair_{actual_sid}.json"
    lock_file = zk_dir / ".zk_pair.lock"
    verify_no_symlink_ancestors(key_store_file, boundary=ws_path)
    verify_no_symlink_ancestors(lock_file, boundary=ws_path)
    zk_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    with _PAIR_LOCK, exclusive_file_lock(lock_file, timeout_sec=None):  # O_NOFOLLOW 0o600 lockfile
        if os.path.lexists(key_store_file) and not replace_existing:
            raise PermissionError("PAIR_KEYSTORE_EXISTS_USE_REPLACE")
        kp: EphemeralP256KeyPair = generate_p256_ephemeral_keypair()
        uri = build_pairing_deep_link(actual_sid, kp.public_key_pem)
        pub_digest = hashlib.sha256(kp.public_key_pem.strip().encode("utf-8")).hexdigest()
        wrapped_priv = encrypt_keystore_private_key(
            kp.private_key_pem, _load_or_create_fim_secret(ws_path), actual_sid
        )
        payload_json = json.dumps(
            {
                "session_id": actual_sid,
                "encrypted_private_key": wrapped_priv,
                "public_key_pem": kp.public_key_pem,
                "peer_pub_sha256": peer_pub_sha.lower(),
                "created_ns": time.time_ns(),
            },
            sort_keys=True,
        )
        write_regular_file_atomic(key_store_file, payload_json, executable=False, root_boundary=ws_path)

    return {
        "status": "PAIRING_READY",
        "session_id": actual_sid,
        "deep_link": uri,
        "public_key_sha256": pub_digest,
        "keystore_persisted": True,
        "keystore_envelope_encrypted": True,
    }


def cli_run_zk_bridge(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting `pair` (envelope-encrypted `0o600` keystore), `shred`, and `status` commands."""
    from cloud.zk_local_bridge import _default_workspace_root, build_local_zk_attestation, shred_paired_keystore

    os.umask(0o077)
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] not in ("pair", "status", "shred"):
        sys.stdout.write(json.dumps({"error": "USAGE_SUBCOMMAND_PAIR_SHRED_OR_STATUS_REQUIRED"}, sort_keys=True) + "\n")
        return 2
    subcmd, sid, ws_arg, peer_pub_sha, replace_existing = args[0], "", "", "", False
    idx = 1
    while idx < len(args):
        if args[idx] == "--session-id" and idx + 1 < len(args):
            sid, idx = args[idx + 1], idx + 2
        elif args[idx] == "--workspace" and idx + 1 < len(args):
            ws_arg, idx = args[idx + 1], idx + 2
        elif args[idx] == "--pub-sha256" and idx + 1 < len(args):
            peer_pub_sha, idx = args[idx + 1], idx + 2
        elif args[idx] == "--replace":
            replace_existing, idx = True, idx + 1
        else:
            sys.stdout.write(json.dumps({"error": f"UNKNOWN_ARG:{args[idx]}"}, sort_keys=True) + "\n")
            return 2
    raw_ws = Path(ws_arg) if ws_arg else _default_workspace_root()
    try:
        verify_no_symlink_ancestors(raw_ws)
        ws_path = raw_ws.resolve()
        if subcmd == "pair":
            actual_sid = _validate_session_id(sid or f"zk_{secrets.token_hex(8)}")
            if peer_pub_sha and not _HEX64_RE.fullmatch(peer_pub_sha):
                raise ValueError("INVALID_PEER_PUB_SHA256")
            out = _persist_paired_keystore_locked(ws_path, actual_sid, peer_pub_sha, replace_existing)
        elif subcmd == "shred":
            if not sid:
                raise ValueError("SESSION_ID_REQUIRED_FOR_SHRED")
            out = shred_paired_keystore(ws_path, sid)
        else:
            out = {
                "status": "ZK_BRIDGE_READY",
                "zero_source_code_retention": True,
                "max_sessions": ZeroKnowledgeBlindRelay.MAX_SESSIONS,
                "envelope_ttl_sec": ZeroKnowledgeBlindRelay.ENVELOPE_TTL_SEC,
                "attestation": build_local_zk_attestation(ws_path, session_id=sid or "local_status"),
            }
    except (ValueError, PermissionError, FileNotFoundError) as exc:
        sys.stdout.write(json.dumps({"error": str(exc)}, sort_keys=True) + "\n")
        return 2
    sys.stdout.write(json.dumps(out, indent=2, sort_keys=True) + "\n")
    return 0


__all__ = ["build_pairing_deep_link", "cli_run_zk_bridge"]
