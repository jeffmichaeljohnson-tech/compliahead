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
import urllib.error
import urllib.parse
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
from cloud.zk_relay_client import (
    load_keystore_record,
    read_regular_text,
    relay_json_request,
    update_keystore_last_pulled_seq,
    validate_relay_url,
    verify_peer_pub_pin,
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
                "last_pulled_seq": 0,
                "created_ns": time.time_ns(),
            },
            sort_keys=True,
        )
        write_regular_file_atomic(key_store_file, payload_json, executable=False, root_boundary=ws_path)

    return {
        "status": "PAIRING_READY",
        "session_id": actual_sid,
        "deep_link": uri,
        "public_key_pem": kp.public_key_pem,
        "public_key_sha256": pub_digest,
        "keystore_persisted": True,
        "keystore_envelope_encrypted": True,
    }


def _handle_push(ws_path: Path, opts: dict[str, str], enable_network: bool) -> dict[str, Any]:
    from cloud.zk_local_bridge import build_local_zk_attestation, derive_ecdh_shared_key, load_paired_private_key_pem, seal_zk_attestation_envelope

    sid = _validate_session_id(opts["sid"])
    if not opts["peer_pub"]:
        raise ValueError("SESSION_ID_AND_PEER_PUB_REQUIRED_FOR_PUSH")
    seq_no = int(opts["seq"])
    if seq_no < 1:
        raise ValueError("INVALID_SEQ_NO")
    _, ks_rec = load_keystore_record(ws_path, sid)
    peer_pem = read_regular_text(opts["peer_pub"])
    verify_peer_pub_pin(peer_pem, ks_rec)
    shared = derive_ecdh_shared_key(load_paired_private_key_pem(ws_path, sid), peer_pem, sid)
    att = build_local_zk_attestation(ws_path, session_id=sid, seq_no=seq_no)
    env = seal_zk_attestation_envelope(att, shared, sid, seq_no=seq_no)
    if opts["env_file"]:
        raw_ef = Path(opts["env_file"])
        verify_no_symlink_ancestors(raw_ef)
        write_regular_file_atomic(raw_ef.resolve(), json.dumps(env, indent=2, sort_keys=True) + "\n")
    relay_pushed = False
    if opts["relay"]:
        base, is_loopback = validate_relay_url(opts["relay"], enable_network=enable_network)
        relay_json_request("POST", f"{base}/zk/envelope", env, write_token=opts["wtok"], is_loopback=is_loopback)
        relay_pushed = True
    return {"status": "ENVELOPE_SEALED", "session_id": sid, "seq_no": seq_no, "envelope": env, "relay_pushed": relay_pushed}


def _handle_pull(ws_path: Path, opts: dict[str, str], enable_network: bool) -> dict[str, Any]:
    from cloud.zk_local_bridge import derive_ecdh_shared_key, load_paired_private_key_pem, open_zk_attestation_envelope

    sid = _validate_session_id(opts["sid"])
    if not opts["peer_pub"] or not (opts["env_file"] or opts["relay"]):
        raise ValueError("SESSION_ID_PEER_PUB_AND_SOURCE_REQUIRED_FOR_PULL")
    ks_file, ks_rec = load_keystore_record(ws_path, sid)
    peer_pem = read_regular_text(opts["peer_pub"])
    verify_peer_pub_pin(peer_pem, ks_rec)
    shared = derive_ecdh_shared_key(load_paired_private_key_pem(ws_path, sid), peer_pem, sid)
    if opts["env_file"]:
        env = json.loads(read_regular_text(opts["env_file"]))
    else:
        base, is_loopback = validate_relay_url(opts["relay"], enable_network=enable_network)
        env = relay_json_request("GET", f"{base}/zk/envelope?session_id={urllib.parse.quote(sid, safe='')}", is_loopback=is_loopback)
    min_seq = int(ks_rec.get("last_pulled_seq", 0) or 0) + 1
    att = open_zk_attestation_envelope(env, shared, expected_session_id=sid, min_seq_no=min_seq)
    update_keystore_last_pulled_seq(ws_path, ks_file, int(att.get("seq_no", min_seq)))
    return {"status": "ENVELOPE_OPENED", "session_id": sid, "attestation": att}


def cli_run_zk_bridge(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting `pair`, `push`, `pull`, `shred`, and `status` commands."""
    from cloud.zk_local_bridge import _default_workspace_root, build_local_zk_attestation, shred_paired_keystore

    os.umask(0o077)
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] not in ("pair", "status", "shred", "push", "pull"):
        sys.stdout.write(json.dumps({"error": "USAGE_SUBCOMMAND_PAIR_PUSH_PULL_SHRED_OR_STATUS_REQUIRED"}, sort_keys=True) + "\n")
        return 2
    subcmd = args[0]
    opts: dict[str, str] = {"sid": "", "ws": "", "pub_sha": "", "out_pem": "", "peer_pub": "", "env_file": "", "relay": "", "wtok": "", "seq": "1"}
    flag_map = {"--session-id": "sid", "--workspace": "ws", "--pub-sha256": "pub_sha", "--output-pem": "out_pem",
                "--peer-pub": "peer_pub", "--envelope-file": "env_file", "--relay-url": "relay", "--write-token": "wtok", "--seq-no": "seq"}
    replace_existing = enable_network = False
    idx = 1
    while idx < len(args):
        if args[idx] in flag_map and idx + 1 < len(args):
            opts[flag_map[args[idx]]], idx = args[idx + 1], idx + 2
        elif args[idx] == "--replace":
            replace_existing, idx = True, idx + 1
        elif args[idx] == "--enable-network":
            enable_network, idx = True, idx + 1
        else:
            sys.stdout.write(json.dumps({"error": f"UNKNOWN_ARG:{args[idx]}"}, sort_keys=True) + "\n")
            return 2
    raw_ws = Path(opts["ws"]) if opts["ws"] else _default_workspace_root()
    try:
        verify_no_symlink_ancestors(raw_ws)
        ws_path, sid = raw_ws.resolve(), opts["sid"]
        if subcmd == "pair":
            actual_sid = _validate_session_id(sid or f"zk_{secrets.token_hex(8)}")
            if opts["pub_sha"] and not _HEX64_RE.fullmatch(opts["pub_sha"]):
                raise ValueError("INVALID_PEER_PUB_SHA256")
            out = _persist_paired_keystore_locked(ws_path, actual_sid, opts["pub_sha"], replace_existing)
            if opts["out_pem"]:
                raw_out = Path(opts["out_pem"])
                verify_no_symlink_ancestors(raw_out)
                out_p = raw_out.resolve()
                write_regular_file_atomic(out_p, out["public_key_pem"])
                out["output_pem"] = str(out_p)
        elif subcmd == "shred":
            if not sid:
                raise ValueError("SESSION_ID_REQUIRED_FOR_SHRED")
            out = shred_paired_keystore(ws_path, sid)
        elif subcmd == "push":
            out = _handle_push(ws_path, opts, enable_network)
        elif subcmd == "pull":
            out = _handle_pull(ws_path, opts, enable_network)
        else:
            out = {
                "status": "ZK_BRIDGE_READY",
                "zero_source_code_retention": True,
                "max_sessions": ZeroKnowledgeBlindRelay.MAX_SESSIONS,
                "envelope_ttl_sec": ZeroKnowledgeBlindRelay.ENVELOPE_TTL_SEC,
                "attestation": build_local_zk_attestation(ws_path, session_id=sid or "local_status"),
            }
    except (ValueError, PermissionError, FileNotFoundError, OSError, urllib.error.URLError) as exc:
        sys.stdout.write(json.dumps({"error": str(exc)}, sort_keys=True) + "\n")
        return 2
    sys.stdout.write(json.dumps(out, indent=2, sort_keys=True) + "\n")
    return 0


__all__ = ["build_pairing_deep_link", "cli_run_zk_bridge"]
