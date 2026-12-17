"""
Nomos-42 WORM Chain, Anchor, Lease, Authority-Key, Symlink-Safe CAS Restore & Protected-Path Verifier (`engine/ledger_verify.py`).
Extracted so `engine/integrity_ledger.py` remains strictly <= 380 LOC (`OPUS-F74-08`).
- P-256 authority verification/signing bodies reside in `engine/p256_verify.py` and are lazily imported only when an authority key or pin is present.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import stat
import time
from pathlib import Path
from typing import Any, Callable

LEASE_ABSENT, LEASE_VALID, LEASE_INVALID = "LEASE_ABSENT", "LEASE_VALID", "LEASE_INVALID_OR_EXPIRED"
AUTHORITY_PUB_FIELDS = ("alg", "qx", "qy", "key_id", "store")
AUTHORITY_ENROLLED_EVENT = "AUTHORITY_ENROLLED_P256"
_INVALID_PUB: dict[str, str] = {"alg": "INVALID"}


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_rfc6962_merkle_root(leaves_bytes: list[bytes]) -> str:
    """RFC 6962 §2.1 Merkle Tree Hash: MTH({}) = SHA-256(), 0x00 leaf prefix, 0x01 node prefix (RF-SEC-05)."""
    if not leaves_bytes:
        return hashlib.sha256(b"").hexdigest()
    level = [hashlib.sha256(b"\x00" + leaf).digest() for leaf in leaves_bytes]
    while len(level) > 1:
        level = [hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest() if i + 1 < len(level) else level[i] for i in range(0, len(level), 2)]
    return level[0].hex()


def merkle_root_of_records(records: dict[str, Any]) -> str:
    return compute_rfc6962_merkle_root([canonical_json(records[k]) for k in sorted(records)])


def normalize_authority_pub(doc: Any) -> dict[str, str]:
    from engine.p256_verify import normalize_authority_pub as _norm_pub
    return _norm_pub(doc)


def load_authority_pub(pub_path: Path) -> dict[str, str] | None:
    """None when absent (HMAC-only mode); a sentinel that verifies nothing when symlinked or malformed (fail closed)."""
    if not os.path.lexists(pub_path):
        return None
    try:
        if stat.S_ISLNK(os.lstat(pub_path).st_mode):
            return dict(_INVALID_PUB)
        return normalize_authority_pub(json.loads(pub_path.read_text(encoding="utf-8")))
    except Exception:  # noqa: BLE001 - any parse/import failure must verify nothing
        return dict(_INVALID_PUB)


def write_authority_pub(pub_path: Path, pub: dict[str, str]) -> None:
    from engine.p256_verify import write_authority_pub as _write_pub
    _write_pub(pub_path, pub)


def authority_message(domain: str, key_id: str, *fields: object) -> bytes:
    from engine.p256_verify import authority_message as _auth_msg
    return _auth_msg(domain, key_id, *fields)


def verify_authority_sig(pub: dict[str, str] | None, message: bytes, sig: object) -> bool:
    if not pub or pub.get("alg") != "ES256" or not isinstance(sig, str) or sig.count(":") != 1:
        return False
    try:
        from engine.p256_verify import verify_authority_sig as _verify_sig
    except ImportError:
        return False
    return _verify_sig(pub, message, sig)


def require_authority_signer(pub: dict[str, str] | None, signer: Callable[[bytes], str] | None) -> None:
    if pub is None:
        return
    from engine.p256_verify import require_authority_signer as _req_signer
    _req_signer(pub, signer)


def sign_with_authority(pub: dict[str, str] | None, signer: Callable[[bytes], str] | None, message: bytes) -> str:
    from engine.p256_verify import sign_with_authority as _sign_auth
    return _sign_auth(pub, signer, message)


def anchor_authority_fields(
    anchor_path: Path, pub: dict[str, str] | None, signer: Callable[[bytes], str] | None, seq_no: int, chain_hash: str, merkle_root: str,
) -> dict[str, str]:
    if pub is None:
        return {}
    from engine.p256_verify import anchor_authority_fields as _anc_fields
    return _anc_fields(anchor_path, pub, signer, seq_no, chain_hash, merkle_root)


def verify_anchor_and_ledger(anchor_path: Path, db_path: Path, hmac_key: bytes, pub: dict[str, str] | None) -> tuple[dict[str, Any], list[str]]:
    """Verify `fim_anchor.json` HMAC, its P-256 authority signature when enrolled, and the ledger inode/size floor."""
    try:
        anchor = json.loads(anchor_path.read_text(encoding="utf-8"))
        exp_hmac = anchor.pop("anchor_hmac", "")
        if not isinstance(exp_hmac, str) or not hmac.compare_digest(exp_hmac, hmac.new(hmac_key, canonical_json(anchor), hashlib.sha256).hexdigest()):
            return {}, ["RED_FLAG_ANCHOR_FORGERY"]
        if pub is None and "anchor_p256_sig" in anchor:
            return {}, ["RED_FLAG_AUTHORITY_DOWNGRADE"]
        if pub is not None:
            msg = authority_message("ANCHOR", pub.get("key_id", ""), anchor["seq_no"], anchor["chain_tip_hash"], anchor["merkle_root"])
            if not verify_authority_sig(pub, msg, anchor.get("anchor_p256_sig")):
                return {}, ["RED_FLAG_ANCHOR_FORGERY"]
        st_db = os.stat(db_path)
        if st_db.st_ino != anchor["ledger_inode"] or st_db.st_size < anchor["ledger_min_size"]:
            return {}, ["RED_FLAG_LEDGER_TRUNCATED_OR_SWAPPED"]
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}, ["RED_FLAG_ANCHOR_FORGERY"]
    return anchor, []


def authority_downgrade_alerts(conn: sqlite3.Connection, pub: dict[str, str] | None) -> list[str]:
    rows = [r[0] for r in conn.execute("SELECT event_type FROM worm_fim_checkpoints WHERE event_type LIKE ?;", (AUTHORITY_ENROLLED_EVENT + "%",))]
    if not rows or (pub is not None and all(r == f"{AUTHORITY_ENROLLED_EVENT}:{pub.get('key_id', '')}" for r in rows)):
        return []
    return ["RED_FLAG_AUTHORITY_DOWNGRADE"] if pub is None else ["RED_FLAG_AUTHORITY_PUBKEY_SUBSTITUTED"]


def trusted_authority_pub(conn: sqlite3.Connection, pub: dict[str, str] | None) -> dict[str, str] | None:
    return dict(_INVALID_PUB) if authority_downgrade_alerts(conn, pub) else pub


def lease_message(pub: dict[str, str], data: dict[str, Any]) -> bytes:
    return authority_message("LEASE", pub.get("key_id", ""), canonical_json(data).decode("utf-8"))


def read_lease_state(lease_path: Path, hmac_key: bytes, pub: dict[str, str] | None) -> tuple[str, list[str]]:
    if not os.path.lexists(lease_path):
        return LEASE_ABSENT, []
    try:
        if stat.S_ISLNK(os.lstat(lease_path).st_mode):
            return LEASE_INVALID, []
        data = json.loads(lease_path.read_text(encoding="utf-8"))
        sig = data.pop("lease_hmac", "")
        ok = isinstance(sig, str) and hmac.compare_digest(sig, hmac.new(hmac_key, canonical_json(data), hashlib.sha256).hexdigest())
        p256_sig = data.pop("lease_p256_sig", None)
        if pub is not None:
            ok = ok and verify_authority_sig(pub, lease_message(pub, data), p256_sig)
        globs = data.get("allowed_globs")
        if not ok or int(time.time()) > int(data.get("expires_epoch", 0)) or not isinstance(globs, list) or not all(isinstance(g, str) for g in globs):
            return LEASE_INVALID, []
        return LEASE_VALID, list(globs)
    except (OSError, ValueError, TypeError, AttributeError):
        return LEASE_INVALID, []


def safe_chmod_if_needed(target: Path, mode: int) -> None:
    if not os.path.lexists(target):
        return
    st = os.lstat(target)
    if not stat.S_ISLNK(st.st_mode) and stat.S_IMODE(st.st_mode) != mode:
        os.chmod(target, mode)


def resolve_or_migrate_key_path(anchors_dir: Path) -> Path:
    local_key = anchors_dir / "fim_session.key"
    ext = os.environ.get("NOMOS42_KEY_FILE", "").strip()
    if not ext:
        if os.path.lexists(local_key) and stat.S_ISLNK(os.lstat(local_key).st_mode):
            raise PermissionError(f"RED_FLAG_SYMLINK_IN_WORKSPACE: {local_key}")
        return local_key
    ext_path = Path(ext).expanduser()
    if os.path.lexists(ext_path) and stat.S_ISLNK(os.lstat(ext_path).st_mode):
        raise PermissionError(f"RED_FLAG_SYMLINK_IN_WORKSPACE: {ext_path}")
    ext_path.parent.mkdir(parents=True, exist_ok=True)
    safe_chmod_if_needed(ext_path.parent, 0o700)
    if not ext_path.exists() and local_key.is_file() and not local_key.is_symlink() and len(raw := local_key.read_bytes()) == 64:
        ext_path.write_bytes(raw)
        safe_chmod_if_needed(ext_path, 0o600)
    return ext_path


def is_immutable_protected_path(rel_path: str, prefixes: tuple[str, ...]) -> bool:
    norm = rel_path.replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/").rstrip("/")
    if not norm:
        return False
    parts = norm.split("/")
    if any(seg == ".." for seg in parts):
        return True
    rel_cf = "/".join(seg for seg in parts if seg and seg != ".").casefold()
    if not rel_cf:
        return False
    for raw_p in prefixes:
        if raw_p.startswith("**/"):
            suf_cf = raw_p[3:].strip("/").casefold()
            if suf_cf and (rel_cf == suf_cf or rel_cf.endswith("/" + suf_cf)):
                return True
            continue
        p_cf = raw_p.strip("/").casefold()
        if p_cf and (rel_cf == p_cf or rel_cf.startswith(p_cf + "/")):
            return True
    return False


def assert_no_symlink_dirs(root_p: Path, dirs: list[str], workspace_root: Path) -> None:
    for d in dirs:
        full_d = root_p / d
        if stat.S_ISLNK(os.lstat(full_d).st_mode):
            raise PermissionError(f"RED_FLAG_SYMLINK_IN_WORKSPACE: {full_d.relative_to(workspace_root).as_posix()}")


def safe_atomic_restore_file(workspace_root: Path, tmp_dir: Path, target: Path, raw: bytes, mode: int) -> None:
    try:
        rel = target.relative_to(workspace_root)
    except ValueError as exc:
        raise PermissionError(f"RED_FLAG_RESTORE_OUTSIDE_WORKSPACE: {target}") from exc
    if not rel.parts or any(part in ("", ".", "..") for part in rel.parts):
        raise PermissionError(f"RED_FLAG_RESTORE_OUTSIDE_WORKSPACE: {target}")
    cur = workspace_root
    for idx, part in enumerate(rel.parts):
        cur = cur / part
        if os.path.lexists(cur) and stat.S_ISLNK(os.lstat(cur).st_mode):
            raise PermissionError(f"RED_FLAG_SYMLINK_IN_WORKSPACE: {'/'.join(rel.parts[: idx + 1])}")
    target.parent.mkdir(parents=True, exist_ok=True)
    real_parent = Path(os.path.realpath(target.parent))
    if real_parent != workspace_root and workspace_root not in real_parent.parents:
        raise PermissionError(f"RED_FLAG_SYMLINK_IN_WORKSPACE: {rel.as_posix()}")
    tmp = tmp_dir / f".heal_{secrets.token_hex(8)}"
    tmp.write_bytes(raw)
    os.chmod(tmp, mode)
    os.replace(tmp, target)


def verify_checkpoint_rows(rows: list[tuple[Any, ...]], anchor: dict[str, Any], hmac_key: bytes, fast_path: bool) -> list[str]:
    if not rows or int(rows[-1][0]) < int(anchor["seq_no"]):
        return ["RED_FLAG_LEDGER_ROLLBACK"]
    tip_sq, tip_ts, tip_ev, tip_ph, tip_mr, tip_rj, tip_ch, tip_hs = rows[-1]
    if fast_path:
        calc_ch = hashlib.sha256(f"{tip_sq}|{tip_ts}|{tip_ev}|{tip_ph}|{tip_mr}|{tip_rj}".encode("utf-8")).hexdigest()
        calc_hs = hmac.new(hmac_key, calc_ch.encode("utf-8"), hashlib.sha256).hexdigest()
        genesis_bad = int(tip_sq) == 1 and not hmac.compare_digest(str(tip_ph), "0" * 64)
        tip_bad = int(tip_sq) != int(anchor["seq_no"]) or not hmac.compare_digest(str(tip_ch), str(anchor["chain_tip_hash"])) or not hmac.compare_digest(str(tip_mr), str(anchor["merkle_root"]))
        if tip_bad or not hmac.compare_digest(calc_ch, str(tip_ch)) or not hmac.compare_digest(calc_hs, str(tip_hs)) or genesis_bad:
            return [f"RED_FLAG_CHAIN_TAMPERED:seq={tip_sq}"]
        return []
    alerts: list[str] = []
    expected_seq, prev_h = 1, "0" * 64
    for sq, ts, ev, ph, mr, rj, ch, hs in rows:
        calc_ch = hashlib.sha256(f"{sq}|{ts}|{ev}|{ph}|{mr}|{rj}".encode("utf-8")).hexdigest()
        calc_hs = hmac.new(hmac_key, calc_ch.encode("utf-8"), hashlib.sha256).hexdigest()
        if int(sq) != expected_seq or not hmac.compare_digest(str(ph), prev_h) or not hmac.compare_digest(calc_ch, str(ch)) or not hmac.compare_digest(calc_hs, str(hs)) or not _records_match_merkle_root(rj, mr):
            alerts.append(f"RED_FLAG_CHAIN_TAMPERED:seq={sq}")
        expected_seq, prev_h = expected_seq + 1, str(ch)
    if int(tip_sq) != int(anchor["seq_no"]) or not hmac.compare_digest(str(tip_ch), str(anchor["chain_tip_hash"])) or not hmac.compare_digest(str(tip_mr), str(anchor["merkle_root"])):
        if (tag := f"RED_FLAG_CHAIN_TAMPERED:seq={tip_sq}") not in alerts:
            alerts.append(tag)
    return alerts


def _records_match_merkle_root(records_json: object, merkle_root: object) -> bool:
    try:
        records = json.loads(str(records_json))
        return isinstance(records, dict) and (not records or hmac.compare_digest(merkle_root_of_records(records), str(merkle_root)))
    except (ValueError, TypeError, KeyError):
        return False


def verify_auxiliary_worm_tables(conn: sqlite3.Connection, hmac_key: bytes) -> list[str]:
    alerts: list[str] = []
    for ev_id, ts_ns, actor_id, ev_type, p_json, ev_hmac in conn.execute("SELECT event_id, timestamp_ns, actor_id, event_type, payload_json, event_hmac FROM worm_audit_events ORDER BY event_id ASC;").fetchall():
        expected = hmac.new(hmac_key, f"{ts_ns}|{actor_id}|{ev_type}|{p_json}".encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(str(ev_hmac), expected):
            alerts.append(f"RED_FLAG_AUDIT_EVENT_HMAC_TAMPERED:event_id={ev_id}")
    for tr_id, ts_ns, from_p, to_p, actor_id, tr_hmac in conn.execute("SELECT transition_id, timestamp_ns, from_profile, to_profile, actor_id, transition_hmac FROM worm_policy_transitions ORDER BY transition_id ASC;").fetchall():
        expected = hmac.new(hmac_key, f"{ts_ns}|{from_p}|{to_p}|{actor_id}".encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(str(tr_hmac), expected):
            alerts.append(f"RED_FLAG_POLICY_TRANSITION_HMAC_TAMPERED:transition_id={tr_id}")
    return alerts
