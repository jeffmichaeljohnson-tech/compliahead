"""GDPR Art. 17 KEK-wrapped DEK subject encryption and cryptographic erasure vault (`bootstrap/gdpr_subject_vault.py`)."""

from __future__ import annotations

import base64, hashlib, hmac, json, os, secrets, stat, sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic
from bootstrap.fs_file_lock import exclusive_file_lock
from cloud.zk_crypto import aes256_ctr_crypt, compute_aead_tag, hkdf_sha256

inferred_anger_or_yelling: bool = False
VAULT_ALG = "KEK-HKDF-AES256-CTR-HMAC-SHA256"
WRAP_INFO, DATA_INFO = b"compliahead-gdpr-dek-wrap-v1", b"compliahead-gdpr-subject-data-v1"
MAX_RECORD_BYTES, MAX_SUBJECT_ID_CHARS = 524_288, 128


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(encoded: Any) -> bytes:
    if not isinstance(encoded, str) or not encoded:
        raise ValueError("INVALID_BASE64_FIELD")
    return base64.b64decode(encoded.encode("ascii"), validate=True)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _subject_hash(subject_id: Any) -> str:
    if not isinstance(subject_id, str):
        raise ValueError("SUBJECT_ID_MUST_BE_STRING")
    sid = subject_id.strip()
    if not sid or len(sid) > MAX_SUBJECT_ID_CHARS:
        raise ValueError("INVALID_SUBJECT_ID_LENGTH")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in sid):
        raise ValueError("INVALID_SUBJECT_ID_CHARS")
    return hashlib.sha256(sid.encode("utf-8")).hexdigest()


def _vault_paths(workspace_root: Path) -> tuple[Path, Path, Path, Path]:
    raw = Path(workspace_root)
    verify_no_symlink_ancestors(raw)
    ws = raw.resolve()
    data_dir = ws / ".nomos42_data"
    return ws, data_dir / "anchors" / "gdpr_vault_kek.key", data_dir / "gdpr_vault" / "subjects", data_dir / "anchors" / ".gdpr_vault.lock"


def _read_regular_bytes(ws: Path, path: Path, max_bytes: int, err_prefix: str) -> bytes:
    verify_no_symlink_ancestors(path, boundary=ws)
    if not os.path.lexists(path):
        raise FileNotFoundError(f"{err_prefix}_MISSING")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise PermissionError(f"{err_prefix}_NOT_REGULAR_FILE")
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"{err_prefix}_OVERSIZED")
    return raw


def _load_or_create_kek(ws: Path, kek_path: Path, *, create: bool) -> bytes:
    verify_no_symlink_ancestors(kek_path, boundary=ws)
    if os.path.lexists(kek_path):
        raw = _read_regular_bytes(ws, kek_path, 64, "GDPR_VAULT_KEK")
        if len(raw) != 32:
            raise ValueError("GDPR_VAULT_KEK_INVALID_LENGTH")
        return raw
    if not create:
        raise FileNotFoundError("GDPR_VAULT_KEK_MISSING")
    kek = secrets.token_bytes(32)
    write_regular_file_atomic(kek_path, kek, executable=False, root_boundary=ws)
    return kek


def _read_subject_record(ws: Path, rec_path: Path) -> dict[str, Any]:
    raw = _read_regular_bytes(ws, rec_path, MAX_RECORD_BYTES, "SUBJECT_RECORD")
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict) or doc.get("alg") != VAULT_ALG:
        raise ValueError("SUBJECT_RECORD_INVALID_FORMAT")
    return doc


def _seal_part(key: bytes, aad: bytes, plaintext: bytes, info: bytes) -> tuple[str, str, str]:
    iv = secrets.token_bytes(16)
    subkeys = hkdf_sha256(key, salt=iv, info=info, length=64)
    ct = aes256_ctr_crypt(plaintext, subkeys[:32], iv)
    tag = compute_aead_tag(subkeys[32:], aad, iv, ct)
    return _b64e(iv), _b64e(ct), _b64e(tag)


def _open_part(key: bytes, aad: bytes, iv_b64: Any, ct_b64: Any, tag_b64: Any, info: bytes, err: str) -> bytes:
    iv, ct, tag = _b64d(iv_b64), _b64d(ct_b64), _b64d(tag_b64)
    subkeys = hkdf_sha256(key, salt=iv, info=info, length=64)
    if not hmac.compare_digest(tag, compute_aead_tag(subkeys[32:], aad, iv, ct)):
        raise ValueError(err)
    return aes256_ctr_crypt(ct, subkeys[:32], iv)


def store_subject_record(workspace_root: Path, subject_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Encrypt subject data under a fresh DEK wrapped by the workspace KEK (`0o600`)."""
    if not isinstance(payload, dict):
        raise ValueError("SUBJECT_PAYLOAD_MUST_BE_OBJECT")
    sid_hash = _subject_hash(subject_id)
    ws, kek_path, subjects_dir, lock_path = _vault_paths(workspace_root)
    verify_no_symlink_ancestors(lock_path, boundary=ws)
    lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    plaintext = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(plaintext) > 262_144:
        raise ValueError("SUBJECT_PAYLOAD_TOO_LARGE")
    with exclusive_file_lock(lock_path, timeout_sec=10.0):
        kek = _load_or_create_kek(ws, kek_path, create=True)
        rec_path = subjects_dir / f"{sid_hash}.json"
        verify_no_symlink_ancestors(rec_path, boundary=ws)
        dek = secrets.token_bytes(32)
        w_iv, w_ct, w_tag = _seal_part(kek, f"gdpr-wrap:v1:{sid_hash}".encode("utf-8"), dek, WRAP_INFO)
        d_iv, d_ct, d_tag = _seal_part(dek, f"gdpr-data:v1:{sid_hash}".encode("utf-8"), plaintext, DATA_INFO)
        record = {"v": 1, "alg": VAULT_ALG, "subject_hash": sid_hash, "shredded": False, "wrapped_dek_iv_b64": w_iv, "wrapped_dek_ct_b64": w_ct, "wrapped_dek_tag_b64": w_tag, "data_iv_b64": d_iv, "data_ct_b64": d_ct, "data_tag_b64": d_tag, "stored_at_iso": _utc_now_iso()}
        write_regular_file_atomic(rec_path, json.dumps(record, indent=2, sort_keys=True) + "\n", root_boundary=ws)
    return {"status": "STORED", "subject_hash": sid_hash, "kek_wrapped_dek": True, "shredded": False, "conformity": "NOT CLAIMED"}


def decrypt_subject_record(workspace_root: Path, subject_id: str) -> dict[str, Any]:
    """Unwrap subject DEK with workspace KEK and authenticate+decrypt subject payload."""
    sid_hash = _subject_hash(subject_id)
    ws, kek_path, subjects_dir, _ = _vault_paths(workspace_root)
    record = _read_subject_record(ws, subjects_dir / f"{sid_hash}.json")
    if record.get("shredded") is True or not record.get("wrapped_dek_ct_b64"):
        raise PermissionError("SUBJECT_DEK_SHREDDED")
    kek = _load_or_create_kek(ws, kek_path, create=False)
    dek = _open_part(kek, f"gdpr-wrap:v1:{sid_hash}".encode("utf-8"), record.get("wrapped_dek_iv_b64"), record.get("wrapped_dek_ct_b64"), record.get("wrapped_dek_tag_b64"), WRAP_INFO, "WRAPPED_DEK_AUTH_TAG_MISMATCH")
    pt = _open_part(dek, f"gdpr-data:v1:{sid_hash}".encode("utf-8"), record.get("data_iv_b64"), record.get("data_ct_b64"), record.get("data_tag_b64"), DATA_INFO, "SUBJECT_DATA_AUTH_TAG_MISMATCH")
    decoded = json.loads(pt.decode("utf-8"))
    if not isinstance(decoded, dict):
        raise ValueError("SUBJECT_PAYLOAD_CORRUPT")
    return {"status": "DECRYPTED", "subject_hash": sid_hash, "payload": decoded, "kek_wrapped_dek": True, "conformity": "NOT CLAIMED"}


def shred_subject_dek(workspace_root: Path, subject_id: str) -> dict[str, Any]:
    """GDPR Art. 17 cryptographic erasure: remove wrapped DEK while keeping ciphertext unrecoverable."""
    sid_hash = _subject_hash(subject_id)
    ws, _, subjects_dir, lock_path = _vault_paths(workspace_root)
    verify_no_symlink_ancestors(lock_path, boundary=ws)
    lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with exclusive_file_lock(lock_path, timeout_sec=10.0):
        rec_path = subjects_dir / f"{sid_hash}.json"
        record = _read_subject_record(ws, rec_path)
        record.update({"shredded": True, "shredded_at_iso": _utc_now_iso(), "wrapped_dek_iv_b64": "", "wrapped_dek_ct_b64": "", "wrapped_dek_tag_b64": ""})
        write_regular_file_atomic(rec_path, json.dumps(record, indent=2, sort_keys=True) + "\n", root_boundary=ws)
    return {"status": "KEY_SHREDDED", "subject_hash": sid_hash, "shredded": True, "ciphertext_retained_unrecoverable": True, "gdpr_article": "Art. 17"}


def gdpr_vault_status(workspace_root: Path) -> dict[str, Any]:
    """Read-only vault summary; creates no files or directories."""
    ws, kek_path, subjects_dir, _ = _vault_paths(workspace_root)
    try:
        verify_no_symlink_ancestors(kek_path, boundary=ws)
        kek_present = os.path.lexists(kek_path) and kek_path.is_file() and not kek_path.is_symlink()
    except PermissionError:
        kek_present = False
    total = shredded = 0
    try:
        verify_no_symlink_ancestors(subjects_dir, boundary=ws)
        if subjects_dir.is_dir() and not subjects_dir.is_symlink():
            for fp in sorted(subjects_dir.glob("*.json")):
                if fp.is_symlink() or not fp.is_file():
                    continue
                try:
                    rec = _read_subject_record(ws, fp)
                    total += 1
                    shredded += 1 if rec.get("shredded") is True else 0
                except (OSError, ValueError, PermissionError):
                    continue
    except PermissionError:
        pass
    return {"kek_present": kek_present, "subjects_total": total, "active_subjects": total - shredded, "shredded_subjects": shredded, "conformity": "NOT CLAIMED"}


def dispatch_gdpr_vault_get(studio: Any, route: str) -> tuple[int, dict[str, str], bytes] | None:
    return studio._safe_json(gdpr_vault_status(studio.workspace_root)) if route == "/api/gdpr/subject-vault" else None


def dispatch_gdpr_vault_post(studio: Any, route: str, payload: dict[str, Any]) -> tuple[int, dict[str, str], bytes] | None:
    if route != "/api/gdpr/subject-vault":
        return None
    action, sid = str(payload.get("action", "")).strip().lower(), payload.get("subject_id", "")
    try:
        if action == "status": return studio._safe_json(gdpr_vault_status(studio.workspace_root))
        if action == "store": return studio._safe_json(store_subject_record(studio.workspace_root, sid, payload.get("payload")))
        if action == "decrypt": return studio._safe_json(decrypt_subject_record(studio.workspace_root, sid))
        if action == "shred": return studio._safe_json(shred_subject_dek(studio.workspace_root, sid))
        return studio._safe_json({"error": "INVALID_GDPR_VAULT_ACTION"}, 400)
    except ValueError as exc: return studio._safe_json({"error": str(exc)}, 400)
    except FileNotFoundError as exc: return studio._safe_json({"error": str(exc)}, 404)
    except PermissionError as exc: return studio._safe_json({"error": str(exc)}, 403)


def cli_run_gdpr_vault(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = list(sys.argv[1:] if argv is None else argv)
    action = args[0] if args else "status"
    if action not in ("store", "decrypt", "shred", "status"):
        sys.stdout.write(json.dumps({"error": "USAGE: gdpr store|decrypt|shred|status"}, sort_keys=True) + "\n")
        return 2
    opts, flag_map, idx = {"ws": "", "sid": "", "payload": "{}"}, {"--workspace": "ws", "--subject-id": "sid", "--payload-json": "payload"}, 1
    while idx < len(args):
        tok = args[idx]
        if "=" in tok and tok.split("=", 1)[0] in flag_map:
            k, v = tok.split("=", 1)
            opts[flag_map[k]], idx = v, idx + 1
        elif tok in flag_map and idx + 1 < len(args):
            opts[flag_map[tok]], idx = args[idx + 1], idx + 2
        else:
            sys.stdout.write(json.dumps({"error": f"UNKNOWN_ARG:{tok}"}, sort_keys=True) + "\n")
            return 2
    raw_ws = Path(opts["ws"] or os.environ.get("COMPLIAHEAD_ROOT", "") or ".")
    try:
        verify_no_symlink_ancestors(raw_ws)
        ws = raw_ws.resolve()
        out = (gdpr_vault_status(ws) if action == "status" else store_subject_record(ws, opts["sid"], json.loads(opts["payload"])) if action == "store" else decrypt_subject_record(ws, opts["sid"]) if action == "decrypt" else shred_subject_dek(ws, opts["sid"]))
    except (ValueError, FileNotFoundError, PermissionError, OSError) as exc:
        sys.stdout.write(json.dumps({"error": str(exc)}, sort_keys=True) + "\n")
        return 2
    sys.stdout.write(json.dumps(out, indent=2, sort_keys=True) + "\n")
    return 0


__all__ = ["cli_run_gdpr_vault", "decrypt_subject_record", "dispatch_gdpr_vault_get", "dispatch_gdpr_vault_post", "gdpr_vault_status", "shred_subject_dek", "store_subject_record"]

if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(cli_run_gdpr_vault())
