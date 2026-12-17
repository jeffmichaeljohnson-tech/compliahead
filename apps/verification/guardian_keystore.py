"""
CompliAhead Hardware Guardian Public-Key & Atomic Clone-Counter Store (`apps/verification/guardian_keystore.py`).

Extracted from `apps/verification/webauthn_crypto.py` to enforce <= 380 LOC modularity,
91-byte RFC 5280 P-256 SPKI DER validation, NIST P-256 curve-point verification,
`O_NOFOLLOW` lock/temp file safety, cross-OS `bootstrap.fs_file_lock` locking, duplicate-credential overwrite prevention,
and single-lock atomic `sign_count` advancement.
"""

from __future__ import annotations

import base64
import errno
import json
import os
import stat
import threading
from pathlib import Path
from typing import Any

from bootstrap.fs_file_lock import lock_fd as _hold_fd_lock

inferred_anger_or_yelling: bool = False

# RFC 5280 SubjectPublicKeyInfo ASN.1 DER prefix for uncompressed P-256 (prime256v1) EC public key (0x04 || X || Y)
P256_SPKI_DER_PREFIX: bytes = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
MAX_ENROLLED_GUARDIANS: int = 32

_P256_P: int = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A: int = _P256_P - 3
_P256_B: int = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_PEM_HEADER: str = "-----BEGIN PUBLIC KEY-----"
_PEM_FOOTER: str = "-----END PUBLIC KEY-----"


def _open_nofollow_fd(path: Path) -> int:
    """Open regular file with `O_NOFOLLOW` and `0o600` permissions, rejecting symlinks and hardlinks."""
    try:
        fd = os.open(
            str(path),
            os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PermissionError(f"Refusing symlinked guardian store artifact: {path}") from exc
        raise
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
        os.close(fd)
        raise PermissionError(f"Refusing non-regular or hardlinked guardian store artifact: {path}")
    if hasattr(os, "fchmod"):
        os.fchmod(fd, 0o600)
    return fd


def _write_tmp_and_replace_nofollow(tmp_p: Path, store_path: Path, payload_txt: str) -> None:
    """Write JSON payload via `O_NOFOLLOW` temp fd, fsync, and atomically replace `store_path`."""
    if store_path.is_symlink():
        raise PermissionError(f"Refusing to overwrite symlinked guardian store: {store_path}")
    tmp_fd = _open_nofollow_fd(tmp_p)
    try:
        raw = payload_txt.encode("utf-8")
        os.ftruncate(tmp_fd, 0)
        os.lseek(tmp_fd, 0, os.SEEK_SET)
        os.write(tmp_fd, raw)
        if hasattr(os, "fchmod"):
            os.fchmod(tmp_fd, 0o600)
        os.fsync(tmp_fd)
    finally:
        os.close(tmp_fd)
    if store_path.is_symlink():
        tmp_p.unlink(missing_ok=True)
        raise PermissionError(f"Refusing to overwrite symlinked guardian store: {store_path}")
    os.replace(tmp_p, store_path)


def verify_p256_curve_point(x_bytes: bytes, y_bytes: bytes) -> bool:
    """Verify (x, y) is a valid affine point on NIST P-256 (secp256r1): y^2 == x^3 - 3x + b (mod p)."""
    if len(x_bytes) != 32 or len(y_bytes) != 32:
        return False
    x = int.from_bytes(x_bytes, "big")
    y = int.from_bytes(y_bytes, "big")
    if not (0 < x < _P256_P and 0 < y < _P256_P):
        return False
    lhs = pow(y, 2, _P256_P)
    rhs = (pow(x, 3, _P256_P) + (_P256_A * x) + _P256_B) % _P256_P
    return lhs == rhs


def extract_p256_spki_coordinates(
    public_key_spki_pem: str, *, check_curve_point: bool = False
) -> tuple[bytes, bytes]:
    """Validate exact 91-byte RFC 5280 P-256 SPKI PEM framing and optionally verify curve membership."""
    if not isinstance(public_key_spki_pem, str):
        raise ValueError("Invalid SPKI PEM public key: string required")
    lines = [ln.strip() for ln in public_key_spki_pem.strip().splitlines() if ln.strip()]
    if len(lines) < 3 or lines[0] != _PEM_HEADER or lines[-1] != _PEM_FOOTER:
        raise ValueError("Invalid SPKI PEM public key framing")
    try:
        der = base64.b64decode("".join(lines[1:-1]), validate=True)
    except ValueError as exc:
        raise ValueError("Invalid SPKI PEM base64 payload") from exc
    if len(der) != 91 or not der.startswith(P256_SPKI_DER_PREFIX):
        raise ValueError("Invalid P-256 SPKI DER length or OID prefix")
    x_bytes, y_bytes = der[27:59], der[59:91]
    if check_curve_point and not verify_p256_curve_point(x_bytes, y_bytes):
        raise ValueError("P256_PUBLIC_KEY_NOT_ON_CURVE")
    return x_bytes, y_bytes


class GuardianKeyStore:
    """Pinned hardware guardian public-key & atomic clone-counter store (`CLAUDE-AUD-06`)."""

    def __init__(self, store_path: Path | None = None) -> None:
        if store_path is not None and Path(store_path).is_symlink():
            raise PermissionError(f"Refusing symlinked guardian store: {store_path}")
        self.store_path = Path(store_path).resolve() if store_path else None
        self._lock = threading.RLock()
        self._guardians: dict[str, dict[str, Any]] = {}
        self._last_stat: tuple[int, int] = (0, 0)
        self._reload_if_changed()

    def _reload_if_changed(self) -> None:
        with self._lock:
            if not self.store_path or self.store_path.is_symlink() or not self.store_path.is_file():
                return
            try:
                st = self.store_path.stat()
                curr_stat = (st.st_mtime_ns, st.st_size)
                if curr_stat == self._last_stat and self._guardians:
                    return
                lock_p = self.store_path.with_suffix(".lock")
                lock_p.parent.mkdir(parents=True, exist_ok=True)
                lock_fd = _open_nofollow_fd(lock_p)
                with os.fdopen(lock_fd, "r+", encoding="utf-8") as lf:
                    with _hold_fd_lock(lf, shared=True, timeout_sec=None):
                        if self.store_path.is_symlink():
                            raise PermissionError(f"Refusing symlinked guardian store: {self.store_path}")
                        txt = self.store_path.read_text(encoding="utf-8")
                        if txt.strip():
                            loaded = json.loads(txt)
                            if isinstance(loaded, dict):
                                self._guardians = loaded
                                st_now = self.store_path.stat()
                                self._last_stat = (st_now.st_mtime_ns, st_now.st_size)
            except PermissionError:
                raise
            except (OSError, ValueError):
                return

    def count_guardians(self) -> int:
        with self._lock:
            self._reload_if_changed()
            return len(self._guardians)

    def enroll_guardian(
        self,
        credential_id: str,
        public_key_spki_pem: str,
        guardian_label: str = "Owner TouchID / Secure Enclave",
        initial_sign_count: int = 0,
        *,
        check_curve_point: bool = False,
    ) -> dict[str, Any]:
        cred = str(credential_id or "").strip()
        if not cred or len(cred) > 256:
            raise ValueError("Invalid guardian credential_id")
        if isinstance(initial_sign_count, bool) or not isinstance(initial_sign_count, int) or initial_sign_count < 0:
            raise ValueError("Invalid initial_sign_count")
        extract_p256_spki_coordinates(public_key_spki_pem, check_curve_point=check_curve_point)

        with self._lock:
            self._reload_if_changed()
            if cred in self._guardians:
                raise ValueError(f"GUARDIAN_CREDENTIAL_ALREADY_EXISTS:{cred}")
            if len(self._guardians) >= MAX_ENROLLED_GUARDIANS:
                raise ValueError("MAX_ENROLLED_GUARDIANS_EXCEEDED")
            rec = {
                "credential_id": cred,
                "public_key_spki_pem": public_key_spki_pem,
                "guardian_label": str(guardian_label)[:128],
                "sign_count": int(initial_sign_count),
            }
            self._guardians[cred] = rec
            self._persist_unlocked()
            return dict(rec)

    def get_guardian(self, credential_id: str) -> dict[str, Any] | None:
        with self._lock:
            self._reload_if_changed()
            rec = self._guardians.get(credential_id)
            return dict(rec) if isinstance(rec, dict) else None

    def update_sign_count(self, credential_id: str, new_count: int) -> None:
        with self._lock:
            self._reload_if_changed()
            if credential_id in self._guardians:
                self._guardians[credential_id]["sign_count"] = int(new_count)
                self._persist_unlocked()

    def verify_and_advance_sign_count(self, credential_id: str, curr_count: int) -> tuple[bool, int]:
        """Atomically verify monotonic `sign_count` and persist the updated counter under LOCK_EX."""
        with self._lock:
            if not self.store_path:
                rec = self._guardians.get(credential_id)
                if rec is None:
                    return False, -1
                prev = int(rec.get("sign_count", 0))
                if not (curr_count == 0 and prev == 0) and curr_count <= prev:
                    return False, prev
                rec["sign_count"] = int(curr_count)
                return True, prev

            self.store_path.parent.mkdir(parents=True, exist_ok=True)
            lock_p = self.store_path.with_suffix(".lock")
            tmp_p = self.store_path.with_suffix(".tmp")
            lock_fd = _open_nofollow_fd(lock_p)
            with os.fdopen(lock_fd, "r+", encoding="utf-8") as lf:
                with _hold_fd_lock(lf, shared=False, timeout_sec=None):
                    if self.store_path.is_symlink():
                        raise PermissionError(f"Refusing symlinked guardian store: {self.store_path}")
                    if self.store_path.is_file():
                        txt = self.store_path.read_text(encoding="utf-8")
                        if txt.strip():
                            self._guardians = json.loads(txt)
                    rec = self._guardians.get(credential_id)
                    if rec is None:
                        return False, -1
                    prev = int(rec.get("sign_count", 0))
                    if not (curr_count == 0 and prev == 0) and curr_count <= prev:
                        return False, prev
                    rec["sign_count"] = int(curr_count)
                    payload_txt = json.dumps(self._guardians, indent=2, sort_keys=True) + "\n"
                    _write_tmp_and_replace_nofollow(tmp_p, self.store_path, payload_txt)
                    st = self.store_path.stat()
                    self._last_stat = (st.st_mtime_ns, st.st_size)
                    return True, prev

    def _persist_unlocked(self) -> None:
        if self.store_path:
            if self.store_path.is_symlink():
                raise PermissionError(f"Refusing to overwrite symlinked guardian store: {self.store_path}")
            self.store_path.parent.mkdir(parents=True, exist_ok=True)
            lock_p = self.store_path.with_suffix(".lock")
            tmp_p = self.store_path.with_suffix(".tmp")
            lock_fd = _open_nofollow_fd(lock_p)
            with os.fdopen(lock_fd, "r+", encoding="utf-8") as lf:
                with _hold_fd_lock(lf, shared=False, timeout_sec=None):
                    payload_txt = json.dumps(self._guardians, indent=2, sort_keys=True) + "\n"
                    _write_tmp_and_replace_nofollow(tmp_p, self.store_path, payload_txt)
                    st = self.store_path.stat()
                    self._last_stat = (st.st_mtime_ns, st.st_size)
