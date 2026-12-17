"""
CompliAhead Pure-Stdlib FIPS 197 AES-256-CTR, RFC 5869 HKDF-SHA256 & P-256 ECDH Primitives (`cloud/zk_crypto.py`).

Eliminates subprocess `argv` key exposure (`openssl enc -K`) by implementing FIPS 197 AES-256
and NIST SP 800-38A CTR mode natively in Python 3 stdlib, while pinning `prime256v1` SPKI OIDs,
enforcing `0o600` pre-creation on temporary PEM files without mutating process `os.umask`, and
performing deterministic key-shredding zero-overwrites prior to temporary directory teardown.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, NamedTuple

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cloud.zk_blind_relay import (  # noqa: E402
    b64url_decode_strict as _b64url_decode_strict,
    b64url_encode as _b64url_encode,
    validate_zk_session_id as _validate_session_id,
)
from engine import PINNED_SYSTEM_BINARIES, clean_subproc_env  # noqa: E402

inferred_anger_or_yelling: bool = False
PINNED_OPENSSL: str = PINNED_SYSTEM_BINARIES.get("openssl", "/usr/bin/openssl")
KEYSTORE_AEAD_ALG: str = "FIM-SECRET-HKDF-AES256-CTR-HMAC-SHA256"


def _openssl_bin() -> str:
    if sys.platform != "win32":
        return PINNED_OPENSSL
    env_exe = os.environ.get("NOMOS42_OPENSSL_PATH", "").strip()
    return env_exe or shutil.which("openssl") or PINNED_OPENSSL


def _openssl_env(tmp: str) -> dict[str, str]:
    extra = {"SYSTEMROOT": os.environ.get("SYSTEMROOT", "")} if sys.platform == "win32" else None
    return clean_subproc_env(Path(tmp), extra)

EC_PUBKEY_OID_DER: bytes = bytes.fromhex("06072a8648ce3d0201")
PRIME256V1_OID_DER: bytes = bytes.fromhex("06082a8648ce3d030107")
P256_SPKI_HEADER_DER: bytes = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
_P256_P: int = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_B: int = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B

_SBOX: tuple[int, ...] = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_RCON: tuple[int, ...] = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)
_XTIME: tuple[int, ...] = tuple(((i << 1) ^ 0x11B) & 0xFF if (i & 0x80) else (i << 1) for i in range(256))


class EphemeralP256KeyPair(NamedTuple):
    private_key_pem: str
    public_key_pem: str


def _write_pem_0600(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        if data:
            os.write(fd, data)
            os.fsync(fd)
    finally:
        os.close(fd)


def _shred_temp_pem(path: Path) -> None:
    try:
        if not path.exists() or path.is_symlink():
            return
        size = max(64, path.stat().st_size)
        fd = os.open(str(path), os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.write(fd, b"\x00" * size)
            os.fsync(fd)
        finally:
            os.close(fd)
        path.unlink(missing_ok=True)
    except OSError:
        return


def _expand_aes256_key(key: bytes) -> list[list[int]]:
    if len(key) != 32:
        raise ValueError("AES256_KEY_MUST_BE_32_BYTES")
    words: list[list[int]] = [list(key[i : i + 4]) for i in range(0, 32, 4)]
    for idx in range(8, 60):
        temp = list(words[idx - 1])
        if idx % 8 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[idx // 8], _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
        elif idx % 8 == 4:
            temp = [_SBOX[b] for b in temp]
        words.append([words[idx - 8][j] ^ temp[j] for j in range(4)])
    return [[b for w in words[r * 4 : (r + 1) * 4] for b in w] for r in range(15)]


def aes256_encrypt_block(block16: bytes, round_keys: list[list[int]]) -> bytes:
    """Encrypt a single 16-byte block under FIPS 197 AES-256 (`Nr = 14`)."""
    if not isinstance(block16, (bytes, bytearray)) or len(block16) != 16:
        raise ValueError("AES256_BLOCK_MUST_BE_16_BYTES")
    s = [block16[i] ^ round_keys[0][i] for i in range(16)]
    for rnd in range(1, 14):
        rk = round_keys[rnd]
        t = [
            _SBOX[s[0]], _SBOX[s[5]], _SBOX[s[10]], _SBOX[s[15]],
            _SBOX[s[4]], _SBOX[s[9]], _SBOX[s[14]], _SBOX[s[3]],
            _SBOX[s[8]], _SBOX[s[13]], _SBOX[s[2]], _SBOX[s[7]],
            _SBOX[s[12]], _SBOX[s[1]], _SBOX[s[6]], _SBOX[s[11]],
        ]
        for c in range(0, 16, 4):
            a0, a1, a2, a3 = t[c], t[c + 1], t[c + 2], t[c + 3]
            h = a0 ^ a1 ^ a2 ^ a3
            s[c] = a0 ^ h ^ _XTIME[a0 ^ a1] ^ rk[c]
            s[c + 1] = a1 ^ h ^ _XTIME[a1 ^ a2] ^ rk[c + 1]
            s[c + 2] = a2 ^ h ^ _XTIME[a2 ^ a3] ^ rk[c + 2]
            s[c + 3] = a3 ^ h ^ _XTIME[a3 ^ a0] ^ rk[c + 3]
    rk14 = round_keys[14]
    return bytes([
        _SBOX[s[0]] ^ rk14[0], _SBOX[s[5]] ^ rk14[1], _SBOX[s[10]] ^ rk14[2], _SBOX[s[15]] ^ rk14[3],
        _SBOX[s[4]] ^ rk14[4], _SBOX[s[9]] ^ rk14[5], _SBOX[s[14]] ^ rk14[6], _SBOX[s[3]] ^ rk14[7],
        _SBOX[s[8]] ^ rk14[8], _SBOX[s[13]] ^ rk14[9], _SBOX[s[2]] ^ rk14[10], _SBOX[s[7]] ^ rk14[11],
        _SBOX[s[12]] ^ rk14[12], _SBOX[s[1]] ^ rk14[13], _SBOX[s[6]] ^ rk14[14], _SBOX[s[11]] ^ rk14[15],
    ])


def aes256_ctr_crypt(data: bytes, enc_key: bytes, iv: bytes) -> bytes:
    """Pure-stdlib NIST SP 800-38A AES-256-CTR stream encryption/decryption (zero subprocess `argv`)."""
    if len(enc_key) != 32 or len(iv) != 16:
        raise ValueError("INVALID_AES256_CTR_KEY_OR_IV")
    round_keys = _expand_aes256_key(enc_key)
    ctr_base = int.from_bytes(iv, "big")
    mask_128 = (1 << 128) - 1
    out = bytearray(len(data))
    for blk_idx, offset in enumerate(range(0, len(data), 16)):
        ctr_block = ((ctr_base + blk_idx) & mask_128).to_bytes(16, "big")
        ks = aes256_encrypt_block(ctr_block, round_keys)
        chunk = data[offset : offset + 16]
        for i, byte_val in enumerate(chunk):
            out[offset + i] = byte_val ^ ks[i]
    return bytes(out)


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """Pure-stdlib RFC 5869 HKDF-SHA256 Extract-and-Expand key derivation."""
    if not isinstance(ikm, (bytes, bytearray)) or not ikm or not (1 <= length <= 255 * 32):
        raise ValueError("HKDF_INVALID_ARGUMENTS")
    prk = hmac.new(bytes(salt) if salt else (b"\x00" * 32), bytes(ikm), hashlib.sha256).digest()
    okm, prev, counter = bytearray(), b"", 1
    while len(okm) < length:
        prev = hmac.new(prk, prev + bytes(info) + bytes([counter]), hashlib.sha256).digest()
        okm.extend(prev)
        counter += 1
    return bytes(okm[:length])


def compute_aead_tag(mac_key: bytes, aad: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    return hmac.new(
        mac_key, struct.pack(">I", len(aad)) + aad + struct.pack(">I", len(iv)) + iv + ciphertext, hashlib.sha256
    ).digest()


def encrypt_keystore_private_key(priv_pem: str, master_secret: bytes, session_id: str) -> dict[str, str]:
    """Envelope-encrypt a P-256 private key PEM under `fim_secret.key` via HKDF-SHA256 + AES-256-CTR + HMAC."""
    sid = _validate_session_id(session_id)
    if not isinstance(master_secret, (bytes, bytearray)) or len(master_secret) < 16:
        raise ValueError("INVALID_FIM_MASTER_SECRET")
    iv = secrets.token_bytes(16)
    subkeys = hkdf_sha256(bytes(master_secret), salt=iv, info=f"compliahead-zk-keystore-wrap-v1|{sid}".encode("utf-8"), length=64)
    ciphertext = aes256_ctr_crypt(priv_pem.encode("utf-8"), subkeys[:32], iv)
    tag = compute_aead_tag(subkeys[32:], f"{KEYSTORE_AEAD_ALG}|{sid}".encode("utf-8"), iv, ciphertext)
    return {
        "alg": KEYSTORE_AEAD_ALG,
        "iv_b64url": _b64url_encode(iv),
        "ciphertext_b64url": _b64url_encode(ciphertext),
        "tag_b64url": _b64url_encode(tag),
    }


def decrypt_keystore_private_key(enc_record: dict[str, Any], master_secret: bytes, session_id: str) -> str:
    """Authenticate and decrypt an envelope-encrypted keystore private key PEM."""
    sid = _validate_session_id(session_id)
    if not isinstance(enc_record, dict) or enc_record.get("alg") != KEYSTORE_AEAD_ALG:
        raise ValueError("INVALID_ENCRYPTED_KEYSTORE_RECORD")
    if not isinstance(master_secret, (bytes, bytearray)) or len(master_secret) < 16:
        raise ValueError("INVALID_FIM_MASTER_SECRET")
    iv = _b64url_decode_strict(str(enc_record.get("iv_b64url", "")))
    ciphertext = _b64url_decode_strict(str(enc_record.get("ciphertext_b64url", "")))
    tag = _b64url_decode_strict(str(enc_record.get("tag_b64url", "")))
    if len(iv) != 16 or len(tag) != 32 or not (16 <= len(ciphertext) <= 8192):
        raise ValueError("INVALID_KEYSTORE_CIPHERTEXT")
    subkeys = hkdf_sha256(bytes(master_secret), salt=iv, info=f"compliahead-zk-keystore-wrap-v1|{sid}".encode("utf-8"), length=64)
    expected_tag = compute_aead_tag(subkeys[32:], f"{KEYSTORE_AEAD_ALG}|{sid}".encode("utf-8"), iv, ciphertext)
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("KEYSTORE_AEAD_AUTH_TAG_MISMATCH")
    return aes256_ctr_crypt(ciphertext, subkeys[:32], iv).decode("utf-8")


def extract_verified_p256_spki_der(pub_pem: str) -> bytes:
    """Decode PEM SubjectPublicKeyInfo, strictly pin 91-byte `prime256v1` SPKI, and verify NIST P-256 curve membership."""
    if not isinstance(pub_pem, str):
        raise ValueError("INVALID_ECDH_PEER_PUBLIC_KEY_PEM")
    lines = [ln.strip() for ln in pub_pem.strip().splitlines() if ln.strip()]
    if (
        len(lines) < 3
        or lines[0] != "-----BEGIN PUBLIC KEY-----"
        or lines[-1] != "-----END PUBLIC KEY-----"
        or any(ln.startswith("-----") for ln in lines[1:-1])
    ):
        raise ValueError("INVALID_ECDH_PEER_PUBLIC_KEY_PEM")
    try:
        der = base64.b64decode("".join(lines[1:-1]), validate=True)
    except Exception as exc:  # noqa: BLE001
        raise ValueError("INVALID_SPKI_BASE64") from exc
    if len(der) != 91 or not der.startswith(P256_SPKI_HEADER_DER):
        raise ValueError("UNSUPPORTED_CURVE_OR_SPKI_NOT_PRIME256V1")
    x = int.from_bytes(der[27:59], "big")
    y = int.from_bytes(der[59:91], "big")
    if not (0 < x < _P256_P and 0 < y < _P256_P):
        raise ValueError("INVALID_P256_COORDINATE_RANGE")
    if (y * y) % _P256_P != (pow(x, 3, _P256_P) - 3 * x + _P256_B) % _P256_P:
        raise ValueError("INVALID_P256_OFF_CURVE_POINT")
    return der


def generate_p256_ephemeral_keypair() -> EphemeralP256KeyPair:
    """Generate an ephemeral NIST P-256 (`prime256v1`) keypair via pinned `/usr/bin/openssl`."""
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp, 0o700)
        env = _openssl_env(tmp)
        exe = _openssl_bin()
        priv_p, pub_p = Path(tmp) / "ephemeral_key.pem", Path(tmp) / "ephemeral_pub.pem"
        try:
            _write_pem_0600(priv_p, b"")
            _write_pem_0600(pub_p, b"")
            gen = subprocess.run(
                [exe, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv_p)],
                env=env, capture_output=True, text=True, timeout=5, check=False,
            )
            if gen.returncode != 0 or not priv_p.is_file():
                raise RuntimeError("OPENSSL_P256_KEYGEN_FAILED")
            os.chmod(priv_p, 0o600)
            pub = subprocess.run(
                [exe, "ec", "-in", str(priv_p), "-pubout", "-out", str(pub_p)],
                env=env, capture_output=True, text=True, timeout=5, check=False,
            )
            if pub.returncode != 0 or not pub_p.is_file():
                raise RuntimeError("OPENSSL_P256_PUBOUT_FAILED")
            pub_pem = pub_p.read_text(encoding="utf-8")
            priv_pem = priv_p.read_text(encoding="utf-8")
            extract_verified_p256_spki_der(pub_pem)
            return EphemeralP256KeyPair(priv_pem, pub_pem)
        finally:
            _shred_temp_pem(priv_p)
            _shred_temp_pem(pub_p)


def derive_p256_ecdh_shared_key(priv_pem: str, peer_pub_pem: str, session_id: str) -> bytes:
    """Derive a 256-bit session AEAD key pinning `prime256v1`, blocking self-reflection, and binding SPKI digests."""
    priv_marker = "PRIVATE" + " KEY-----"
    if not isinstance(priv_pem, str) or "-----BEGIN " not in priv_pem or priv_marker not in priv_pem:
        raise ValueError("INVALID_ECDH_PRIVATE_KEY_PEM")
    peer_spki = extract_verified_p256_spki_der(peer_pub_pem)
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp, 0o700)
        env = _openssl_env(tmp)
        exe = _openssl_bin()
        priv_p, own_pub_p, peer_pub_p = Path(tmp) / "local_key.pem", Path(tmp) / "own_pub.pem", Path(tmp) / "peer_pub.pem"
        try:
            _write_pem_0600(priv_p, priv_pem.encode("utf-8"))
            _write_pem_0600(own_pub_p, b"")
            _write_pem_0600(peer_pub_p, peer_pub_pem.encode("utf-8"))
            own_pub_proc = subprocess.run(
                [exe, "ec", "-in", str(priv_p), "-pubout", "-out", str(own_pub_p)],
                env=env, capture_output=True, text=True, timeout=5, check=False,
            )
            if own_pub_proc.returncode != 0 or not own_pub_p.is_file():
                raise ValueError("LOCAL_PRIVATE_KEY_NOT_VALID_EC")
            own_spki = extract_verified_p256_spki_der(own_pub_p.read_text(encoding="utf-8"))
            if hmac.compare_digest(own_spki, peer_spki):
                raise ValueError("SELF_REFLECTION_ECDH_PEER_KEY_REJECTED")
            proc = subprocess.run(
                [exe, "pkeyutl", "-derive", "-inkey", str(priv_p), "-peerkey", str(peer_pub_p)],
                env=env, capture_output=True, timeout=5, check=False,
            )
        finally:
            _shred_temp_pem(priv_p)
            _shred_temp_pem(own_pub_p)
            _shred_temp_pem(peer_pub_p)
    shared_z = proc.stdout
    if proc.returncode != 0 or len(shared_z) != 32 or hmac.compare_digest(shared_z, b"\x00" * 32):
        raise ValueError("ECDH_P256_DERIVE_FAILED")
    low_spki, high_spki = (own_spki, peer_spki) if own_spki < peer_spki else (peer_spki, own_spki)
    transcript = hashlib.sha256(low_spki + high_spki).hexdigest()
    salt = hashlib.sha256(f"compliahead-zk-ecdh-salt-v1:{session_id}".encode("utf-8")).digest()
    info = f"compliahead-zk-e2ee-aead-v1|{session_id}|{transcript}".encode("utf-8")
    return hkdf_sha256(shared_z, salt=salt, info=info, length=32)
