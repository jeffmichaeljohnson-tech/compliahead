"""
Nomos-42 External P-256 Authority Signer (`bootstrap/authority_signer.py`, `CLAUDE-AUD-03c`). CLI-only: never imported by `engine/`
or `scripts/hooks/`. The SEC1 private key stays OUTSIDE the workspace: a macOS Keychain generic password (`/usr/bin/security`,
empty `-T` trust list, so each read needs the user's confirmation) or a 0600 regular file at `NOMOS42_AUTHORITY_PRIVKEY_PATH`.
Only `fim_authority_pub.json` (`alg`, `qx`, `qy`, `key_id`, `store`) is written under `.nomos42_data/anchors/`. Key bytes reach
`/usr/bin/openssl` through an inherited pipe (`/dev/fd/N`), never argv; win32: a scrubbed temp file, `NOMOS42_OPENSSL_PATH` binary.
Writes reach Keychain via `security -i` stdin so the base64 key stays out of argv.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable

from engine import PINNED_SYSTEM_BINARIES, clean_subproc_env
from engine.p256_verify import p256_key_id

OPENSSL = PINNED_SYSTEM_BINARIES["openssl"]
SECURITY = "/usr/bin/security"
SERVICE, LABEL = "tech.nomos42.fim-authority", "Nomos-42 FIM authority key (ES256)"
ENV_KEY_PATH, ENV_KEYCHAIN, ENV_OPENSSL = "NOMOS42_AUTHORITY_PRIVKEY_PATH", "NOMOS42_AUTHORITY_KEYCHAIN", "NOMOS42_OPENSSL_PATH"
STORES = ("external", "keychain")
_O_SAFE = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)  # win32 has no O_NOFOLLOW; O_BINARY (win32 only) stops CRLF/^Z translation
_SPKI_P256_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")


def _openssl(ws: Path, args: list[str], key_pem: bytes | None = None, data: bytes = b"") -> bytes:
    """`@KEY@` -> `/dev/fd/N` of a pre-filled pipe; win32 (no `pass_fds`): a 0600 file in a 0700 temp dir, zero-filled + unlinked."""
    # win32 has no pinned system openssl: `NOMOS42_OPENSSL_PATH` must name an absolute regular file
    exe = os.environ.get(ENV_OPENSSL, "").strip() if (win32 := sys.platform == "win32") else OPENSSL
    if win32 and not (os.path.isabs(exe) and os.path.isfile(exe) and not os.path.islink(exe)):
        raise PermissionError(f"NOMOS_AUTHORITY_OPENSSL_UNAVAILABLE: on win32 set {ENV_OPENSSL} to an absolute openssl path")
    fds: tuple[int, ...] = ()
    tmp_dir = key_ref = ""
    try:
        if key_pem is not None and win32:
            key_ref = os.path.join(tmp_dir := tempfile.mkdtemp(prefix="authority-key-"), "key.pem")
            with os.fdopen(os.open(key_ref, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_SAFE, 0o600), "wb") as fh:
                fh.write(key_pem)
        elif key_pem is not None:
            r_fd, w_fd = os.pipe()
            fds, key_ref = (r_fd,), f"/dev/fd/{r_fd}"
            with os.fdopen(w_fd, "wb") as w_fh:
                w_fh.write(key_pem)
        env = clean_subproc_env(ws, {"SYSTEMROOT": os.environ.get("SYSTEMROOT", "")} if win32 else None)  # a Windows child needs SystemRoot
        proc = subprocess.run([exe, *(a.replace("@KEY@", key_ref) for a in args)], input=data, capture_output=True, env=env, pass_fds=fds, timeout=30, check=False)
    finally:
        for fd in fds:
            os.close(fd)
        if tmp_dir:  # best-effort zero-fill; the unlink + rmdir still run if it fails, so no key file outlives this call
            with contextlib.suppress(OSError), open(key_ref, "r+b") as fh:
                fh.write(b"\0" * os.fstat(fh.fileno()).st_size)
            if os.path.lexists(key_ref):
                os.unlink(key_ref)
            os.rmdir(tmp_dir)
    if proc.returncode != 0:
        raise PermissionError(f"NOMOS_AUTHORITY_OPENSSL_FAILED: {args[0]} rc={proc.returncode}")
    return proc.stdout


def generate_private_pem(ws: Path) -> bytes:
    return _openssl(ws, ["ecparam", "-name", "prime256v1", "-genkey", "-noout"])


def public_point_from_pem(ws: Path, pem: bytes) -> tuple[str, str]:
    der = _openssl(ws, ["ec", "-in", "@KEY@", "-pubout", "-outform", "DER"], pem)
    if len(der) != 91 or der[:26] != _SPKI_P256_PREFIX or der[26] != 0x04:
        raise PermissionError("NOMOS_AUTHORITY_PUBKEY_EXPORT_INVALID: expected uncompressed P-256 SPKI")
    return der[27:59].hex(), der[59:91].hex()


def _der_sig_to_hex(der: bytes) -> str:
    """ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }; P-256 always uses short-form lengths (<= 72 bytes)."""
    if len(der) < 8 or der[0] != 0x30 or der[1] != len(der) - 2:
        raise PermissionError("NOMOS_AUTHORITY_SIGNATURE_DER_INVALID")
    out, i = [], 2
    for _ in range(2):
        if i + 1 >= len(der) or der[i] != 0x02 or not 0 < (n := der[i + 1]) <= 33 or i + 2 + n > len(der):
            raise PermissionError("NOMOS_AUTHORITY_SIGNATURE_DER_INVALID")
        out.append(int.from_bytes(der[i + 2 : i + 2 + n], "big"))
        i += 2 + n
    if i != len(der):
        raise PermissionError("NOMOS_AUTHORITY_SIGNATURE_DER_INVALID")
    return f"{out[0]:064x}:{out[1]:064x}"


def sign_with_pem(ws: Path, pem: bytes, message: bytes) -> str:
    return _der_sig_to_hex(_openssl(ws, ["dgst", "-sha256", "-sign", "@KEY@"], pem, message))


def _account(ws: Path) -> str:
    return "ws-" + hashlib.sha256(os.path.realpath(ws).encode("utf-8")).hexdigest()[:24]


def _run_security(args: list[str], input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    env = {**{k: os.environ[k] for k in ("HOME", "USER", "LOGNAME", "LANG") if k in os.environ}, "PATH": "/usr/bin:/bin"}
    return subprocess.run([SECURITY, *args], input=input_text, capture_output=True, text=True, env=env, timeout=120, check=False)


def _keychain_store(ws: Path, pem: bytes, key_id: str) -> None:
    cmd = f'add-generic-password -U -a {_account(ws)} -s {SERVICE} -l "{LABEL}" -j {key_id} -T "" -w {base64.b64encode(pem).decode("ascii")}\n'
    proc = _run_security(["-i"], input_text=cmd)
    if proc.returncode != 0:
        raise PermissionError(f"NOMOS_AUTHORITY_KEYCHAIN_WRITE_FAILED: rc={proc.returncode}")


def _keychain_load(ws: Path) -> bytes:
    proc = _run_security(["find-generic-password", "-a", _account(ws), "-s", SERVICE, "-w"])
    if proc.returncode != 0:
        raise PermissionError(f"NOMOS_AUTHORITY_KEYCHAIN_READ_FAILED: rc={proc.returncode}")
    return base64.b64decode(proc.stdout.strip(), validate=True)


def _keychain_key_id(ws: Path) -> str | None:
    """Attribute-only lookup (no secret read): the `icmt` comment holds the enrolled `key_id`; None when no item exists."""
    proc = _run_security(["find-generic-password", "-a", _account(ws), "-s", SERVICE])
    m = re.search(r'"icmt"<blob>="([0-9a-f]{32})"', proc.stdout + proc.stderr)
    return None if proc.returncode != 0 else (m.group(1) if m else "")


def _ext_key_path(ws: Path) -> Path:
    path = Path(raw := os.environ.get(ENV_KEY_PATH, "").strip()).expanduser()
    if not raw or not path.is_absolute():
        raise PermissionError(f"NOMOS_AUTHORITY_KEY_PATH_INVALID: set {ENV_KEY_PATH} to an absolute path outside the workspace")
    if os.path.lexists(path) and stat.S_ISLNK(os.lstat(path).st_mode):
        raise PermissionError("NOMOS_AUTHORITY_KEY_PATH_SYMLINK")
    ws_st, key_real = os.stat(ws), Path(os.path.realpath(path))  # inode walk: a string prefix misses APFS case aliases
    if any(os.path.exists(p) and os.path.samestat(ws_st, os.stat(p)) for p in (key_real, *key_real.parents)):
        raise PermissionError("NOMOS_AUTHORITY_KEY_INSIDE_WORKSPACE")
    return path


def _file_load(ws: Path) -> bytes:
    path = _ext_key_path(ws)
    with os.fdopen(os.open(path, os.O_RDONLY | _O_SAFE), "rb") as fh:
        st = os.fstat(fh.fileno())
        posix_unsafe = sys.platform != "win32" and bool(st.st_mode & 0o077 or st.st_uid != os.getuid())
        if not stat.S_ISREG(st.st_mode) or posix_unsafe or path.is_symlink():
            raise PermissionError("NOMOS_AUTHORITY_KEY_FILE_UNSAFE: must be a regular 0600 file owned by this user")
        return fh.read(16384)


def _provision(ws: Path, store: str) -> bytes:
    """Keychain: fresh key. External: reuse an existing safe key file, else create it with `O_EXCL` + 0600."""
    if store == "keychain":
        return generate_private_pem(ws)
    path = _ext_key_path(ws)
    if os.path.lexists(path):
        return _file_load(ws)
    pem = generate_private_pem(ws)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_SAFE, 0o600), "wb") as fh:
        fh.write(pem)
    return pem


def lazy_cli_signer(ws: Path, pub: dict[str, str]) -> Callable[[bytes], str]:
    """Signer that reads the private key on first use only (a Keychain read asks the user then) and caches it per process."""
    cache: list[bytes] = []
    def sign(message: bytes) -> str:  # noqa: E306
        if not cache:
            cache.append(_keychain_load(ws) if pub.get("store") == "keychain" else _file_load(ws))
        return sign_with_pem(ws, cache[0], message)
    return sign


def check_authority_pin(ws: Path, pub: dict[str, str] | None, keychain: bool | None = None) -> list[str]:
    """Compare the pinned public key with the external key store: detects pin removal or substitution by the HMAC-key holder.
    `keychain=None` reads the environment: `NOMOS42_AUTHORITY_KEYCHAIN=1`, else `NOMOS42_AUTHORITY_PRIVKEY_PATH`, else no check."""
    if keychain is None and not (keychain := os.environ.get(ENV_KEYCHAIN, "") == "1") and not os.environ.get(ENV_KEY_PATH, "").strip():
        return []
    store = "keychain" if keychain else "external"
    try:
        path = None if keychain else _ext_key_path(ws)
        held = _keychain_key_id(ws) if path is None else (p256_key_id(*public_point_from_pem(ws, _file_load(ws))) if os.path.lexists(path) else None)
    except (PermissionError, ValueError, OSError, subprocess.SubprocessError):
        return ["RED_FLAG_AUTHORITY_PIN_UNVERIFIABLE"]
    if held is None:
        return ["RED_FLAG_AUTHORITY_KEY_MISSING"] if pub is not None and pub.get("store") == store else []
    if pub is None:
        return ["RED_FLAG_AUTHORITY_DOWNGRADE"]
    return [] if held == pub.get("key_id") else ["RED_FLAG_AUTHORITY_PUBKEY_SUBSTITUTED"]


def cli_enroll_authority(ws: Path, store: str = "", ticket: str = "") -> int:
    """`nomos|compliahead enroll-authority`: step-up when already sealed, provision the key, pin the pub, seal seq N+1."""
    from engine.integrity_ledger import PersistentWormLedgerFIM
    from engine.stepup_review import authorize_cli_governance_action, has_existing_checkpoint_seal

    store = store or ("external" if os.environ.get(ENV_KEY_PATH, "").strip() else "keychain")
    try:
        if store not in STORES:
            raise ValueError(f"NOMOS_AUTHORITY_STORE_INVALID: {store!r} not in {STORES}")
        ledger = PersistentWormLedgerFIM(ws)
        if ledger.authority_pub is not None or os.path.lexists(ledger.authority_pub_path):
            raise PermissionError("NOMOS_AUTHORITY_ALREADY_ENROLLED")
        if has_existing_checkpoint_seal(ledger):
            diff = hashlib.sha256(f"cli:enroll-authority|{store}".encode("utf-8")).hexdigest()
            authorize_cli_governance_action(ledger, f"enroll-authority --store {store}", diff, "enroll-authority", ticket)
        pem = _provision(ws, store)
        qx, qy = public_point_from_pem(ws, pem)
        pub = {"alg": "ES256", "qx": qx, "qy": qy, "key_id": p256_key_id(qx, qy), "store": store}
        if store == "keychain":
            _keychain_store(ws, pem, pub["key_id"])
        anchor = ledger.enroll_authority(pub, lambda msg: sign_with_pem(ws, pem, msg))
    except (PermissionError, ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"status": "AUTHORITY_ENROLLED", "key_id": pub["key_id"], "seq_no": anchor["seq_no"], "store": store}, indent=2, sort_keys=True))
    return 0
