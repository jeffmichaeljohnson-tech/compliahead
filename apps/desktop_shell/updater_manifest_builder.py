"""
Signed Multi-Platform Updater Manifest Builder (`apps/desktop_shell/updater_manifest_builder.py`, `W3-GAP-03`).

`build_signed_updater_manifest` hashes each platform archive on disk (regular, non-empty, never through a symlink),
signs the transcript `updater_verifier.signed_message` for every entry with the ES256 release authority, re-checks the
whole document with `updater_verifier.verify_update_manifest` and only then writes `latest.json` (0o644, atomic).

Key: explicit `key_file` (unencrypted 0600 PEM owned by this user, outside the workspace, via `engine.ledger_verify.
sign_with_authority`) or `resolve_noninteractive_authority_signer` (`NOMOS42_AUTHORITY_PRIVKEY_PATH` + pinned
`fim_authority_pub.json`); neither reads the Keychain or prompts. `pubkey_pem` pins the public point before signing.
Limits: `signature` is the verifier's `r:s` hex form (not base64 DER or minisign, so `tauri-plugin-updater` cannot consume
it), and the signed transcript covers platform, version, URL, digest and `expires_at` only: `notes` and `pub_date` are not.
"""

from __future__ import annotations

import base64, hashlib, importlib, json, os, re, stat, sys, tempfile  # noqa: E401
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from apps.desktop_shell import updater_verifier as uv

inferred_anger_or_yelling: bool = False

BUILD_TARGETS = ("darwin-aarch64", "darwin-x86_64", "windows-x86_64", "linux-x86_64")
SELF_VERIFY_FLOOR = "0.0.0-0"  # lowest SemVer value: every release `X.Y.Z` is newer, so self-verification never trips anti-downgrade
MAX_NOTES_CHARS = 8192
MAX_KEY_BYTES = 16384
_RELEASE_SEMVER_RE = re.compile(r"\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")
_PUB_DATE_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
_SPEC_RE = re.compile(r"\A([a-z0-9_-]+)=(.+)@([A-Za-z][A-Za-z0-9+.-]*:.*)\Z", re.S)  # greedy path: the last `@scheme:` starts the URL
_SPKI_P256_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
_TAURI_CONF = Path(__file__).resolve().parent / "tauri.conf.json"


class UpdaterManifestBuildError(ValueError):
    """Raised when inputs, keys or the self-verification refuse a manifest build."""


def default_release_version(conf_path: Path = _TAURI_CONF) -> str:
    """The desktop shell version from `tauri.conf.json`."""
    return str(json.loads(conf_path.read_text(encoding="utf-8")).get("version", ""))


def default_pub_date() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def require_release_version(version: object) -> str:
    if not isinstance(version, str) or not _RELEASE_SEMVER_RE.fullmatch(version):
        raise UpdaterManifestBuildError(f"UPDATER_BUILD_VERSION_NOT_X_Y_Z:{version!r}")
    return version


def require_pub_date(pub_date: object) -> str:
    try:
        if not isinstance(pub_date, str) or not _PUB_DATE_RE.fullmatch(pub_date):
            raise ValueError(pub_date)
        datetime.strptime(pub_date, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise UpdaterManifestBuildError(f"UPDATER_BUILD_PUB_DATE_NOT_RFC3339_UTC:{pub_date!r}") from exc
    return pub_date


def parse_artifact_spec(spec: str) -> tuple[str, Path, str]:
    """`<target>=<file>@<https_url>` -> `(target, Path(file), url)`; the URL itself is checked later by `require_https_url`."""
    m = _SPEC_RE.fullmatch(spec if isinstance(spec, str) else "")
    if not m:
        raise UpdaterManifestBuildError("UPDATER_BUILD_ARTIFACT_SPEC_INVALID: expected <target>=<file>@<https_url>")
    if m.group(1) not in BUILD_TARGETS:
        raise UpdaterManifestBuildError(f"UPDATER_BUILD_TARGET_UNSUPPORTED:{m.group(1)}")
    return m.group(1), Path(m.group(2)), m.group(3)


def parse_artifact_specs(specs: list[str]) -> dict[str, tuple[Path, str]]:
    out: dict[str, tuple[Path, str]] = {}
    for spec in specs:
        target, path, url = parse_artifact_spec(spec)
        if target in out:
            raise UpdaterManifestBuildError(f"UPDATER_BUILD_TARGET_DUPLICATE:{target}")
        out[target] = (path, url)
    return out


def _open_regular(path: Path) -> int:
    """`O_NOFOLLOW` descriptor of a regular file; a symlink, FIFO, device or directory is refused without blocking."""
    if os.path.lexists(path) and stat.S_ISLNK(os.lstat(path).st_mode):
        raise UpdaterManifestBuildError(f"UPDATER_BUILD_FILE_IS_SYMLINK:{path.name}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise UpdaterManifestBuildError(f"UPDATER_BUILD_FILE_UNREADABLE:{path.name}:{type(exc).__name__}") from exc
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise UpdaterManifestBuildError(f"UPDATER_BUILD_FILE_NOT_REGULAR:{path.name}")
    return fd


def sha256_regular_file(path: Path) -> tuple[str, int]:
    """Streamed SHA-256 and size of a non-empty regular file."""
    with os.fdopen(_open_regular(Path(path)), "rb") as fh:
        digest, size = hashlib.file_digest(fh, "sha256").hexdigest(), os.fstat(fh.fileno()).st_size
    if size == 0:
        raise UpdaterManifestBuildError(f"UPDATER_BUILD_FILE_EMPTY:{Path(path).name}")
    return digest, size


def _read_small(path: Path) -> tuple[bytes, os.stat_result]:
    with os.fdopen(_open_regular(Path(path)), "rb") as fh:
        st, data = os.fstat(fh.fileno()), fh.read(MAX_KEY_BYTES + 1)
    if len(data) > MAX_KEY_BYTES:
        raise UpdaterManifestBuildError("UPDATER_BUILD_KEY_FILE_TOO_LARGE")
    return data, st


def load_public_pem(path: Path) -> dict[str, str]:
    """ES256 authority dict from an uncompressed P-256 SPKI PEM (`openssl ec -pubout`)."""
    text = _read_small(Path(path))[0].decode("ascii", "replace")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) < 3 or lines[0] != "-----BEGIN PUBLIC KEY-----" or lines[-1] != "-----END PUBLIC KEY-----":
        raise UpdaterManifestBuildError("UPDATER_PUBKEY_PEM_NOT_SPKI_PUBLIC_KEY")
    try:
        der = base64.b64decode("".join(lines[1:-1]), validate=True)
    except ValueError as exc:
        raise UpdaterManifestBuildError("UPDATER_PUBKEY_PEM_BASE64_INVALID") from exc
    if len(der) != 91 or der[:26] != _SPKI_P256_PREFIX or der[26] != 0x04:
        raise UpdaterManifestBuildError("UPDATER_PUBKEY_PEM_NOT_UNCOMPRESSED_P256")
    return {"alg": "ES256", "qx": der[27:59].hex(), "qy": der[59:91].hex()}


def _inside_workspace(ws: Path, candidate: Path) -> bool:
    ws_real, cand_real = os.path.normcase(os.path.realpath(ws)), os.path.normcase(os.path.realpath(candidate))
    if cand_real == ws_real or cand_real.startswith(ws_real.rstrip(os.sep) + os.sep):
        return True
    key_real = Path(os.path.realpath(candidate))
    return os.path.exists(ws) and any(os.path.exists(q) and os.path.samestat(os.stat(ws), os.stat(q)) for q in (key_real, *key_real.parents))


def _key_file_signer(ws: Path, key_file: Path) -> tuple[dict[str, str], Callable[[bytes], str]]:
    asg = importlib.import_module("bootstrap.authority_signer")
    if _inside_workspace(ws, key_file):  # a key inside the workspace can be committed
        raise UpdaterManifestBuildError("UPDATER_BUILD_KEY_FILE_INSIDE_WORKSPACE")
    pem, st = _read_small(Path(key_file))
    if sys.platform != "win32" and (st.st_mode & 0o077 or st.st_uid != os.getuid()):
        raise UpdaterManifestBuildError("UPDATER_BUILD_KEY_FILE_UNSAFE: must be a 0600 regular file owned by this user")
    if b"ENCRYPTED" in pem or b"-----BEGIN" not in pem:  # an encrypted key would make openssl ask on /dev/tty
        raise UpdaterManifestBuildError("UPDATER_BUILD_KEY_FILE_ENCRYPTED_OR_NOT_PEM")
    qx, qy = asg.public_point_from_pem(ws, pem)
    return {"alg": "ES256", "qx": qx, "qy": qy}, lambda message: asg.sign_with_pem(ws, pem, message)


def resolve_release_signer(ws: Path, key_file: Path | None, pubkey_pem: Path | None) -> tuple[dict[str, str], Callable[[bytes], str]]:
    if key_file is not None:
        pub, signer = _key_file_signer(ws, key_file)
    else:
        found, reason = importlib.import_module("bootstrap.cli_v1_commands").resolve_noninteractive_authority_signer(ws)
        if found is None:
            raise UpdaterManifestBuildError(f"UPDATER_BUILD_SIGNER_UNAVAILABLE:{reason}")
        pub, signer = {"alg": "ES256", "qx": str(found[0]["qx"]).lower(), "qy": str(found[0]["qy"]).lower()}, found[1]
    if pubkey_pem is not None and load_public_pem(pubkey_pem) != pub:
        raise UpdaterManifestBuildError("UPDATER_BUILD_KEY_DOES_NOT_MATCH_PUBKEY_PEM")
    return pub, signer


def _write_public_atomic(target: Path, text: str) -> None:
    """Atomic 0o644 regular-file write; no symlink ancestor, and an existing symlink at `target` is refused."""
    from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors

    target.parent.mkdir(parents=True, exist_ok=True)
    verify_no_symlink_ancestors(target)
    if os.path.lexists(target) and not stat.S_ISREG(os.lstat(target).st_mode):
        raise UpdaterManifestBuildError("UPDATER_BUILD_OUTPUT_NOT_REGULAR_FILE")
    fd, tmp = tempfile.mkstemp(prefix=f".{target.name}.tmp.", dir=str(target.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(text.encode("utf-8"))
            if hasattr(os, "fchmod"):
                os.fchmod(fh.fileno(), 0o644)
            fh.flush()
            os.fsync(fh.fileno())
        if not hasattr(os, "fchmod"):
            os.chmod(tmp, 0o644)
        os.replace(tmp, target)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def build_signed_updater_manifest(
    *,
    version: str,
    pub_date: str,
    notes: str,
    artifacts: dict[str, tuple[Path, str]],
    workspace_root: Path,
    key_file: Path | None = None,
    pubkey_pem: Path | None = None,
    output_path: Path | None = None,
    expires_at: str | None = None,
) -> dict[str, Any]:
    """Hash, sign, self-verify and (optionally) write `latest.json`. Raises `ValueError`/`PermissionError` on any refusal."""
    lv = importlib.import_module("engine.ledger_verify")
    require_release_version(version)
    require_pub_date(pub_date)
    if expires_at is not None:
        require_pub_date(expires_at)
    if not isinstance(notes, str) or len(notes) > MAX_NOTES_CHARS:
        raise UpdaterManifestBuildError("UPDATER_BUILD_NOTES_INVALID")
    if not isinstance(artifacts, dict) or not artifacts:
        raise UpdaterManifestBuildError("UPDATER_BUILD_NO_ARTIFACTS")
    if unsupported := sorted(set(artifacts) - set(BUILD_TARGETS)):
        raise UpdaterManifestBuildError(f"UPDATER_BUILD_TARGET_UNSUPPORTED:{unsupported[0]}")
    urls = {t: uv.require_https_url(artifacts[t][1]) for t in sorted(artifacts)}  # cheap checks before any large file is read
    out = None if output_path is None else Path(output_path).expanduser().parent.resolve() / Path(output_path).name
    if out is not None and (out.suffix != ".json" or out in {Path(p).expanduser().resolve() for p, _u in artifacts.values()}):
        raise UpdaterManifestBuildError("UPDATER_BUILD_OUTPUT_MUST_BE_A_JSON_PATH_THAT_IS_NOT_AN_ARTIFACT")
    hashed = {t: (urls[t], *sha256_regular_file(Path(artifacts[t][0]))) for t in sorted(artifacts)}
    ws = Path(workspace_root).resolve()
    pub, signer = resolve_release_signer(ws, key_file, pubkey_pem)
    platforms = {
        t: {"sha256": d, "signature": lv.sign_with_authority(pub, signer, uv.signed_message(t, version, u, d, expires_at)), "url": u}
        for t, (u, d, _size) in hashed.items()
    }
    doc: dict[str, Any] = {"notes": notes, "platforms": platforms, "pub_date": pub_date, "version": version}
    if expires_at is not None:
        doc["expires_at"] = expires_at
    text = json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    for target, (_u, digest, _size) in hashed.items():  # fail closed: the written file must verify exactly as an updater would
        if uv.verify_update_manifest(text, target, SELF_VERIFY_FLOOR, pub)["expected_sha256"] != digest:
            raise UpdaterManifestBuildError(f"UPDATER_BUILD_SELF_VERIFY_FAILED:{target}")
    if out is not None:
        _write_public_atomic(out, text)
    return {"authority_pub": pub, "manifest": doc, "manifest_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "output": str(out) if out is not None else None, "platform_sizes": {t: s for t, (_u, _d, s) in hashed.items()}, "self_verified": True}


__all__ = ["BUILD_TARGETS", "UpdaterManifestBuildError", "build_signed_updater_manifest", "default_pub_date", "default_release_version", "load_public_pem",
           "parse_artifact_spec", "parse_artifact_specs", "require_pub_date", "require_release_version", "resolve_release_signer", "sha256_regular_file"]
