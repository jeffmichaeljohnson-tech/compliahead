"""
`compliahead export-binder` (`bootstrap/cli_binder_export.py`): write the workspace auditor pack ZIP to `--output`.

The pack is the one `GET /api/autopilot/binder.zip` serves (`AutopilotOrganizer.build_auditor_pack_zip_bytes`).
`--sign` signs `MANIFEST_SHA256.json` with the non-interactive authority key (`--authority-key`, else
`NOMOS42_AUTHORITY_PRIVKEY_PATH`), which must match the enrolled `fim_authority_pub.json`; the Keychain is never read and
nothing prompts. `--tsa-url` (with `--enable-network`) embeds an RFC 3161 reply over SHA-256 of the manifest as
`RFC3161_TIMESTAMP.tsr`; `--synthetic-tsa` embeds a deterministic offline rehearsal reply instead, whose placeholder
signature no TSA made (`rehearsal_synthetic_tsa: true`, policy OID `SYNTHETIC_TSA_POLICY_OID`). The workspace must hold a
WORM ledger, and the output may not be inside its `.nomos42_data` or any WORM-protected path. The archive is verified with `verify_binder_zip` before it is
written and again after it is read back; any refusal exits 2 and leaves no output file. Conformity: NOT CLAIMED.
"""

from __future__ import annotations

import argparse, contextlib, hashlib, importlib, os, sqlite3, stat, uuid  # noqa: E401
from pathlib import Path
from typing import Any, Callable, Iterator

from bootstrap.cli_v1_helpers import EXIT_PASS, EXIT_REFUSED, PIN_REL, CliRefusal, _emit, _read_regular, _tsa_view, binder_verification_status

inferred_anger_or_yelling: bool = False

CONFORMITY = "NOT CLAIMED"
KEY_ENV = "NOMOS42_AUTHORITY_PRIVKEY_PATH"  # = bootstrap.authority_signer.ENV_KEY_PATH
SYNTHETIC_TSA_SERIAL = (1 << 255) | 0xB1DE  # fixed: the same manifest always gets the same rehearsal token
# Policy OID marking every rehearsal token (2.25 = UUID arc, needs no registration). `verify-binder` reports `policy_oid`,
# so an auditor can tell a rehearsal token from a real TSA reply.
SYNTHETIC_TSA_POLICY_OID = "2.25." + str(uuid.uuid5(uuid.NAMESPACE_URL, "urn:compliahead:rfc3161:offline-rehearsal:v1").int)
TSA_NONE, TSA_SYNTHETIC, TSA_NETWORK = "NONE", "SYNTHETIC_REHEARSAL", "NETWORK"


def resolve_export_target(ws: Path, raw_output: str) -> Path:
    """Absolute output path with a real (symlink-free) parent. Refuses `..`, a non-`.zip` name, an existing symlink,
    directory, FIFO or other non-regular entry, a missing parent, and any WORM-protected path inside the workspace."""
    text = str(raw_output or "").strip()
    if not text or "\x00" in text:
        raise CliRefusal("OUTPUT_REQUIRED")
    given = Path(text).expanduser()
    if ".." in given.parts:
        raise CliRefusal("OUTPUT_PATH_TRAVERSAL_REFUSED")
    if given.suffix.lower() != ".zip" or given.name.startswith("."):
        raise CliRefusal("OUTPUT_MUST_BE_A_ZIP_FILE_NAME")
    parent = Path(os.path.abspath(given)).parent
    if not parent.is_dir():
        raise CliRefusal("OUTPUT_PARENT_NOT_A_DIRECTORY")
    target = Path(os.path.realpath(parent)) / given.name
    for path in (given, target):
        if os.path.lexists(path):
            mode = os.lstat(path).st_mode
            if stat.S_ISLNK(mode):
                raise CliRefusal("OUTPUT_IS_SYMLINK")
            if stat.S_ISDIR(mode):
                raise CliRefusal("OUTPUT_IS_DIRECTORY")
            if not stat.S_ISREG(mode):
                raise CliRefusal("OUTPUT_NOT_REGULAR_FILE")
    if (rel := _workspace_relpath(ws, target)) is not None:
        if rel.split("/", 1)[0].casefold() == ".nomos42_data":
            raise CliRefusal("OUTPUT_INSIDE_WORKSPACE_DATA_DIR")
        prefixes = importlib.import_module("engine.integrity_ledger").IMMUTABLE_PROTECTED_PREFIXES
        if importlib.import_module("engine.ledger_verify").is_immutable_protected_path(rel, prefixes):
            raise CliRefusal("OUTPUT_IS_WORM_PROTECTED_PATH")
    return target


def _workspace_relpath(ws: Path, target: Path) -> str | None:
    """`target` relative to the workspace, found by inode rather than string prefix: on a case-insensitive volume
    `MYWS/engine` and `myws/engine` are one directory. `None` when `target` is outside the workspace."""
    ws_st = os.stat(ws)
    for anc in target.parents:
        if os.path.exists(anc) and os.path.samestat(ws_st, os.stat(anc)):
            return target.relative_to(anc).as_posix()
    return None


@contextlib.contextmanager
def _key_path_env(key_path: str) -> Iterator[None]:
    """Point `NOMOS42_AUTHORITY_PRIVKEY_PATH` at `--authority-key` for one signer lookup, then restore it."""
    saved = os.environ.get(KEY_ENV)
    if key_path:
        os.environ[KEY_ENV] = key_path
    try:
        yield
    finally:
        if saved is None:
            os.environ.pop(KEY_ENV, None)
        else:
            os.environ[KEY_ENV] = saved


def resolve_export_signer(ws: Path, sign: bool, key_path: str) -> tuple[tuple[dict[str, str], Callable[[bytes], str]] | None, str]:
    """`(None, "UNSIGNED")` without `--sign`; otherwise a signer whose key matches the enrolled pin, or a refusal."""
    pinned = os.path.lexists(Path(ws) / PIN_REL)
    if not sign:
        if key_path:
            raise CliRefusal("AUTHORITY_KEY_REQUIRES_SIGN")
        if pinned:  # the verifier requires a signature once a key is enrolled, so an unsigned pack would fail it
            raise CliRefusal("PINNED_AUTHORITY_REQUIRES_SIGN: pass --sign")
        return None, "UNSIGNED"
    if key_path and not os.path.isabs(os.path.expanduser(key_path)):
        raise CliRefusal("AUTHORITY_KEY_PATH_MUST_BE_ABSOLUTE")
    resolve = importlib.import_module("bootstrap.cli_v1_commands").resolve_noninteractive_authority_signer
    with _key_path_env(os.path.expanduser(key_path) if key_path else ""):
        signer, reason = resolve(ws)
    if signer is None:
        raise CliRefusal(f"SIGNING_REFUSED:{reason}")
    return signer, reason


def resolve_tsa_token(a: argparse.Namespace) -> tuple[Any, str]:
    """`(token_or_callable_or_None, mode)`; a TSA URL needs `--enable-network` and is contacted only while packing."""
    url, synthetic = str(getattr(a, "tsa_url", "") or "").strip(), bool(getattr(a, "synthetic_tsa", False))
    if url and synthetic:
        raise CliRefusal("TSA_MODE_CONFLICT: use one of --tsa-url or --synthetic-tsa")
    if synthetic:
        tsa = importlib.import_module("arena.jcs_and_tsa")
        return (lambda digest: tsa.build_synthetic_timestamp_response_der(digest, serial=SYNTHETIC_TSA_SERIAL, policy_oid=SYNTHETIC_TSA_POLICY_OID)), TSA_SYNTHETIC
    if not url:
        return None, TSA_NONE
    if not getattr(a, "enable_network", False):
        raise CliRefusal("NETWORK_NOT_ENABLED: pass --enable-network to contact the TSA")
    if not url.lower().startswith("https://"):
        raise CliRefusal("TSA_URL_MUST_BE_HTTPS")
    client = importlib.import_module("cloud.rfc3161_tsa_client").Rfc3161TsaClient(enabled=True)
    return client.binder_token_callable(url), TSA_NETWORK


def _verify(zip_bytes: bytes, ws: Path) -> dict[str, Any]:
    out = importlib.import_module("apps.autopilot.binder_verifier").verify_binder_zip(zip_bytes, ws)
    if not out.get("integrity_ok"):
        raise CliRefusal(f"EXPORT_VERIFICATION_FAILED:{_failure_reason(out)}")
    return out


def _failure_reason(out: dict[str, Any]) -> str:
    """The first check that failed, in verification order. A note such as `UNSIGNED` is never given as the cause."""
    sig, tsr = out.get("manifest_signature") or {}, out.get("rfc3161_timestamp") or {}
    for failed, reason in ((bool(out.get("error")), out.get("error")), (out.get("digests_ok") is False, "DIGEST_MISMATCH_OR_UNLISTED_ENTRY"),
                           (out.get("chain_binding_ok") is False, f"CHAIN_BINDING:{(out.get('worm_chain') or {}).get('reason') or 'TIP_NOT_FOUND'}"),
                           (sig.get("present") and not out.get("manifest_authenticated"), f"SIGNATURE:{sig.get('reason')}"),
                           (bool(tsr) and not tsr.get("ok"), f"RFC3161:{tsr.get('reason')}"), (out.get("clauses_ok") is False, "CLAUSE_SECTIONS_MISSING")):
        if failed:
            return str(reason)
    return "INTEGRITY_NOT_VERIFIED"


def _export(ws: Path, a: argparse.Namespace) -> dict[str, Any]:
    if not os.path.isfile(Path(ws) / ".nomos42_data" / "worm_ledger.sqlite3"):  # refuse before the organizer writes anything
        raise CliRefusal("WORKSPACE_NOT_BOOTSTRAPPED: the binder binds to the WORM ledger; seal a checkpoint first")
    target = resolve_export_target(ws, getattr(a, "output", ""))
    token, tsa_mode = resolve_tsa_token(a)
    signer, signer_reason = resolve_export_signer(ws, bool(getattr(a, "sign", False)), str(getattr(a, "authority_key", "") or "").strip())
    organizer = importlib.import_module("apps.autopilot.binder_organizer").AutopilotOrganizer.from_saved_state(ws)
    zip_bytes = organizer.build_auditor_pack_zip_bytes(authority_signer=signer, tsa_token_der=token)
    _verify(zip_bytes, ws)  # nothing is written for a pack the verifier refuses
    importlib.import_module("bootstrap.fs_atomic_writer").write_regular_file_atomic(target, zip_bytes)
    try:
        written = _read_regular(str(target), len(zip_bytes))
        if written != zip_bytes:
            raise CliRefusal("EXPORT_READBACK_MISMATCH")
        out = _verify(written, ws)
    except (ValueError, OSError):
        with contextlib.suppress(OSError):
            os.unlink(target)
        raise
    tsr = out.get("rfc3161_timestamp")
    return {
        "mode": "EXPORT_BINDER", "output": str(target), "bytes": len(written), "sha256": hashlib.sha256(written).hexdigest(),
        "signed": signer is not None, "authority_signer": signer_reason, "signer_key_id": signer[0]["key_id"] if signer else None,
        "manifest_authenticated": bool(out.get("manifest_authenticated")), "integrity_ok": True,
        "verification_status": binder_verification_status(out), "rfc3161_timestamp": tsa_mode,
        "rfc3161_verification": _tsa_view(tsr) if isinstance(tsr, dict) else None,
        "rfc3161_check_scope": "Structure, imprint and status only; the TSA signature and certificate chain are not verified." if tsr else None,
        "rehearsal_synthetic_tsa": tsa_mode == TSA_SYNTHETIC, "network_used": tsa_mode == TSA_NETWORK,
        "conformity": CONFORMITY, "conformity_claimed": False,
    }


def cmd_export_binder(ws: Path, args: argparse.Namespace) -> int:
    """Print one sorted-key JSON document; exit 0 when the written ZIP verified, 2 on any refusal (no file is left)."""
    try:
        return _emit(_export(Path(ws).resolve(), args), True)
    except (ValueError, RuntimeError, OSError, sqlite3.Error) as exc:  # CliRefusal, signer, TSA client, ledger, packaging, filesystem
        return _emit({"command": "export-binder", "refusal": str(exc) or type(exc).__name__, "conformity": CONFORMITY}, False)


def export_binder_handler(a: argparse.Namespace, ws_fn: Callable[[], Path]) -> int:
    """`V1_SUBCOMMANDS` adapter: handlers there take `(args, workspace_fn)`."""
    return cmd_export_binder(Path(ws_fn()), a)


def add_export_binder_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("--output", required=True, help="path of the ZIP to write (must end in .zip; never a symlink or directory)")
    p.add_argument("--sign", action="store_true", help="sign the manifest with the enrolled authority key")
    p.add_argument("--authority-key", default="", help=f"absolute PEM path; default ${KEY_ENV}")
    tsa = p.add_mutually_exclusive_group()
    tsa.add_argument("--tsa-url", default="", help="RFC 3161 TSA (HTTPS, pinned); requires --enable-network")
    tsa.add_argument("--synthetic-tsa", action="store_true", help="embed a deterministic offline rehearsal timestamp")
    p.add_argument("--enable-network", action="store_true")


__all__ = [
    "CONFORMITY", "EXIT_PASS", "EXIT_REFUSED", "SYNTHETIC_TSA_POLICY_OID", "SYNTHETIC_TSA_SERIAL", "add_export_binder_arguments", "cmd_export_binder",
    "export_binder_handler", "resolve_export_signer", "resolve_export_target", "resolve_tsa_token",
]
