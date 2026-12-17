#!/usr/bin/env python3
"""
Deterministic package-manager checksum updater (`scripts/update_package_manager_checksums.py`).

Hashes the notarized DMG (`--dmg`) and the signed Windows installer (`--win-installer`) and writes the digests into the committed
manifests: lowercase hex into `platforms/homebrew/compliahead-studio.rb` (`  sha256 "<hex>"`) and uppercase hex into
`platforms/winget/CompliAhead.Studio.installer.yaml` (`    InstallerSha256: "<HEX>"`). Only the 64-hex token changes; every other
byte (comments, spacing, line endings) stays as it was, and each file is replaced atomically with its mode kept.

`--dry-run` reports the old and new tokens and writes nothing. `--apply` writes. `--check-placeholders` exits 0 when both manifests
hold a non-zero digest and 2 with `ZERO_PLACEHOLDER_SHA256:<file>` while an all-zero placeholder remains. Exit 2 refuses a missing,
symlinked, non-regular, empty or all-zero-digest artifact, one whose file name is not the one the manifest's download URL serves,
and a manifest that is a symlink, a hardlink, has no single token, or changes between the read and the write. From the first
`--apply` write until the outcome is printed, SIGINT/SIGTERM/SIGHUP/SIGQUIT are held (`deferred_signals`), and a failed write
restores the manifest already written, so the two digests change together or not at all.
"""

from __future__ import annotations

import argparse, contextlib, hashlib, json, os, re, stat, sys, tempfile  # noqa: E401
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True  # --dry-run and --check-placeholders write nothing, not even __pycache__
REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [] if str(REPO_ROOT) in sys.path else [str(REPO_ROOT)]
from scripts.apply_win32_protected_locks import deferred_signals  # noqa: E402

inferred_anger_or_yelling: bool = False

ZERO = "0" * 64
CASK_REL = "platforms/homebrew/compliahead-studio.rb"
WINGET_REL = "platforms/winget/CompliAhead.Studio.installer.yaml"
TOKEN_RES: dict[str, re.Pattern[bytes]] = {  # group 1 is the digest token; anchored so a comment line never matches
    CASK_REL: re.compile(rb'^  sha256 "([0-9A-Fa-f]{64})"\r?$', re.M),
    WINGET_REL: re.compile(rb'^    InstallerSha256: "([0-9A-Fa-f]{64})"\r?$', re.M),
}
ARTIFACT_FOR = {CASK_REL: "dmg", WINGET_REL: "win_installer"}
URL_RES: dict[str, re.Pattern[bytes]] = {CASK_REL: re.compile(rb'^  url "([^"]+)"\r?$', re.M), WINGET_REL: re.compile(rb"^    InstallerUrl: (\S+)\r?$", re.M)}


def artifact_sha256(raw: str) -> str:
    """SHA-256 of a regular, non-empty, non-symlink artifact; refuses an all-zero digest."""
    path = Path(raw)
    if not os.path.lexists(path):
        raise FileNotFoundError(f"ARTIFACT_MISSING:{path.name}")
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError(f"ARTIFACT_SYMLINK_REFUSED:{path.name}")
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"ARTIFACT_NOT_REGULAR_FILE:{path.name}")
    if st.st_size == 0:
        raise ValueError(f"ARTIFACT_EMPTY:{path.name}")
    with open(path, "rb") as fh:
        digest = hashlib.file_digest(fh, "sha256").hexdigest()
    if digest == ZERO:
        raise ValueError(f"ARTIFACT_ZERO_DIGEST:{path.name}")
    return digest


def read_manifest(workspace_root: Path, rel: str) -> tuple[bytes, re.Match[bytes]]:
    path = workspace_root / rel
    if os.path.realpath(path) != os.path.abspath(path):
        raise PermissionError(f"MANIFEST_UNDER_SYMLINK:{rel}")
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise PermissionError(f"MANIFEST_NOT_SINGLE_LINK_REGULAR_FILE:{rel}")
    data = path.read_bytes()
    matches = list(TOKEN_RES[rel].finditer(data))
    if len(matches) != 1:
        raise ValueError(f"SHA256_TOKEN_COUNT_{len(matches)}:{rel}")
    return data, matches[0]


def expected_artifact_name(rel: str, data: bytes) -> str:
    """The file name the manifest's download URL serves (`#{version}` expanded), so the DMG and the MSI cannot be swapped."""
    url, version = URL_RES[rel].search(data), re.search(rb'^  version "([^"]+)"\r?$', data, re.M)
    if url is None or (rel == CASK_REL and version is None):
        raise ValueError(f"INSTALLER_URL_NOT_FOUND:{rel}")
    name = url.group(1).decode("utf-8").rsplit("/", 1)[-1]
    return name.replace("#{version}", version.group(1).decode("utf-8")) if version is not None and rel == CASK_REL else name


def render(data: bytes, match: re.Match[bytes], token: str) -> bytes:
    """`data` with only the matched digest token replaced."""
    return data[:match.start(1)] + token.encode("ascii") + data[match.end(1):]


def _atomic_write(path: Path, data: bytes) -> None:
    mode = stat.S_IMODE(os.lstat(path).st_mode)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".sha.tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            if hasattr(os, "fchmod"):
                os.fchmod(fh.fileno(), mode)
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        if sys.platform != "win32":  # make the rename itself durable
            dfd = os.open(path.parent, os.O_RDONLY)
            os.fsync(dfd)
            os.close(dfd)
    except BaseException:
        if os.path.lexists(tmp):
            os.unlink(tmp)
        raise


def check_placeholders(workspace_root: Path) -> tuple[int, dict[str, Any]]:
    tokens, problems = {}, []
    for rel in TOKEN_RES:
        token = read_manifest(workspace_root, rel)[1].group(1).decode("ascii")
        tokens[rel] = token
        if token == ZERO:
            problems.append(f"ZERO_PLACEHOLDER_SHA256:{rel}")
    return (0 if not problems else 2), {"mode": "check-placeholders", "ok": not problems, "tokens": tokens, "problems": problems}


def plan_updates(workspace_root: Path, args: argparse.Namespace) -> dict[str, dict[str, Any]]:
    rows = {}
    for rel, attr in ARTIFACT_FOR.items():
        if getattr(args, attr) is None:
            continue
        digest, (data, match) = artifact_sha256(getattr(args, attr)), read_manifest(workspace_root, rel)
        if Path(getattr(args, attr)).name != (want := expected_artifact_name(rel, data)):
            raise ValueError(f"ARTIFACT_NAME_MISMATCH:{Path(getattr(args, attr)).name}!={want}")
        token = digest if rel == CASK_REL else digest.upper()
        old = match.group(1).decode("ascii")
        rows[rel] = {"old": old, "new": token, "changed": old != token, "_data": data, "_match": match}
    if not rows:
        raise ValueError("NO_ARTIFACT_GIVEN: pass --dmg and/or --win-installer")
    return rows


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Write release artifact SHA-256 digests into the Homebrew and winget manifests.")
    parser.add_argument("--workspace-root", default=str(REPO_ROOT))
    parser.add_argument("--dmg", default=None, help="notarized, stapled macOS DMG")
    parser.add_argument("--win-installer", default=None, help="Authenticode-signed Windows MSI")
    mode = parser.add_mutually_exclusive_group(required=True)
    for flag in ("--dry-run", "--apply", "--check-placeholders"):
        mode.add_argument(flag, action="store_true")
    return parser.parse_args(argv)


def _run(args: argparse.Namespace, held: contextlib.ExitStack) -> tuple[int, dict[str, Any]]:
    ws = Path(os.path.realpath(args.workspace_root))
    if args.check_placeholders:
        return check_placeholders(ws)
    rows = plan_updates(ws, args)
    done: list[str] = []
    if args.apply and any(row["changed"] for row in rows.values()):
        held.enter_context(deferred_signals())  # from the first write until the outcome is printed
    try:
        for rel, row in rows.items() if args.apply else ():
            if row["changed"]:
                if read_manifest(ws, rel)[0] != row["_data"]:
                    raise PermissionError(f"MANIFEST_CHANGED_DURING_UPDATE:{rel}")
                _atomic_write(ws / rel, render(row["_data"], row["_match"], row["new"]))
                done.append(rel)
    except BaseException as exc:
        missed = []
        for rel in done:  # both manifests move together or not at all
            try:
                _atomic_write(ws / rel, rows[rel]["_data"])
            except OSError:
                missed.append(rel)
        if missed:
            raise RuntimeError(f"MANIFEST_RESTORE_INCOMPLETE:{','.join(missed)}") from exc
        raise
    public = {rel: {k: v for k, v in row.items() if not k.startswith("_")} for rel, row in rows.items()}
    return 0, {"mode": "apply" if args.apply else "dry-run", "ok": True, "updates": public, "written": done}


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = _parse_args(argv)
    with contextlib.ExitStack() as held:  # a signal held during the writes is delivered after the print below
        try:
            code, out = _run(args, held)
        except (OSError, ValueError, RuntimeError) as exc:
            code, out = 2, {"ok": False, "error": f"{type(exc).__name__}:{exc}"}
        except KeyboardInterrupt:  # only reachable before the first write: SIGINT is held from there on
            code, out = 2, {"ok": False, "error": "INTERRUPTED_BEFORE_WRITE", "written": []}
        print(json.dumps(out, indent=2, sort_keys=True), flush=True)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
