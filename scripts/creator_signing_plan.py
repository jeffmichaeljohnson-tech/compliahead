"""Read-only Mac creator kit preflight. No signing, keychain access or uploads.

Run with isolated Python, an archive and --sha256 from a trusted build record.
The plan describes dependencies. It cannot authorize or execute a release.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import stat
import subprocess
import sys
import tempfile
from zipfile import BadZipFile, ZipFile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors
from readiness.bundled_runtime import FOLDER, INDEX, PROGRAM, inventory
from scripts.build_creator_launcher import MAC_APP, MAC_BIN, PORTABLE
from scripts.category_b_desktop_notarize import MACHO_MAGICS, require_sha256
from scripts.creator_signing_stages import check_batch, schedule, tree_digest
from scripts.execute_signing_plan import MAX_STEPS

APP = MAC_APP.split("/")[0]
SETUP = "setup_compliahead.py"
PREFIX = FOLDER + "/"
PYTHON = PREFIX + PROGRAM
MAX_SIZE = 96 * 1024 * 1024
APP_FILES = {MAC_BIN, MAC_APP + "Info.plist", MAC_APP + "Resources/CompliAhead.icns",
             MAC_APP + "_CodeSignature/CodeResources"}


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _unpack(raw):
    """Read only regular entries. Reject ambiguous paths before any native check."""
    with ZipFile(BytesIO(raw)) as archive:
        members = archive.infolist()
        _require(1 <= len(members) <= 512 and sum(m.file_size for m in members) <= MAX_SIZE,
                 "Unexpected archive size")
        seen = set()
        content = {}
        for m in members:
            name = m.filename
            path = PurePosixPath(name)
            _require(name == m.orig_filename and path.parts and name == str(path)
                     and not path.is_absolute() and ".." not in path.parts and name.isascii()
                     and name.isprintable() and not any(s in name for s in ("\\", ":"))
                     and name.casefold() not in seen, "Ambiguous entry")
            seen.add(name.casefold())
            mode = m.external_attr >> 16
            expected = 0o755 if name in (MAC_BIN, PYTHON) else 0o644
            _require(stat.S_ISREG(mode) and stat.S_IMODE(mode) == expected and not m.flag_bits & 1,
                     "Unexpected entry permissions")
            content[name] = archive.read(m)
        return content


def _check_contents(content, version):
    _require(APP_FILES <= content.keys() and "manifest.json" in content, "Missing application")
    hashes = {k: sha256(v).hexdigest() for k, v in content.items() if k != "manifest.json"}
    manifest = json.dumps(dict(version=version, sha256=hashes), sort_keys=True, indent=2) + "\n"
    _require(manifest.encode() == content["manifest.json"], "Manifest mismatch")
    info = plistlib.loads(content[MAC_APP + "Info.plist"])
    _require(info.get("CFBundleIdentifier") == "org.compliahead.creator"
             and info.get("CFBundleExecutable") == "CompliAhead"
             and info.get("CFBundleShortVersionString") == info.get("CFBundleVersion") == version,
             "Launcher identity mismatch")
    wheel = f"compliahead-{version}-py3-none-any.whl"
    payload = {wheel} | {f"compliahead-{h}-plugin-{version}.zip" for h in ("openai", "cursor", "grok", "windsurf")}
    common = APP_FILES | payload | {"manifest.json", "START-HERE.txt", SETUP}
    runtime = {k.removeprefix(PREFIX): v for k, v in content.items() if k.startswith(PREFIX)}
    extra = {PREFIX + k for k in runtime} | {INDEX} if runtime else {PORTABLE}
    _require(content.keys() == common | extra, "Unexpected kit layout")
    bindings = json.dumps({name: hashes[name] for name in payload}, sort_keys=True)
    _require(("PAYLOADS = " + bindings).encode() in content[SETUP].splitlines(), "Installer bindings changed")
    _require(hashes[SETUP].encode() in content[MAC_BIN], "Rebuild the launcher for this installer")
    if runtime:
        _require(inventory(runtime) == content[INDEX], "Rebuild the interpreter inventory")
        _require(hashes[INDEX].encode() in content[MAC_BIN], "Rebuild the launcher for this interpreter")
    else:
        _require(hashes[SETUP].encode() in content[PORTABLE], "Portable launcher mismatch")
    expected = {MAC_BIN}
    if runtime:
        expected.add(PYTHON)
        expected.update(PREFIX + n for n in runtime if n.startswith("lib/python3.14/lib-dynload/") and n.endswith(".so"))
    actual = {name for name, data in content.items() if data[:4] in MACHO_MAGICS}
    _require(actual == expected, "Unexpected or missing native code")
    return sorted(actual - {MAC_BIN, PYTHON}) + ([PYTHON] if runtime else [])


def _verify_signatures(content, targets):
    """Check existing local signatures on copies only, without running the packaged code."""
    with tempfile.TemporaryDirectory(prefix="creator-signature-") as tmp:
        root = Path(tmp).resolve()
        for name in APP_FILES | set(targets):
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(content[name])
            path.chmod(0o700 if name in (MAC_BIN, PYTHON) else 0o600)
        for name in [*targets, APP]:
            check = subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "--all-architectures", str(root / name)],
                                   env=dict(HOME=str(root), TMPDIR=str(root), PATH=os.defpath),
                                   stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
            _require(check.returncode == 0, "Local signature verification failed")


def plan(raw, version, *, verify_local=False, review_batch=None):
    _require(0 < len(raw) <= MAX_SIZE, "Invalid creator kit size")
    content = _unpack(raw)
    targets = _check_contents(content, version)
    if verify_local:
        _verify_signatures(content, targets)
    stages = []
    if targets:
        stages.extend(["Sign Python extensions and interpreter with Developer ID Application.",
                       "Verify marked binaries and rebuild runtime-files.json from the signed bytes.",
                       "Rebuild the launcher with the new runtime and installer digests."])
    stages.extend(["Sign the launcher app with Developer ID Application, hardened runtime and secure timestamp.",
                   "Verify code signatures and run the installed offline rehearsal in a separate copy.",
                   "Refresh the kit manifest and archive the complete pristine kit.",
                   "Obtain release approval before submitting the archive with notarytool. Require Accepted.",
                   "Staple and validate the application ticket. Refresh the manifest and recreate the ZIP.",
                   "Verify final digests and test Gatekeeper and onboarding on a clean Mac before distribution."])
    native = [*targets, APP]
    report = dict(version=version, archive_sha256=sha256(raw).hexdigest(), release_ready=False,
                developer_id="unverified", notarization="unverified", submitted=False,
                local_signatures="verified" if verify_local else "unchecked",
                native_targets=[dict(path=n, input_sha256=sha256(content[MAC_BIN if n == APP else n]).hexdigest())
                                for n in native],
                signing_steps=len(native), executor_step_limit=MAX_STEPS, signing_batches=schedule(targets),
                original_tree_sha256=tree_digest(content),
                batch_review="Check each signed output and identity independently before pinning the next input tree. "
                             "Rebuild the launcher after all runtime batches. Refresh the outer manifest after signing the app.",
                executor_steps=2 * len(native),
                exceeds_single_plan_limit=2 * len(native) > MAX_STEPS, stages=stages)
    if review_batch is not None:
        _require(verify_local, "Batch review needs archive verification")
        report["batch_check"] = check_batch(content, targets, MAX_SIZE, **review_batch)
    return report


def inspect_kit(path, expected, *, review_batch=None):
    from scripts.build_creator_release import VERSION
    path = Path(path).absolute()
    verify_no_symlink_ancestors(path)
    info = path.lstat()
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= MAX_SIZE, "Invalid archive")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        _require(os.path.samestat(info, os.fstat(stream.fileno())), "Archive changed")
        raw = stream.read(MAX_SIZE + 1)
    _require(sha256(raw).hexdigest() == require_sha256(expected, "ARCHIVE"), "Archive digest mismatch")
    return plan(raw, VERSION, verify_local=True, review_batch=review_batch)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--batch", type=int, help="Review one proposed signing batch, starting at 1")
    parser.add_argument("--plan-json", type=Path, help="Proposed executor plan outside the staged kit")
    parser.add_argument("--identity", help="Reviewed public signing certificate fingerprint (40 hex digits)")
    parser.add_argument("--input-sha256", help="Trusted SHA-256 of the compact sorted JSON map of staged "
                        "relative paths to file SHA-256 digests, no trailing newline")
    args = parser.parse_args()
    review = dict(number=args.batch, plan_path=args.plan_json, identity=args.identity, input_sha256=args.input_sha256)
    if all(v is None for v in review.values()):
        review = None
    elif any(v is None for v in review.values()):
        parser.error("Batch review requires --batch, --plan-json, --identity and --input-sha256")
    try:
        result = inspect_kit(args.archive, args.sha256, review_batch=review)
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, BadZipFile, plistlib.InvalidFileException,
            subprocess.SubprocessError):
        print(json.dumps(dict(status="Check the trusted Mac kit, digest and local signing tools.", release_ready=False)))
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
