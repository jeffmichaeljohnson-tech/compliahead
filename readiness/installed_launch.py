"""Standalone setup for a trusted, extracted creator kit. No project imports at setup time."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory, mkdtemp

VERSION = "23.16.2"
WHEEL = f"compliahead-{VERSION}-py3-none-any.whl"
PAYLOADS = {}


def _regular(path):
    info = path.lstat()
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1


def verify(folder):
    names = {WHEEL} | {f"compliahead-{host}-plugin-{VERSION}.zip" for host in ("openai", "cursor", "grok", "windsurf")}
    if names != PAYLOADS.keys():
        raise ValueError("Run setup_compliahead.py from the extracted creator kit.")
    for name, digest in PAYLOADS.items():
        path = folder / name
        if not _regular(path) or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError("Kit files changed. Extract the complete trusted release into a new folder.")


def _run(args, folder, env):
    return subprocess.run(args, cwd=folder, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=180, check=True).stdout


class DifferentKit(ValueError):
    """Setup may only replace its own matching installation."""


def _owner(marker):
    if not marker.exists() or not _regular(marker) or marker.stat().st_size > 1024:
        raise DifferentKit()
    raw = marker.read_bytes()
    try:
        record = json.loads(raw)
    except ValueError as exc:
        raise DifferentKit() from exc
    if (not isinstance(record, dict) or json.dumps(record).encode() != raw
            or set(record) != {"version", "wheel", "installation"}
            or record["version"] != VERSION or record["wheel"] != PAYLOADS[WHEEL]
            or not isinstance(record["installation"], str) or len(record["installation"]) != 64
            or not set(record["installation"]) <= set("0123456789abcdef")):
        raise DifferentKit()
    return record


def _fingerprint(runtime, python):
    """Detect moved environments and damaged entry points before reuse."""
    if not stat.S_ISDIR(python.parent.lstat().st_mode) or python.parent.resolve() != python.parent:
        raise ValueError("Check the local Python environment.")
    digest = hashlib.sha256(os.fsencode(runtime))
    for path in (runtime / "pyvenv.cfg", python, python.with_name("compliahead.exe" if os.name == "nt" else "compliahead")):
        if not _regular(path):
            raise ValueError("Check the local Python environment.")
        with path.open("rb") as stream:
            digest.update(hashlib.file_digest(stream, "sha256").digest())
    return digest.hexdigest()


def _check_prefix(python, folder, env):
    prefix = _run([str(python), "-I", "-B", "-c", "import sys; print(sys.prefix)"], folder, env)
    if Path(prefix.strip()).resolve() != python.parent.parent:
        raise ValueError("Check the local Python environment.")


def _check(python, folder, env):
    report = json.loads(_run([str(python), "-I", "-B", "-m", "bootstrap.runtime_setup"], folder, env))
    if report != {"runtime": "available", "version": VERSION, "expected": VERSION}:
        raise ValueError("Check the release version and run setup with --repair.")


def _create(folder, runtime, python, env):
    # The final path is required here because installed scripts embed absolute paths.
    _run([sys.executable, "-I", "-B", "-m", "venv", "--copies", "--without-pip", str(runtime)], folder, env)
    if python.parent.resolve() != python.parent or not _regular(python) or not _regular(runtime / "pyvenv.cfg"):
        raise ValueError("Check the local Python environment.")
    _check_prefix(python, folder, env)
    _run([str(python), "-I", "-B", "-m", "ensurepip", "--default-pip"], folder, env)
    verify(folder)
    _run([str(python), "-I", "-B", "-m", "pip", "install", "--no-index", "--no-deps", str(folder / WHEEL)], folder, env)
    _check(python, folder, env)
    record = dict(version=VERSION, wheel=PAYLOADS[WHEEL], installation=_fingerprint(runtime, python))
    with (runtime / "creator-kit.json").open("x", encoding="utf-8") as out:
        json.dump(record, out)


def install(folder, repair=False):
    verify(folder)
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "WINDIR", "TMPDIR", "TEMP", "TMP", "HOME")
           if key in os.environ}
    if os.name == "nt":
        env["USERPROFILE"] = env.get("HOME") or str(Path.home())
    env.update(PIP_CONFIG_FILE=os.devnull, PIP_NO_INDEX="1", PIP_NO_CACHE_DIR="1",
               PIP_DISABLE_PIP_VERSION_CHECK="1", PIP_REQUIRE_VIRTUALENV="1")
    runtime = folder / ".compliahead-runtime"
    python = runtime / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    previous = None
    if os.path.lexists(runtime):
        original = runtime.lstat()
        if not stat.S_ISDIR(original.st_mode) or runtime.resolve() != runtime:
            raise DifferentKit()
        record = _owner(runtime / "creator-kit.json")
        if not repair:
            if record["installation"] != _fingerprint(runtime, python):
                raise ValueError("Run setup with --repair.")
            _check_prefix(python, folder, env)
            _check(python, folder, env)
            return python
        # Never use the damaged environment to reinstall itself.
        if Path(sys.executable).resolve().is_relative_to(runtime):
            raise ValueError("Run repair with the original setup interpreter.")
        previous = Path(mkdtemp(prefix=".compliahead-recovery-", dir=folder)) / "previous"
        if not os.path.samestat(original, runtime.lstat()):
            raise DifferentKit()
        runtime.rename(previous)

    created = None
    try:
        runtime.mkdir(mode=0o700)
        created = runtime.lstat()
        _create(folder, runtime, python, env)
    except BaseException:
        # Preserve partial files for inspection. Never replace a concurrent installation.
        if created is not None and os.path.lexists(runtime) and os.path.samestat(created, runtime.lstat()):
            recovery = previous.parent if previous else Path(mkdtemp(prefix=".compliahead-recovery-", dir=folder))
            runtime.rename(recovery / "incomplete")
        if previous is not None and not os.path.lexists(runtime):
            previous.rename(runtime)
        raise
    return python


def demo(python):
    with TemporaryDirectory(prefix="creator-demo-") as temp:
        home = Path(temp).resolve()
        env = dict(HOME=str(home), USERPROFILE=str(home), TMPDIR=str(home), TEMP=str(home), TMP=str(home), PATH=os.defpath)
        for key in ("SYSTEMROOT", "WINDIR"):
            if key in os.environ:
                env[key] = os.environ[key]
        result = json.loads(_run([str(python), "-I", "-B", "-m", "readiness.packaged_launch"], home, env))
        alt = result["substitution"]
        rehearsal = result["rehearsal"]
        if not (result["simulation"] is True and result["video"] == "accepted" and result["website"] == "held"
                and result["package_trial"] == dict(media=2, website="prepared", video="held", published=False)
                and result["change_trial"] == dict(added="held", restored=True, selection_kept=True)
                and result["acceptance_trial"] == dict(standard="balanced", processing="local", drafts=1, reviewed=2, published=False)
                and result["correction_trial"] == dict(credit="prepared", substitute="prepared", restored=True)
                and result["progress_trial"] == dict(files=2, matched=2, repeated="waiting")
                and result["software_preview"] == "checked" and result["attribution"] == "present"
                and result["local_captures"] == 1 and alt["local_captures"] == 1 and alt["website"] == "accepted"
                and alt["originals_unchanged"] is True and alt["restored"] == "launch.wav" and alt["stale"] == "held"
                and rehearsal["video_caption"] == rehearsal["website_html"] == "verified"
                and rehearsal["software"] == "checked" and rehearsal["software_archive"] == ["package/package.json"]
                and rehearsal["software_changed"] == rehearsal["revoked_video"] == rehearsal["stale_export"] == "held"
                and rehearsal["restored_website"] == "accepted" and rehearsal["live_publications"] == 0
                and result.get("credit_trial") == dict(manual_insertions=2, matching_copies=2,
                                                       repeat_suggestions=0, remaining_holds=0)
                and rehearsal["resume"] == dict(saved_context="restored", stale_session="held", stale_credit="held",
                                                 revoked_video="held", website="accepted", duplicate="held",
                                                 refreshed_credit="verified")):
            raise ValueError("The installed demonstration did not finish as expected.")
        return result


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="Set up CompliAhead from an extracted local creator kit.")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--demo", action="store_true", help="install and try a simulated launch in temporary storage")
    action.add_argument("--project", type=Path, help="install and open Studio for this project folder")
    action.add_argument("--repair", action="store_true", help="rebuild this kit offline and keep the old runtime under .compliahead-recovery-*/previous")
    args = parser.parse_args()
    folder = Path(__file__).resolve().parent
    if sys.version_info < (3, 11):
        parser.error("Use Python 3.11 or later with venv and pip.")
    if args.project:
        project = args.project.resolve()
        if (not project.is_dir() or args.project.is_symlink() or project == project.parent or
                project == folder or project in folder.parents or folder in project.parents):
            parser.error("Use an existing project folder separate from the extracted kit.")
    try:
        python = install(folder, args.repair)
        if args.demo:
            print(json.dumps(demo(python), indent=2))
        elif args.project:
            launcher = python.with_name("compliahead.exe" if os.name == "nt" else "compliahead")
            if not _regular(launcher):
                raise ValueError("Studio launcher missing. Run setup with --repair.")
            return subprocess.call([str(launcher), "ui", "--port", "8432", "--open-browser"],
                                   env={**os.environ, "COMPLIAHEAD_ROOT": str(project)}, cwd=folder)
        else:
            print("CompliAhead " + VERSION + " is available.")
    except DifferentKit:
        parser.error("This runtime does not match this kit. Keep the existing folder and extract into a new folder.")
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
        parser.error("Check the complete trusted kit, Python installation and file access. For a damaged runtime use --repair or extract into a fresh folder.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
