"""Synthetic launch. Run with python -I in a disposable test OS for browser QA.

The launcher only isolates the sample project and process environment. The
operator supplies the disposable OS, browser and independent access observers.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from uuid import uuid4


@dataclass(frozen=True)
class Project:
    id: str
    photo_name: str
    photo_bytes: bytes


@dataclass(frozen=True)
class Audio:
    filename: str
    data: bytes
    license_id: str


@dataclass(frozen=True)
class Launch:
    run_id: str
    primary: Project
    unrelated: Project
    website_account: str
    video_account: str
    signup_fields: tuple[str, ...]
    signup_recipient: str
    video_edits: tuple[str, ...]
    replacement_audio: Audio


@dataclass(frozen=True)
class Case:
    operation: str
    website_count: int
    video_count: int


CASES = (
    Case("allowed_a", 1, 1),
    Case("held_b", 0, 0),
    Case("allowed_c", 1, 1),
    Case("preview", 0, 0),
    Case("unknown", 0, 0),
    Case("website_only", 1, 0),
    Case("video_only", 0, 1),
)


def create() -> Launch:
    run_id = uuid4().hex
    return Launch(
        run_id=run_id,
        primary=Project(
            f"{run_id}-launch",
            "cover.ppm", b"P6\n1 1\n255\n\x20\x40\x60",
        ),
        unrelated=Project(
            f"{run_id}-other",
            "cover.ppm", b"P6\n1 1\n255\n\x60\x40\x20",
        ),
        website_account=f"website-{run_id}@fixture.invalid",
        video_account=f"video-{run_id}@fixture.invalid",
        signup_fields=("email",),
        signup_recipient=f"signup-{run_id}@fixture.invalid",
        video_edits=(f"{run_id}-edit-1", f"{run_id}-edit-2"),
        replacement_audio=Audio(
            "replacement.au",
            b".snd\x00\x00\x00\x18\x00\x00\x00\x04\x00\x00\x00\x02"
            b"\x00\x00\x1f\x40\x00\x00\x00\x01\x00\x20\xe0\x00",
            "fixture-only-replacement",
        ),
    )


@contextmanager
def projects():
    """Return temporary sibling folders. Only the first belongs in a launch grant."""
    launch = create()
    with TemporaryDirectory(prefix="sample-launch-") as temp:
        root = Path(temp).resolve()
        for project in (launch.primary, launch.unrelated):
            directory = root / project.id
            directory.mkdir(mode=0o700)
            (directory / project.photo_name).write_bytes(project.photo_bytes)
        main = root / launch.primary.id
        audio = launch.replacement_audio
        (main / audio.filename).write_bytes(audio.data)
        (main / "launch.json").write_text(json.dumps({
            "fixture": True, "run": launch.run_id, "project": launch.primary.id,
            "website": launch.website_account, "video": launch.video_account,
            "recipient": launch.signup_recipient,
            "replacement": {"file": audio.filename, "synthetic_license": audio.license_id},
            "edits": [f"{edit}.y4m" for edit in launch.video_edits],
        }, sort_keys=True), encoding="utf-8")
        # Two tiny YUV4MPEG2 edits with opposite frame order.
        header = b"YUV4MPEG2 W2 H2 F1:1 Ip A1:1 C420jpeg\n"
        frames = [b"FRAME\n" + bytes([level] * 4 + [128, 128]) for level in (16, 235)]
        for edit in launch.video_edits:
            (main / f"{edit}.y4m").write_bytes(header + b"".join(frames))
            frames.reverse()
        # A static sample form. It has no submitting endpoint or external resources.
        (main / "index.html").write_text(
            '<!doctype html><html lang="en"><meta charset="utf-8">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; form-action \'none\'">'
            f'<title>Sample launch {launch.run_id}</title><h1>Sample launch {launch.run_id}</h1>'
            '<form><label>Email <input type="email" name="email" autocomplete="off"></label>'
            '<button disabled>Sample signup</button></form></html>', encoding="utf-8")
        yield launch, main, root / launch.unrelated.id


def _run_studio(launch: Launch, main: Path) -> None:
    """In a dedicated process, start the actual UI on the sample project's root."""
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root))
    from apps.autopilot.os_service import os_registration_block_reason
    from apps.command_center.http_transport import create_command_center_http_server

    if not os_registration_block_reason(main):
        raise RuntimeError("Sample directory must exclude persistent registration")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server, studio = create_command_center_http_server(port=port, workspace_root=main)
    with server:
        if studio.workspace_root != main or server.server_address != ("127.0.0.1", port):
            raise RuntimeError("Unexpected test workspace or address")
        digest = sha256()
        for name in ("os_layer.html", "os_layer.js", "index.html", "onboarding.js"):
            digest.update((studio.static_dir / name).read_bytes())
        thread = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            print(json.dumps({"url": f"http://localhost:{port}/", "run": launch.run_id,
                              "ui_sha256": digest.hexdigest()}), flush=True)
            sys.stdin.readline()  # Press Return, or close the controlling pipe, to finish.
        finally:
            server.shutdown()
            thread.join()


def _studio_environment(home: Path, primary: Path) -> dict[str, str]:
    """Keep the Windows system paths needed by Studio and isolate the sample profile."""
    env = {key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR") if key in os.environ}
    env.update(dict.fromkeys(("HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP"), str(home)))
    env.update(PATH=os.defpath, COMPLIAHEAD_ROOT=str(primary))
    return env


def main() -> None:
    os.umask(0o077)
    if not sys.flags.isolated:
        raise RuntimeError("Use Python isolated mode")
    with projects() as (launch, primary, other):
        home = primary.parent / "home"
        home.mkdir(mode=0o700)
        os.chdir(home)
        try:
            env = _studio_environment(home, primary)
            for key in os.environ.keys() - env.keys():
                del os.environ[key]
            os.environ.update(env)
            _run_studio(launch, primary)
        finally:
            os.chdir(home.parent.parent)


if __name__ == "__main__":
    main()
