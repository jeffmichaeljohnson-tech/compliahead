"""Package the pinned Apple silicon CPython build offline, retaining upstream notices."""
from __future__ import annotations

from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import stat
import tarfile
from zipfile import ZipFile, ZipInfo

from readiness.bundled_runtime import FOLDER, INDEX, PROGRAM, LIBRARY, inventory

SOURCE = "https://github.com/astral-sh/python-build-standalone/releases/download/20261215/cpython-3.14.11%2B20261215-aarch64-apple-darwin-pgo%2Blto-full.tar.zst"
DIGEST = "3a6941beec77f6dae5163b514498f3e802557e9a19c1147d5c8654a327c7c273"
ARCHIVE_SIZE = 55900496
STDLIB = "lib/python3.14/"
NOTICE = f"""CPython 3.14.11 for Apple silicon
Source: {SOURCE}
SHA-256: {DIGEST}
Built by the Astral python-build-standalone project. See licenses/ for the supplied notices.
This kit retains the interpreter and selected standard library and extension files.
The pure Python library is repackaged into python314.zip. Development files, tests,
Tk, general site packages and links are omitted. The original offline pip wheel
contains its own notices. CompliAhead is installed separately in this kit.
"""


def _selected(name):
    if name == PROGRAM:
        return True
    if not name.startswith(STDLIB):
        return False
    rel = name.removeprefix(STDLIB)
    if any(p in ("site-packages", "test", "tests", "__pycache__", "idlelib", "tkinter",
                 "turtledemo", "config-3.14-darwin") for p in rel.split("/")):
        return False
    if rel.startswith("lib-dynload/"):
        return rel.endswith(".so") and not rel.startswith("lib-dynload/_tkinter.")
    return rel.endswith((".py", ".whl", ".txt", ".pem", ".pickle", ".json")) or rel.startswith("venv/scripts/")


def _collect(archive):
    result = {"NOTICE.txt": NOTICE.encode()}
    meta = json.loads(archive.extractfile("python/PYTHON.json").read())
    if (meta["python_version"], meta["target_triple"], meta["python_exe"]) != (
            "3.14.11", "aarch64-apple-darwin", "install/" + PROGRAM):
        raise ValueError("Unexpected Python build")
    library = BytesIO()
    with ZipFile(library, "w") as stdlib:
        for entry in sorted(archive.getmembers(), key=lambda e: e.name):
            if not entry.isfile():
                continue
            if entry.name.startswith("python/licenses/"):
                name = entry.name.removeprefix("python/")
            else:
                name = entry.name.removeprefix("python/install/")
                if not _selected(name):
                    continue
            data = archive.extractfile(entry).read()
            if name.startswith(STDLIB):
                rel = name.removeprefix(STDLIB)
                if not rel.startswith(("lib-dynload/", "venv/", "ensurepip/")):
                    # Store uncompressed to support imports before zlib is available.
                    stdlib.writestr(ZipInfo(rel), data)
                    if rel != "os.py":
                        continue
            result[name] = data
    result[LIBRARY] = library.getvalue()
    return result


def runtime_entries(source):
    path = Path(source)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != ARCHIVE_SIZE:
        raise ValueError("Expected the pinned Python standalone archive")
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != DIGEST:
        raise ValueError("Unexpected Python archive digest")
    with tarfile.open(fileobj=BytesIO(raw), mode="r:zst") as archive:
        files = _collect(archive)
    return {FOLDER + "/" + k: v for k, v in files.items()} | {INDEX: inventory(files)}
