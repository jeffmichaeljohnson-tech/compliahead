"""Inventory of the immutable interpreter shipped beside the Mac starter."""
from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import stat

FOLDER = "CompliAhead Python"
INDEX = "runtime-files.json"
PROGRAM = "bin/python3.14"
LIBRARY = "lib/python314.zip"


def inventory(files):
    required = {PROGRAM, LIBRARY, "licenses/LICENSE.cpython.txt", "lib/python3.14/os.py",
                "lib/python3.14/venv/__init__.py", "lib/python3.14/ensurepip/__init__.py"}
    if not required <= files.keys() or not any(k.endswith(".whl") for k in files):
        raise ValueError("Incomplete bundled interpreter")
    names = set()
    for name in files:
        p = PurePosixPath(name)
        if (not p.parts or p.is_absolute() or str(p) != name or ".." in p.parts or "\\" in name
                or not name.isprintable() or name.casefold() in names or not files[name]):
            raise ValueError("Invalid interpreter entry")
        names.add(name.casefold())
    return json.dumps({k: sha256(v).hexdigest() for k, v in files.items()}, sort_keys=True).encode()


def verify_bundle(kit: Path, expected: str) -> Path:
    """Verify the extracted inventory for packaging tests before invoking Python."""
    root = kit / FOLDER
    manifest = kit / INDEX
    if (not stat.S_ISDIR(root.lstat().st_mode) or not stat.S_ISREG(manifest.lstat().st_mode)
            or manifest.lstat().st_nlink != 1 or manifest.stat().st_size > 262144):
        raise ValueError("Unexpected runtime layout")
    data = manifest.read_bytes()
    if sha256(data).hexdigest() != expected:
        raise ValueError("Unexpected runtime inventory")
    entries = json.loads(data)
    if not isinstance(entries, dict) or PROGRAM not in entries:
        raise ValueError("Incomplete runtime")
    for path in root.rglob("*"):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            continue
        name = path.relative_to(root).as_posix()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or name not in entries
                or sha256(path.read_bytes()).hexdigest() != entries.pop(name)):
            raise ValueError("Runtime changed")
    # This is an offline inventory of a Mac executable. Windows has no POSIX execute bit.
    if entries or (os.name != "nt" and not (root / PROGRAM).stat().st_mode & stat.S_IXUSR):
        raise ValueError("Incomplete runtime")
    return root / PROGRAM
