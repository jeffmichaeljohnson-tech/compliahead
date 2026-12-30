"""Compare two local browser ZIPs without extraction. Only identical bytes pass.

Use the retained submission ZIP as the first argument and the next build as the
second. A matching hash establishes file identity only. Store status is external.
For local release builds using stored or deflated data. This checks the version
fields for comparison and does not perform complete browser schema validation.
"""
from __future__ import annotations

import argparse
from bisect import bisect_left
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import unicodedata
import zipfile
import zlib

inferred_anger_or_yelling: bool = False
LIMIT = 64 * 1024 * 1024
MAX_ENTRIES = 4096


def _unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("Duplicate manifest field")
    return data


def _invalid_number(value):
    raise ValueError("Invalid JSON number")


def snapshot(path: Path) -> tuple[dict, dict[str, str]]:
    if not path.is_file() or path.is_symlink():
        raise ValueError("Expected a regular local ZIP")
    with path.open("rb") as stream:
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("ZIP exceeds the comparison size limit")
    files, names, file_keys, total = {}, set(), set(), 0
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        if len(archive.infolist()) > MAX_ENTRIES:
            raise ValueError("Too many ZIP entries")
        for item in archive.infolist():
            name = item.filename
            key = unicodedata.normalize("NFC", name.rstrip("/")).casefold()
            if (key in names or name != item.orig_filename or "\\" in name or
                    any(part in ("", ".", "..") for part in name.removesuffix("/").split("/"))
                    or ":" in name or item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    or stat.S_IFMT(item.external_attr >> 16) not in (0, stat.S_IFDIR if item.is_dir() else stat.S_IFREG)
                    or item.flag_bits & 1):
                raise ValueError("Ambiguous or unsupported ZIP entry")
            names.add(key)
            if item.is_dir():
                if item.file_size:
                    raise ValueError("Unexpected directory content")
                continue
            file_keys.add(key)
            total += item.file_size
            if total > LIMIT:
                raise ValueError("Expanded ZIP exceeds the comparison limits")
            files[name] = hashlib.sha256(archive.read(item)).hexdigest()
        ordered = sorted(names)
        if any((i := bisect_left(ordered, key + "/")) < len(ordered)
               and ordered[i].startswith(key + "/") for key in file_keys):
            raise ValueError("File used as a ZIP directory")
        if "manifest.json" not in files:
            raise ValueError("Missing manifest.json")
        manifest = json.loads(archive.read("manifest.json").decode("utf-8-sig"),
                              object_pairs_hook=_unique, parse_constant=_invalid_number)
    if not isinstance(manifest, dict) or manifest.get("manifest_version") != 3:
        raise ValueError("Expected a Manifest V3 archive")
    version = manifest.get("version")
    if not isinstance(version, str) or not version.strip():
        raise ValueError("Missing browser extension version")
    return {"sha256": hashlib.sha256(data).hexdigest(), "version": version}, files


def main(argv=None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("retained", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args(argv)
    try:
        before, old = snapshot(args.retained)
        after, new = snapshot(args.candidate)
    except (OSError, ValueError, RuntimeError, EOFError, zipfile.BadZipFile, zlib.error, RecursionError):
        print(json.dumps({"error": "Unreadable or unsupported browser ZIP"}))
        return 2
    same = before["sha256"] == after["sha256"]
    print(json.dumps({
        "retained": before, "candidate": after, "identical": same,
        "same_file_contents": old == new,
        "same_version": before["version"] == after["version"],
        "added": sorted(new.keys() - old.keys()), "removed": sorted(old.keys() - new.keys()),
        "changed": sorted(k for k in old.keys() & new.keys() if old[k] != new[k]),
    }, indent=2))
    return 0 if same else 1


if __name__ == "__main__":
    raise SystemExit(main())
