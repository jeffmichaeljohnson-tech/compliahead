"""Workspace-scoped incremental OSS license inventory & conflict detector.

Reads manifests/lockfiles/LICENSE*/COPYING*/NOTICE* safely (O_NOFOLLOW | O_NONBLOCK, st_nlink==1,
bounded sizes, NTFS junction skip, Windows long-path support). Conformity: NOT CLAIMED.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

from bootstrap.fs_atomic_writer import read_regular_file_bytes, write_regular_file_atomic
from shields.spdx_expression_ast import (
    AMBIGUOUS_NEEDS_COUNSEL, CONFORMITY_NOT_CLAIMED, UNLICENSED_OR_CUSTOM_HOLD,
    evaluate_spdx_expression, identify_license_text,
)

inferred_anger_or_yelling: bool = False

MAX_LICENSE_BYTES = 524_288
MAX_LOCKFILE_BYTES = 16 * 1024 * 1024
MAX_PACKAGES = 2_000
MAX_SCAN_DIRS = 5_000
PARTIAL_SUFFIXES = (".crdownload", ".part", ".partial", ".download", ".tmp")
VENDOR_ROOTS = ("vendor", "third_party", "deps", "external", "packages")
SKIP_DIRS = frozenset({".git", ".nomos42_data", ".compliahead_data", "__pycache__", ".venv", "venv", "target", "dist", "build"})
LICENSE_NAME_RE = re.compile(r"\A(?:licen[cs]e|copying|unlicense)(?:[._-].*)?\Z", re.IGNORECASE)
NOTICE_NAME_RE = re.compile(r"\Anotice(?:[._-].*)?\Z", re.IGNORECASE)
COPYRIGHT_RE = re.compile(r"^[ \t]*(?:copyright|\(c\)|©)[^\r\n]{1,220}$", re.IGNORECASE | re.MULTILINE)
MODIFIED_MARKER_RE = re.compile(r"\b(?:modified by|changed by|local modification)\b", re.IGNORECASE)
RESERVED_WIN_NAMES = frozenset({"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))})


def _win_long_path(path: Path) -> Path:
    if os.name != "nt":
        return path
    s = str(path.resolve())
    return Path("\\\\?\\" + s) if len(s) >= 240 and not s.startswith("\\\\?\\") else path


def _is_skipped_entry(name: str) -> bool:
    low = name.lower()
    return name.startswith("~$") or low.endswith(PARTIAL_SUFFIXES) or low == "index.lock"


def _is_junction_or_symlink(path: Path) -> bool:
    try:
        st = os.lstat(_win_long_path(path))
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    return bool(hasattr(os.path, "isjunction") and os.path.isjunction(path))


def _canonical_slug(raw: str) -> str:
    slug = re.sub(r"\.{2,}", "-", re.sub(r"[^A-Za-z0-9._-]+", "-", str(raw or "pkg").strip())).strip("-.").lower() or "pkg"
    if slug.split(".", 1)[0] in RESERVED_WIN_NAMES:
        slug = f"pkg-{slug}"
    return slug[:64]


def _spdx_base_family(raw: str) -> str:
    return re.sub(r"(?:-(?:only|or-later)|\+)$", "", str(raw or "").strip().lower())


def _extract_copyrights(text: str) -> list[str]:
    found: list[str] = []
    for m in COPYRIGHT_RE.finditer(text):
        line = m.group(0).strip()
        if line and line not in found:
            found.append(line)
        if len(found) >= 12:
            break
    return found


def _safe_read_text(path: Path, boundary: Path, max_bytes: int = MAX_LICENSE_BYTES) -> tuple[str, str, str]:
    """Return (lf_text, sha256_lf, error_code)."""
    if _is_junction_or_symlink(path):
        return "", "", "SYMLINK_OR_JUNCTION_SKIPPED"
    try:
        raw = read_regular_file_bytes(_win_long_path(path), boundary=boundary, single_link=True, max_bytes=max_bytes)
    except (OSError, PermissionError, ValueError) as exc:
        code = type(exc).__name__
        return "", "", f"UNREADABLE:{code}"
    text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    return text, hashlib.sha256(text.encode("utf-8")).hexdigest(), ""


def _parse_package_json_license(text: str) -> tuple[str, str, str]:
    try:
        data = json.loads(text)
    except ValueError:
        return "", "", ""
    if not isinstance(data, dict):
        return "", "", ""
    name = str(data.get("name") or "")
    version = str(data.get("version") or "")
    lic = data.get("license")
    if isinstance(lic, str):
        return name, version, lic.strip()
    if isinstance(data.get("licenses"), list) and data["licenses"]:
        first = data["licenses"][0]
        if isinstance(first, dict) and isinstance(first.get("type"), str):
            return name, version, first["type"].strip()
    return name, version, ""


def _parse_lockfile_packages(ws: Path, rel_path: str) -> list[dict[str, Any]]:
    text, sha, err = _safe_read_text(ws / rel_path, ws, max_bytes=MAX_LOCKFILE_BYTES)
    if err or not text:
        return []
    pkgs: list[dict[str, Any]] = []
    name = Path(rel_path).name.lower()
    if name == "package-lock.json":
        try:
            doc = json.loads(text)
        except ValueError:
            return []
        if not isinstance(doc, dict) or not isinstance(doc.get("packages"), dict):
            return []
        for k, meta in doc["packages"].items():
            if not k or not isinstance(meta, dict):
                continue
            pkg_name = k.split("node_modules/")[-1]
            lic = meta.get("license") if isinstance(meta.get("license"), str) else ""
            row: dict[str, Any] = {"ecosystem": "npm", "name": pkg_name, "version": str(meta.get("version") or ""), "path": rel_path, "declared_license": lic, "source_sha256": sha}
            if lic:
                row.update(evaluate_spdx_expression(lic, commercial=True))
            pkgs.append(row)
            if len(pkgs) >= MAX_PACKAGES:
                break
    elif name == "requirements.txt":
        for line in text.splitlines():
            clean = line.split("#", 1)[0].strip()
            if clean and not clean.startswith("-"):
                m = re.match(r"([A-Za-z0-9._-]+)\s*==\s*([A-Za-z0-9._+\-]+)", clean)
                if m:
                    pkgs.append({"ecosystem": "pypi", "name": m.group(1), "version": m.group(2), "path": rel_path, "declared_license": "", "source_sha256": sha})
            if len(pkgs) >= MAX_PACKAGES:
                break
    return pkgs


def _save_cache(ws: Path, cache: dict[str, Any]) -> None:
    cp = ws / ".nomos42_data" / "autopilot" / "oss_license_cache.json"
    try:
        write_regular_file_atomic(cp, json.dumps(cache, indent=2, sort_keys=True) + "\n", root_boundary=ws / ".nomos42_data")
    except (OSError, PermissionError, ValueError):
        pass


def _inspect_package_dir(ws: Path, pkg_dir: Path, *, commercial: bool) -> dict[str, Any]:
    rel = pkg_dir.relative_to(ws).as_posix()
    lic_files: list[Path] = []
    notice_files: list[Path] = []
    manifest_name, version, declared = pkg_dir.name, "", ""
    skipped_unreadable: list[str] = []
    try:
        entries = sorted(pkg_dir.iterdir(), key=lambda p: p.name.lower())
    except OSError as exc:
        return {"ecosystem": "vendored", "name": pkg_dir.name, "slug": _canonical_slug(pkg_dir.name), "version": "", "path": rel,
                "declared_license": "", "detected_license": "", "license_file": "", "license_text": "", "license_sha256": "",
                "notice_file": "", "notice_text": "", "notice_sha256": "", "copyright_holders": [], "conflicts": [],
                "apache_modified_files": False, "skipped_unreadable": [f"{rel}:UNREADABLE:{type(exc).__name__}"],
                "source_inputs_sha256": hashlib.sha256(f"{rel}|unreadable|{type(exc).__name__}".encode("utf-8")).hexdigest(),
                "state": UNLICENSED_OR_CUSTOM_HOLD, "allowed": False, "elected_license": "", "licenses": [], "review_required": True, "reason": "UNREADABLE_PACKAGE_DIR"}
    for entry in entries:
        if _is_skipped_entry(entry.name):
            continue
        is_lic = bool(LICENSE_NAME_RE.fullmatch(entry.name))
        is_not = bool(NOTICE_NAME_RE.fullmatch(entry.name))
        if _is_junction_or_symlink(entry):
            if is_lic or is_not or entry.name == "package.json":
                skipped_unreadable.append(f"{entry.relative_to(ws).as_posix()}:SYMLINK_OR_JUNCTION_SKIPPED")
            continue
        if is_lic:
            lic_files.append(entry)
        elif is_not:
            notice_files.append(entry)
        elif entry.name == "package.json":
            txt, _, err = _safe_read_text(entry, ws)
            if err:
                skipped_unreadable.append(f"{entry.relative_to(ws).as_posix()}:{err}")
            else:
                manifest_name, version, declared = _parse_package_json_license(txt)
    lic_text, lic_sha, detected_id, holders, detected_ids = "", "", "", [], []
    for lf in lic_files:
        txt, sha, err = _safe_read_text(lf, ws)
        if err:
            skipped_unreadable.append(f"{lf.relative_to(ws).as_posix()}:{err}")
            continue
        did = identify_license_text(txt)
        if did and did not in detected_ids:
            detected_ids.append(did)
        if not lic_text:
            lic_text, lic_sha, detected_id = txt, sha, did
        for h in _extract_copyrights(txt):
            if h not in holders and len(holders) < 12:
                holders.append(h)
    if not detected_id and detected_ids:
        detected_id = detected_ids[0]
    notice_text, notice_sha = "", ""
    if notice_files:
        notice_text, notice_sha, nerr = _safe_read_text(notice_files[0], ws)
        if nerr:
            skipped_unreadable.append(f"{notice_files[0].relative_to(ws).as_posix()}:{nerr}")
    conflicts: list[str] = []
    if len({_spdx_base_family(d) for d in detected_ids}) > 1:
        conflicts.append("LICENSE_MULTI_FILE_CONFLICT")
    if declared and detected_id and _spdx_base_family(declared) != _spdx_base_family(detected_id):
        decl_eval = evaluate_spdx_expression(declared, commercial=commercial)
        decl_fams = {_spdx_base_family(x) for x in decl_eval["licenses"]}
        if _spdx_base_family(detected_id) not in decl_fams:
            conflicts.append("LICENSE_METADATA_TEXT_CONFLICT")
    effective_expr = declared or detected_id
    ev = evaluate_spdx_expression(effective_expr, commercial=commercial)
    if conflicts:
        ev = {**ev, "state": AMBIGUOUS_NEEDS_COUNSEL, "allowed": False, "review_required": True, "reason": conflicts[0]}
    elif not lic_files and not declared:
        ev = {**ev, "state": UNLICENSED_OR_CUSTOM_HOLD, "allowed": False, "review_required": True, "reason": "MISSING_LICENSE_FILE_AND_METADATA"}
    apache_modified, py_bytes = False, 0
    if _spdx_base_family(detected_id) == "apache-2.0" or _spdx_base_family(declared) == "apache-2.0":
        for idx, py_p in enumerate(sorted(pkg_dir.glob("*.py"))):
            if idx >= 50 or py_bytes >= MAX_LICENSE_BYTES:
                break
            py_txt, _, perr = _safe_read_text(py_p, ws, max_bytes=MAX_LICENSE_BYTES - py_bytes)
            if not perr:
                py_bytes += len(py_txt)
                if MODIFIED_MARKER_RE.search(py_txt):
                    apache_modified = True
                    break
    src_hash = hashlib.sha256(f"{rel}|{version}|{declared}|{lic_sha}|{notice_sha}|{apache_modified}|{','.join(sorted(skipped_unreadable))}|{commercial}".encode("utf-8")).hexdigest()
    return {
        "ecosystem": "vendored", "name": manifest_name or pkg_dir.name, "slug": _canonical_slug(manifest_name or pkg_dir.name),
        "version": version, "path": rel, "declared_license": declared, "detected_license": detected_id,
        "license_file": lic_files[0].relative_to(ws).as_posix() if lic_files else "",
        "license_text": lic_text, "license_sha256": lic_sha,
        "notice_file": notice_files[0].relative_to(ws).as_posix() if notice_files else "",
        "notice_text": notice_text, "notice_sha256": notice_sha,
        "copyright_holders": holders, "conflicts": conflicts,
        "apache_modified_files": apache_modified, "skipped_unreadable": skipped_unreadable,
        "source_inputs_sha256": src_hash, **ev,
    }


def scan_oss_license_inventory(workspace_root: Path, *, commercial: bool = True, persist_cache: bool = False) -> dict[str, Any]:
    """Scan vendored OSS packages and lockfiles inside workspace_root (strictly bounded & read-only)."""
    ws = Path(workspace_root).resolve()
    packages: list[dict[str, Any]] = []
    case_collisions: list[str] = []
    seen_lower_paths: dict[str, str] = {}
    coverage_cap_exceeded = False
    dirs_seen = 0
    for root_name in VENDOR_ROOTS:
        vr = ws / root_name
        if not vr.is_dir() or _is_junction_or_symlink(vr):
            continue
        try:
            children = sorted(vr.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            coverage_cap_exceeded = True
            continue
        for child in children:
            dirs_seen += 1
            if dirs_seen > MAX_SCAN_DIRS or len(packages) >= MAX_PACKAGES:
                coverage_cap_exceeded = True
                break
            if _is_skipped_entry(child.name) or not child.is_dir() or _is_junction_or_symlink(child):
                continue
            low = child.relative_to(ws).as_posix().lower()
            if low in seen_lower_paths and seen_lower_paths[low] != child.relative_to(ws).as_posix():
                case_collisions.append(f"{seen_lower_paths[low]}<->{child.relative_to(ws).as_posix()}")
            seen_lower_paths[low] = child.relative_to(ws).as_posix()
            packages.append(_inspect_package_dir(ws, child, commercial=commercial))
    for lock_name in ("package-lock.json", "requirements.txt"):
        lp = ws / lock_name
        if lp.is_file() and not _is_junction_or_symlink(lp):
            packages.extend(_parse_lockfile_packages(ws, lock_name)[: max(0, MAX_PACKAGES - len(packages))])
    source_digest = hashlib.sha256(json.dumps([p.get("source_inputs_sha256") or p.get("source_sha256", "") for p in packages], sort_keys=True).encode("utf-8")).hexdigest()
    result = {
        "schema": "compliahead.oss_inventory.v2", "conformity": CONFORMITY_NOT_CLAIMED,
        "packages": packages, "case_collisions": case_collisions,
        "coverage_cap_exceeded": coverage_cap_exceeded, "source_inputs_sha256": source_digest,
    }
    if persist_cache:
        _save_cache(ws, {"source_inputs_sha256": source_digest, "package_count": len(packages)})
    return result


__all__ = ["MAX_LICENSE_BYTES", "MAX_LOCKFILE_BYTES", "scan_oss_license_inventory"]
