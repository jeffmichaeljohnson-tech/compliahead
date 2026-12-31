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

from bootstrap.brand_loader import resolve_workspace_data_dir
from bootstrap.fs_atomic_writer import read_regular_file_bytes, write_regular_file_atomic
from shields.oss_lockfile_parser import parse_lockfile_packages, parse_package_json_license
from shields.spdx_expression_ast import (
    AMBIGUOUS_NEEDS_COUNSEL, CONFORMITY_NOT_CLAIMED, UNLICENSED_OR_CUSTOM_HOLD,
    evaluate_spdx_expression, identify_license_text, spdx_base_family, spdx_declared_families,
)

inferred_anger_or_yelling: bool = False

MAX_LICENSE_BYTES, MAX_LOCKFILE_BYTES, MAX_PACKAGES, MAX_SCAN_DIRS = 524_288, 16 * 1024 * 1024, 2_000, 5_000
PARTIAL_SUFFIXES = (".crdownload", ".part", ".partial", ".download", ".tmp")
VENDOR_ROOTS = ("vendor", "third_party", "deps", "external", "packages")
SKIP_DIRS = frozenset({".git", ".nomos42_data", ".compliahead_data", "__pycache__", ".venv", "venv", "target", "dist", "build"})
SOURCE_EXTS = frozenset({".py", ".js", ".ts", ".go", ".rs", ".c", ".h", ".java"})
LICENSE_NAME_RE = re.compile(r"\A(?:licen[cs]e|copying|unlicense)(?:[._-].*)?\Z", re.IGNORECASE)
NOTICE_NAME_RE = re.compile(r"\Anotice(?:[._-].*)?\Z", re.IGNORECASE)
COPYRIGHT_RE = re.compile(r"^[ \t]*(?:copyright|\(c\)|©)[^\r\n]{1,220}$", re.IGNORECASE | re.MULTILINE)
MODIFIED_MARKER_RE = re.compile(r"\b(?:modified by|changed by|local modification)\b", re.IGNORECASE)
RESERVED_WIN_NAMES = frozenset({"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))})


def _win_long_path(path: Path) -> Path:
    if os.name != "nt":
        return path
    s = os.path.abspath(str(path))
    if len(s) >= 240 and not s.startswith("\\\\?\\"):
        return Path("\\\\?\\UNC\\" + s[2:]) if s.startswith("\\\\") else Path("\\\\?\\" + s)
    return Path(s)


def _is_skipped_entry(name: str) -> bool:
    low = name.casefold()
    return name.startswith("~$") or low.endswith(PARTIAL_SUFFIXES) or low == "index.lock"


def _is_junction_or_symlink(path: Path) -> bool:
    try:
        st = os.lstat(_win_long_path(path))
    except OSError:
        return True
    return stat.S_ISLNK(st.st_mode) or bool(hasattr(os.path, "isjunction") and os.path.isjunction(path))


def _canonical_slug(raw: str) -> str:
    slug = re.sub(r"\.{2,}", "-", re.sub(r"[^A-Za-z0-9._-]+", "-", str(raw or "pkg").strip())).strip("-.").casefold() or "pkg"
    if slug.split(".", 1)[0] in RESERVED_WIN_NAMES:
        slug = f"pkg-{slug}"
    return slug[:64].strip("-.") or "pkg"


def _extract_copyrights(text: str, *, limit: int = 12) -> list[str]:
    found: list[str] = []
    for m in COPYRIGHT_RE.finditer(text):
        line = m.group(0).strip()
        if line and line not in found:
            found.append(line)
        if len(found) >= limit:
            break
    return found


def _safe_read_text(path: Path, boundary: Path, max_bytes: int = MAX_LICENSE_BYTES) -> tuple[str, str, str]:
    """Return (lf_text, sha256_lf, error_code); handles UTF-16 BOM and rejects NUL binary files."""
    if _is_junction_or_symlink(path):
        return "", "", "SYMLINK_OR_JUNCTION_SKIPPED"
    try:
        raw = read_regular_file_bytes(_win_long_path(path), boundary=_win_long_path(boundary), single_link=True, max_bytes=max_bytes)
    except (OSError, PermissionError, ValueError) as exc:
        return "", "", f"UNREADABLE:{type(exc).__name__}"
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16", errors="replace")
    elif b"\x00" in raw:
        return "", "", "BINARY_FILE_SKIPPED"
    else:
        text = raw.decode("utf-8", errors="replace")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text, hashlib.sha256(text.encode("utf-8")).hexdigest(), ""


def _save_cache(ws: Path, cache: dict[str, Any]) -> None:
    data_dir = resolve_workspace_data_dir(ws, prefer_legacy_if_present=True)
    try:
        write_regular_file_atomic(data_dir / "autopilot" / "oss_license_cache.json", json.dumps(cache, indent=2, sort_keys=True) + "\n", root_boundary=data_dir)
    except (OSError, PermissionError, ValueError):
        pass


def _pkg_record(
    rel: str, name: str, version: str, declared: str, detected_id: str, lic: tuple[str, str, str],
    notice: tuple[str, str, str], holders: list[str], conflicts: list[str], apache_mod: bool,
    skipped: list[str], src_hash: str, ev: dict[str, Any],
) -> dict[str, Any]:
    return {
        "ecosystem": "vendored", "name": name, "slug": _canonical_slug(name), "version": version, "path": rel,
        "declared_license": declared, "detected_license": detected_id, "license_file": lic[0], "license_text": lic[1],
        "license_sha256": lic[2], "notice_file": notice[0], "notice_text": notice[1], "notice_sha256": notice[2],
        "copyright_holders": holders, "conflicts": conflicts, "apache_modified_files": apache_mod,
        "skipped_unreadable": skipped, "source_inputs_sha256": src_hash, **ev,
    }


def _check_apache_modified(ws: Path, pkg_dir: Path) -> bool:
    scanned, total_bytes = 0, 0
    for cur_root, dirs, files in os.walk(pkg_dir, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not _is_junction_or_symlink(Path(cur_root) / d))
        for fname in sorted(files):
            if scanned >= 50 or total_bytes >= MAX_LICENSE_BYTES:
                return False
            fp = Path(cur_root) / fname
            if fp.suffix.casefold() not in SOURCE_EXTS or _is_junction_or_symlink(fp):
                continue
            txt, _, perr = _safe_read_text(fp, ws, max_bytes=MAX_LICENSE_BYTES - total_bytes)
            if perr:
                continue
            scanned, total_bytes = scanned + 1, total_bytes + len(txt.encode("utf-8"))
            if MODIFIED_MARKER_RE.search(txt):
                return True
    return False


def _inspect_package_dir(ws: Path, pkg_dir: Path, *, commercial: bool) -> dict[str, Any]:
    rel, manifest_name, version, declared = pkg_dir.relative_to(ws).as_posix(), pkg_dir.name, "", ""
    lic_files, notice_files, skipped, seen_lower, intra_collisions = [], [], [], {}, []
    try:
        entries = sorted(pkg_dir.iterdir(), key=lambda p: p.name.casefold())
    except OSError as exc:
        ev = {"state": UNLICENSED_OR_CUSTOM_HOLD, "allowed": False, "elected_license": "", "licenses": [], "review_required": True, "reason": "UNREADABLE_PACKAGE_DIR"}
        return _pkg_record(rel, pkg_dir.name, "", "", "", ("", "", ""), ("", "", ""), [], [], False, [f"{rel}:UNREADABLE:{type(exc).__name__}"], hashlib.sha256(f"{rel}|unreadable|{type(exc).__name__}".encode("utf-8")).hexdigest(), ev)
    for entry in entries:
        if _is_skipped_entry(entry.name):
            continue
        low = entry.name.casefold()
        if low in seen_lower and seen_lower[low] != entry.name:
            intra_collisions.append(f"{rel}/{seen_lower[low]}<->{rel}/{entry.name}")
        seen_lower[low] = entry.name
        is_lic, is_not = bool(LICENSE_NAME_RE.fullmatch(entry.name)), bool(NOTICE_NAME_RE.fullmatch(entry.name))
        if _is_junction_or_symlink(entry):
            if is_lic or is_not or entry.name == "package.json":
                skipped.append(f"{entry.relative_to(ws).as_posix()}:SYMLINK_OR_JUNCTION_SKIPPED")
            continue
        if is_lic:
            lic_files.append(entry)
        elif is_not:
            notice_files.append(entry)
        elif entry.name == "package.json":
            txt, _, err = _safe_read_text(entry, ws)
            if err:
                skipped.append(f"{entry.relative_to(ws).as_posix()}:{err}")
            else:
                manifest_name, version, declared = parse_package_json_license(txt)
    lic_info, detected_id, holders, detected_ids, lic_digests = ("", "", ""), "", [], [], []
    for lf in lic_files:
        lrel, (txt, sha, err) = lf.relative_to(ws).as_posix(), _safe_read_text(lf, ws)
        if err:
            skipped.append(f"{lrel}:{err}")
            continue
        lic_digests.append(f"{lrel}:{sha}")
        did = identify_license_text(txt)
        if did and did not in detected_ids:
            detected_ids.append(did)
        if not lic_info[1] or (not detected_id and did):
            lic_info, detected_id = (lrel, txt, sha), did
        holders.extend(h for h in _extract_copyrights(txt) if h not in holders and len(holders) < 12)
    not_info, not_digests = ("", "", ""), []
    for nf in notice_files:
        nrel, (ntxt, nsha, nerr) = nf.relative_to(ws).as_posix(), _safe_read_text(nf, ws)
        if nerr:
            skipped.append(f"{nrel}:{nerr}")
            continue
        not_digests.append(f"{nrel}:{nsha}")
        not_info = (nrel, ntxt, nsha) if not not_info[1] else not_info
        holders.extend(h for h in _extract_copyrights(ntxt) if h not in holders and len(holders) < 12)
    conflicts: list[str] = []
    decl_fams = spdx_declared_families(declared) if declared else set()
    det_fams = {spdx_base_family(d) for d in detected_ids}
    if len(det_fams) > 1 and not (declared and " or " in f" {declared.casefold()} " and det_fams.issubset(decl_fams)):
        conflicts.append("LICENSE_MULTI_FILE_CONFLICT")
    if declared and detected_id and spdx_base_family(declared) != spdx_base_family(detected_id) and spdx_base_family(detected_id) not in decl_fams:
        conflicts.append("LICENSE_METADATA_TEXT_CONFLICT")
    ev = evaluate_spdx_expression(declared or detected_id, commercial=commercial)
    if conflicts:
        ev = {**ev, "state": AMBIGUOUS_NEEDS_COUNSEL, "allowed": False, "review_required": True, "reason": conflicts[0]}
    elif not lic_files and not declared:
        ev = {**ev, "state": UNLICENSED_OR_CUSTOM_HOLD, "allowed": False, "review_required": True, "reason": "MISSING_LICENSE_FILE_AND_METADATA"}
    apache_mod = _check_apache_modified(ws, pkg_dir) if "apache-2.0" in (det_fams | decl_fams) else False
    src_payload = "|".join((rel, version, declared, ",".join(lic_digests), ",".join(not_digests), ",".join(conflicts), ",".join(sorted(intra_collisions)), str(apache_mod), ",".join(sorted(skipped)), str(commercial)))
    rec = _pkg_record(rel, manifest_name or pkg_dir.name, version, declared, detected_id, lic_info, not_info, holders, conflicts, apache_mod, skipped, hashlib.sha256(src_payload.encode("utf-8")).hexdigest(), ev)
    return {**rec, "case_collisions": intra_collisions} if intra_collisions else rec


def scan_oss_license_inventory(workspace_root: Path, *, commercial: bool = True, persist_cache: bool = False) -> dict[str, Any]:
    """Scan vendored OSS packages and lockfiles inside workspace_root (strictly bounded & read-only)."""
    ws, coverage_cap_exceeded, dirs_seen = Path(workspace_root).resolve(), False, 0
    packages, case_collisions, skipped_unreadable, slug_collisions = [], [], [], []
    seen_lower_paths, seen_slugs = {}, {}

    def _visit_pkg(child: Path) -> None:
        nonlocal dirs_seen, coverage_cap_exceeded
        dirs_seen += 1
        if dirs_seen > MAX_SCAN_DIRS or len(packages) >= MAX_PACKAGES:
            coverage_cap_exceeded = True
            return
        if _is_skipped_entry(child.name):
            return
        rel = child.relative_to(ws).as_posix()
        if _is_junction_or_symlink(child):
            skipped_unreadable.append(f"{rel}:SYMLINK_OR_JUNCTION_SKIPPED")
            coverage_cap_exceeded = True
            return
        if not child.is_dir():
            return
        low = rel.casefold()
        if low in seen_lower_paths and seen_lower_paths[low] != rel:
            case_collisions.append(f"{seen_lower_paths[low]}<->{rel}")
        seen_lower_paths[low] = rel
        rec = _inspect_package_dir(ws, child, commercial=commercial)
        slug = rec["slug"]
        if slug in seen_slugs and seen_slugs[slug] != rel:
            slug_collisions.append(f"{seen_slugs[slug]}<->{rel}:{slug}")
        seen_slugs[slug] = rel
        case_collisions.extend(rec.pop("case_collisions", []))
        packages.append(rec)

    for root_name in VENDOR_ROOTS:
        vr = ws / root_name
        if not os.path.lexists(vr):
            continue
        if _is_junction_or_symlink(vr):
            skipped_unreadable.append(f"{root_name}:SYMLINK_OR_JUNCTION_SKIPPED")
            coverage_cap_exceeded = True
            continue
        if not vr.is_dir():
            continue
        try:
            children = sorted(vr.iterdir(), key=lambda p: p.name.casefold())
        except OSError as exc:
            skipped_unreadable.append(f"{root_name}:UNREADABLE:{type(exc).__name__}")
            coverage_cap_exceeded = True
            continue
        for child in children:
            if coverage_cap_exceeded:
                break
            if child.name.startswith("@") and child.is_dir() and not _is_junction_or_symlink(child):
                try:
                    for sub in sorted(child.iterdir(), key=lambda p: p.name.casefold()):
                        _visit_pkg(sub)
                except OSError as exc:
                    skipped_unreadable.append(f"{child.relative_to(ws).as_posix()}:UNREADABLE:{type(exc).__name__}")
                    coverage_cap_exceeded = True
            else:
                _visit_pkg(child)

    for lock_name in ("package-lock.json", "requirements.txt"):
        lp = ws / lock_name
        if not os.path.lexists(lp):
            continue
        if _is_junction_or_symlink(lp):
            skipped_unreadable.append(f"{lock_name}:SYMLINK_OR_JUNCTION_SKIPPED")
            coverage_cap_exceeded = True
        elif lp.is_file():
            lpkgs, trunc, lerrs = parse_lockfile_packages(ws, lock_name, read_text_fn=_safe_read_text, max_bytes=MAX_LOCKFILE_BYTES, max_packages=max(0, MAX_PACKAGES - len(packages)), commercial=commercial)
            packages.extend(lpkgs)
            coverage_cap_exceeded = coverage_cap_exceeded or trunc
            skipped_unreadable.extend(lerrs)

    digest_payload = {"pkgs": [p.get("source_inputs_sha256") or p.get("source_sha256", "") for p in packages], "skipped": sorted(skipped_unreadable), "collisions": sorted(case_collisions), "cap": coverage_cap_exceeded}
    source_digest = hashlib.sha256(json.dumps(digest_payload, sort_keys=True).encode("utf-8")).hexdigest()
    result = {"schema": "compliahead.oss_inventory.v2", "conformity": CONFORMITY_NOT_CLAIMED, "packages": packages, "case_collisions": case_collisions, "slug_collisions": slug_collisions, "skipped_unreadable": skipped_unreadable, "coverage_cap_exceeded": coverage_cap_exceeded, "source_inputs_sha256": source_digest}
    if persist_cache:
        _save_cache(ws, {"source_inputs_sha256": source_digest, "package_count": len(packages)})
    return result


__all__ = ["MAX_LICENSE_BYTES", "MAX_LOCKFILE_BYTES", "PARTIAL_SUFFIXES", "scan_oss_license_inventory"]
