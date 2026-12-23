"""Scan a project for source, dependency, policy and media observations."""

from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

# Visual accessibility neutrality invariant (CORE-VALUES-MASTER.md §11.2)
inferred_anger_or_yelling: bool = False

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors
from bootstrap.policy_monitor import POLICY_LIMIT, policy_location, policy_snapshot, read_policy_document
from bootstrap.scan_findings import collect_signals
from bootstrap.recon_signatures import (
    AI_SDK_SIGNATURES,
    DEPLOYMENT_CONFIG_PATHS,
    IGNORED_SCAN_DIRS,
    MANIFEST_FILENAMES,
    PERSONAL_DATA_PATTERNS,
    SOURCE_CODE_EXTENSIONS,
    SYNTHETIC_MEDIA_EXTENSIONS,
    VECTOR_DB_SIGNATURES,
)
from shields.redaction_primitives import SECRET_SCAN_REGEXES


C2PA_JUMBF_UUID_BYTES: bytes = bytes.fromhex("d8fec3d61b0e483c92975828877ec481")
C2PA_SIDECAR_REQUIRED_KEYS: tuple[str, ...] = (
    "c2pa_version",
    "claim_generator",
    "assertions",
    "active_manifest",
    "manifests",
    "digitalSourceType",
)
ISCC_URI_RE: re.Pattern[bytes] = re.compile(rb"iscc:[a-z0-9]{10,}")


def has_media_provenance(media_path: Path, *, boundary: Path | None = None) -> bool:
    """Return marker presence only. Unreadable sources cannot establish provenance."""
    try:
        return media_signals(media_path, boundary=boundary)[0]
    except (OSError, ValueError, RecursionError):
        return False


def media_signals(media_path: Path, *, boundary: Path | None = None) -> tuple[bool, bool]:
    """Check optional sidecars and bounded samples. Propagate incomplete reads."""
    from bootstrap.media_provenance import generation_hint, sidecar_signals
    marked, generated = sidecar_signals(media_path, boundary, C2PA_SIDECAR_REQUIRED_KEYS)
    if boundary is not None:
        verify_no_symlink_ancestors(media_path, boundary=boundary)
    info = media_path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("Expected single media file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(media_path, flags), "rb") as fh:
        if not os.path.samestat(info, os.fstat(fh.fileno())):
            raise ValueError("Media changed")
        head = fh.read(65536)
        tail = b""
        if info.st_size > 65536:
            fh.seek(max(65536, info.st_size - 65536))
            tail = fh.read(65536)
        raw = head + tail
        if not raw or len(raw) != min(info.st_size, 131072):
            raise ValueError("Incomplete media sample")
        sample = raw.lower()
        jumbf = b"jumb" in sample and (C2PA_JUMBF_UUID_BYTES in raw or b"urn:c2pa:" in sample
                                      or b"c2pa.claim" in sample)
        return marked or jumbf or bool(ISCC_URI_RE.search(sample)), generated or generation_hint(sample)


def _extract_manifest_licenses(rel_path: str, text: str) -> list[str]:
    found: list[str] = []
    name = Path(rel_path).name
    if name == "package.json":
        try:
            pkg = json.loads(text)
            lic = pkg.get("license") if isinstance(pkg, dict) else None
            if isinstance(lic, str) and lic.strip():
                found.append(lic.strip())
        except (ValueError, RecursionError):
            pass
    elif name in ("pyproject.toml", "Cargo.toml"):
        for match in re.finditer(r'^\s*license\s*=\s*(?:\{\s*text\s*=\s*)?["\']([^"\']+)["\']', text, re.M):
            found.append(match.group(1).strip())
    for match in re.finditer(r"SPDX-License-Identifier:\s*([A-Za-z0-9.\-]+)", text, re.I):
        found.append(match.group(1).strip())
    return found


def selected_folder_parts(item: str) -> tuple[str, ...]:
    """Parse a user-selected relative folder without accessing the filesystem."""
    text = item.strip()
    if not text:
        return ()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise ValueError("FOLDER_PATH_CONTROL_CHAR")
    posix = text.replace("\\", "/")
    if posix.startswith(("/", "~")) or any(":" in part for part in posix.split("/")):
        raise ValueError("FOLDER_PATH_MUST_BE_WORKSPACE_RELATIVE")
    parts = tuple(p for p in posix.split("/") if p not in ("", "."))
    if ".." in parts:
        raise ValueError("FOLDER_PATH_TRAVERSAL_REJECTED")
    if not parts:
        raise ValueError("FOLDER_PATH_EMPTY_AFTER_NORMALIZATION")
    return parts


def _scan_directory_allowed(parent: Path, name: str) -> bool:
    return (
        name not in IGNORED_SCAN_DIRS
        and (parent.as_posix() != ".github" or name == "workflows")
        and (not name.startswith(".") or name == ".github")
    )


def selected_folder_roots(
    root: Path,
    folders: list[str],
    directory_allowed: Callable[[Path, str], bool],
) -> list[Path]:
    """Return safe existing roots, covering overlapping selections once."""
    if not isinstance(folders, list) or not folders:
        return []
    try:
        verify_no_symlink_ancestors(root)
        if not root.is_dir():
            return []
    except OSError:
        return []

    relative_paths: set[Path] = set()
    for folder in folders:
        try:
            parts = selected_folder_parts(folder)
        except (AttributeError, ValueError):
            continue
        if parts:
            relative_paths.add(Path(*parts))

    roots: list[Path] = []
    root_ids: set[tuple[int, int]] = set()
    for path in sorted(relative_paths, key=lambda p: (len(p.parts), p.as_posix())):
        candidate = root / path
        if any(candidate.is_relative_to(existing) for existing in roots):
            continue
        parent = Path(".")
        for part in path.parts:
            if not directory_allowed(parent, part):
                break
            parent /= part
            try:
                info = (root / parent).lstat()
            except OSError:
                break
            if not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) in root_ids:
                break
        else:
            roots.append(candidate)
            root_ids.add((info.st_dev, info.st_ino))
    return sorted(roots)


def iter_scan_files(root: Path, scan_roots: list[Path], *, restricted: bool, on_error,
                     policies_only: bool = False) -> Iterator[tuple[Path, os.stat_result]]:
    for scan_root in scan_roots:
        for dirpath, dirnames, filenames in os.walk(scan_root, topdown=True, followlinks=False, onerror=on_error):
            current = Path(dirpath)
            if restricted:
                try:
                    verify_no_symlink_ancestors(current, boundary=root)
                except OSError as error:
                    on_error(error)
                    dirnames.clear()
                    continue
            rel_dir = current.relative_to(root)
            dirnames[:] = sorted(name for name in dirnames if _scan_directory_allowed(rel_dir, name))
            for name in sorted(filenames):
                if name == ".DS_Store" or name.endswith(".pyc"):
                    continue
                path = current / name
                if policies_only and not policy_location(path.relative_to(root).as_posix()):
                    continue
                try:
                    info = path.lstat()
                except OSError as error:
                    on_error(error)
                    continue
                if stat.S_ISREG(info.st_mode):
                    yield path, info
                elif policy_location(path.relative_to(root).as_posix()):
                    on_error(OSError("Unsupported document type"))


def scan_target_project(target_dir: Path, *, selected_folders: list[str] | None = None) -> dict[str, Any]:
    """Scan the whole project for None, or visit only the given relative directory trees."""
    restricted = selected_folders is not None
    root = Path(os.path.abspath(target_dir)) if restricted else Path(target_dir).resolve()
    scan_roots = [root] if selected_folders is None else selected_folder_roots(
        root, selected_folders, _scan_directory_allowed
    )
    review_signals, media_errors = {}, []
    source_files: list[str] = []
    detected_manifests: list[str] = []
    deployment_configs: list[str] = []
    ci_workflows: list[str] = []
    synthetic_media_files: list[str] = []
    unsigned_synthetic_media: list[str] = []
    signed_synthetic_media: list[str] = []
    legal_policy_files: dict[str, list[str]] = {"terms": [], "privacy": [], "subprocessors": []}
    policy_documents = []
    policy_unreadable = []
    license_files: list[str] = []
    detected_licenses: set[str] = set()
    detected_ai_sdks: set[str] = set()
    detected_vector_dbs: set[str] = set()
    personal_data_handlers: set[str] = set()
    secret_exposures: list[dict[str, str]] = []

    has_git_repo = not restricted and (root / ".git").exists()

    unreadable = 0
    files_seen = text_read = oversized = 0

    def count_error(_error: OSError) -> None:
        nonlocal unreadable
        unreadable += 1

    for full_p, st in iter_scan_files(root, scan_roots, restricted=restricted, on_error=count_error):
        files_seen += 1
        fname = full_p.name
        rel_posix = full_p.relative_to(root).as_posix()
        ext = full_p.suffix.lower()
        upper_name = fname.upper()

        if fname in MANIFEST_FILENAMES or (fname.startswith("requirements") and ext == ".txt"):
            detected_manifests.append(rel_posix)
        if rel_posix in DEPLOYMENT_CONFIG_PATHS:
            deployment_configs.append(rel_posix)
        if rel_posix.startswith(".github/workflows/") and ext in (".yml", ".yaml"):
            ci_workflows.append(rel_posix)

        if upper_name in ("LICENSE", "LICENSE.MD", "LICENSE.TXT", "COPYING"):
            license_files.append(rel_posix)

        location = policy_location(rel_posix)

        if ext in SYNTHETIC_MEDIA_EXTENSIONS:
            synthetic_media_files.append(rel_posix)
            try:
                signed = media_signals(full_p, boundary=root)[0]
            except (OSError, ValueError, RecursionError):
                unreadable += 1
                media_errors.append(rel_posix)
                signed = False
            (signed_synthetic_media if signed else unsigned_synthetic_media).append(rel_posix)
            continue

        if ext in SOURCE_CODE_EXTENSIONS:
            source_files.append(rel_posix)

        if fname.endswith(".c2pa.json") or rel_posix.startswith("governance/"):
            continue
        if location:
            try:
                raw, text = read_policy_document(full_p, root, st)
                text_read += 1
                policy_documents.append(policy_snapshot(rel_posix, location, raw, text))
            except (OSError, ValueError, AssertionError):
                unreadable += 1
                policy_unreadable.append(rel_posix)
                continue
            kind, provider = location
            if not provider:
                legal_policy_files[kind].append(rel_posix)
            if ext in (".md", ".txt") or (provider and ext in (".htm", ".html")):
                # Descriptions of a provider's features are not project imports.
                for sec_kind, sec_re in SECRET_SCAN_REGEXES:
                    if sec_re.search(text):
                        secret_exposures.append({"path": rel_posix, "kind": sec_kind,
                                                 "classification": "SUSPECTED_SECURITY_EXPOSURE"})
                continue
        else:
            if st.st_size > POLICY_LIMIT:
                oversized += 1
                continue
            try:
                if restricted:
                    verify_no_symlink_ancestors(full_p, boundary=root)
                text = full_p.read_text(encoding="utf-8", errors="ignore")
                text_read += 1
            except OSError as error:
                count_error(error)
                continue

        if not location and (ext in SOURCE_CODE_EXTENSIONS or fname == "package.json"):
            collect_signals(review_signals, rel_posix, text)
        for lic in _extract_manifest_licenses(rel_posix, text):
            detected_licenses.add(lic)

        if upper_name.startswith("LICENSE"):
            for token in ("MIT", "Apache-2.0", "GPL-3.0", "AGPL-3.0", "BSD-3-Clause", "CC-BY-NC"):
                if token.lower() in text.lower():
                    detected_licenses.add(token)

        for sdk_name, patterns in AI_SDK_SIGNATURES.items():
            if any(re.search(pat, text, re.I) for pat in patterns):
                detected_ai_sdks.add(sdk_name)

        for vdb_name, patterns in VECTOR_DB_SIGNATURES.items():
            if any(re.search(pat, text, re.I) for pat in patterns):
                detected_vector_dbs.add(vdb_name)

        for pd_name, pat in PERSONAL_DATA_PATTERNS.items():
            if re.search(pat, text, re.I):
                personal_data_handlers.add(pd_name)

        if not rel_posix.startswith(".github/workflows/nomos42-"):
            for sec_kind, sec_re in SECRET_SCAN_REGEXES:
                if sec_re.search(text):
                    secret_exposures.append(
                        {
                            "path": rel_posix,
                            "kind": sec_kind,
                            "classification": "SUSPECTED_SECURITY_EXPOSURE",
                        }
                    )

    project_mode = "GREENFIELD" if len(source_files) < 2 else "BROWNFIELD"
    has_terms = len(legal_policy_files["terms"]) > 0
    has_privacy = len(legal_policy_files["privacy"]) > 0
    missing_legal: list[str] = []
    if not restricted and not has_privacy:
        missing_legal.append("PRIVACY.md")
    if not restricted and not has_terms:
        missing_legal.append("TERMS.md")

    recon = {
        "target_dir": str(root),
        "review_signals": review_signals,
        "media_read_errors": media_errors,
        "project_mode": project_mode,
        "files_seen": files_seen,
        "text_files_read": text_read,
        "oversized_count": oversized,
        "source_file_count": len(source_files),
        "unreadable_count": unreadable,
        "source_files": source_files,
        "has_git_repo": has_git_repo,
        "detected_manifests": detected_manifests,
        "deployment_configs": deployment_configs,
        "ci_workflows": ci_workflows,
        "detected_ai_sdks": sorted(detected_ai_sdks),
        "detected_vector_dbs": sorted(detected_vector_dbs),
        "personal_data_handlers": sorted(personal_data_handlers),
        "synthetic_media_files": synthetic_media_files,
        "signed_synthetic_media": signed_synthetic_media,
        "unsigned_synthetic_media": unsigned_synthetic_media,
        "legal_policy_files": legal_policy_files,
        "policy_documents": policy_documents,
        "policy_unreadable": policy_unreadable,
        "has_terms_policy": has_terms,
        "has_privacy_policy": has_privacy,
        "has_subprocessors_policy": len(legal_policy_files["subprocessors"]) > 0,
        "missing_legal_policies": missing_legal,
        "license_files": license_files,
        "detected_licenses": sorted(detected_licenses),
        "secret_exposures": secret_exposures,
    }
    if selected_folders is not None:
        recon["scan_scope"] = {"mode": "workspace_only", "selected_folders": list(selected_folders)}
    return recon
