"""
Nomos-42 Phase 4 Automated Repository Reconnaissance (Greenfield & Brownfield).

Scans target directories using pure Python 3 standard library to classify
project stage, manifests, deployment configs, AI SDKs, vector databases,
synthetic media provenance, legal policies, licenses, git state, and secret risks.
"""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from typing import Any

# Visual accessibility neutrality invariant (CORE-VALUES-MASTER.md §11.2)
inferred_anger_or_yelling: bool = False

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


def has_media_provenance(media_path: Path) -> bool:
    """Check companion .c2pa.json sidecars or embedded ISO BMFF JUMBF C2PA / ISCC provenance markers."""
    candidates = (
        media_path.with_name(media_path.name + ".c2pa.json"),
        media_path.with_suffix(".c2pa.json"),
    )
    for sidecar in candidates:
        if sidecar.is_file() and not sidecar.is_symlink():
            try:
                parsed = json.loads(sidecar.read_text(encoding="utf-8"))
                if isinstance(parsed, dict) and any(k in parsed for k in C2PA_SIDECAR_REQUIRED_KEYS):
                    return True
            except (OSError, ValueError):
                continue
    try:
        size = media_path.stat().st_size
        with media_path.open("rb") as fh:
            head = fh.read(65536)
            tail = b""
            if size > 65536:
                fh.seek(max(0, size - 65536))
                tail = fh.read(65536)
        raw_sample = head + tail
        lower_sample = raw_sample.lower()
        has_jumbf_c2pa = (
            b"jumb" in lower_sample
            and (
                C2PA_JUMBF_UUID_BYTES in raw_sample
                or b"urn:c2pa:" in lower_sample
                or b"c2pa.claim" in lower_sample
            )
        )
        return has_jumbf_c2pa or bool(ISCC_URI_RE.search(lower_sample))
    except OSError:
        return False


def _extract_manifest_licenses(rel_path: str, text: str) -> list[str]:
    found: list[str] = []
    name = Path(rel_path).name
    if name == "package.json":
        try:
            pkg = json.loads(text)
            lic = pkg.get("license")
            if isinstance(lic, str) and lic.strip():
                found.append(lic.strip())
        except ValueError:
            pass
    elif name in ("pyproject.toml", "Cargo.toml"):
        for match in re.finditer(r'^\s*license\s*=\s*(?:\{\s*text\s*=\s*)?["\']([^"\']+)["\']', text, re.M):
            found.append(match.group(1).strip())
    for match in re.finditer(r"SPDX-License-Identifier:\s*([A-Za-z0-9.\-]+)", text, re.I):
        found.append(match.group(1).strip())
    return found


def _classify_legal_file(rel_posix: str) -> str | None:
    lower = rel_posix.lower()
    base = Path(lower).name
    stem = Path(lower).stem
    parts = Path(lower).parts
    if base in ("terms.md", "terms.txt", "terms.html") or stem == "terms" or "terms" in parts:
        return "terms"
    if base in ("privacy.md", "privacy.txt", "privacy.html") or stem == "privacy" or "privacy" in parts:
        return "privacy"
    if base in ("subprocessors.md", "subprocessors.json", "subprocessors.txt") or "subprocessors" in parts:
        return "subprocessors"
    return None


def scan_target_project(target_dir: Path) -> dict[str, Any]:
    """Perform deterministic repository reconnaissance for Greenfield or Brownfield projects."""
    root = Path(target_dir).resolve()
    source_files: list[str] = []
    detected_manifests: list[str] = []
    deployment_configs: list[str] = []
    ci_workflows: list[str] = []
    synthetic_media_files: list[str] = []
    unsigned_synthetic_media: list[str] = []
    signed_synthetic_media: list[str] = []
    legal_policy_files: dict[str, list[str]] = {"terms": [], "privacy": [], "subprocessors": []}
    license_files: list[str] = []
    detected_licenses: set[str] = set()
    detected_ai_sdks: set[str] = set()
    detected_vector_dbs: set[str] = set()
    personal_data_handlers: set[str] = set()
    secret_exposures: list[dict[str, str]] = []

    has_git_repo = (root / ".git").exists() if root.exists() else False

    if root.exists():
        for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
            curr = Path(dirpath)
            rel_dir = curr.relative_to(root).as_posix() if curr != root else "."
            dirnames[:] = [
                d for d in sorted(dirnames)
                if d not in IGNORED_SCAN_DIRS and not (rel_dir == ".github" and d != "workflows") and not (d.startswith(".") and d != ".github")
            ]
            for fname in sorted(filenames):
                if fname == ".DS_Store" or fname.endswith(".pyc"):
                    continue
                full_p = curr / fname
                try:
                    st = os.lstat(full_p)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    continue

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

                legal_kind = _classify_legal_file(rel_posix)
                if legal_kind is not None:
                    legal_policy_files[legal_kind].append(rel_posix)

                if ext in SYNTHETIC_MEDIA_EXTENSIONS:
                    synthetic_media_files.append(rel_posix)
                    if has_media_provenance(full_p):
                        signed_synthetic_media.append(rel_posix)
                    else:
                        unsigned_synthetic_media.append(rel_posix)
                    continue

                if ext in SOURCE_CODE_EXTENSIONS:
                    source_files.append(rel_posix)

                if st.st_size > 1_048_576:
                    continue
                if fname.endswith(".c2pa.json") or rel_posix.startswith("governance/"):
                    continue

                try:
                    text = full_p.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue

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
    if not has_privacy:
        missing_legal.append("PRIVACY.md")
    if not has_terms:
        missing_legal.append("TERMS.md")

    return {
        "target_dir": str(root),
        "project_mode": project_mode,
        "source_file_count": len(source_files),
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
        "has_terms_policy": has_terms,
        "has_privacy_policy": has_privacy,
        "has_subprocessors_policy": len(legal_policy_files["subprocessors"]) > 0,
        "missing_legal_policies": missing_legal,
        "license_files": license_files,
        "detected_licenses": sorted(detected_licenses),
        "secret_exposures": secret_exposures,
    }
