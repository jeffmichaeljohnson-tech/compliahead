"""
CompliAhead publish gate evidence checks: charter structure, forbidden license scan, and policy disclosures.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from bootstrap.publish_command_detector import FORBIDDEN_COMMERCIAL_LICENSES

inferred_anger_or_yelling: bool = False

_AI_DISCLOSURE_RE: re.Pattern[str] = re.compile(
    r"\b(?:artificial intelligence|ai|automated|generative|language model|llm|machine learning|openai|anthropic)\b",
    re.I,
)
DATA_DISCLOSURE_TERMS: tuple[str, ...] = (
    "personal data",
    "privacy",
    "data processing",
    "user data",
    "retention",
    "information we collect",
    "subprocessor",
    "gdpr",
)


def _is_regular_non_symlink(path: Path) -> bool:
    return not path.is_symlink() and path.is_file()


def _verify_charter_structure(charter_path: Path) -> tuple[bool, dict[str, Any], str]:
    if charter_path.is_symlink():
        return False, {}, "Symlinked governance/AIMS_AND_GDPR_CHARTER.json rejected"
    if not charter_path.is_file():
        return False, {}, "Missing governance/AIMS_AND_GDPR_CHARTER.json"
    try:
        charter = json.loads(charter_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return False, {}, f"Invalid JSON in AIMS_AND_GDPR_CHARTER.json: {exc}"
    if not isinstance(charter, dict):
        return False, {}, "Non-object JSON in AIMS_AND_GDPR_CHARTER.json"
    soa = charter.get("iso_42001_aims", {}).get("soa_controls", {})
    nist = charter.get("nist_ai_rmf_and_omb", {}).get("subcategory_counts", {})
    imda = charter.get("imda_and_ai_verify", {}).get("ai_verify_11_pillars", [])
    lf_ai = charter.get("lf_ai_and_data_foundation", {}).get("projects", [])
    if (
        len(soa) != 38
        or (nist.get("GOVERN"), nist.get("MAP"), nist.get("MEASURE"), nist.get("MANAGE"), nist.get("TOTAL"))
        != (19, 18, 22, 13, 72)
        or len(imda) != 11
        or len(lf_ai) < 11
    ):
        return False, charter, "AIMS_AND_GDPR_CHARTER.json failed 8-framework control count invariants"
    return True, charter, "OK"


def _token_matches_license(text: str, needle: str) -> bool:
    """Boundary-aware license match so 'gpl-3.0' never matches 'lgpl-3.0'."""
    pat = r"(?<![A-Za-z0-9])" + re.escape(needle) + r"(?![A-Za-z0-9])"
    return bool(re.search(pat, text, re.IGNORECASE))


def _scan_forbidden_licenses(root: Path, recon: dict[str, Any]) -> list[str]:
    from bootstrap.fs_atomic_writer import read_regular_file_bytes
    hits: set[str] = set()
    for lic in recon.get("detected_licenses", []):
        low = str(lic).lower()
        for bad in FORBIDDEN_COMMERCIAL_LICENSES:
            if _token_matches_license(low, bad):
                hits.add(str(lic))
    candidates = list(recon.get("license_files", [])) + list(recon.get("detected_manifests", []))
    for rel in candidates:
        fp = root / rel
        if _is_regular_non_symlink(fp):
            try:
                raw = read_regular_file_bytes(fp, boundary=root, single_link=True, max_bytes=524288)
            except (OSError, PermissionError, ValueError):
                continue
            txt = raw.decode("utf-8", errors="ignore")
            for bad in FORBIDDEN_COMMERCIAL_LICENSES:
                if _token_matches_license(txt, bad):
                    hits.add(bad.upper())
    return sorted(hits)


def _check_oss_gate(root: Path, commercial: bool, blocking_reasons: list[str], remediations: list[str]) -> bool:
    """Append OSS attribution/conflict/coverage blockers without mutating workspace files."""
    from apps.autopilot.oss_notice_synthesizer import evaluate_oss_attribution_blocker
    oss = evaluate_oss_attribution_blocker(root, commercial=commercial)
    if not oss["reasons"]:
        return True
    for reason in oss["reasons"]:
        blocking_reasons.append(reason)
        remediations.append("Run `compliahead notices preview`, review copyrights/conflicts, and apply with explicit step-up approval.")
    return False


def _check_policy_disclosures(root: Path, rel_paths: list[str], require_ai: bool, require_privacy: bool) -> bool:
    for rel in rel_paths:
        fp = root / rel
        if not _is_regular_non_symlink(fp):
            continue
        raw_txt = fp.read_text(encoding="utf-8", errors="ignore")
        low_txt = raw_txt.lower()
        ai_ok = (not require_ai) or bool(_AI_DISCLOSURE_RE.search(raw_txt))
        priv_ok = (not require_privacy) or any(term in low_txt for term in DATA_DISCLOSURE_TERMS)
        if ai_ok and priv_ok and len(raw_txt.strip()) >= 20:
            return True
    return False
