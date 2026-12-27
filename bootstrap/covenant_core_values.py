"""
CompliAhead Core Values Template Renderer & 95/5 Human-AI Covenant Signer/Verifier.

Separated from `bootstrap/questionnaire_wizard.py` to enforce <= 380 LOC modularity
and strict optional-section allowlisting (`MANDATORY_FLOOR_SECTION_IMMUTABLE`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import unicodedata
from pathlib import Path
from typing import Any

# Visual accessibility neutrality invariant (CORE-VALUES-MASTER.md §11.2)
inferred_anger_or_yelling: bool = False

MAX_CUSTOM_CORE_VALUES_BYTES: int = 131_072
BIDI_CONTROL_CODEPOINTS: frozenset[int] = frozenset(
    {0x0000, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
)

OPTIONAL_SECTION_ALLOWLIST: dict[str, str] = {
    "zero_remarks": "### 2.5",
    "concise_mode": "### 2.5",
    "2.5": "### 2.5",
    "### 2.5": "### 2.5",
    "nonviolent_terminology": "### 1.2",
    "sec_terminology": "### 1.2",
    "1.2": "### 1.2",
    "### 1.2": "### 1.2",
    "guiding_principles": "## 3.",
    "3": "## 3.",
    "## 3.": "## 3.",
}

_REPO_ROOT: Path = Path(__file__).resolve().parents[1]
_CATALOG_PATH: Path = Path(__file__).resolve().parent / "questionnaire_catalog.json"
_CATALOG: dict[str, Any] = json.loads(_CATALOG_PATH.read_text(encoding="utf-8"))
CORE_VALUES_MODES: tuple[dict[str, Any], ...] = tuple(_CATALOG.get("core_values_modes", []))
VALID_CORE_VALUES_MODES: frozenset[str] = frozenset(str(m["value"]) for m in CORE_VALUES_MODES)


def validate_custom_core_values_text(text: str) -> str:
    """Reject non-strings, oversized charters, and NUL/Trojan-Source bidi control codepoints."""
    if not isinstance(text, str):
        raise ValueError("custom_core_values_text must be a string")
    if len(text.encode("utf-8")) > MAX_CUSTOM_CORE_VALUES_BYTES:
        raise ValueError(f"custom_core_values_text exceeds {MAX_CUSTOM_CORE_VALUES_BYTES} bytes")
    if any(ord(ch) in BIDI_CONTROL_CODEPOINTS for ch in text):
        raise ValueError("custom_core_values_text contains prohibited NUL or Trojan-Source bidi control characters")
    return text


def validate_core_values_mode(mode: Any) -> str:
    """Validate and normalize core_values_mode against the 4 canonical governance modes."""
    norm = unicodedata.normalize("NFKC", str(mode or "founder_default")).strip().casefold()
    if "—" in norm:
        norm = norm.replace("(recommended)", "").split("—", 1)[0].strip()
    if norm not in VALID_CORE_VALUES_MODES:
        raise ValueError(f"Unsupported core_values_mode: {mode!r}")
    return norm


def load_founders_note(workspace_root: Path | None = None) -> str:
    """Load canonical FOUNDERS_NOTE.md from governance templates."""
    candidates = [Path(workspace_root) / "governance" / "templates" / "FOUNDERS_NOTE.md"] if workspace_root else []
    candidates.append(_REPO_ROOT / "governance" / "templates" / "FOUNDERS_NOTE.md")
    for p in candidates:
        if p.is_file() and not p.is_symlink():
            return p.read_text(encoding="utf-8")
    return (
        "# A Personal Note from the Author — Jeffrey Michael Johnson\n\n"
        "Authored by Jeffrey Michael Johnson as a shared ethical foundation for humane software builders. "
        "Provides technical governance enforcement and tamper-evident audit evidence—not legal advice or "
        "accredited third-party certification (`ISO/IEC 42006` impartiality preserved).\n"
    )


def load_default_core_values_template(workspace_root: Path | None = None) -> str:
    """Load public-ready Default Core Values & Beliefs Template."""
    candidates = [Path(workspace_root) / "governance" / "templates" / "DEFAULT_CORE_VALUES.md"] if workspace_root else []
    candidates.append(_REPO_ROOT / "governance" / "templates" / "DEFAULT_CORE_VALUES.md")
    for p in candidates:
        if p.is_file() and not p.is_symlink():
            return p.read_text(encoding="utf-8")
    return "# CompliAhead Core Values & Shared Beliefs Declaration\n"


def render_project_core_values(
    mode: str,
    custom_text: str = "",
    disabled_sections: list[str] | set[str] | None = None,
    workspace_root: Path | None = None,
) -> str:
    """Render project CORE_VALUES.md with strict optional-section allowlisting."""
    norm_mode = validate_core_values_mode(mode)
    safe_custom = validate_custom_core_values_text(custom_text) if custom_text else ""
    if norm_mode == "statutory_floor_only":
        return (
            "# Statutory & Security Floor Governance Declaration\n\n"
            "This project operates under the CompliAhead statutory and security floor baseline.\n"
            "Governance enforcement is bound strictly to mandatory technical invariants:\n"
            "- ISO/IEC 42001:2023 & ISO/IEC 42006 Impartiality\n"
            "- EU AI Act (prEN 18286 Quality Management)\n"
            "- GDPR Envelope-Encrypted Key-Shredding Erasure (Art. 17/25/32)\n"
            "- NIST AI RMF 1.0 & US OMB M-25-22\n"
            "- C2PA 2.1 Synthetic Media Content Credentials\n"
            "- Tamper-Evident WORM File Integrity & CAS Self-Healing\n"
            "- Visual Accessibility Neutrality (ALL CAPS: inferred_anger_or_yelling = False)\n"
        )
    if norm_mode == "bring_your_own":
        body = (
            safe_custom.strip()
            if safe_custom.strip()
            else "# Corporate AI Governance Charter\n\n[Custom Core Values Text Provided by Organization]\n"
        )
        return (
            "# Adopted Corporate Core Values & Governance Charter\n\n"
            "Governed under the CompliAhead Human-AI Compliance Covenant with custom organization charter:\n\n"
            f"{body}\n"
        )

    rendered = load_default_core_values_template(workspace_root)
    if norm_mode == "customize_sections":
        if disabled_sections:
            raw_disabled = [str(s).strip().lower() for s in disabled_sections if str(s).strip()]
            for tok in raw_disabled:
                if tok not in OPTIONAL_SECTION_ALLOWLIST:
                    raise ValueError("MANDATORY_FLOOR_SECTION_IMMUTABLE")
            header_prefixes = {OPTIONAL_SECTION_ALLOWLIST[tok] for tok in raw_disabled}
            filtered_lines: list[str] = []
            skipping = False
            for line in rendered.splitlines(keepends=True):
                stripped_low = line.lstrip().lower()
                if stripped_low.startswith("## ") or stripped_low.startswith("### ") or line.strip() == "---":
                    if line.strip() == "---":
                        skipping = False
                    else:
                        skipping = any(stripped_low.startswith(pref) for pref in header_prefixes)
                if not skipping:
                    filtered_lines.append(line)
            rendered = "".join(filtered_lines)
        if safe_custom.strip():
            rendered = f"{rendered.rstrip()}\n\n## Custom Organizational Addenda\n\n{safe_custom.strip()}\n"
    return rendered


def sign_human_ai_covenant(
    questionnaire_result: dict[str, Any], hmac_key: bytes, workspace_root: Path | None = None
) -> dict[str, Any]:
    """Build and sign HUMAN_AI_COMPLIANCE_COVENANT.json using SHA-256 + FIM HMAC-SHA256."""
    if not questionnaire_result.get("covenant_accepted"):
        raise PermissionError("Cannot sign unaccepted Human-AI Compliance Covenant.")
    cv_mode = validate_core_values_mode(questionnaire_result.get("core_values_mode", "founder_default"))
    mode_entry = next((m for m in CORE_VALUES_MODES if m["value"] == cv_mode), CORE_VALUES_MODES[0])
    payload: dict[str, Any] = {
        "schema_version": "23.0.0",
        "covenant_model": "95_5_HUMAN_AI_COMPLIANCE_COVENANT",
        "signed_epoch_ns": time.time_ns(),
        "workspace_root": str(Path(workspace_root).resolve()) if workspace_root else "",
        "project_mode": questionnaire_result["project_mode"],
        "actor_role": questionnaire_result["actor_role"],
        "compliance_tier": questionnaire_result["compliance_tier"],
        "regulatory_tracks": list(questionnaire_result["regulatory_tracks"]),
        "regional_industry_packs": list(questionnaire_result["regional_industry_packs"]),
        "publishing_surfaces": list(questionnaire_result["publishing_surfaces"]),
        "commercial_publishing": bool(questionnaire_result.get("commercial_publishing", True)),
        "brand_trademark_clearance_verified": bool(questionnaire_result.get("brand_trademark_clearance_verified", False)),
        "core_values_mode": cv_mode,
        "beliefs_bound": list(mode_entry.get("invariants", [])),
        "ai_automated_95_responsibilities": [
            "Maintain tamper-evident SQLite WORM FIM checkpoints and CAS self-healing",
            "Block hardcoded credentials, restricted copyleft/NC licenses, and unsigned synthetic media",
            "Enforce PRIVACY.md and TERMS.md synchronization before public deployment",
        ],
        "human_oversight_5_responsibilities": [
            "Review consequential step-up tickets with >=1500ms cognitive dwell time",
            "Verify truthful factual disclosures and obtain licensed legal review where mandated",
            "Hold accountable human legal identity for public software and media releases",
        ],
        "ai_hard_boundaries": [
            "Never bypass publishing gates or forge step-up ticket signatures",
            "Never assert unverified breach confessions without primary forensic log hashes",
            "Never penalize ALL CAPS accessibility input (inferred_anger_or_yelling = False)",
        ],
        "accessibility_neutrality": dict(questionnaire_result["accessibility_neutrality"]),
    }
    if "core_values_sha256" in questionnaire_result:
        payload["core_values_sha256"] = str(questionnaire_result["core_values_sha256"])
    if questionnaire_result.get("fim_scope") in ("whole_tree", "governance_and_supply_chain"):
        payload["fim_scope"] = str(questionnaire_result["fim_scope"])
    if isinstance(questionnaire_result.get("git_hook_digests"), dict) and questionnaire_result["git_hook_digests"]:
        payload["git_hook_digests"] = {str(k): str(v) for k, v in questionnaire_result["git_hook_digests"].items()}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_sha256 = hashlib.sha256(canonical).hexdigest()
    sig_hmac = hmac.new(hmac_key, payload_sha256.encode("utf-8"), hashlib.sha256).hexdigest()
    return {**payload, "covenant_payload_sha256": payload_sha256, "covenant_hmac_sha256": sig_hmac}


def verify_human_ai_covenant(covenant_source: dict[str, Any] | Path, hmac_key: bytes) -> tuple[bool, str]:
    """Verify SHA-256 digest and HMAC-SHA256 signature on HUMAN_AI_COMPLIANCE_COVENANT.json."""
    if isinstance(covenant_source, Path) and covenant_source.is_symlink():
        return False, "COVENANT_SYMLINK_REJECTED"
    try:
        data = (
            json.loads(covenant_source.read_text(encoding="utf-8"))
            if isinstance(covenant_source, Path)
            else dict(covenant_source)
        )
    except (OSError, ValueError) as exc:
        return False, f"COVENANT_UNREADABLE: {exc}"
    if not isinstance(data, dict):
        return False, "COVENANT_NON_OBJECT_PAYLOAD"
    claimed_sha = str(data.pop("covenant_payload_sha256", ""))
    claimed_hmac = str(data.pop("covenant_hmac_sha256", ""))
    if not claimed_sha or not claimed_hmac:
        return False, "COVENANT_MISSING_SIGNATURE_FIELDS"
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    calc_sha = hashlib.sha256(canonical).hexdigest()
    if not hmac.compare_digest(claimed_sha, calc_sha):
        return False, "COVENANT_PAYLOAD_SHA256_MISMATCH"
    calc_hmac = hmac.new(hmac_key, calc_sha.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(claimed_hmac, calc_hmac):
        return False, "COVENANT_HMAC_FORGERY_DETECTED"
    acc = data.get("accessibility_neutrality")
    if not isinstance(acc, dict) or acc.get("inferred_anger_or_yelling") is not False:
        return False, "COVENANT_ACCESSIBILITY_INVARIANT_VIOLATED"
    return True, "VERIFIED"
