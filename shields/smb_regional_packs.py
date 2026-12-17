"""
Nomos-42 Phase 6 Pillar 4: Active Regional SMB Compliance Packs (F27).

Covers:
1. colorado_sb24_205: Proprietary RAG / fine-tuning <50 FTE exemption voiding & impact assessment.
2. illinois_hb3773_nyc_ll144: Employment AI screening candidate notice, zip code proxy ban & 4/5ths ratio.
3. cpa_irs_7216: Taxpayer return external LLM egress consent verification (26 U.S.C. § 7216).
4. california_ab3030_healthcare: Clinical AI disclaimer & licensed clinician https escalation.
5. california_ab723_realestate: Virtual staging synthetic disclosure & unaltered photo linkage.
6. b2b_vendor_passport: Zero-retention vendor passport with subprocessor digest.
"""

from __future__ import annotations

import hashlib
import math
from typing import Any

inferred_anger_or_yelling: bool = False


def evaluate_smb_industry_pack(pack_id: str, context: dict[str, Any]) -> dict[str, Any]:
    """Evaluate one of the 6 Active Regional SMB Compliance Packs (F27)."""
    pid = pack_id.strip().lower()
    findings: list[dict[str, Any]] = []
    extra: dict[str, Any] = {"pack_id": pid}

    if pid == "colorado_sb24_205":
        fte = int(context.get("fte_count", 0))
        customized = bool(
            context.get("fine_tuned")
            or context.get("custom_rag_proprietary_data")
            or context.get("used_own_data_to_customize")
        )
        exemption_voided = fte < 50 and customized
        full_obligations = (fte >= 50) or exemption_voided
        extra["small_business_exemption_voided"] = exemption_voided
        extra["full_impact_assessment_required"] = full_obligations
        if full_obligations and not (context.get("impact_assessment_completed") and context.get("consumer_notice_provided")):
            findings.append({
                "code": "CO_SB24_205_IMPACT_ASSESSMENT_REQUIRED",
                "severity": "HIGH",
                "message": "Colorado SB 24-205 <50 FTE exemption voided by fine-tuning/proprietary RAG (or >=50 FTE); full impact assessment and consumer notice required.",
            })
    elif pid == "illinois_hb3773_nyc_ll144":
        rates = context.get("selection_rates") or {}
        vals = [float(v) for v in rates.values()] if isinstance(rates, dict) and rates else [1.0]
        if any(not math.isfinite(v) or v < 0.0 for v in vals):
            ratio = 0.0
        else:
            ratio = (min(vals) / max(vals)) if max(vals) > 0 else 1.0
        extra["four_fifths_ratio"] = round(ratio, 4)
        if not context.get("candidate_notice_provided"):
            findings.append({"code": "IL_HB3773_NYC_LL144_MISSING_NOTICE", "severity": "HIGH", "message": "Missing mandatory AI employment screening candidate notice."})
        if context.get("uses_zipcode_proxy"):
            findings.append({"code": "IL_HB3773_ZIPCODE_PROXY_PROHIBITED", "severity": "CRITICAL", "message": "Illinois HB 3773 prohibits zip code as a proxy for protected classes."})
        if ratio < 0.8 or not context.get("independent_bias_audit_completed", True):
            findings.append({"code": "NYC_LL144_DISPARATE_IMPACT_OR_AUDIT_GAP", "severity": "HIGH", "message": f"Selection ratio {ratio:.3f} < 0.80 or independent bias audit missing."})
    elif pid == "cpa_irs_7216":
        egress = bool(context.get("external_llm_egress", True))
        consent_ok = bool(
            context.get("signed_7216_consent_id")
            and context.get("taxpayer_signature_verified")
            and context.get("standalone_7216_form", True)
        )
        if egress and not consent_ok:
            findings.append({
                "code": "IRS_26USC_7216_UNCONSENTED_TAX_EGRESS",
                "severity": "CRITICAL",
                "message": "Blocked external LLM egress of tax-return data without explicit signed 26 U.S.C. § 7216 taxpayer consent.",
            })
    elif pid == "california_ab3030_healthcare":
        pre_reviewed = bool(context.get("clinician_pre_reviewed", False))
        has_disclaimer = bool(context.get("ai_disclaimer_present"))
        escalation_link = str(context.get("licensed_clinician_escalation_link", "")).strip()
        if not pre_reviewed and (not has_disclaimer or not escalation_link.startswith("https://")):
            findings.append({
                "code": "CA_AB3030_MISSING_CLINICAL_AI_DISCLAIMER_OR_ESCALATION",
                "severity": "HIGH",
                "message": "California AB 3030 requires prominent AI disclaimer and https:// licensed clinician escalation link.",
            })
    elif pid == "california_ab723_realestate":
        staged = bool(context.get("virtually_staged", True))
        disclosed = bool(context.get("synthetic_staging_disclosure"))
        orig_photo = str(context.get("original_unaltered_photo_ref", "")).strip()
        if staged and (not disclosed or not orig_photo):
            findings.append({
                "code": "CA_AB723_UNDECLARED_VIRTUAL_STAGING",
                "severity": "HIGH",
                "message": "California AB 723 requires synthetic virtual-staging disclosure and original unaltered room photo linkage.",
            })
    elif pid == "b2b_vendor_passport":
        subprocessors = list(context.get("subprocessors") or [])
        sec_contact = str(context.get("security_contact", "")).strip()
        if not subprocessors or not sec_contact:
            findings.append({"code": "B2B_PASSPORT_INCOMPLETE_METADATA", "severity": "WARN", "message": "Vendor passport requires subprocessors list and security_contact."})
        digest = hashlib.sha256(f"{subprocessors}|{sec_contact}".encode("utf-8")).hexdigest()[:16]
        extra["passport"] = {
            "passport_id": f"NOMOS-PASSPORT-{digest.upper()}",
            "zero_data_retention_enforced": bool(context.get("zero_data_retention", True)),
            "encryption_in_transit_and_rest": "TLS-1.3 + AES-256-GCM",
            "subprocessors": subprocessors,
            "security_contact": sec_contact,
            "human_oversight_dwell_ms": 1500,
        }
    else:
        raise ValueError(f"Unknown SMB industry pack: {pack_id}")

    extra["compliant"] = len(findings) == 0
    extra["findings"] = findings
    return extra
