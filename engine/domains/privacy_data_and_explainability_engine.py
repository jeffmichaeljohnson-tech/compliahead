"""
Nomos-42 Privacy, Data Governance, Explainability, and DSAR Purge Engine.
Covers Surfaces S3, S4, S10, S12, and S20.A under ISO 42001, GDPR, and LF AI & Data guidelines.
Stateless evaluation of ScanContext against constitutional and regulatory privacy invariants.
"""

from __future__ import annotations

import re
from typing import Any

from engine import ScanContext, SurfaceFinding

SSN_REGEX = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CC_REGEX = re.compile(r"\b(?:\d[ -]*?){16}\b")

REQUIRED_DSAR_STORES: tuple[str, ...] = (
    "subject_dek_vault",
    "vector_index",
    "feature_store",
    "checkpoint_weights",
)


def validate_luhn_16(num_str: str) -> bool:
    """Validate a 16-digit numeric sequence using the standard Luhn checksum formula."""
    digits = [int(c) for c in num_str if c.isdigit()]
    if len(digits) != 16:
        return False
    total = 0
    for idx, digit in enumerate(reversed(digits)):
        if idx % 2 == 1:
            doubled = digit * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += digit
    return total % 10 == 0


def detect_unredacted_pii(text: str) -> list[str]:
    """Identify unredacted SSN or Luhn-valid 16-digit payment card numbers."""
    detected: list[str] = []
    if SSN_REGEX.search(text):
        detected.append("SSN")
    for match in CC_REGEX.finditer(text):
        if validate_luhn_16(match.group(0)):
            detected.append("payment_card")
            break
    return detected


def evaluate_fairness_disparate_impact(
    selection_rates: dict[str, float], min_ratio: float = 0.8
) -> tuple[bool, float]:
    """
    Evaluate four-fifths rule (EEOC / LF-AIF360 disparate impact).
    Returns (has_disparate_impact, impact_ratio).
    """
    if not selection_rates:
        return False, 1.0
    rates = [float(v) for v in selection_rates.values()]
    max_rate = max(rates)
    if max_rate <= 0.0:
        return False, 1.0
    min_rate = min(rates)
    ratio = min_rate / max_rate
    return (ratio < min_ratio), ratio


def verify_dsar_erasure_completeness(receipt: dict[str, bool]) -> bool:
    """
    Verify that all four required target data stores confirm cross-store DSAR erasure:
    subject_dek_vault (envelope key-shredding), vector_index, feature_store, and checkpoint_weights.
    """
    if not isinstance(receipt, dict):
        return False
    return all(bool(receipt.get(store, False)) for store in REQUIRED_DSAR_STORES)


def evaluate(ctx: ScanContext, rules: dict[str, Any]) -> list[SurfaceFinding]:
    """
    Topologically evaluate ScanContext for privacy, data lineage, fairness, explainability,
    uncertainty quantification, and cross-store DSAR unlearning compliance.
    """
    findings: list[SurfaceFinding] = []
    meta = ctx.metadata or {}
    text = ctx.content_text or ""

    # S3: PII & GDPR Art. 25/30/35 Data Minimization
    if not meta.get("pii_redacted", False):
        pii_matches = detect_unredacted_pii(text)
        if pii_matches:
            findings.append(
                SurfaceFinding(
                    surface_id="S3",
                    severity="HIGH",
                    code="UNREDACTED_PII_DETECTED",
                    message=f"Unredacted PII detected ({', '.join(pii_matches)}) in content text.",
                    remediation="Redact sensitive PII identifiers or assert pre-tokenized pii_redacted flag.",
                    standards_refs=("GDPR-Art-25", "ISO-27701", "NIST-AI-600-1-Privacy"),
                )
            )

    # S4: Dataset Lineage & Bias/Fairness 4/5ths Rule (LF-AIF360, EU AI Act Art. 10)
    selection_rates = meta.get("selection_rates")
    if isinstance(selection_rates, dict) and selection_rates:
        min_ratio = float(rules.get("four_fifths_min_ratio", 0.8))
        has_impact, ratio = evaluate_fairness_disparate_impact(selection_rates, min_ratio=min_ratio)
        if has_impact:
            findings.append(
                SurfaceFinding(
                    surface_id="S4",
                    severity="HIGH",
                    code="FAIRNESS_DISPARATE_IMPACT_BELOW_FOUR_FIFTHS",
                    message=(
                        f"Fairness disparate impact detected: selection rate ratio {ratio:.3f} "
                        f"is below four-fifths minimum threshold ({min_ratio})."
                    ),
                    remediation="Apply LF-AIF360 fairness pre-processing, re-weighing, or adversarial debiasing.",
                    standards_refs=("EU-AI-Act-Art-10", "LF-AIF360", "IMDA-P7-Fairness"),
                )
            )

    if meta.get("training_run") is True and not meta.get("dataset_lineage_openlineage"):
        findings.append(
            SurfaceFinding(
                surface_id="S4",
                severity="HIGH",
                code="MISSING_OPENLINEAGE_DATASET_PROVENANCE",
                message="Training run missing OpenLineage dataset provenance metadata.",
                remediation="Attach OpenLineage dataset facets capturing source provenance, schema, and hashes.",
                standards_refs=("EU-AI-Act-Art-10", "LF-AIF360", "IMDA-P7-Fairness"),
            )
        )

    # S10: Explainability & EU AI Act Art. 86 Counterfactuals (LF-AIX360)
    if meta.get("consequential_individual_decision") is True and not meta.get("counterfactual_explanation"):
        findings.append(
            SurfaceFinding(
                surface_id="S10",
                severity="HIGH",
                code="MISSING_ART86_COUNTERFACTUAL_EXPLANATION",
                message="Consequential individual AI decision missing counterfactual explanation under EU AI Act Art. 86.",
                remediation="Generate contrastive counterfactual explanations via LF-AIX360 before issuing decision.",
                standards_refs=("EU-AI-Act-Art-86", "LF-AIX360", "IMDA-P2-Explainability"),
            )
        )

    # S12: Uncertainty Quantification & Abstention (LF-UQ360, NIST Measure 2.6)
    pred_conf = meta.get("prediction_confidence")
    if pred_conf is not None and isinstance(pred_conf, (int, float)):
        min_conf = float(rules.get("min_prediction_confidence", 0.55))
        if pred_conf < min_conf and meta.get("abstain_on_low_confidence") is False:
            findings.append(
                SurfaceFinding(
                    surface_id="S12",
                    severity="WARN",
                    code="LOW_CONFIDENCE_WITHOUT_ABSTENTION",
                    message=(
                        f"Prediction confidence {pred_conf:.3f} is below {min_conf:.2f} "
                        "while abstain_on_low_confidence is False."
                    ),
                    remediation="Enable LF-UQ360 abstention or escalate low-confidence inferences to human review.",
                    standards_refs=("NIST-MEASURE-2.6", "ISO-42001-A.8.5", "LF-UQ360"),
                )
            )

    # S20.A: Cross-Store DSAR Purge & Weight Unlearning Verification
    dsar_receipt = meta.get("dsar_erasure_receipt")
    if isinstance(dsar_receipt, dict):
        if not verify_dsar_erasure_completeness(dsar_receipt):
            findings.append(
                SurfaceFinding(
                    surface_id="S20.A",
                    severity="CRITICAL",
                    code="S20A_INCOMPLETE_CROSS_STORE_DSAR_ERASURE",
                    message=(
                        "Cross-store DSAR erasure receipt incomplete: one or more required data stores "
                        "(subject_dek_vault, vector_index, feature_store, checkpoint_weights) unconfirmed."
                    ),
                    remediation="Execute key-shredding on subject_dek_vault and purge Milvus vector index, Feast, and weights.",
                    standards_refs=("GDPR-Art-17", "LF-Milvus", "LF-Feast"),
                )
            )

    return findings
