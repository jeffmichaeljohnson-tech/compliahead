"""Static catalog and plain-English educational guidance for CompliAhead compliance modes."""

from __future__ import annotations

from typing import Any

inferred_anger_or_yelling: bool = False

COMPLIANCE_MODE_ALIASES: dict[str, str] = {
    "skip": "skip",
    "notify_only": "skip",
    "notify-only": "skip",
    "notify": "skip",
    "shield": "shield",
    "builder": "builder",
    "enterprise": "enterprise",
    "emergency": "emergency",
}

COMPLIANCE_MODE_RANKS: dict[str, int] = {
    "skip": 0,
    "shield": 1,
    "builder": 2,
    "enterprise": 3,
    "emergency": 4,
}

COMPLIANCE_MODE_SPECS: tuple[dict[str, Any], ...] = (
    {
        "value": "skip",
        "label": "Skip (Notify-Only)",
        "short_label": "Skip · Notify-Only",
        "rank": 0,
        "blocking_scope": "shield_floor_only",
        "plain_english_summary": (
            "Alerts, educates, and WORM-logs when compliance rules are broken without "
            "blocking compliance workflows. Shield security, secrets, and integrity checks remain active."
        ),
        "what_is_gated": [
            "Hardcoded secrets & forbidden licenses",
            "WORM FIM tamper/drift",
            "Pending security step-up tickets",
        ],
        "what_is_notified": [
            "Media provenance (C2PA)",
            "Missing Privacy/Terms AI disclosures",
            "Missing trademark clearance",
            "Emergency tree-hash release ticket",
        ],
    },
    {
        "value": "shield",
        "label": "Shield (Tier 1)",
        "short_label": "Tier 1 · Shield",
        "rank": 1,
        "blocking_scope": "security_floor",
        "plain_english_summary": "Enforces the WORM FIM, OWASP, secret-exposure, and license-guard blocking floor.",
        "what_is_gated": [
            "Signed covenant & charter",
            "WORM FIM integrity",
            "Secrets & forbidden licenses",
            "Pending security step-up tickets",
        ],
        "what_is_notified": ["Optional Builder/Enterprise readiness gaps"],
    },
    {
        "value": "builder",
        "label": "Builder (Tier 2)",
        "short_label": "Tier 2 · Builder",
        "rank": 2,
        "blocking_scope": "builder_readiness",
        "plain_english_summary": "Adds media provenance and Privacy/Terms AI disclosure gates on top of Shield.",
        "what_is_gated": [
            "All Shield floor checks",
            "C2PA/ISCC media provenance",
            "PRIVACY.md & TERMS.md AI/data disclosures",
        ],
        "what_is_notified": ["Enterprise trademark clearance", "Emergency release ticket"],
    },
    {
        "value": "enterprise",
        "label": "Enterprise (Tier 3)",
        "short_label": "Tier 3 · Enterprise",
        "rank": 3,
        "blocking_scope": "enterprise_aims",
        "plain_english_summary": "Full ISO/IEC 42001, EU AI Act Annex IV, NIST OSCAL, and brand/trademark clearance gating.",
        "what_is_gated": ["All Builder checks", "Brand/trademark clearance receipt"],
        "what_is_notified": ["Emergency tree-hash release ticket"],
    },
    {
        "value": "emergency",
        "label": "Emergency (Tier 4)",
        "short_label": "Tier 4 · Emergency",
        "rank": 4,
        "blocking_scope": "zero_drift_lockdown",
        "plain_english_summary": "Zero-drift lockdown requiring an approved PUBLISH_RELEASE tree-hash step-up ticket on every release.",
        "what_is_gated": ["All Enterprise checks", "Approved PUBLISH_RELEASE tree-hash ticket"],
        "what_is_notified": [],
    },
)

SPEC_BY_VALUE: dict[str, dict[str, Any]] = {spec["value"]: spec for spec in COMPLIANCE_MODE_SPECS}

GUIDANCE_CATALOG: dict[str, dict[str, str]] = {
    "GATE_1_GOVERNANCE_ARTIFACTS": {
        "title": "Governance Charter or Covenant Missing",
        "why_it_matters": "A signed 95/5 covenant and charter bind automated verification to an accountable human owner.",
        "standard_ref": "ISO/IEC 42001 Clause 5 / EU AI Act Art. 14",
    },
    "GATE_2_WORM_FIM_DRIFT": {
        "title": "Integrity Drift Detected",
        "why_it_matters": "Protected files drifted from the sealed WORM anchor, which weakens audit-trail trustworthiness.",
        "standard_ref": "ISO/IEC 42001 Clause 7.5 / SOC 2 CC8.1",
    },
    "GATE_2_WORM_LEDGER_MISSING": {
        "title": "WORM Audit Ledger Not Initialized",
        "why_it_matters": "Without the append-only SQLite ledger and anchor, real-time compliance events cannot be recorded.",
        "standard_ref": "ISO/IEC 42001 Clause 9.1",
    },
    "GATE_3_SECRET_EXPOSURE": {
        "title": "Hardcoded Secret Detected",
        "why_it_matters": "Secrets inside source files can be copied into git history or published bundles and enable unauthorized access.",
        "standard_ref": "OWASP LLM06 / CWE-798",
    },
    "GATE_3_FORBIDDEN_LICENSE": {
        "title": "Restricted License Detected",
        "why_it_matters": "Non-commercial or strong copyleft licenses can conflict with your stated distribution terms.",
        "standard_ref": "SPDX / Open-Source License Hygiene",
    },
    "GATE_4_UNSIGNED_SYNTHETIC_MEDIA": {
        "title": "Project requires media provenance",
        "why_it_matters": "Missing markers do not identify how a file was made.",
        "standard_ref": "Project provenance settings",
    },
    "GATE_4_ORIGINAL_REQUIRED": {
        "title": "Confirm the source of this media",
        "why_it_matters": "Owning a file and declaring how it was created are separate decisions.",
        "standard_ref": "Creator provenance settings",
    },
    "GATE_4_MEDIA_CONFLICT": {
        "title": "Review the media records",
        "why_it_matters": "The saved declaration and available records need review together.",
        "standard_ref": "Creator provenance settings",
    },
    "GATE_4_MEDIA_RECHECK": {
        "title": "Refresh the media review",
        "why_it_matters": "Some inputs were unavailable or changed during review.",
        "standard_ref": "Creator provenance settings",
    },
    "GATE_5_LEGAL_POLICY_DESYNC": {
        "title": "Privacy or Terms Missing AI Disclosures",
        "why_it_matters": "When code calls AI SDKs or processes personal data, disclosures must match actual software behavior.",
        "standard_ref": "GDPR Art. 13-14 / ISO/IEC 27701",
    },
    "GATE_6_TRADEMARK_CLEARANCE_MISSING": {
        "title": "Brand Clearance Receipt Missing",
        "why_it_matters": "Enterprise releases require a documented human brand/trademark clearance check before launch.",
        "standard_ref": "Brand Hygiene / Human Review",
    },
    "GATE_7_PENDING_STEPUP_TICKETS": {
        "title": "Pending Human Step-Up Ticket",
        "why_it_matters": "High-risk actions wait for explicit human review with a minimum dwell interval before release.",
        "standard_ref": "EU AI Act Art. 14 Human Oversight",
    },
    "GATE_7_EMERGENCY_RELEASE_TICKET_MISSING": {
        "title": "Emergency Tree-Hash Release Ticket Missing",
        "why_it_matters": "Emergency lockdown requires an approved step-up ticket bound to the exact current file tree digest.",
        "standard_ref": "Tier 4 Zero-Drift Lockdown",
    },
    "GATE_7_STEPUP_SPOOL_UNAVAILABLE": {
        "title": "Step-Up Approval Spool Unavailable",
        "why_it_matters": "The approval spool must be initialized so pending human decisions cannot be skipped silently.",
        "standard_ref": "ISO/IEC 42001 Clause 9.1",
    },
}


def build_educational_guidance(reason: str, remediation: str = "") -> dict[str, str]:
    """Convert a gate/rule code into structured plain-English educational guidance."""
    rule_id = str(reason or "").split(":", 1)[0].strip().upper() or "COMPLIANCE_RULE"
    detail = reason.split(":", 1)[1].strip() if ":" in str(reason) else str(reason)
    meta = GUIDANCE_CATALOG.get(rule_id) or {
        "title": rule_id.replace("_", " ").title(),
        "why_it_matters": "This rule tracks technical readiness so issues are surfaced before external release.",
        "standard_ref": "CompliAhead Policy Baseline",
    }
    return {
        "rule_id": rule_id,
        "title": meta["title"],
        "detail": detail,
        "why_it_matters": meta["why_it_matters"],
        "how_to_fix": remediation or "Review the finding in Audit Binder or resolve the missing artifact before release.",
        "standard_ref": meta["standard_ref"],
    }


__all__ = [
    "COMPLIANCE_MODE_ALIASES",
    "COMPLIANCE_MODE_RANKS",
    "COMPLIANCE_MODE_SPECS",
    "GUIDANCE_CATALOG",
    "SPEC_BY_VALUE",
    "build_educational_guidance",
]
