"""
Nomos-42 Lane 2A Domain Engine 4: Media Provenance, IP & Statutory Legal SLA.

Covers Surfaces:
- S9: Synthetic Media Provenance (C2PA 2.1 & ISCC ISO 24138)
- S13: Copyright / TDM Opt-Out & Attribution (EU AI Act Art. 53(1)(c))
- S14: Statutory SLA Timers (EU AI Act Art. 73 & GDPR Art. 33)
- S18: US OMB M-25-22 Acquisition & Anti-Lock-In Gate

Treats ALL CAPS strictly neutrally (inferred_anger_or_yelling = False).
"""

from __future__ import annotations

import hashlib
from typing import Any

from engine import ScanContext, SurfaceFinding

# Visual accessibility neutrality constant (§11.2)
inferred_anger_or_yelling: bool = False

DEFAULT_INCIDENT_SLA_HOURS: dict[str, int] = {
    "widespread_or_critical": 48,
    "death": 240,
    "general_serious": 360,
    "gdpr_art33_breach": 72,
}

REQUIRED_OMB_CONTRACT_CLAUSES: tuple[str, ...] = (
    "data_portability",
    "ip_retention",
    "anti_proprietary_fencing",
)


def compute_iscc_content_id(raw_bytes: bytes) -> str:
    """Compute deterministic ISCC ISO 24138 content identifier prefix."""
    digest = hashlib.sha256(raw_bytes).hexdigest()
    return "ISCC:" + digest[:32].upper()


def compute_incident_sla_hours(
    incident_class: str, rules: dict[str, Any] | None = None
) -> int:
    """Compute statutory reporting deadline SLA in hours per incident classification (S14)."""
    cfg = (rules or {}).get("media_ip_and_legal", {})
    custom_slas = cfg.get("incident_sla_hours", {})
    key = str(incident_class).strip().lower()
    if key in custom_slas:
        return int(custom_slas[key])
    return DEFAULT_INCIDENT_SLA_HOURS.get(key, 72)


def check_media_provenance(
    ctx: ScanContext, rules: dict[str, Any] | None = None
) -> list[SurfaceFinding]:
    """Verify synthetic media provenance bindings under EU AI Act Art. 50(4) and C2PA (S9)."""
    findings: list[SurfaceFinding] = []
    if not ctx.metadata.get("synthetic_media_output"):
        return findings

    meta = ctx.metadata
    content = (ctx.content_text or "").casefold()

    has_c2pa = (
        "c2pa.manifest" in meta
        or "c2pa_manifest" in meta
        or bool(meta.get("c2pa.manifest"))
        or "c2pa.manifest" in content
    )
    has_iscc = (
        "iscc_code" in meta
        or bool(meta.get("iscc_code"))
        or "iscc_code" in content
        or "iscc:" in content
    )

    if not (has_c2pa or has_iscc):
        findings.append(
            SurfaceFinding(
                surface_id="S9",
                severity="HIGH",
                code="MISSING_SYNTHETIC_MEDIA_PROVENANCE",
                message="Synthetic media output generated without C2PA manifest or ISCC provenance binding.",
                remediation="Attach a verifiable C2PA 2.1 manifest or embed an ISCC ISO 24138 content code.",
                standards_refs=("EU-AI-Act-Art-50-4", "C2PA-2.1", "ISO-24138-ISCC"),
            )
        )

    return findings


def check_tdm_opt_out(
    ctx: ScanContext, rules: dict[str, Any] | None = None
) -> list[SurfaceFinding]:
    """Verify text & data mining rights reservation compliance under EU AI Act Art. 53(1)(c) (S13)."""
    findings: list[SurfaceFinding] = []
    if ctx.metadata.get("tdm_opt_out_reservation") is True:
        findings.append(
            SurfaceFinding(
                surface_id="S13",
                severity="CRITICAL",
                code="TDM_COPYRIGHT_OPTOUT_VIOLATION",
                message="Text and data mining (TDM) opt-out reservation detected; training and ingestion prohibited.",
                remediation="Respect rights holder machine-readable TDM reservation (robots.txt/tdmrep.json); purge content.",
                standards_refs=("EU-AI-Act-Art-53-1-c", "NIST-AI-600-1-IP"),
            )
        )
    return findings


def check_incident_sla(
    ctx: ScanContext, rules: dict[str, Any] | None = None
) -> list[SurfaceFinding]:
    """Verify statutory incident reporting timelines under EU AI Act Art. 73 and GDPR Art. 33 (S14)."""
    findings: list[SurfaceFinding] = []
    elapsed_raw = ctx.metadata.get("incident_elapsed_hours")
    if elapsed_raw is None:
        return findings

    try:
        elapsed = float(elapsed_raw)
    except (TypeError, ValueError):
        return findings

    incident_class = str(ctx.metadata.get("incident_class") or "general_serious")
    sla = compute_incident_sla_hours(incident_class, rules)

    notified = bool(
        ctx.metadata.get("notification_dispatched")
        or ctx.metadata.get("statutory_notification_sent")
        or ctx.metadata.get("notified")
    )

    if elapsed > sla and not notified:
        findings.append(
            SurfaceFinding(
                surface_id="S14",
                severity="CRITICAL",
                code="STATUTORY_INCIDENT_SLA_EXCEEDED",
                message=(
                    f"Statutory reporting SLA exceeded for '{incident_class}': "
                    f"{elapsed} hours elapsed > {sla} hours statutory limit without notification."
                ),
                remediation="Immediately dispatch formal notification to competent supervisory authorities.",
                standards_refs=("EU-AI-Act-Art-73", "GDPR-Art-33"),
            )
        )

    return findings


def check_vendor_contract_lockin(
    ctx: ScanContext, rules: dict[str, Any] | None = None
) -> list[SurfaceFinding]:
    """Verify vendor contracts against US OMB M-25-22 anti-lock-in and acquisition mandates (S18)."""
    findings: list[SurfaceFinding] = []
    contract = ctx.metadata.get("vendor_contract")
    if not isinstance(contract, dict):
        return findings

    missing = [
        clause for clause in REQUIRED_OMB_CONTRACT_CLAUSES
        if contract.get(clause) is not True
    ]

    if missing:
        findings.append(
            SurfaceFinding(
                surface_id="S18",
                severity="HIGH",
                code="OMB_M25_22_VENDOR_LOCKIN_RISK",
                message=(
                    "Vendor acquisition contract lacks mandatory OMB M-25-22 anti-lock-in guarantees: "
                    + ", ".join(missing)
                ),
                remediation="Amend contract to guarantee data portability, IP retention, and anti-proprietary fencing.",
                standards_refs=("OMB-M-25-22", "ISO-42001-A.10.2"),
            )
        )

    return findings


def evaluate(ctx: ScanContext, rules: dict[str, Any]) -> list[SurfaceFinding]:
    """Topological evaluation of S9, S13, S14, and S18 media, IP and legal surfaces."""
    findings: list[SurfaceFinding] = []
    findings.extend(check_media_provenance(ctx, rules))
    findings.extend(check_tdm_opt_out(ctx, rules))
    findings.extend(check_incident_sla(ctx, rules))
    findings.extend(check_vendor_contract_lockin(ctx, rules))
    return findings
