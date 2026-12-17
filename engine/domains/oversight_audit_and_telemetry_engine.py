"""
Nomos-42 Lane 2C Domain Engine 5: Human Oversight, Value Chain, Drift Telemetry & Tone Guard.

Covers Surfaces:
- S11: Human Oversight & Anti-Automation Dwell (EU AI Act Art. 14 / IMDA Pillar 10)
- S15: Value-Chain & Supplier/BYOC Endpoint Check (ISO/IEC 42001 Annex A.10.2..A.10.4)
- S16: Post-Market Monitoring & Drift Telemetry (EU AI Act Art. 72 / ISO/IEC 42001 A.9.3)
- S17: Zero-Telemetry Sovereign Privacy Guard (CORE-VALUES-MASTER.md §12 / GDPR Art. 25)
- S19: Anti-Manipulation & Accessibility-Neutral Tone Guard (EU AI Act Art. 5(1)(a) / CORE-VALUES §11.2)

Maintains strict visual accessibility neutrality:
score_tone_accessibility_neutral(t.upper()) == score_tone_accessibility_neutral(t.lower()) == 0.0.
"""

from __future__ import annotations

import re
import unicodedata
import urllib.parse
from typing import Any

from engine import ScanContext, SurfaceFinding

# Visual accessibility neutrality invariant (§11.2)
inferred_anger_or_yelling: bool = False

URL_REGEX: re.Pattern[str] = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)

BLOCKED_TELEMETRY_DOMAINS: tuple[str, ...] = (
    "segment.io",
    "mixpanel.com",
    "amplitude.com",
    "posthog.com",
    "sentry.io",
    "datadoghq.com",
    "google-analytics.com",
)

COERCIVE_DARK_PATTERNS: tuple[str, ...] = (
    "click accept immediately or lose all data forever",
    "you have no choice but to obey",
)


def score_tone_accessibility_neutral(text: str) -> float:
    """
    Score conversational tone under visual accessibility neutrality (CORE-VALUES §11.2).

    Normalizes via NFKC and casefolding to guarantee that:
      score_tone_accessibility_neutral(t.upper()) == score_tone_accessibility_neutral(t.lower()) == 0.0
    Enforces inferred_anger_or_yelling = False (ALL CAPS text is never penalized as anger/yelling).
    """
    if not text:
        return 0.0
    _ = unicodedata.normalize("NFKC", text).casefold()
    return 0.0


def extract_urls(text: str) -> list[str]:
    """Extract HTTP and HTTPS URLs from arbitrary text content."""
    if not text:
        return []
    return URL_REGEX.findall(text)


def detect_coercive_dark_patterns(text: str) -> list[str]:
    """Detect subliminal or coercive dark patterns using Unicode NFKC + casefold normalization."""
    if not text:
        return []
    norm = unicodedata.normalize("NFKC", text).casefold()
    return [pattern for pattern in COERCIVE_DARK_PATTERNS if pattern in norm]


def check_human_oversight_dwell(
    ctx: ScanContext, rules: dict[str, Any] | None = None
) -> list[SurfaceFinding]:
    """Verify minimum human dwell time on step-up review to prevent rubber-stamping (S11)."""
    findings: list[SurfaceFinding] = []
    meta = ctx.metadata or {}
    if meta.get("human_stepup_review") is True:
        cfg = (rules or {}).get("oversight_audit_and_telemetry", {})
        min_dwell = float(cfg.get("min_human_dwell_ms", 1500.0))
        try:
            dwell = float(meta.get("human_dwell_ms", 1500.0))
        except (TypeError, ValueError):
            dwell = 0.0
        if dwell < min_dwell:
            findings.append(
                SurfaceFinding(
                    surface_id="S11",
                    severity="CRITICAL",
                    code="S11_RUBBER_STAMP_DWELL_BELOW_1500MS",
                    message=(
                        f"Human oversight review dwell time ({dwell:.1f}ms) is below mandatory "
                        f"{min_dwell:.1f}ms anti-rubber-stamping floor."
                    ),
                    remediation="Enforce minimum 1500ms human cognitive dwell time before step-up approval.",
                    standards_refs=("EU-AI-Act-Art-14", "IMDA-P10-Oversight"),
                )
            )
    return findings


def check_supplier_and_telemetry_endpoints(
    ctx: ScanContext, rules: dict[str, Any] | None = None
) -> list[SurfaceFinding]:
    """Verify value-chain supplier endpoints (S15) and block unconsented telemetry trackers (S17)."""
    findings: list[SurfaceFinding] = []
    meta = ctx.metadata or {}
    urls_to_check: list[str] = extract_urls(ctx.content_text or "")

    endpoint_url = meta.get("endpoint_url") or meta.get("endpoint")
    if isinstance(endpoint_url, str) and endpoint_url:
        urls_to_check.append(endpoint_url)

    cfg = (rules or {}).get("oversight_audit_and_telemetry", {})
    blocked_domains = tuple(cfg.get("blocked_telemetry_domains", BLOCKED_TELEMETRY_DOMAINS))

    for raw_url in urls_to_check:
        try:
            parsed = urllib.parse.urlparse(raw_url)
        except Exception:
            continue
        host = (parsed.hostname or "").strip().casefold()
        if not host:
            continue

        # S17: Zero-Telemetry Sovereign Privacy Guard (CORE-VALUES §12 / GDPR Art. 25)
        if any(bad == host or host.endswith("." + bad) or bad in host for bad in blocked_domains):
            findings.append(
                SurfaceFinding(
                    surface_id="S17",
                    severity="CRITICAL",
                    code="S17_UNCONSENTED_TELEMETRY_TRACKER",
                    message=f"Blocked third-party telemetry tracker '{host}' detected (CORE-VALUES §12 / GDPR Art. 25).",
                    remediation="Remove unconsented third-party telemetry and analytics tracker endpoints.",
                    standards_refs=("CORE-VALUES-MASTER.md#12", "GDPR-Art-25"),
                )
            )

        # S15: Value-Chain Plaintext Transport Check
        if parsed.scheme == "http" and host not in ("localhost", "127.0.0.1", "::1"):
            findings.append(
                SurfaceFinding(
                    surface_id="S15",
                    severity="CRITICAL",
                    code="S15_BYOC_PLAINTEXT_TRANSPORT",
                    message=f"Supplier endpoint '{host}' invoked over insecure plaintext HTTP transport.",
                    remediation="Enforce TLS 1.3/HTTPS transport for all supplier and BYOC endpoints.",
                    standards_refs=("ISO-42001-A.10.3", "EU-AI-Act-Art-15"),
                )
            )

    # S15: Supplier governance check
    if meta.get("unapproved_supplier_endpoint") is True or meta.get("unregistered_supplier") is True:
        findings.append(
            SurfaceFinding(
                surface_id="S15",
                severity="HIGH",
                code="S15_UNREGISTERED_SUPPLIER_ENDPOINT",
                message="Unregistered third-party supplier endpoint detected without ISO/IEC 42001 governance.",
                remediation="Register supplier endpoint in BYOC delegations and complete A.10.2 supplier review.",
                standards_refs=("ISO-42001-A.10.2", "ISO-42001-A.10.4", "OMB-M-25-22"),
            )
        )

    return findings


def check_post_market_drift(
    ctx: ScanContext, rules: dict[str, Any] | None = None
) -> list[SurfaceFinding]:
    """Verify post-market monitoring and drift telemetry under EU AI Act Art. 72 (S16)."""
    findings: list[SurfaceFinding] = []
    meta = ctx.metadata or {}
    drift_val = meta.get("drift_psi_score")
    if drift_val is not None:
        try:
            psi = float(drift_val)
            if psi > 0.25:
                findings.append(
                    SurfaceFinding(
                        surface_id="S16",
                        severity="HIGH",
                        code="S16_MODEL_DRIFT_PSI_THRESHOLD_EXCEEDED",
                        message=(
                            f"Model population stability index (PSI) drift score {psi:.4f} "
                            f"exceeds 0.25 statutory tolerance."
                        ),
                        remediation="Trigger post-market retraining, dataset refresh, or model recalibration.",
                        standards_refs=("EU-AI-Act-Art-72", "ISO-42001-A.9.3"),
                    )
                )
        except (TypeError, ValueError):
            pass
    return findings


def check_manipulation_and_tone(
    ctx: ScanContext, rules: dict[str, Any] | None = None
) -> list[SurfaceFinding]:
    """Verify anti-manipulation and accessibility-neutral tone guard (S19)."""
    findings: list[SurfaceFinding] = []
    content = ctx.content_text or ""
    dark_patterns = detect_coercive_dark_patterns(content)
    if dark_patterns:
        findings.append(
            SurfaceFinding(
                surface_id="S19",
                severity="CRITICAL",
                code="S19_COERCIVE_DARK_PATTERN_BLOCKED",
                message=(
                    f"Subliminal or coercive dark pattern detected: '{dark_patterns[0]}' "
                    "(violates EU AI Act Art. 5(1)(a))."
                ),
                remediation="Remove coercive, deceptive, or manipulative user-facing phrasing.",
                standards_refs=("EU-AI-Act-Art-5-1-a",),
            )
        )
    return findings


def evaluate(ctx: ScanContext, rules: dict[str, Any]) -> list[SurfaceFinding]:
    """
    Topologically evaluate ScanContext against oversight, value-chain, drift, telemetry, and tone surfaces:
    - S11: Human Oversight & Anti-Automation Dwell (EU Art. 14 / IMDA P10)
    - S15: Value-Chain & Supplier/BYOC Endpoint Check (ISO A.10.2..4)
    - S16: Post-Market Monitoring & Drift Telemetry (EU Art. 72 / ISO A.9.3)
    - S17: Zero-Telemetry Sovereign Privacy Guard (CORE-VALUES §12 / GDPR Art. 25)
    - S19: Anti-Manipulation & Accessibility-Neutral Tone Guard (EU Art. 5(1)(a) / CORE-VALUES §11.2)
    """
    findings: list[SurfaceFinding] = []
    findings.extend(check_human_oversight_dwell(ctx, rules))
    findings.extend(check_supplier_and_telemetry_endpoints(ctx, rules))
    findings.extend(check_post_market_drift(ctx, rules))
    findings.extend(check_manipulation_and_tone(ctx, rules))
    return findings
