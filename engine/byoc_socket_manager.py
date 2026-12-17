"""
Nomos-42 Bring-Your-Own-Cloud (BYOC) & Sovereign Endpoint Delegation Manager.
Enforces:
- CORE-VALUES-MASTER.md §4 (Sovereignty), §12 (Zero Unconsented Telemetry), & §14 (Owner Cloud Exception)
- US OMB M-25-22 Acquisition Gates (Data Portability, IP Retention, Anti-Proprietary Fencing)
- EU AI Act Art. 25 / ISO/IEC 42001 Annex A.10.2..A.10.4 Third-Party Supplier Governance
- Zero socket calls inside policy validation (100% outer-sandbox independent).
"""

from __future__ import annotations

import json
import urllib.parse
from pathlib import Path
from typing import Any

from engine import SurfaceFinding, WORKSPACE_ROOT

OWNER_AUTHORIZED_CLOUD_HOSTS: frozenset[str] = frozenset(
    {
        "generativelanguage.googleapis.com",
        "aiplatform.googleapis.com",
        "api.anthropic.com",
        "api.openai.com",
        "localhost",
        "127.0.0.1",
        "::1",
    }
)

BLOCKED_TELEMETRY_SUBSTRINGS: tuple[str, ...] = (
    "segment.io",
    "mixpanel.com",
    "amplitude.com",
    "posthog.com",
    "sentry.io",
    "datadoghq.com",
    "google-analytics.com",
)


class BYOCSocketManager:
    """Declarative endpoint & OMB M-25-22 contract validator (persisted in AIMS_AND_GDPR_CHARTER.json)."""

    def __init__(self, workspace_root: Path | None = None) -> None:
        self.workspace_root = Path(workspace_root or WORKSPACE_ROOT).resolve()
        self.charter_path = self.workspace_root / "governance" / "AIMS_AND_GDPR_CHARTER.json"

    def _load_delegations(self) -> dict[str, dict[str, Any]]:
        if not self.charter_path.exists():
            return {}
        data = json.loads(self.charter_path.read_text(encoding="utf-8"))
        return dict(data.get("byoc_socket_delegations", {}))

    def register_byoc_endpoint(
        self,
        alias: str,
        endpoint_url: str,
        data_portability_guaranteed: bool,
        ip_retention_guaranteed: bool,
        zero_training_on_customer_data: bool,
    ) -> dict[str, Any]:
        """Register an explicit BYOC endpoint after verifying US OMB M-25-22 & GDPR Art. 28 gates."""
        parsed = urllib.parse.urlparse(endpoint_url)
        host = (parsed.hostname or "").casefold()
        if not host:
            raise ValueError(f"Invalid endpoint URL: {endpoint_url}")
        if any(bad in host for bad in BLOCKED_TELEMETRY_SUBSTRINGS):
            raise PermissionError(f"CORE_VALUES_12_TELEMETRY_BLOCKED: {host}")
        if host not in ("localhost", "127.0.0.1", "::1") and parsed.scheme != "https":
            raise PermissionError(f"BYOC_TLS_REQUIRED: Non-loopback endpoint must use https:// ({endpoint_url})")
        if not (data_portability_guaranteed and ip_retention_guaranteed and zero_training_on_customer_data):
            raise PermissionError(
                "OMB_M25_22_ACQUISITION_GATE_BLOCKED: BYOC endpoint must guarantee data portability, IP retention, and zero training retention"
            )
        charter = json.loads(self.charter_path.read_text(encoding="utf-8"))
        delegations = dict(charter.get("byoc_socket_delegations", {}))
        record = {
            "endpoint_url": endpoint_url,
            "host": host,
            "omb_m25_22_verified": True,
            "zero_training_retention": zero_training_on_customer_data,
        }
        delegations[alias] = record
        charter["byoc_socket_delegations"] = delegations
        self.charter_path.write_text(json.dumps(charter, indent=2, sort_keys=True), encoding="utf-8")
        return record

    def validate_endpoint_url(
        self, endpoint_url: str, owner_cloud_authorized: bool = True
    ) -> list[SurfaceFinding]:
        """Validate a target URL against §12 Zero Telemetry, §14 Owner Cloud Exception, and BYOC delegations."""
        findings: list[SurfaceFinding] = []
        parsed = urllib.parse.urlparse(endpoint_url)
        host = (parsed.hostname or "").casefold()
        if not host:
            return findings

        if any(bad in host for bad in BLOCKED_TELEMETRY_SUBSTRINGS):
            findings.append(
                SurfaceFinding(
                    surface_id="S17",
                    severity="CRITICAL",
                    code="UNCONSENTED_TELEMETRY_EGRESS",
                    message=f"Blocked third-party telemetry endpoint '{host}' (CORE-VALUES §12 / GDPR Art. 25).",
                    remediation="Remove third-party analytics/telemetry calls.",
                    standards_refs=("CORE-VALUES-MASTER.md#12", "GDPR-Art-25"),
                )
            )
            return findings

        if host in ("localhost", "127.0.0.1", "::1"):
            return findings

        delegated_hosts = {rec.get("host", "").casefold() for rec in self._load_delegations().values()}
        if host in delegated_hosts:
            if parsed.scheme != "https":
                findings.append(
                    SurfaceFinding(
                        surface_id="S15",
                        severity="CRITICAL",
                        code="BYOC_PLAINTEXT_TRANSPORT",
                        message=f"Delegated BYOC host '{host}' called over non-HTTPS transport.",
                        remediation="Use https:// transport.",
                        standards_refs=("ISO-42001-A.10.3", "EU-AI-Act-Art-15"),
                    )
                )
            return findings

        if owner_cloud_authorized and host in OWNER_AUTHORIZED_CLOUD_HOSTS:
            return findings

        findings.append(
            SurfaceFinding(
                surface_id="S15",
                severity="HIGH",
                code="UNREGISTERED_EXTERNAL_ENDPOINT",
                message=f"External endpoint '{host}' is not in Owner-Authorized Cloud list (§14) or BYOC Charter.",
                remediation="Register via ./nomos byoc or approve consequential step-up ticket.",
                standards_refs=("CORE-VALUES-MASTER.md#14", "OMB-M-25-22", "ISO-42001-A.10.2"),
            )
        )
        return findings
