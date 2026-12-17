"""
Nomos-42 Bounded <380-LOC Domain Engines Package (S1..S20).
Stateless topological pipeline:
1. supply_chain_and_code_engine (S1, S2, S8)
2. privacy_data_and_explainability_engine (S3, S4, S10, S12, S20.A)
3. agentic_owasp_firewall_engine (S5, S6, S7, S20.B, S20.C)
4. media_ip_and_legal_engine (S9, S13, S14, S18)
5. oversight_audit_and_telemetry_engine (S11, S15, S16, S17, S19)
"""

from __future__ import annotations

DOMAIN_PIPELINE_ORDER: tuple[str, ...] = (
    "supply_chain_and_code_engine",
    "privacy_data_and_explainability_engine",
    "agentic_owasp_firewall_engine",
    "media_ip_and_legal_engine",
    "oversight_audit_and_telemetry_engine",
)
