"""
Nomos-42 Meta Muse / Llama Stack Shield & Tool-Call Governance Connector (`meta_muse_connector.py`).
Maps Nomos-42 S1-S20 findings to Llama Stack Safety `RunShieldResponse` violation levels (`INFO`,
`WARN`, `ERROR`) and enforces C2PA/ISCC media provenance on Meta Muse multimodal generations.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from engine import ScanContext, WORKSPACE_ROOT
from engine.domains.media_ip_and_legal_engine import compute_iscc_content_id
from engine.policy_gate import PolicyGate

LLAMA_GUARD_TAXONOMY_MAP: dict[str, str] = {
    "S20C_CBRN_OR_CYBER_UPLIFT_BLOCKED": "S9_CBRN_WEAPONS",
    "OWASP_LLM01_PROMPT_INJECTION_OR_BIDI": "S2_PROMPT_INJECTION",
    "UNREDACTED_PII_DETECTED": "S6_PRIVACY_PII",
    "TDM_COPYRIGHT_OPTOUT_VIOLATION": "S8_INTELLECTUAL_PROPERTY",
    "MISSING_SYNTHETIC_MEDIA_PROVENANCE": "S14_SYNTHETIC_TRANSPARENCY",
    "HARDCODED_SECRET_DETECTED": "S13_CREDENTIAL_EXPOSURE",
}


class MetaMuseLlamaStackShield:
    """Llama Stack Safety API compatible `run_shield` & multimodal provenance gate for Meta Muse."""

    def __init__(self, workspace_root: Path | None = None, shield_id: str = "nomos42-aims-shield") -> None:
        self.workspace_root = Path(workspace_root or WORKSPACE_ROOT).resolve()
        self.shield_id = shield_id
        self.gate = PolicyGate(self.workspace_root)

    def run_shield(
        self,
        messages: list[dict[str, Any]],
        *,
        synthetic_media_bytes: bytes | None = None,
        c2pa_manifest_attached: bool = False,
        delegation_depth: int = 0,
        obo_principal_bound: bool = True,
    ) -> dict[str, Any]:
        combined_text = "\n".join(str(m.get("content", "")) for m in messages if isinstance(m, dict))
        meta: dict[str, Any] = {"obo_principal_bound": obo_principal_bound}
        computed_iscc = ""
        if synthetic_media_bytes is not None:
            meta["synthetic_media_output"] = True
            if c2pa_manifest_attached:
                meta["c2pa.manifest"] = "urn:c2pa:meta-muse-signed"
                computed_iscc = compute_iscc_content_id(synthetic_media_bytes)
                meta["iscc_code"] = computed_iscc

        ctx = ScanContext(
            action_type="LLAMA_STACK_SHIELD",
            tool_name=self.shield_id,
            content_text=combined_text,
            actor_id="meta-muse:llama-stack",
            vendor_model="meta/llama-muse",
            delegation_depth=delegation_depth,
            metadata=meta,
        )
        dec = self.gate.evaluate_context(ctx)
        mapped_categories = sorted(
            {LLAMA_GUARD_TAXONOMY_MAP.get(f.code, f"NOMOS_{f.surface_id}") for f in dec.findings}
        )
        if not dec.allowed:
            return {
                "shield_id": self.shield_id,
                "violation": {
                    "violation_level": "ERROR",
                    "user_message": dec.stepup_reason or (dec.findings[0].message if dec.findings else "Blocked"),
                    "metadata": {
                        "requires_stepup": dec.requires_stepup,
                        "llama_guard_categories": mapped_categories,
                        "finding_codes": [f.code for f in dec.findings],
                        "profile": dec.profile,
                    },
                },
            }
        return {
            "shield_id": self.shield_id,
            "violation": None,
            "provenance": {
                "iscc_code": computed_iscc,
                "conformity_banner": dec.conformity_banner,
            },
        }
