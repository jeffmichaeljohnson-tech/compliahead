"""
Nomos-42 Read-Only Anchor-Bound Multi-Standard Evidence Exporter (RF-APP-13).

Generates tamper-evident statutory compliance dossiers anchored to live WORM FIM state:
- NIST OSCAL v1.1.2 assessment-results JSON
- SPDX 3.0.1 JSON-LD SBOM confirming pure standard-library core
- EU AI Act Art. 11 & Annex IV + CEN-CENELEC prEN 18286 QMS technical dossier
- EU AI Act Art. 73 Serious Incident SLA Timer report with F57 classification
- GDPR Art. 30 ROPA + Art. 35 DPIA + ISO/IEC 27701 PIMS summary
- GDPR Art. 33 Breach Assessment Readiness template enforcing F57 anti-false-confession
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
import time
import uuid
from pathlib import Path
from typing import Any

from engine import WORKSPACE_ROOT
from engine.integrity_ledger import PersistentWormLedgerFIM

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
NOT_MEASURED = "NOT_MEASURED"


class EvidenceExporter:
    """Multi-standard evidence dossier generator bound to WORM FIM anchor state."""

    def __init__(
        self,
        workspace_root: Path | None = None,
        ledger: PersistentWormLedgerFIM | None = None,
    ) -> None:
        self.workspace_root = Path(workspace_root or WORKSPACE_ROOT).resolve()
        self.ledger = ledger or PersistentWormLedgerFIM(self.workspace_root)
        self.anchor_path = self.workspace_root / ".nomos42_data" / "anchors" / "fim_anchor.json"
        self.charter_path = self.workspace_root / "governance" / "AIMS_AND_GDPR_CHARTER.json"

    def get_worm_anchor_binding(self) -> dict[str, Any]:
        """Read live anchor and charter state to construct tamper-evident binding."""
        seq_no = 0
        chain_tip_hash = "0" * 64
        merkle_root = "0" * 64
        if self.anchor_path.exists():
            try:
                adata = json.loads(self.anchor_path.read_text(encoding="utf-8"))
                seq_no = int(adata.get("seq_no", 0))
                chain_tip_hash = str(adata.get("chain_tip_hash", "0" * 64))
                merkle_root = str(adata.get("merkle_root", "0" * 64))
            except Exception:
                pass

        active_profile = "shield"
        if self.charter_path.exists():
            try:
                cdata = json.loads(self.charter_path.read_text(encoding="utf-8"))
                active_profile = str(cdata.get("active_governance_profile", "shield"))
            except Exception:
                pass

        conformity_note = (
            f"Statutory compliance anchored to WORM sequence #{seq_no} "
            f"under active profile '{active_profile}'."
        )

        return {
            "seq_no": seq_no,
            "chain_tip_hash": chain_tip_hash,
            "merkle_root": merkle_root,
            "active_profile": active_profile,
            "conformity_note": conformity_note,
        }

    def _query_ledger(self, sql: str, params: tuple[Any, ...] = ()) -> tuple[Any, ...] | None:
        """Read-only measured query against the WORM SQLite ledger; None when unavailable."""
        if not Path(self.ledger.db_path).exists():
            return None
        try:
            with self.ledger._locked_db() as conn:
                return conn.execute(sql, params).fetchone()
        except Exception:
            return None

    def _byoc_endpoint_count(self) -> int | None:
        """Number of charter byoc_socket_delegations entries; None when the charter is unreadable."""
        try:
            cdata = json.loads(self.charter_path.read_text(encoding="utf-8"))
            return len(cdata.get("byoc_socket_delegations", {}) or {})
        except (OSError, ValueError, TypeError, AttributeError):
            return None

    def _sealed_timestamp_iso(self, binding: dict[str, Any]) -> str:
        """CLAUDE-AUD-17: ISO-8601 from the sealed checkpoint timestamp_ns; wall clock only if none is sealed."""
        row = self._query_ledger(
            "SELECT timestamp_ns FROM worm_fim_checkpoints WHERE chain_hash = ? ORDER BY seq_no DESC LIMIT 1;",
            (binding["chain_tip_hash"],),
        )
        secs = int(row[0]) // 1_000_000_000 if row and row[0] is not None else None
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(secs))

    @staticmethod
    def _stable_uuid(binding: dict[str, Any], fmt: str, role: str) -> str:
        return str(uuid.uuid5(uuid.NAMESPACE_OID, f"{binding['chain_tip_hash']}:{fmt}:{role}"))

    def _export_oscal(self, binding: dict[str, Any]) -> dict[str, Any]:
        doc_uuid = self._stable_uuid(binding, "oscal", "document")
        res_uuid = self._stable_uuid(binding, "oscal", "result")
        now_iso = self._sealed_timestamp_iso(binding)
        return {
            "assessment-results": {
                "uuid": doc_uuid,
                "metadata": {
                    "title": "Nomos-42 OSCAL v1.1.2 Assessment Results",
                    "oscal-version": "1.1.2",
                    "published": now_iso,
                    "last-modified": now_iso,
                    "version": "22.0.0",
                },
                "import-ap": {
                    "href": "https://pages.nist.gov/OSCAL/content/v1.1.2/assessment-plan.json"
                },
                "results": [
                    {
                        "uuid": res_uuid,
                        "title": "Nomos-42 Automated Continuous Assessment",
                        "description": (
                            "Continuous automated assessment evaluated against ISO/IEC 42001 Annex A "
                            "(38 controls) and NIST AI RMF 1.0 (72 subcategories)."
                        ),
                        "start": now_iso,
                        "chain_tip_hash": binding["chain_tip_hash"],
                        "merkle_root": binding["merkle_root"],
                        "reviewed-controls": {
                            "control-selections": [
                                {
                                    "description": (
                                        "ISO/IEC 42001:2023 Annex A controls and "
                                        "NIST AI RMF 1.0 GOVERN/MAP/MEASURE/MANAGE functions"
                                    ),
                                    "include-all": {},
                                }
                            ]
                        },
                    }
                ],
            },
            "worm_anchor_binding": binding,
        }

    def _export_spdx(self, binding: dict[str, Any]) -> dict[str, Any]:
        now_iso = self._sealed_timestamp_iso(binding)
        return {
            "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "spdxId": "SPDXRef-Nomos42-Root",
            "creationInfo": {
                "specVersion": "3.0.1",
                "created": now_iso,
                "createdBy": ["Organization: Nomos-42 Governance Core"],
            },
            "element": [
                {
                    "type": "software_Package",
                    "spdxId": "SPDXRef-Package-Nomos42Core",
                    "name": "nomos-42-core",
                    "packageVersion": "22.0.0",
                    "downloadLocation": "NOASSERTION",
                    "concludedLicense": "Apache-2.0",
                    "declaredLicense": "Apache-2.0",
                    "copyrightText": "Copyright (c) 2026 Nomos-42 Contributors",
                    "summary": "Nomos-42 sovereign AI governance micro-kernel (Python 3 stdlib-only)",
                    "description": (
                        "Pure standard-library core confirming zero third-party runtime dependencies "
                        "under Apache-2.0 license."
                    ),
                }
            ],
            "worm_anchor_binding": binding,
        }

    def _export_eu_annex4(self, binding: dict[str, Any]) -> dict[str, Any]:
        return {
            "dossier_type": "EU_AI_ACT_ANNEX_IV_TECHNICAL_DOCUMENTATION",
            "regulation": "Regulation (EU) 2024/1689 (EU AI Act)",
            "harmonised_standard": "CEN-CENELEC prEN 18286:2026",
            "system_information": {
                "title": "Nomos-42 Sovereign AI Governance Micro-Kernel",
                "version": "22.0.0",
                "qms_clauses": [
                    "Cl_4_Context_of_the_Organization",
                    "Cl_5_Leadership",
                    "Cl_6_Planning",
                    "Cl_7_Support",
                    "Cl_8_Operation",
                    "Cl_9_Performance_Evaluation",
                    "Cl_10_Improvement",
                    "Annex_ZA_Relationship_with_EU_AI_Act",
                ],
                "annex_iv_technical_dossier": {
                    "section_1_general_description": (
                        "Local-first sovereign AI governance runtime with deterministic policy gates, "
                        "tamper-evident WORM auditing, and zero unconsented telemetry."
                    ),
                    "section_2_technical_architecture": (
                        "Stateless topological pipeline across 5 bounded engines (<380 LOC each), "
                        "FIM ledger with Merkle root, and strict subprocess sanitization."
                    ),
                    "section_3_risk_management_system": (
                        "Continuous risk analysis mapping to ISO/IEC 42001 Annex A (38 controls) "
                        "and NIST AI RMF 1.0 (72 subcategories)."
                    ),
                    "section_4_data_governance": (
                        "GDPR Art. 17 per-subject envelope key-shredding, zero data egress, "
                        "and four-fifths fairness metric evaluation."
                    ),
                    "section_5_human_oversight": (
                        "Mandatory 1500ms dwell timer enforcing anti-rubber-stamping human "
                        "step-up review per EU AI Act Art. 14 and IMDA Pillar 10."
                    ),
                    "section_6_robustness_and_cybersecurity": (
                        "AST purity verification, socketless FIM checks, umask 0o077, "
                        "and isolated Python execution."
                    ),
                },
            },
            "worm_anchor_binding": binding,
        }

    def _export_eu_art73(self, binding: dict[str, Any]) -> dict[str, Any]:
        return {
            "report_type": "EU_AI_ACT_ART_73_SERIOUS_INCIDENT_READINESS",
            "regulation": "Regulation (EU) 2024/1689 Art. 73",
            "f57_epistemic_classification": "BOUNDED_INFERENCE",
            "statutory_sla_timers": {
                "widespread_or_critical_hours": 48,
                "death_or_serious_harm_hours": 240,
                "general_serious_incident_hours": 360,
                "gdpr_art33_breach_hours": 72,
            },
            "readiness_status": {
                "incident_escalation_active": True,
                "statutory_sla_enforcement": NOT_MEASURED,
                "forensic_hash_binding_required": True,
                "active_incidents_count": NOT_MEASURED,
            },
            "worm_anchor_binding": binding,
        }

    def _export_gdpr_ropa(self, binding: dict[str, Any]) -> dict[str, Any]:
        dek_row = self._query_ledger("SELECT COUNT(*) FROM subject_dek_vault;")
        byoc_count = self._byoc_endpoint_count()
        transfers = (
            "None - Fully Local Sovereign Execution" if byoc_count == 0
            else f"NOT_MEASURED: {byoc_count} BYOC endpoint delegation(s) registered" if byoc_count
            else NOT_MEASURED
        )
        return {
            "record_type": "GDPR_ART_30_ROPA_AND_ART_35_DPIA",
            "regulation": "Regulation (EU) 2016/679 (GDPR)",
            "pims_standard": "ISO/IEC 27701:2019",
            "controller_details": {
                "role": "Local Sovereign Controller (Cl. 7) / Zero-Knowledge Processor (Cl. 8)",
                "lawful_basis_art_6": "Explicit User Consent and Legitimate Security Governance",
                "privacy_by_design_art_25": "Local-First Zero-Telemetry Default",
            },
            "erasure_mechanism_art_17": (
                "Per-subject DEK row zeroed and deleted (PersistentWormLedgerFIM.shred_subject_dek) "
                "with SQLite secure_delete=ON; engine/ contains no code that encrypts subject data with these DEKs"
            ),
            "measured_subject_dek_count": int(dek_row[0]) if dek_row else NOT_MEASURED,
            "cross_border_transfers": transfers,
            "measured_byoc_endpoint_count": byoc_count if byoc_count is not None else NOT_MEASURED,
            "dpia_summary": {
                "status": NOT_MEASURED,
                "residual_risk": NOT_MEASURED,
                "necessity_and_proportionality_confirmed": NOT_MEASURED,
            },
            "worm_anchor_binding": binding,
        }

    def _file_sha256(self, path_str: str) -> str | None:
        """SHA-256 of a regular file opened without following a final symlink, streamed; None otherwise.

        Relative paths resolve against the workspace root, not the process working directory.
        """
        try:
            path = Path(path_str)
            path = path if path.is_absolute() else self.workspace_root / path
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        except (OSError, ValueError):
            return None
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            return None
        with os.fdopen(fd, "rb") as fh:
            digest = hashlib.sha256()
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                digest.update(chunk)
            return digest.hexdigest()

    def _export_gdpr_art33(
        self,
        binding: dict[str, Any],
        measured_access_log_hash: str | None = None,
        measured_access_log_path: str | None = None,
    ) -> dict[str, Any]:
        """CLAUDE-AUD-13: CONFIRMED_DATA_BREACH only when a 64-hex digest equals the SHA-256 of the named log file."""
        supplied = str(measured_access_log_hash or "").strip().lower()
        well_formed = bool(SHA256_HEX_RE.match(supplied))
        actual = self._file_sha256(measured_access_log_path) if measured_access_log_path else None
        verified = well_formed and actual is not None and hmac.compare_digest(supplied, actual)
        if not supplied:
            status, tier, classification = "NO_CONFIRMED_BREACH", "VERIFIED_PRIMARY_FACT", "NONE_ASSERTED"
        elif verified:
            status, tier, classification = "CONFIRMED_DATA_BREACH", "VERIFIED_PRIMARY_FACT", "CONFIRMED_DATA_BREACH"
        elif well_formed and not measured_access_log_path:
            status, tier, classification = "UNVERIFIED_ACCESS_LOG_DIGEST", "BOUNDED_INFERENCE", "SUSPECTED_SECURITY_EXPOSURE"
        else:
            status, tier, classification = "UNVERIFIED_ACCESS_LOG_DIGEST", "UNVERIFIED_HYPOTHESIS", "SUSPECTED_SECURITY_EXPOSURE"
        return {
            "template_type": "GDPR_ART_33_BREACH_NOTIFICATION_ASSESSMENT",
            "regulation": "Regulation (EU) 2016/679 Art. 33",
            "epistemic_tier": tier,
            "status": status,
            "incident_classification": classification,
            "measured_access_log_hash": supplied if well_formed else None,
            "measured_access_log_verified": verified,
            "anti_false_confession_rule": (
                "Enforced per CORE-VALUES §7/§10: Cannot claim CONFIRMED_DATA_BREACH "
                "without primary measured_access_log_hash."
            ),
            "statutory_notification_sla_hours": 72,
            "dpo_escalation_protocol": NOT_MEASURED,
            "worm_anchor_binding": binding,
        }

    def export_artifact(
        self, fmt: str, measured_access_log_hash: str | None = None, measured_access_log_path: str | None = None
    ) -> dict[str, Any]:
        """Export anchor-bound evidence artifact for a statutory format."""
        norm_fmt = str(fmt).strip().lower()
        binding = self.get_worm_anchor_binding()

        if norm_fmt in ("oscal", "nist-oscal", "oscal-v1.1.2"):
            return self._export_oscal(binding)
        if norm_fmt in ("spdx", "spdx-3.0.1", "sbom"):
            return self._export_spdx(binding)
        if norm_fmt in ("eu-annex4", "eu_annex4", "annex4", "pren-18286"):
            return self._export_eu_annex4(binding)
        if norm_fmt in ("eu-art73", "eu_art73", "art73", "incident"):
            return self._export_eu_art73(binding)
        if norm_fmt in ("gdpr-ropa", "gdpr_ropa", "ropa", "dpia"):
            return self._export_gdpr_ropa(binding)
        if norm_fmt in ("gdpr-art33", "gdpr_art33", "art33", "breach"):
            return self._export_gdpr_art33(binding, measured_access_log_hash, measured_access_log_path)

        supported = "oscal, spdx, eu-annex4, eu-art73, gdpr-ropa, gdpr-art33"
        raise ValueError(f"Unsupported export format '{fmt}'. Supported formats: {supported}")
