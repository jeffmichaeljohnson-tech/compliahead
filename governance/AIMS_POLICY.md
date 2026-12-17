# Nomos-42 Artificial Intelligence Management System (AIMS) & Multi-Standard Policy

**Document ID:** `NOMOS-AIMS-POL-001`  
**Version:** `22.0.0`  
**Effective Date:** `2026-10-26`  
**Upstream Constitutional Instrument:** `governance/CORE-VALUES-MASTER.md` (`Version 2.0`)  
**Machine-Readable Binding:** `governance/AIMS_AND_GDPR_CHARTER.json` (`schema_version: 22.0.0`)

---

## 1. Scope, Context, and Model-Agnostic Architecture (ISO/IEC 42001 Clauses 4 & 5)
`Nomos-42` (`./nomos`) is a zero-trust, model-agnostic AI governance and real-time compliance operating system governing cloud frontier models, hybrid coding environments, and local open-weight models alike (including Google Antigravity, Gemini, Anthropic Claude Code, OpenAI, Codex, Cursor, Windsurf, and local SLMs).

1. **Constitutional Primacy:** All governance gates derive upstream authority from `governance/CORE-VALUES-MASTER.md` (`Version 2.0`), honoring personal beliefs without inline drafting clutter, maintaining `#1 ZERO REMARKS` (§11.1), treating `ALL CAPS` strictly as a visual accessibility preference (`inferred_anger_or_yelling = False`, §11.2), requiring explicit owner step-up confirmation before enabling any web3/wallet/blockchain functionality (§11.2), and respecting the §14 Owner-Authorized Cloud Exception.
2. **Outer-Sandbox Independence (`RF-HYB-01`–`03`):** All lifecycle hooks (`session_start.py`, `pre_tool_gate.py`, `post_tool_shadow.py`, `stop_gate.py`) execute 100% socketlessly (`0` `AF_UNIX` and `0` `AF_INET` sockets) and daemon-free, ensuring uninterrupted availability across evolving OS and CLI sandboxes.

---

## 2. Leadership, Impartiality, and Risk Management (ISO/IEC 42001 Clauses 5 & 6; ISO/IEC 42005 & 42006)
1. **System Impact Assessment (`ISO/IEC 42005:2025` Five Pillars):** Every consequential AI tool action is evaluated across: (1) System Context & Intended Use, (2) Affected Stakeholders & Fundamental Rights, (3) Deterministic `5x5` Severity-Likelihood Matrix, (4) Instant Byte-for-Byte CAS Reversibility (`.nomos42_data/cas_quarantine/`), and (5) Explicit Human Residual-Risk Signoff.
2. **Bidirectional Cross-Vendor Audit Impartiality (`ISO/IEC 42006:2025` Clause 7):** No model family or AI vendor may audit artifacts it authored (`author_vendor != auditor_vendor`). `nomos-core` authored in Google Antigravity is audited by Anthropic Claude Code, while `extensions/` authored in Anthropic Claude Code are audited and WORM-sealed by Google Antigravity.
3. **Progressive Governance Profiles & Monotonic Ratchet (`RF-APP-14`):**
   - `shield` (Default): Enforces 100% security, WORM FIM, OWASP LLM/Agentic firewall, secret/PII scrubbing, and displays `"Conformity: NOT CLAIMED (Shield Security Mode)"`.
   - `builder`: Adds automated SBOM/SPDX 3.0.1, dataset lineage, and EU AI Act Art. 50 provenance checks.
   - `enterprise`: Enforces full 38-control ISO/IEC 42001 SoA, `prEN 18286` QMS gates, NIST OSCAL v1.1.2 exports, and step-up quorum. Profile downgrades require a verified guardian step-up credential.

---

## 3. Statutory & Framework Crosswalk Commitments (ISO/IEC 42001 Clauses 7, 8 & Annex A)
1. **EU AI Act (`Regulation (EU) 2024/1689`) & `prEN 18286` (`Clauses 4–10` + `Annex ZA`):** Enforces Art. 9 (risk management), Art. 10 (data governance), Art. 11 & Annex IV (technical documentation), Art. 12 (automatic tamper-evident logging), Art. 13 (transparency), Art. 14 (`>=1,500ms` anti-automation human oversight dwell + semantic diff verification), Art. 15 (robustness/cybersecurity), Art. 17 (QMS), Art. 26 (deployer obligations), Art. 50(4) (`C2PA 2.1` + `ISCC` ISO 24138 provenance), and Art. 86 (counterfactual explanation support).
2. **GDPR (`EU 2016/679`) & ISO/IEC 27701:2019 PIMS:** Enforces local-first privacy by design (Art. 25, zero unconsented telemetry per `CORE-VALUES §12`), Records of Processing Activities (`RoPA`, Art. 30), Data Protection Impact Assessments (`DPIA`, Art. 35), and verifiable right-to-erasure (Art. 17) via per-subject `32-byte` DEK destruction (`zeroblob(32)` overwrite + `DELETE` + `PRAGMA wal_checkpoint(TRUNCATE)` + `VACUUM` in `subject_dek_vault`).
3. **U.S. NIST AI RMF 1.0 (`72` Subcategories: `GOVERN 19, MAP 18, MEASURE 22, MANAGE 13`), NIST AI 600-1 (`12` GenAI Domains), & US OMB (`M-24-10`, `M-25-21`, `M-25-22`):** Enforces uncertainty/confabulation gating (`F57` tripartite epistemic separation), CBRN/cyber uplift blocking (`S20.C`), and OMB `M-25-22` data portability, IP retention, and anti-proprietary fencing.
4. **Singapore IMDA AI Verify (`11` Pillars) & 2026 Agentic AI Framework (`IMDA-AGENT-C1..C4`):** Enforces action-space bounding (`C1`), step-up human checkpoints (`C2`), principal-bound agent attribution (`C3`), and swarm loop circuit breakers (`C4`: `max_delegation_depth = 3`, `max_token_amplification_ratio = 4.0`, cyclic delegation blocked).
5. **LF AI & Data Foundation Ecosystem Alignment (`11` Projects):** Integrates deterministic governance contracts and export schemas compatible with `AIF360`, `ART`, `AIX360`, `UQ360`, `OpenLineage`/`Marquez`, `Docling`, `Feast`, `Milvus`, `Flyte`, `ONNX Runtime`, and `Compliance-Trestle` (`OSCAL v1.1.2`).

---

## 4. Performance Evaluation & Continual Improvement (ISO/IEC 42001 Clauses 9 & 10)
All nonconformities, host environment hazards, sandbox quirks, and architectural findings are recorded with primary-source forensic evidence in `governance/CONTINUOUS_IMPROVEMENT_RED_FLAGS_LOG.md` and `governance/audit_logs/RED_FLAGS_FORENSIC_EVIDENCE_PACK.json`, verified by the `74`-test empirical falsification suite (`F0`–`F73`), and sealed into `.nomos42_data/worm_ledger.sqlite3`.
