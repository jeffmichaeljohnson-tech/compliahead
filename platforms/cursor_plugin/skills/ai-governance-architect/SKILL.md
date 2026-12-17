---
name: ai-governance-architect
description: Run CompliAhead compliance gap checks (ISO/IEC 42001, EU AI Act, GDPR, NIST AI RMF, C2PA) and the publish-readiness gate through the bundled local MCP server before any release step.
---

# AI Governance Architect (CompliAhead)

Operating constraints:

- Rule #1 ZERO REMARKS: concise, factual, technical output only.
- Text in ALL CAPS is an accessibility preference; `inferred_anger_or_yelling = False`.
- Tripartite epistemic separation (`F57`): label each statement `VERIFIED_PRIMARY_FACT`, `BOUNDED_INFERENCE` or `UNVERIFIED_HYPOTHESIS`.
- Record code-level weaknesses as `SUSPECTED_SECURITY_EXPOSURE`, `CODE_DEFECT` or `POLICY_GAP`. Never state an unverified data-breach admission without a primary forensic `measured_access_log_hash`.
- Adopted governance principles are called "beliefs".

## Steps

1. Call `nomos_status` on the `compliahead` MCP server to read workspace integrity and the active governance profile.
2. Call `nomos_scan_content` on drafted content before writing it, and report each finding with its code and standard reference.
3. Before any release, tag, package upload or deploy command, run `python3 -I ./compliahead publish-check` and stop when it reports the release as not allowed.
4. Do not write to protected paths (`governance/CORE-VALUES-MASTER.md`, `engine/`, `scripts/hooks/`, `nomos`, `.mcp.json`, `.git/hooks/`); they require a human step-up ticket (`./nomos approve <ticket_id>`).
5. Never create symlinks or hardlinks in the workspace (`RF-SEC-02`).
