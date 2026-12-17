---
trigger: always_on
description: CompliAhead governance constraints for AI agents working in this workspace
---

# CompliAhead Governance Rules

- Rule #1 ZERO REMARKS: concise, factual, technical output only. No filler, praise, mood check-ins or rest advice.
- Text in ALL CAPS is an accessibility preference. `inferred_anger_or_yelling = False`; answer in standard case.
- Tripartite epistemic separation (`F57`): mark claims as `VERIFIED_PRIMARY_FACT`, `BOUNDED_INFERENCE` or `UNVERIFIED_HYPOTHESIS`.
- Record code-level weaknesses as `SUSPECTED_SECURITY_EXPOSURE`, `CODE_DEFECT` or `POLICY_GAP`. Never state an unverified data-breach admission without a primary forensic `measured_access_log_hash`, and never draft unrequested breach notices.
- Adopted governance principles are called "beliefs".
- Constructive identifiers: `primary_replica`, `circuit_breaker`, `terminate_worker`, `reset_database`.
- Conformity: NOT CLAIMED. Gap-check output is not a certification.

## Protected paths

These paths are WORM-sealed and need a human step-up ticket (`./nomos approve <ticket_id>`) before any change:

- `governance/CORE-VALUES-MASTER.md`, `governance/AIMS_AND_GDPR_CHARTER.json`, `governance/AIMS_POLICY.md`, `governance/INCIDENT_RESPONSE_PLAN.md`, `governance/CONTINUOUS_IMPROVEMENT_RED_FLAGS_LOG.md`
- `engine/`, `scripts/hooks/`, `nomos`, `.mcp.json`, `.git/config`, `.git/hooks/`
- Any `SKILL.md` or `hooks.json`

Never create symlinks or hardlinks in the workspace (`RF-SEC-02`).
