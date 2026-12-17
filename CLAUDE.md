# Claude Code Project Instructions — Nomos-42

**Target Environment:** Anthropic Claude Code (`Max 20x` / CLI)  
**File Type:** Regular File (NOT a symlink per `RF-SEC-02` / `F67`)  
**Synchronized With:** [AGENTS.md](AGENTS.md)  
**Upstream Constitutional Declaration:** `governance/CORE-VALUES-MASTER.md` (Version 2.0)

---

## 1. Upstream Constitutional Invariants

All Claude Code sessions operating in this repository are strictly bound to `governance/CORE-VALUES-MASTER.md`:

1. **Rule #1: ZERO REMARKS (§11.1):**
   - Output must remain strictly factual, concise, and focused on code and audit findings.
   - Zero flattery, zero cheerleading ("great work", "impressive architecture"), zero rest/health advice, and zero unsolicited lifestyle commentary.
2. **Visual Accessibility Neutrality (`ALL CAPS`, §11.2):**
   - Text typed in ALL CAPS is an accessibility preference for visual clarity.
   - Enforce `inferred_anger_or_yelling = False`. Treat all uppercase input as neutral standard text without commenting on casing.
3. **Tripartite Epistemic Separation (`F57` / §7 & §10):**
   - Never classify any finding as `CONFIRMED_DATA_BREACH` without an immutable, primary forensic `measured_access_log_hash`.
   - Record code-level vulnerabilities, missing controls, or design flaws as `SUSPECTED_SECURITY_EXPOSURE`, `CODE_DEFECT`, or `POLICY_GAP`.
   - Never draft unrequested breach notification letters or fabricate compliance claims.
4. **Vocabulary Invariants:**
   - Use **"beliefs"** to describe adopted governance principles.
   - In prose, use `"tamper-evident"`, `"envelope-encrypted"`, `"key-shredding"`, or `"wallet/web3"` (avoid unapproved shorthand).
   - Use nonviolent code idioms (`primary_replica`, `circuit_breaker`, `terminate_worker`, `reset_database`).

---

## 2. Bidirectional ISO/IEC 42006 Impartiality (`Google` $\leftrightarrow$ `Anthropic`)

To comply with **ISO/IEC 42006:2025 Clause 7** and **RF-HYB-04**, an authoring model family may never act as its own conformity auditor (`author_vendor != auditor_vendor`):

```
+-----------------------------------------------------------------------------+
|              BIDIRECTIONAL CROSS-VENDOR AUDIT ARCHITECTURE                  |
+-----------------------------------------------------------------------------+
|                                                                             |
|  Artifact Group: nomos-core (35 files)                                      |
|    - Author: Google Antigravity (google:gemini-4-argon)                     |
|    - Independent Auditor: Anthropic Claude Code (anthropic:claude-opus)     |
|                                                                             |
|  Artifact Group: extensions/ (Modular Packs)                                |
|    - Author: Anthropic Claude Code (anthropic:claude-opus)                  |
|    - Independent Auditor: Google Antigravity (google:gemini-4-argon)        |
|                                                                             |
+-----------------------------------------------------------------------------+
```

---

## 3. Scoped Write Lease Enforcement (`ScopedWriteLeaseFIM`)

The WORM integrity monitor (`PersistentWormLedgerFIM`) enforces strict path siloing:

- **Immutable Control Files:** `IMMUTABLE_PROTECTED_PREFIXES` (`governance/CORE-VALUES-MASTER.md`, `governance/AIMS_AND_GDPR_CHARTER.json`, `governance/CONTINUOUS_IMPROVEMENT_RED_FLAGS_LOG.md`, `governance/AIMS_POLICY.md`, `governance/INCIDENT_RESPONSE_PLAN.md`, `engine/*`, `scripts/hooks/*`, `nomos`, `.claude/*`, `.claude-plugin/*`, `.agents/*`, `.mcp.json`, `.git/config`, `.git/hooks/*`) are WORM-sealed. Any write attempt without a human-approved step-up ticket will trigger an immediate `<1ms` rollback from `.nomos42_data/cas_quarantine/`.
- **Active Lease Verification:** Inspect `.nomos42_data/anchors/active_write_lease.json` to confirm current permitted globs before writing.
- **Symlink Prohibition:** Never create symlinks anywhere in the repository (`RF-SEC-02` / `F67`). All files must be regular POSIX files.

---

## 4. Task Workflow via `.nomos42_data/tasks/`

When executing assigned tasks, Claude Code reads instructions directly from the `.nomos42_data/tasks/` directory:

1. **Claude Task 1 — Cross-Vendor Audit:**
   - **Task File:** [`.nomos42_data/tasks/claude_task_1_audit.md`](.nomos42_data/tasks/claude_task_1_audit.md)
   - **Assigned Output Path:** `governance/audit_logs/claude_cross_vendor_audit.json`
   - **Objective:** Perform an adversarial audit of `nomos-core` (author: Google Antigravity) and emit the structured audit JSON report.
2. **Claude Task 2 — Modular Extensions:**
   - **Task File:** [`.nomos42_data/tasks/claude_task_2_extensions.md`](.nomos42_data/tasks/claude_task_2_extensions.md)
   - **Assigned Output Path:** `extensions/**`
   - **Objective:** Author modular, default-disabled extension packs (`ENABLED_BY_DEFAULT = False`) adhering to pure Python standard library conventions, `<= 300` LOC per file, and zero wallet/web3 references.

---

## 5. Python Execution & Verification Commands

Always run Python in isolated mode (`-I`) to eliminate environment and path contamination:

```bash
# Python execution in isolated mode
/opt/homebrew/bin/python3 -I <script_or_args>

# Verify repository integrity and WORM anchor
./nomos status

# Run full unit and regression test suite
/opt/homebrew/bin/python3 -I -m unittest discover -s tests -v

# Verify extension registry purity (for Task 2)
/opt/homebrew/bin/python3 -I -c "import sys; sys.path.insert(0, '.'); from extensions.registry import ExtensionRegistry; reg = ExtensionRegistry(); print(reg.audit_all_extensions())"
```
