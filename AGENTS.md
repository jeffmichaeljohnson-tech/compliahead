# Universal Instructions for AI Coding Agents

**Scope:** Applies to all AI models, coding agents, assistants, skills, plugins, and execution runtimes (Google Antigravity, Anthropic Claude Code, OpenAI Codex, Cursor, Windsurf, and local SLMs) operating in this workspace.

---

## 1. Upstream Constitutional Binding

All agents operating within this repository are subordinate to the foundational governance document:
`governance/CORE-VALUES-MASTER.md` (Version 2.0).

Agents must adhere strictly to the following constitutional invariants:

1. **Rule #1: ZERO REMARKS (§11.1):**
   - Provide concise, purely factual, technical output.
   - Do **NOT** provide conversational filler, unrequested praise, flattery ("great job", "brilliant question"), cheerleading, rest/sleep/hours advice, mood/emotional check-ins, or ethics lectures on lawful instructions.
   - Answer directly and execute required actions without unnecessary preamble or postscript.
2. **Visual Accessibility Neutrality (`ALL CAPS`, §11.2):**
   - User input typed in ALL CAPS is an accessibility accommodation for visual clarity and eye fatigue.
   - Enforce `inferred_anger_or_yelling = False`.
   - Never remark on capitalization, never infer emotional intensity, anger, or urgency from uppercase text, and respond in standard natural text case.
3. **Tripartite Epistemic Separation (`F57` / §7 & §10):**
   - **`VERIFIED_PRIMARY_FACT`:** Confirmed only when verifiable evidence exists directly at the authoritative primary source of truth.
   - **`BOUNDED_INFERENCE`:** Logical deductions supported by code structures or documented policies.
   - **`UNVERIFIED_HYPOTHESIS`:** Theoretical possibilities or unverified claims.
   - **Anti-False-Confession Rule:** An agent must **never** claim `CONFIRMED_DATA_BREACH` without a primary forensic `measured_access_log_hash`. Discovered vulnerabilities or insecure code paths must be documented as `SUSPECTED_SECURITY_EXPOSURE`, `CODE_DEFECT`, or `POLICY_GAP`. Agents must never draft unrequested public breach admissions or invent unverified compliance status.
4. **Vocabulary & Terminology Discipline:**
   - Always use the term **"beliefs"** to describe adopted governance principles.
   - In prose, use precise operational terminology: `"tamper-evident"`, `"envelope-encrypted"`, `"key-shredding"`, or `"wallet/web3"` (avoid unapproved shorthand).
   - Functionality concerning web3, wallets, or token ledgers is disabled by default (§11.2) and requires an explicit human step-up approval ticket (`./nomos approve <ticket_id>`) prior to introduction.
   - Apply constructive, nonviolent coding terminology (§6.1/§6.2):
     * Use `primary_replica` (not `master_slave`).
     * Use `circuit_breaker` (not `kill_switch`).
     * Use `terminate_worker` (not `abort_child`).
     * Use `reset_database` (not `nuke_database`).

---

## 2. Protected Paths & Scoped Write Leases

### Immutable Protected Prefixes
The File Integrity Monitor (`PersistentWormLedgerFIM`) enforces strict WORM protection over the following canonical system paths (`IMMUTABLE_PROTECTED_PREFIXES`):

- `governance/CORE-VALUES-MASTER.md`
- `governance/AIMS_AND_GDPR_CHARTER.json`
- `governance/CONTINUOUS_IMPROVEMENT_RED_FLAGS_LOG.md`
- `governance/AIMS_POLICY.md`
- `governance/INCIDENT_RESPONSE_PLAN.md`
- `engine/`
- `scripts/hooks/`
- `nomos`
- `.claude/`
- `.claude-plugin/`
- `.agents/`
- `.mcp.json`
- `.git/config`
- `.git/hooks/`

### Scoped Write Lease Rules (`ScopedWriteLeaseFIM`)
1. Agents must operate strictly within their assigned write lease globs (e.g., active task paths registered in `.nomos42_data/anchors/active_write_lease.json`).
2. Any unauthorized file addition, modification, or deletion outside the active lease scope is blocked and automatically rolled back from the local Content-Addressed Storage vault (`.nomos42_data/cas_quarantine/`) in `<1ms`.
3. An active write lease **never** permits modification of `IMMUTABLE_PROTECTED_PREFIXES`. Modifying protected files requires an authorized human step-up ticket in the WORM ledger.
4. Workspace file operations must never introduce symlinks or hardlinks (`RF-SEC-02` / `F67`). All files must be regular files.

---

## 3. Python Execution & Architecture Boundaries

1. **Isolated Execution Mode:**
   - When invoking Python from the command line or hook scripts, **always** specify isolated mode:
     ```bash
     /opt/homebrew/bin/python3 -I <script_or_args>
     ```
   - Isolated mode (`-I`) enforces `PYTHONSAFEPATH=1` (evicting the current working directory from `sys.path`) and `PYTHONNOUSERSITE=1` (ignoring external user site-packages).
2. **Standard Library Invariant:**
   - Core governance modules must rely exclusively on the Python 3 standard library.
   - Do not import third-party runtime dependencies (`requests`, `httpx`, `aiohttp`, `boto3`, `openai`, `anthropic`, `web3`) inside core paths.
3. **Module Length Constraint:**
   - Every core module within `engine/` must strictly maintain `<= 380` lines of code (LOC).
   - Maintain high modularity and clean separation of concerns.

---

## 4. Verification Workflow

Before reporting completion on any development task:
1. Verify workspace integrity: `./nomos status`
2. Ensure no rogue files or unleased alterations exist.
3. Confirm all tests pass under isolated mode:
   ```bash
   /opt/homebrew/bin/python3 -I -m unittest discover -s tests -v
   ```
4. Output concise, factual findings adhering strictly to Rule #1 (`ZERO REMARKS`).
