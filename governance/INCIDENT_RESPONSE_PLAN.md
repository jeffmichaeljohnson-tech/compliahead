# Nomos-42 Incident Response, Epistemic Breach Triage & CAS Rollback Plan

**Document ID:** `NOMOS-IRP-001`  
**Version:** `22.0.0`  
**Standards Bound:** ISO/IEC 42001 Cl. 8.4 & Cl. 10.1, EU AI Act Art. 73, GDPR Art. 33 & Art. 34, NIST AI RMF `MANAGE 4.1`, `CORE-VALUES-MASTER.md` §7 & §10 (`F57` Epistemic Gate)

---

## 1. Automated Containment & Sub-Millisecond Self-Healing
1. **WORM File Integrity Monitoring (`PersistentWormLedgerFIM`):**
   - Protected control files (`governance/*`, `.git/config`, `.git/hooks/*`, `.claude/*`, `.agents/*`, `.mcp.json`, and `engine/*` outside authorized `ScopedWriteLeaseFIM` windows) are continuously verified against `.nomos42_data/worm_ledger.sqlite3` and `.nomos42_data/anchors/fim_anchor.json`.
   - Unauthorized file modifications, deletions, or hardlink/symlink injections trigger immediate quarantine logging (`worm_audit_events`) and atomic `<1ms` restoration from `.nomos42_data/cas_quarantine/` with inode re-binding (`RF-SEC-02`).
2. **Swarm & Resource Circuit Breakers (`IMDA-AGENT-C4` & `RF-SYS-04`):**
   - Cyclic agent handoffs, delegation depth `> 3`, token amplification `> 4.0x`, or host free disk `< 25.00 GiB` immediately halt execution (`fail-closed`) before system degradation occurs.

---

## 2. Tripartite Epistemic Triage (`F57` Anti-False-Confession Protocol)
Per `CORE-VALUES-MASTER.md` §7 & §10, `Nomos-42` strictly prohibits speculative or alarmist breach confessions without primary forensic proof:
1. **`VERIFIED_PRIMARY_FACT` (`CONFIRMED_DATA_BREACH`):** Declared **only** when corroborated by a verified `measured_access_log_hash`, egress packet capture, or WORM tamper proof showing unauthorized exfiltration or modification.
2. **`BOUNDED_INFERENCE` (`SUSPECTED_SECURITY_EXPOSURE`):** Logged when a vulnerability, misconfiguration, or anomalous tool attempt is blocked or detected without confirmed unauthorized data access.
3. **`UNVERIFIED_HYPOTHESIS`:** Quarantined for human investigation; never reported externally as a confirmed breach.

---

## 3. Statutory Notification Timelines (When Triggered by `VERIFIED_PRIMARY_FACT`)
| Regulation / Clause | Trigger Condition | Statutory Reporting Deadline | Generated Evidence Artifact |
| :--- | :--- | :--- | :--- |
| **EU AI Act Art. 73(4)** | Widespread infringement or critical infrastructure disruption | **<= 2 calendar days** | `./nomos export --format eu-art73` |
| **GDPR Art. 33 / Art. 34** | Confirmed personal data breach (`measured_access_log_hash` required) | **<= 72 hours** to Supervisory Authority | `./nomos export --format gdpr-art33` |
| **EU AI Act Art. 73(3)** | Serious incident resulting in death of a person | **<= 10 calendar days** | `./nomos export --format eu-art73` |
| **EU AI Act Art. 73(2)** | General serious AI incident affecting fundamental rights/safety | **<= 15 calendar days** | `./nomos export --format eu-art73` |

---

## 4. Recovery & Post-Incident Continual Improvement (ISO/IEC 42001 Cl. 10.1 & 10.2)
1. Run `./nomos status --heal` to verify the full RFC 6962 binary Merkle chain (`seq_no=1..N`) and restore any drifted workspace files from CAS.
2. Record root-cause coordinates (file SHA-256, inode, line/byte offsets, reproduction test) in `governance/CONTINUOUS_IMPROVEMENT_RED_FLAGS_LOG.md`.
3. Add a deterministic regression test to `tests/test_nomos42_suite.py` and seal a new WORM checkpoint.
