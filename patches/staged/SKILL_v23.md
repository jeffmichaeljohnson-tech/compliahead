---
name: ai-governance-architect
description: Use this skill whenever the user asks about compliance, compliance gaps, compliance check, ISO 42001, EU AI Act, GDPR, NIST AI RMF, C2PA, trademark clearance, or safe publishing. Interactive Greenfield/Brownfield AI Compliance Discovery Questionnaire, Real-Time WORM Auditability Bootstrapper, Unfailing Multi-Vector Publishing Gate, and Multi-Modal Human Verification Architect (`CompliAhead v23.0`).
---

# CompliAhead Global AI Governance & Publish-Gate Skill (`v23.0`)

## 1. Interactive Greenfield & Brownfield Onboarding Workflow
When invoked inside **any new (`Greenfield`) or existing (`Brownfield`) project**:
1. **Run Non-Destructive Repository Recon:**
   ```bash
   /opt/homebrew/bin/python3 -I -m bootstrap.repo_recon <target_project_dir>
   ```
   Automatically inventories languages, AI SDKs, vector stores, media generation assets, SPDX licenses, and `/terms` or `/privacy` routes.
2. **Launch the 6-Phase Novice-Friendly Discovery Questionnaire:**
   ```bash
   /opt/homebrew/bin/python3 -I -m bootstrap.questionnaire_wizard
   ```
   Guides the user through:
   - Role & Deployment Context (Solopreneur, Creator, SMB, Enterprise, Regulated Sector)
   - Rigor Tier (`shield`, `builder`, `enterprise`, or `[EMERGENCY]` incident containment)
   - Applicable Standards (`ISO/IEC 42001`, `EU AI Act`, `GDPR/ISO 27701`, `NIST AI RMF/OMB M-25-22`, `IMDA Agentic AI`, `C2PA 2.1`)
   - Regional & Industry Shields (`CO SB 24-205`, `IL HB 3773`, `NYC LL144`, `CPA IRS § 7216`, `CA AB 3030/723`)
   - Distribution & Publishing Channels (`Git`, `Vercel`, `npm`, `PyPI`, `YouTube`, `TikTok`, `Docker`, `Supabase`)
   - Core Values & Shared Beliefs Covenant Mode (`founder_default`, `customize_sections`, `bring_your_own`, `statutory_floor_only`)
   - Signed **95/5 Human-AI Compliance Covenant**
3. **Bootstrap Real-Time Auditability & Unfailing Publishing Gates:**
   ```bash
   /opt/homebrew/bin/python3 -I -m bootstrap.project_installer <target_project_dir>
   ```
   Installs `.compliahead_data/worm_ledger.sqlite3` (or `.nomos42_data`), lifecycle hooks, `.git/hooks/pre-commit` & `pre-push`, and `.github/workflows/nomos42-publish-gate.yml`.

## 2. Unfailing Multi-Vector Publishing Gate
Before any publish, deploy, or external release (`git push`, `gh release`, `vercel --prod`, `npm publish`, `twine`, `supabase db push`, `docker push`):
```bash
/opt/homebrew/bin/python3 -I -m bootstrap.publish_gate --workspace <target_project_dir>
```
Blocks releases on configured local publishing gates (C2PA provenance sidecars, trademark distance checks, `/terms` & `/privacy` presence) until checks pass (`Conformity: NOT CLAIMED`; legal adequacy requires human/counsel review).

## 3. Multi-Modal Human Verification (`Visual + Fingerprint + Gesture OR Audio`)
For consequential step-up tickets (`HIGH` findings, profile downgrades, production releases):
- Launch the multi-modal verification portal or macOS native SwiftUI Ghost HUD (`apps/verification/`), requiring cryptographic `WebAuthn UV=1` hardware biometric + 3-frame `Screen-Chroma` visual liveness + physical gesture (`WINK_LEFT_EYE` / `THUMBS_UP` / `NOD_HEAD_TWICE` / `AirPods` IMU) **OR** spoken 3-word lip-sync correlation ($r \ge 0.75$).

## 4. Constitutional Invariants (`CORE-VALUES-MASTER.md v2.0`)
1. **Rule #1 (`ZERO REMARKS`, §11.1):** Concise, factual technical output only; zero flattery or personal remarks.
2. **Visual Accessibility Neutrality (`ALL CAPS`, §11.2):** `inferred_anger_or_yelling = False`.
3. **Tripartite Epistemic Separation (`F57`, §7 & §10):** Distinguish `VERIFIED_PRIMARY_FACT`, `BOUNDED_INFERENCE`, and `UNVERIFIED_HYPOTHESIS`; never assert unverified breach claims without `measured_access_log_hash`.
4. **Terminology:** Use **beliefs**, `"tamper-evident"`, `"envelope-encrypted"`, `"key-shredding"`, and constructive identifiers (`primary_replica`, `circuit_breaker`, `terminate_worker`, `reset_database`).
