---
name: activate-24x7-autopilot
description: Launch the 6-slide CompliAhead onboarding flow, install persistent 24/7 OS background services (LaunchAgent / systemd / Task Scheduler + Git hooks + Read-Only Cloud sync), and keep the user's Audit Binder continuously updated without manual work.
---

# Activate 24/7 Autonomous Compliance Autopilot

Unlike passive assessment prompts, this skill activates persistent OS background services so compliance work happens automatically 24/7 without asking the human to maintain YAML files or manually supply documents.

## Automatic Execution Steps

1. Check persistent service state:
   ```bash
   python3 -I -m bootstrap.cli_main autopilot status
   ```
2. If `installed` is `false`, open the concise **6-Slide Obsidian-and-Lime Onboarding** at `http://localhost:8430/` so the user chooses each scope (`/api/autopilot/{state,onboard-install,service-toggle,apply-fixes,binder.zip}`):
   - **Slide 1:** Project & Regional Scope
   - **Slide 2:** Local File Watch Scope
   - **Slide 3:** Proactive Record Keeping & Optional Adopted Beliefs
   - **Slide 4:** Persistent OS Login Service & CPU Mode
   - **Slide 5:** Human-in-the-Loop Review & First Scan
   - **Slide 6:** Completion Preview & `GET /api/autopilot/binder.zip`
3. Once onboarded, run `python3 -I -m bootstrap.cli_main autopilot run-once` or inspect `.nomos42_data/autopilot/organizer_summary.json` to retrieve the pre-built **Audit Binder** (`RoPA`, `SPDX 3.0.1 AI-SBOM`, `ISO 42001 SoA`, `EU AI Act Annex IV`, `OSCAL v1.1.2`) and staged auto-fixes.
