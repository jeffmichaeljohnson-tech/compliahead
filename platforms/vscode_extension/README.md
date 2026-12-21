# CompliAhead — AI Compliance Check & Publish Gate

Local project diagnostics, tamper-evident WORM status bar, Compliance Studio sidebar, and `@compliance` chat participant for VS Code, Cursor, Windsurf, and Antigravity IDE.

## Setup

Install the CompliAhead CLI outside the workspace you intend to check. Ensure the editor can find `compliahead` on its PATH, then install the extension and open a trusted project. The extension runs installed executables directly and uses isolated Python (`-I`) for the repository wrapper.

Review your editor’s data settings before using chat. The host may process inputs and results remotely. See the [privacy notice](https://compliahead.org/privacy) and [terms](https://compliahead.org/terms).

## Features
- **Sidebar Compliance Studio (`compliahead.studioView`):** Verify WORM ledger status, run the 7-gate publish readiness blocker, toggle `ALL CAPS` visual clarity mode, and vet candidate brand names across Class 9/42 IPA phonetics.
- **Chat Participant (`@compliance`):** Invoke `/gaps`, `/check`, and `/trademark <CandidateName>` directly from IDE chat.
- **Workspace Trust Boundary:** CLI execution and automatic on-save diagnostics require a trusted workspace.
