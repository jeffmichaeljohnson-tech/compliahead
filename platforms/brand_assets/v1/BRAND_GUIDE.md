# CompliAhead — Brand Guide (v1.0)

**Domain:** `https://compliahead.org`  
**Core Thesis:** Audit-ready 24/7 because non-compliant decisions are gated before execution. In exchange for lightweight observability, CompliAhead autonomously detects compliance requirements, understands the user's real-time schedule and context, and delivers super low-friction human verifications via phone or wearable.

---

## 1. Logo System

### Primary Mark: The C + Chevron
* **Meaning:** The Signal Cobalt **C** acts as the protective pre-decision gate; the Forward Emerald **chevron** represents cleared momentum and staying ahead.
* **Geometry:** Pure flat 2D Swiss vector geometry—no 3D bevels, gradients, or drop shadows—for crisp rendering from 16px browser favicons up to 1024px app store icons.
* **Clear Space:** Maintain clear space around the mark equal to at least half the stroke width of the `C`.
* **Light vs. Dark Usage:**
  * On white or Slate Mist (`#F4F7FA`) surfaces: use `compliahead-icon-transparent.svg` or `compliahead-wordmark-light.svg`.
  * On Midnight Navy (`#0F2433`) or dark UI surfaces: use `compliahead-icon-transparent.svg`, `compliahead-icon-dark.svg`, or `compliahead-wordmark-dark.svg`.
  * Single-color contexts (invoices, CLI headers, watermarks): use `compliahead-icon-monochrome-dark.svg` or `compliahead-icon-monochrome-white.svg`.

### Secondary UI Motif: Staggered Horizontal Bars
* **File:** `logos/svg/compliahead-bars-motif.svg`
* **Usage:** Use as a signature UI motif for loading animations, progress tracks, and the 3-stage workflow diagram:
  1. **Midnight Navy (`#0F2433`):** Context / Detected
  2. **Signal Cobalt (`#1D5CFF`):** Gate / Active Check
  3. **Forward Emerald (`#10B981`):** Ahead / Verified & Cleared

---

## 2. Color Palette

| Role | Name | Hex | Strict Usage Rules |
| :--- | :--- | :--- | :--- |
| **Primary Dark** | Midnight Navy | `#0F2433` | Headlines, body copy, dark-mode app tile, footers, baseline states |
| **Primary Brand** | Signal Cobalt | `#1D5CFF` | Primary CTA buttons, active links, pre-decision gate indicators, C-mark |
| **Accent / Signal** | Forward Emerald | `#10B981` | **Strictly reserved for verified/ready signals** (cleared gates, clean IP, chevron) |
| **UI Surface** | Slate Mist | `#F4F7FA` | Cards, sidebar panels, subtle dividers, code/status pills |
| **Canvas** | Pure White | `#FFFFFF` | Primary page background, generous negative space |

> **Accessibility Guardrail:** Never use neon lime green or light emerald for small body copy on white backgrounds. Always pair `#10B981` with `#0F2433` text or white pill labels at bold/medium weights.

---

## 3. Typography (Google Fonts)

* **Headings & Wordmark:** `Plus Jakarta Sans` (SemiBold 600 / Bold 700, letter-spacing `-0.02em`). For the wordmark lockup, render `CompliAhead` in Bold (`700`) with tight tracking.
* **Body & App UI:** `Inter` (Regular 400 / Medium 500 / SemiBold 600) for dashboards, checklists, and notifications.
* **Data, Codes & Audit Logs:** `JetBrains Mono` (Regular 400 / Medium 500) for license IDs, timestamps, version strings (`v1.0.0`), and status pills (`GATED · CLEAN IP`).

---

## 4. Brand Voice & Positioning (v1.0 Niche: AI-Era Creator-Builders)

* **Personality:** Calm, zero-shame, peer-level, and protective—like a sharp engineering friend who catches a license snag before launch rather than a scolding lawyer.
* **Lead Headlines:**
  * *"Build at AI speed. Stay audit-ready 24/7."*
  * *"Give it context. Get autonomy."*
  * *"Catch risky AI code before you ship."*
* **Don'ts:** No fear-mongering, no punitive surveillance framing, no cluttered stock office photography, no heavy drop shadows or glossy 3D effects.

Conformity: NOT CLAIMED.
