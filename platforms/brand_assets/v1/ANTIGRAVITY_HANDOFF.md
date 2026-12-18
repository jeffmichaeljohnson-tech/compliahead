# Antigravity Packaging Handoff — CompliAhead v1.0

Drop this folder into your repository and follow these instructions to wire CompliAhead's v1.0 visual identity consistently across web, desktop, mobile, and CLI/distribution packages.

## File Inventory

* `logos/svg/` — Master vector assets (transparent icon, light/dark rounded tiles, monochrome dark/white, horizontal wordmarks, and staggered-bars motif).
* `logos/png/` — 1024x1024 high-DPI PNG renders of all icon variants.
* `app-icons/` — Pre-sized distribution icons:
  * `appstore-light-1024.png` / `appstore-dark-1024.png` (full-bleed square, no transparency—ready for Apple App Store / macOS iconset generation)
  * `icon-512.png`, `icon-192.png` (PWA / Android adaptive icons)
  * `apple-touch-icon-180.png` (iOS Home Screen)
  * `favicon.ico`, `favicon-32.png`, `favicon-16.png` (Web browser tabs)
* `tokens/` — `brand-tokens.css`, `brand-tokens.json`, and `site.webmanifest`.
* `BRAND_GUIDE.md` — Complete brand rules, color semantics, typography, and voice guidelines.

## Integration Checklist for the Packaging Session

1. **Web / `compliahead.org` (`public/`):**
   * Copy `app-icons/favicon.ico`, `favicon-16.png`, `favicon-32.png`, `apple-touch-icon-180.png`, `icon-192.png`, `icon-512.png`, and `tokens/site.webmanifest` into your public root.
   * Reference `logos/svg/compliahead-icon-transparent.svg` for `<link rel="icon" type="image/svg+xml" href="/compliahead-icon-transparent.svg">`.
   * Import `tokens/brand-tokens.css` at the top of your global stylesheet so `--ca-navy`, `--ca-cobalt`, `--ca-emerald`, `--ca-slate-mist`, and Google Fonts are globally available.
2. **Desktop / Electron / Tauri / macOS / Windows Installers:**
   * Generate `.icns` (macOS) from `app-icons/appstore-dark-1024.png` (or `logos/png/compliahead-icon-dark-1024.png` for rounded-squircle tray/dock icons).
   * Use `app-icons/favicon.ico` (contains 16–256px layers) for Windows `.exe` / installer icons.
   * Use `logos/svg/compliahead-icon-monochrome-dark.svg` and `monochrome-white.svg` for macOS menu bar / system tray template icons.
3. **Mobile / Wearable Notifications:**
   * Keep notification accent color strictly `#1D5CFF` (Signal Cobalt) for pending gates and `#10B981` (Forward Emerald) for cleared/verified states.
4. **UI Consistency Check:**
   * Verify zero legacy neon lime-green hex codes remain in CSS/Tailwind configs.
   * Verify all headings use `Plus Jakarta Sans`, UI copy uses `Inter`, and audit/license badges use `JetBrains Mono`.

Conformity: NOT CLAIMED.
