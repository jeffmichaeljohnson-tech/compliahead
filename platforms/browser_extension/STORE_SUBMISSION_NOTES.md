# CompliAhead MV3 Extension: Store Reviewer Notes (Chrome Web Store and Mozilla AMO)

Applies to `manifest.chrome.json`, `manifest.firefox.json` and `manifest.json` in this folder (version 23.17.1).
The `tests/test_v1_wave2_lane3_catb_stores_and_windsurf.py` suite checks that every permission named below matches
the manifests, so this file cannot silently drift from what is shipped.

## Single purpose

Keep the latest 500 media receipts on this device. Supported media events can include playback and previews.
Receipts contain a studio domain, time, event type and available size. Media buffers get a SHA-256 hash.
Downloads get metadata only. A receipt cannot prove authorship, rights or authenticity.
The popup reads the most recent 25, exports all saved receipts to JSON or clears the list. Exports remain separate.

## Permissions and why each is needed

| Permission | Used by | Justification |
| --- | --- | --- |
| `storage` | `service_worker.js`, `popup.js` | Holds the receipt list in `storage.local`; the popup reads and clears it. |
| `downloads` | `service_worker.js` (`downloads.onCreated`) | Checks new downloads across sites locally by URL or referrer. Keeps metadata only for supported studios. No file contents are read. |
| `activeTab` | `popup.js` (`tabs.query`) | Labels the active tab's host in the popup when the user opens it. |

- `host_permissions`: none declared.
- Content scripts (`content_mse_canvas_hook.js`, `page_mse_canvas_interceptor.js`) run only on the nine listed studio
  origins (HTTPS only): runwayml.com, midjourney.com, elevenlabs.io, suno.com, udio.com, heygen.com, sora.com,
  pika.art, leonardo.ai and their subdomains. They hash media buffers in the page and post the hash to the extension.
  Raw pixels, audio, video and prompts are not copied out of the page.

## Network and data handling

- Extension-page CSP: `default-src 'none'; script-src 'self'; ... connect-src 'none'; object-src 'none'`.
  Extension pages cannot open network connections.
- No remote code, no `eval`, no third-party libraries, no analytics, zero telemetry.
- The popup has three links to the user's own local CompliAhead Command Center (`localhost:8432`) and one
  `compliahead://studio` link that asks the browser to hand off to the locally installed CompliAhead desktop app. Each
  opens only when clicked.
- No data is sent to the developer or any third party. Firefox: `data_collection_permissions.required = ["none"]`.

## Icons

- `icons/icon16.png`, `icons/icon32.png`, `icons/icon48.png` and `icons/icon128.png` (RGBA PNG, square, sizes match the
  file names) are listed in both the top-level `icons` key and `action.default_icon`, so the toolbar button has a 16 px
  and a 32 px (HiDPI) image. All four are generated deterministically by `build_manifests.py`.

## Review aids

- Source is plain JavaScript (no bundler, no minification); the uploaded ZIP is built deterministically by
  `scripts/build_extension_archives.py` (`build_browser_mv3_archives`).
- Conformity: NOT CLAIMED. The extension records provenance hashes; it does not certify compliance with any standard or law.

## Manifest Permission & Content-Script Justification Matrix (Verified Against `manifest.json` & `manifest.firefox.json`)

- **`permissions` (`["storage", "downloads", "activeTab"]`) & Zero `host_permissions`:**
  - `storage`: Holds the receipt list (`nomos42_plane1_receipts`, newest 500 kept) in `chrome.storage.local` / `browser.storage.local`; no `storage.sync`.
  - `downloads`: `service_worker.js` listens to `downloads.onCreated` and records a metadata-only receipt (studio domain and byte count) when the download's final URL, URL or referrer is an HTTPS page on one of the nine studio domains; a `blob:` URL counts by the origin that created it. It does not read file contents or store the URL. The popup's "Export JSON" button saves through a local `blob:` link and does not use this permission.
  - `activeTab`: The popup reads the active tab's URL only when the user opens it, to label the tab. No tab history is read and no `<all_urls>` host permission is requested.
- **`content_scripts` (`document_start`, `ISOLATED` + `MAIN` Execution Worlds Across 9 AI Media Domains):**
  - `content_mse_canvas_hook.js` (`ISOLATED` world) and `page_mse_canvas_interceptor.js` (`"world": "MAIN"`) run only on the 9 listed studio domains (`runwayml.com`, `midjourney.com`, `elevenlabs.io`, `suno.com`, `udio.com`, `heygen.com`, `sora.com`, `pika.art`, `leonardo.ai`). The MAIN-world script computes a SHA-256 digest of canvas, OffscreenCanvas and MSE buffers in the page; the ISOLATED-world script relays only the digest, byte length, event type and page origin to the service worker.
- **Zero-Telemetry CSP & Engine Floor:**
  - Extension pages enforce `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';` (the exact `content_security_policy.extension_pages` value in all three manifests).
  - `manifest.firefox.json` sets `browser_specific_settings.gecko.strict_min_version = "140.0"` and `data_collection_permissions.required = ["none"]`.

## Origin, Sender and Payload Limits (v23.16.2 hardening)

These limits are enforced in the shipped JavaScript. Each one below is exercised by
`tests/test_v1_w5_lane4_mv3_and_ci_workflows.py`, which runs the scripts under Node with stubbed browser APIs. Use offline fixtures to exercise both script worlds, sender details and blob downloads in Chrome. Test Firefox separately.

- **Four MAIN-world events.** `CANVAS_TO_BLOB`, `CANVAS_TO_DATA_URL`, `OFFSCREEN_CANVAS_CONVERT_TO_BLOB`, and
  `MSE_SOURCEBUFFER_APPEND` are hashed in-page (up to 16 MiB for canvas/offscreen exports and 64 KiB for MSE appends)
  with non-constructible WebIDL method wrappers and cross-realm brand guards; raw pixels and audio frames never leave page memory.
- **One message type.** The service worker accepts only `COMPLIAHEAD_PROVENANCE_EVENT`, the type the shipped content
  script sends; earlier type names are ignored.

- **HTTPS only.** Both content scripts install nothing unless `window.location.protocol` is `https:`. The service worker
  rejects a provenance message unless every origin the browser reports for the sender (`sender.url`, `sender.origin`) is an
  HTTPS URL on the same listed studio. The popup labels any non-HTTPS tab (plaintext, `javascript:`, `data:`, `file:`,
  browser-internal pages) as "Protected / Restricted Tab".
- **Same-extension sender.** Messages whose `sender.id` differs from this extension's `runtime.id` are rejected.
- **Same-window page messages.** The ISOLATED-world script accepts a page message only when `event.source === window` and
  `event.origin` equals the page's own HTTPS origin.
- **Size bounds.** Page-to-content-script and content-script-to-worker messages are capped at 4096 serialized characters;
  the service worker rejects any message or receipt over 8192 serialized characters and truncates string fields to 128
  characters before validation.
- **Rate limits and bounded memory.** Each page has a token bucket (10 events, refilled at 10 per second) in both scripts,
  and the MAIN-world script also enforces a per-buffer minimum interval of 1 second. Hashing runs in the background, so
  the page's own `toBlob` callback and `convertToBlob` promise are not delayed by it. The service worker allows 20 events
  per second per studio tab and keeps at most 256 sender buckets, evicting the oldest first. The rate limit runs before a
  message is serialized for the size check.
- **What a receipt does and does not show.** The digest is computed by a script running inside the studio page, so any
  script on that page can also post a digest message. A receipt records what the page reported at that time; it does not
  authenticate the media or prove where it came from.
- **No page globals.** Both content scripts run inside a closure and add no functions or flags to `window`.
- **Popup rendering.** The popup renders at most the 25 newest receipts using `createElement` and `textContent`, loads
  only `popup.css` and `popup.js` (no inline styles or scripts), and reports actions in an `aria-live="polite"` status line.
