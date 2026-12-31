"use strict";

// Nomos-42 Plane-1 Content Script (ISOLATED world): relays hash-only receipts posted by `page_mse_canvas_interceptor.js`.
// Canvas, OffscreenCanvas and MSE hooks live in the MAIN-world interceptor, because prototype patches made here would only
// change this isolated world's own copies and never see the page's calls (CANVAS_TO_BLOB, OFFSCREEN_CANVAS_CONVERT_TO_BLOB,
// MSE_SOURCEBUFFER_APPEND). This script accepts a page message only from the same HTTPS window, throttles it with a
// per-page token bucket, bounds it to 4096 serialized chars and forwards only the 32-byte SHA-256 digest metadata.
// Wrapped in a closure so no helper becomes a global; helpers are exported only under CommonJS.
(function () {
  const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
  const ALLOWED_PLANE1_EVENTS = new Set([
    "CANVAS_TO_BLOB",
    "CANVAS_TO_DATA_URL",
    "OFFSCREEN_CANVAS_CONVERT_TO_BLOB",
    "MSE_SOURCEBUFFER_APPEND",
  ]);
  const MAX_MESSAGE_CHARS = 4096;
  const RUNTIME_MESSAGE_TYPE = "COMPLIAHEAD_PROVENANCE_EVENT";
  const hookedWindows = typeof WeakSet !== "undefined" ? new WeakSet() : null;

  // Token bucket: holds up to `capacity` tokens and refills at `refillPerSec`; each accepted event spends one token.
  function createTokenBucket(capacity, refillPerSec, nowFn) {
    const cap = Number.isFinite(capacity) && capacity >= 1 ? Math.floor(capacity) : 10;
    const rate = Number.isFinite(refillPerSec) && refillPerSec > 0 ? refillPerSec : cap;
    const clock = typeof nowFn === "function" ? nowFn : () => Date.now();
    let tokens = cap;
    let lastMs = clock();
    return {
      tryTake() {
        const now = clock();
        tokens = Math.min(cap, tokens + (Math.max(0, now - lastMs) / 1000) * rate);
        lastMs = now;
        if (tokens < 1) {
          return false;
        }
        tokens -= 1;
        return true;
      },
    };
  }

  function serializedLength(value) {
    try {
      const text = JSON.stringify(value);
      return typeof text === "string" ? text.length : Infinity;
    } catch (_) {
      return Infinity;
    }
  }

  function isHttpsWindow(win) {
    try {
      return Boolean(win && win.location && win.location.protocol === "https:");
    } catch (_) {
      return false;
    }
  }

  // A page message counts only if this same window posted it, from its own HTTPS origin.
  function isTrustedPageMessage(ev, win) {
    return Boolean(ev && win && ev.source === win && isHttpsWindow(win) && ev.origin === win.location.origin);
  }

  function normalizeByteLen(val) {
    const len = Number(val || 0);
    return Number.isFinite(len) && len >= 0 ? Math.floor(len) : 0;
  }

  // Returns the hash-only fields of a MAIN-world message, or null if it is oversized or malformed.
  function sanitizePagePayload(data) {
    if (!data || typeof data !== "object" || data.__compliahead_plane1__ !== true) {
      return null;
    }
    if (serializedLength(data) > MAX_MESSAGE_CHARS) {
      return null;
    }
    const eventType = typeof data.event_type === "string" ? data.event_type : "";
    const sha = typeof data.sha256_hex === "string" ? data.sha256_hex : "";
    if (!ALLOWED_PLANE1_EVENTS.has(eventType) || !SHA256_HEX_RE.test(sha)) {
      return null;
    }
    return { event_type: eventType, sha256_hex: sha.toLowerCase(), byte_length: normalizeByteLen(data.byte_length) };
  }

  // Builds the runtime message; only the page origin is sent, never the full URL with its path or query.
  function buildRuntimeReceipt(eventType, origin, sha256Hex, byteLen) {
    if (!ALLOWED_PLANE1_EVENTS.has(eventType) || !SHA256_HEX_RE.test(String(sha256Hex || ""))) {
      return null;
    }
    const msg = {
      type: RUNTIME_MESSAGE_TYPE,
      event_type: eventType,
      origin: String(origin || "").slice(0, 256),
      sha256_hex: String(sha256Hex).toLowerCase(),
      byte_length: normalizeByteLen(byteLen),
    };
    return serializedLength(msg) <= MAX_MESSAGE_CHARS ? msg : null;
  }

  function sendPlane1RuntimeReceipt(eventType, origin, sha256Hex, byteLen) {
    const msg = buildRuntimeReceipt(eventType, origin, sha256Hex, byteLen);
    if (!msg) {
      return false;
    }
    const rt =
      (typeof browser !== "undefined" && browser.runtime && browser.runtime.sendMessage ? browser.runtime : null) ||
      (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage ? chrome.runtime : null);
    if (!rt) {
      return false;
    }
    try {
      const pending = rt.sendMessage(msg);
      if (pending && typeof pending.catch === "function") {
        pending.catch(() => {});
      }
    } catch (_) {
      return false;
    }
    return true;
  }

  // Installs the page-message relay once per HTTPS window. Options: `maxEventsPerSec` (default 10) and `nowFn`.
  // The name is kept from earlier releases for compatibility; it now installs only this relay, not any media hook.
  function installPlane1Hooks(win, opts) {
    if (!win || typeof win.addEventListener !== "function" || !isHttpsWindow(win) || (hookedWindows && hookedWindows.has(win))) {
      return false;
    }
    if (hookedWindows) {
      hookedWindows.add(win);
    }
    const options = opts && typeof opts === "object" ? opts : {};
    const maxEventsPerSec =
      typeof options.maxEventsPerSec === "number" && options.maxEventsPerSec >= 1 ? options.maxEventsPerSec : 10;
    const nowFn = typeof options.nowFn === "function" ? options.nowFn : () => Date.now();
    const pageBucket = createTokenBucket(maxEventsPerSec, maxEventsPerSec, nowFn);

    win.addEventListener("message", (ev) => {
      if (!isTrustedPageMessage(ev, win) || ev.isTrusted === false || win.location.origin === "null") {
        return;
      }
      // Ignore normal page postMessage traffic before spending a token so sites cannot starve provenance receipts.
      if (!ev.data || typeof ev.data !== "object" || ev.data.__compliahead_plane1__ !== true) {
        return;
      }
      if (!pageBucket.tryTake()) {
        return;
      }
      const payload = sanitizePagePayload(ev.data);
      if (payload) {
        sendPlane1RuntimeReceipt(payload.event_type, win.location.origin, payload.sha256_hex, payload.byte_length);
      }
    });
    return true;
  }

  if (typeof window !== "undefined") {
    installPlane1Hooks(window);
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = {
      installPlane1Hooks,
      ALLOWED_PLANE1_EVENTS,
      createTokenBucket,
      isTrustedPageMessage,
      sanitizePagePayload,
      buildRuntimeReceipt,
      MAX_MESSAGE_CHARS,
    };
  }
})();
