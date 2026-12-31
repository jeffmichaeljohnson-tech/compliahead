"use strict";

// CompliAhead Plane-1 MAIN-World Canvas, OffscreenCanvas & MediaSource MSE Interceptor (`page_mse_canvas_interceptor.js`)
// Computes local SHA-256 digests in the page MAIN world with per-buffer and per-page token-bucket throttling,
// posting sanitized hash-only metadata (<= 4096 serialized chars) to the ISOLATED-world content script
// (`content_mse_canvas_hook.js`). Zero raw pixels or audio frames leave page memory.
// This file runs in the page's own world, so everything sits inside a closure: no function or flag is added to `window`.
(function () {
  const MAX_HASH_BYTES = 16 * 1024 * 1024;
  const MAX_MESSAGE_CHARS = 4096;
  const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
  const ALLOWED_EVENTS = new Set(["CANVAS_TO_BLOB", "OFFSCREEN_CANVAS_CONVERT_TO_BLOB", "MSE_SOURCEBUFFER_APPEND"]);
  const hookedWindows = typeof WeakSet !== "undefined" ? new WeakSet() : null;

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

  function isHttpsWindow(win) {
    try {
      return Boolean(win && win.location && win.location.protocol === "https:");
    } catch (_) {
      return false;
    }
  }

  // Returns the hash-only message to post, or null when the event, digest or serialized size is out of bounds.
  function buildPageReceipt(eventType, shaHex, byteLen) {
    if (!ALLOWED_EVENTS.has(eventType) || !SHA256_HEX_RE.test(String(shaHex || ""))) {
      return null;
    }
    const msg = {
      __compliahead_plane1__: true,
      event_type: eventType,
      sha256_hex: String(shaHex).toLowerCase(),
      byte_length: Number.isFinite(byteLen) && byteLen >= 0 ? Math.floor(byteLen) : 0,
    };
    let size = Infinity;
    try {
      size = JSON.stringify(msg).length;
    } catch (_) {
      return null;
    }
    return size <= MAX_MESSAGE_CHARS ? msg : null;
  }

  function installMainWorldPlane1Interceptor(win, opts) {
    if (!win || !isHttpsWindow(win) || (hookedWindows && hookedWindows.has(win))) {
      return false;
    }
    if (hookedWindows) {
      hookedWindows.add(win);
    }

    const options = opts && typeof opts === "object" ? opts : {};
    const minBufferIntervalMs =
      typeof options.minBufferIntervalMs === "number" && options.minBufferIntervalMs >= 0
        ? options.minBufferIntervalMs
        : 1000;
    const maxEventsPerSec =
      typeof options.maxEventsPerSec === "number" && options.maxEventsPerSec >= 1
        ? options.maxEventsPerSec
        : 10;
    const nowFn = typeof options.nowFn === "function" ? options.nowFn : () => Date.now();
    const pageBucket = createTokenBucket(maxEventsPerSec, maxEventsPerSec, nowFn);
    const perTargetLastMs = typeof WeakMap !== "undefined" ? new WeakMap() : null;

    function allowSample(targetObj) {
      const now = nowFn();
      const tracked = perTargetLastMs && targetObj && (typeof targetObj === "object" || typeof targetObj === "function");
      if (tracked) {
        const prev = perTargetLastMs.get(targetObj);
        if (typeof prev === "number" && now - prev < minBufferIntervalMs) {
          return false;
        }
      }
      if (!pageBucket.tryTake()) {
        return false;
      }
      if (tracked) {
        perTargetLastMs.set(targetObj, now);
      }
      return true;
    }

    async function sha256Hex(buffer) {
      const subtle =
        (win.crypto && win.crypto.subtle) ||
        (typeof crypto !== "undefined" && crypto && crypto.subtle) ||
        null;
      if (!subtle) {
        return "";
      }
      const digest = await subtle.digest("SHA-256", buffer);
      return Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
    }

    function postHashReceipt(eventType, shaHex, byteLen) {
      try {
        const origin = win.location && win.location.origin ? win.location.origin : "";
        if (!origin || origin === "null" || !isHttpsWindow(win)) {
          return false;
        }
        const msg = buildPageReceipt(eventType, shaHex, byteLen);
        if (!msg) {
          return false;
        }
        win.postMessage(msg, origin);
        return true;
      } catch (_) {
        // Never disrupt host studio media pipeline
        return false;
      }
    }

    // Never rejects: every failure is swallowed so a background digest cannot surface in the page.
    async function hashBlobAndPost(eventType, blob) {
      try {
        if (!blob || typeof blob.arrayBuffer !== "function") {
          return;
        }
        const rawSize = typeof blob.size === "number" ? blob.size : 0;
        const sampleBlob =
          rawSize > MAX_HASH_BYTES && typeof blob.slice === "function" ? blob.slice(0, MAX_HASH_BYTES) : blob;
        const buf = await sampleBlob.arrayBuffer();
        const hex = await sha256Hex(buf);
        postHashReceipt(eventType, hex, rawSize || buf.byteLength);
      } catch (_) {
        // Non-blocking provenance digest
      }
    }

    if (win.HTMLCanvasElement && win.HTMLCanvasElement.prototype && win.HTMLCanvasElement.prototype.toBlob) {
      const origToBlob = win.HTMLCanvasElement.prototype.toBlob;
      // Method shorthand keeps the wrapper non-constructible like native WebIDL methods (avoids `new` Illegal invocation).
      win.HTMLCanvasElement.prototype.toBlob = {
        toBlob(callback, type, quality) {
          if (typeof win.HTMLCanvasElement === "function" && !(this instanceof win.HTMLCanvasElement)) {
            return origToBlob.apply(this, arguments);
          }
          const shouldSample = allowSample(this);
          return origToBlob.call(
            this,
            (blob) => {
              // Hashing starts in the background; the page's callback runs at once, as it would without the hook.
              if (shouldSample) {
                hashBlobAndPost("CANVAS_TO_BLOB", blob);
              }
              if (typeof callback === "function") {
                callback(blob);
              }
            },
            type,
            quality
          );
        },
      }.toBlob;
    }

    if (win.OffscreenCanvas && win.OffscreenCanvas.prototype && win.OffscreenCanvas.prototype.convertToBlob) {
      const origConvertToBlob = win.OffscreenCanvas.prototype.convertToBlob;
      win.OffscreenCanvas.prototype.convertToBlob = {
        convertToBlob(blobOptions) {
          if (typeof win.OffscreenCanvas === "function" && !(this instanceof win.OffscreenCanvas)) {
            return origConvertToBlob.apply(this, arguments);
          }
          const shouldSample = allowSample(this);
          return Promise.resolve(origConvertToBlob.call(this, blobOptions)).then((blob) => {
            if (shouldSample) {
              hashBlobAndPost("OFFSCREEN_CANVAS_CONVERT_TO_BLOB", blob); // never delays the page's promise
            }
            return blob;
          });
        },
      }.convertToBlob;
    }

    if (win.SourceBuffer && win.SourceBuffer.prototype && win.SourceBuffer.prototype.appendBuffer) {
      const origAppend = win.SourceBuffer.prototype.appendBuffer;
      win.SourceBuffer.prototype.appendBuffer = {
        appendBuffer(source) {
          if (typeof win.SourceBuffer === "function" && !(this instanceof win.SourceBuffer)) {
            return origAppend.apply(this, arguments);
          }
          try {
            const byteLen = source ? source.byteLength || 0 : 0;
            if (byteLen >= 65536 && allowSample(this)) {
              const rawBuf = ArrayBuffer.isView(source)
                ? source.buffer.slice(source.byteOffset, source.byteOffset + Math.min(byteLen, 65536))
                : source.slice(0, Math.min(byteLen, 65536));
              sha256Hex(rawBuf)
                .then((hex) => postHashReceipt("MSE_SOURCEBUFFER_APPEND", hex, byteLen))
                .catch(() => {});
            }
          } catch (_) {
            // Non-blocking MSE provenance sampling
          }
          return origAppend.call(this, source);
        },
      }.appendBuffer;
    }

    return { allowSample, postHashReceipt };
  }

  if (typeof window !== "undefined") {
    installMainWorldPlane1Interceptor(window);
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = { installMainWorldPlane1Interceptor, createTokenBucket, buildPageReceipt, MAX_MESSAGE_CHARS };
  }
})();
