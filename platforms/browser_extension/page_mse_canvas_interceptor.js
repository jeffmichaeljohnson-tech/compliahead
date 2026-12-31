"use strict";

// CompliAhead Plane-1 MAIN-World Canvas, OffscreenCanvas & MediaSource MSE Interceptor (`page_mse_canvas_interceptor.js`)
// Computes local SHA-256 digests in the page MAIN world with per-buffer and per-page token-bucket throttling,
// posting sanitized hash-only metadata (<= 4096 serialized chars) to the ISOLATED-world content script
// (`content_mse_canvas_hook.js`). Zero raw pixels or audio frames leave page memory.
// Enclosed in an IIFE so no function or flag is added to `window`; JS intrinsics are captured at startup.
(function () {
  const MAX_HASH_BYTES = 16 * 1024 * 1024;
  const MSE_SAMPLE_BYTES = 65536;
  const MAX_MESSAGE_CHARS = 4096;
  const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
  const ALLOWED_EVENTS = new Set([
    "CANVAS_TO_BLOB",
    "CANVAS_TO_DATA_URL",
    "OFFSCREEN_CANVAS_CONVERT_TO_BLOB",
    "MSE_SOURCEBUFFER_APPEND",
  ]);
  const hookedWindows = typeof WeakSet !== "undefined" ? new WeakSet() : null;

  // Capture intrinsics at document_start before hostile page scripts can tamper with prototypes.
  const fnCall = Function.prototype.call;
  const fnApply = Function.prototype.apply;
  const origObjToString = Object.prototype.toString;
  const wmGet = typeof WeakMap !== "undefined" ? WeakMap.prototype.get : null;
  const wmSet = typeof WeakMap !== "undefined" ? WeakMap.prototype.set : null;
  const wsHas = typeof WeakSet !== "undefined" ? WeakSet.prototype.has : null;
  const wsAdd = typeof WeakSet !== "undefined" ? WeakSet.prototype.add : null;
  const jsonStringify = JSON.stringify;
  const OrigUint8Array = Uint8Array;
  const OrigArrayBuffer = ArrayBuffer;
  const origIsView = ArrayBuffer.isView;
  const promiseResolve = Promise.resolve.bind(Promise);
  const promiseReject = Promise.reject.bind(Promise);
  const promiseThen = Promise.prototype.then;
  const promiseCatch = Promise.prototype.catch;
  const strSlice = String.prototype.slice;
  const strIndexOf = String.prototype.indexOf;
  const strStartsWith = String.prototype.startsWith;
  const strToLowerCase = String.prototype.toLowerCase;
  const regexTest = RegExp.prototype.test;
  const origAtob = typeof atob === "function" ? atob : null;
  const origSetTimeout = typeof setTimeout === "function" ? setTimeout : null;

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
      const text = jsonStringify(value);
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

  function isInstanceOfBrand(val, ctor, brandTag) {
    if (!val || (typeof val !== "object" && typeof val !== "function")) {
      return false;
    }
    if (typeof ctor === "function") {
      try {
        if (val instanceof ctor) return true;
      } catch (_) {}
      return fnCall.call(origObjToString, val) === brandTag;
    }
    return true;
  }

  function toHexLower(buffer) {
    const bytes = new OrigUint8Array(buffer);
    let out = "";
    for (let i = 0; i < bytes.length; i += 1) {
      const b = bytes[i];
      out += (b < 16 ? "0" : "") + b.toString(16);
    }
    return out;
  }

  function copyBufferSample(source, maxBytes) {
    if (origIsView(source)) {
      const len = Math.min(source.byteLength || 0, maxBytes);
      const srcBytes = new OrigUint8Array(source.buffer, source.byteOffset, len);
      const copy = new OrigUint8Array(len);
      copy.set(srcBytes);
      return copy.buffer;
    }
    const tag = fnCall.call(origObjToString, source);
    if (source instanceof OrigArrayBuffer || tag === "[object ArrayBuffer]" || tag === "[object SharedArrayBuffer]") {
      const len = Math.min(source.byteLength || 0, maxBytes);
      const srcBytes = new OrigUint8Array(source, 0, len);
      const copy = new OrigUint8Array(len);
      copy.set(srcBytes);
      return copy.buffer;
    }
    return null;
  }

  function decodeDataUrlSample(dataUrl, maxBytes) {
    if (!origAtob || typeof dataUrl !== "string" || !fnCall.call(strStartsWith, dataUrl, "data:")) {
      return null;
    }
    const commaIdx = fnCall.call(strIndexOf, dataUrl, ",");
    if (commaIdx < 0) return null;
    const meta = fnCall.call(strToLowerCase, fnCall.call(strSlice, dataUrl, 0, commaIdx));
    const body = fnCall.call(strSlice, dataUrl, commaIdx + 1);
    if (meta.indexOf(";base64") < 0) return null;
    const maxB64Chars = Math.ceil((maxBytes * 4) / 3) + 4;
    const truncated = body.length > maxB64Chars ? fnCall.call(strSlice, body, 0, maxB64Chars) : body;
    const cleanLen = truncated.length - (truncated.length % 4);
    const bin = origAtob(cleanLen === truncated.length ? truncated : fnCall.call(strSlice, truncated, 0, cleanLen));
    const totalApprox = Math.floor((body.length * 3) / 4) - (body.endsWith("==") ? 2 : body.endsWith("=") ? 1 : 0);
    const sampleLen = Math.min(bin.length, maxBytes);
    const out = new OrigUint8Array(sampleLen);
    for (let i = 0; i < sampleLen; i += 1) {
      out[i] = bin.charCodeAt(i) & 0xff;
    }
    return { buffer: out.buffer, byteLength: Math.max(sampleLen, totalApprox) };
  }

  // Returns the hash-only message to post, or null when the event, digest or serialized size is out of bounds.
  function buildPageReceipt(eventType, shaHex, byteLen) {
    if (!ALLOWED_EVENTS.has(eventType) || !fnCall.call(regexTest, SHA256_HEX_RE, String(shaHex || ""))) {
      return null;
    }
    const msg = {
      __compliahead_plane1__: true,
      event_type: eventType,
      sha256_hex: fnCall.call(strToLowerCase, String(shaHex)),
      byte_length: Number.isFinite(byteLen) && byteLen >= 0 ? Math.floor(byteLen) : 0,
    };
    return serializedLength(msg) <= MAX_MESSAGE_CHARS ? msg : null;
  }

  function wrapProtoMethod(win, ctorName, methodName, brandTag, makeWrapper) {
    const ctor = win[ctorName];
    const proto = ctor && ctor.prototype;
    const orig = proto && proto[methodName];
    if (typeof orig !== "function") return;
    const wrapped = makeWrapper(orig, ctor, brandTag);
    // Computed concise method shorthand keeps the wrapper non-constructible like native WebIDL methods.
    proto[methodName] = { [methodName](...args) { return fnApply.call(wrapped, this, args); } }[methodName];
  }

  function installMainWorldPlane1Interceptor(win, opts) {
    if (!win || !isHttpsWindow(win) || (hookedWindows && wsHas && fnCall.call(wsHas, hookedWindows, win))) {
      return false;
    }
    if (hookedWindows && wsAdd) {
      fnCall.call(wsAdd, hookedWindows, win);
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
      const tracked = perTargetLastMs && wmGet && wmSet && targetObj && (typeof targetObj === "object" || typeof targetObj === "function");
      if (tracked) {
        const prev = fnCall.call(wmGet, perTargetLastMs, targetObj);
        if (typeof prev === "number" && now >= prev && now - prev < minBufferIntervalMs) {
          return false;
        }
      }
      if (!pageBucket.tryTake()) {
        return false;
      }
      if (tracked) {
        fnCall.call(wmSet, perTargetLastMs, targetObj, now);
      }
      return true;
    }

    async function sha256Hex(buffer) {
      const subtle =
        (win.crypto && win.crypto.subtle) ||
        (typeof crypto !== "undefined" && crypto && crypto.subtle) ||
        null;
      if (!subtle || typeof subtle.digest !== "function") {
        return "";
      }
      const digest = await subtle.digest("SHA-256", buffer);
      return toHexLower(digest);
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
        return false;
      }
    }

    async function hashBlobAndPost(eventType, blob) {
      try {
        if (!blob || typeof blob.arrayBuffer !== "function") return;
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

    wrapProtoMethod(win, "HTMLCanvasElement", "toBlob", "[object HTMLCanvasElement]", (orig, ctor, tag) =>
      function (callback, type, quality) {
        if (!isInstanceOfBrand(this, ctor, tag) || typeof callback !== "function") {
          return fnApply.call(orig, this, arguments);
        }
        const shouldSample = allowSample(this);
        return fnCall.call(
          orig,
          this,
          (blob) => {
            if (shouldSample) hashBlobAndPost("CANVAS_TO_BLOB", blob);
            callback(blob);
          },
          type,
          quality
        );
      }
    );

    wrapProtoMethod(win, "HTMLCanvasElement", "toDataURL", "[object HTMLCanvasElement]", (orig, ctor, tag) =>
      function () {
        const result = fnApply.call(orig, this, arguments);
        if (
          isInstanceOfBrand(this, ctor, tag) &&
          typeof result === "string" &&
          origSetTimeout &&
          fnCall.call(strStartsWith, result, "data:") &&
          allowSample(this)
        ) {
          origSetTimeout(() => {
            try {
              const decoded = decodeDataUrlSample(result, MAX_HASH_BYTES);
              if (!decoded) return;
              const p = sha256Hex(decoded.buffer);
              fnCall.call(promiseCatch, fnCall.call(promiseThen, p, (hex) => {
                postHashReceipt("CANVAS_TO_DATA_URL", hex, decoded.byteLength);
              }), () => {});
            } catch (_) {}
          }, 0);
        }
        return result;
      }
    );

    wrapProtoMethod(win, "OffscreenCanvas", "convertToBlob", "[object OffscreenCanvas]", (orig, ctor, tag) =>
      function () {
        if (!isInstanceOfBrand(this, ctor, tag)) {
          return fnApply.call(orig, this, arguments);
        }
        let resultPromise;
        try {
          resultPromise = promiseResolve(fnApply.call(orig, this, arguments));
        } catch (err) {
          return promiseReject(err);
        }
        const self = this;
        return fnCall.call(promiseThen, resultPromise, (blob) => {
          if (allowSample(self)) hashBlobAndPost("OFFSCREEN_CANVAS_CONVERT_TO_BLOB", blob);
          return blob;
        });
      }
    );

    wrapProtoMethod(win, "SourceBuffer", "appendBuffer", "[object SourceBuffer]", (orig, ctor, tag) =>
      function (source) {
        const ret = fnApply.call(orig, this, arguments);
        if (!isInstanceOfBrand(this, ctor, tag)) {
          return ret;
        }
        try {
          const byteLen = source && typeof source.byteLength === "number" ? source.byteLength : 0;
          if (byteLen >= MSE_SAMPLE_BYTES) {
            const sampleBuf = copyBufferSample(source, MSE_SAMPLE_BYTES);
            if (sampleBuf && allowSample(this)) {
              const p = sha256Hex(sampleBuf);
              fnCall.call(promiseCatch, fnCall.call(promiseThen, p, (hex) => {
                postHashReceipt("MSE_SOURCEBUFFER_APPEND", hex, byteLen);
              }), () => {});
            }
          }
        } catch (_) {
          // Non-blocking MSE provenance sampling
        }
        return ret;
      }
    );

    return { allowSample, postHashReceipt };
  }

  if (typeof window !== "undefined") {
    installMainWorldPlane1Interceptor(window);
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = {
      installMainWorldPlane1Interceptor,
      createTokenBucket,
      buildPageReceipt,
      decodeDataUrlSample,
      MAX_MESSAGE_CHARS,
      MSE_SAMPLE_BYTES,
    };
  }
})();
