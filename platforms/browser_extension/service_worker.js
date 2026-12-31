"use strict";

// CompliAhead Plane-1 Browser Shadow Service Worker (Zero-Knowledge Hash-Only Ledger)
const KNOWN_AI_STUDIO_HOSTS = [
  "runwayml.com",
  "midjourney.com",
  "elevenlabs.io",
  "suno.com",
  "udio.com",
  "heygen.com",
  "sora.com",
  "pika.art",
  "leonardo.ai",
];
// The only message type the shipped content script sends; earlier type names are no longer accepted.
const PROVENANCE_MESSAGE_TYPE = "COMPLIAHEAD_PROVENANCE_EVENT";
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const SAFE_EVENT_RE = /^[A-Z0-9_]{1,48}$/;
const SAFE_DOMAIN_RE = /^[a-z0-9.-]{1,128}$/;
const MAX_RECEIPTS_STORED = 500;
const MAX_SENDER_EVENTS_PER_SEC = 20;
const MAX_SENDER_BUCKETS = 256;
const MAX_PAYLOAD_CHARS = 8192;
const MAX_FIELD_CHARS = 128;
// Generous enough for long studio URLs; a cap keeps a pathological sender URL from being parsed on every message.
const MAX_URL_CHARS = 16384;

let storageQueue = Promise.resolve();
// Insertion-ordered: the first key is the least recently reset bucket, evicted first once the cap is reached.
const senderBuckets = new Map();
const pendingDownloads = new Map();
const MAX_PENDING_DOWNLOADS = 256;

function getExtApi() {
  if (typeof browser !== "undefined" && browser && browser.runtime) {
    return browser;
  }
  if (typeof chrome !== "undefined" && chrome && chrome.runtime) {
    return chrome;
  }
  return null;
}

function parseHttpsUrl(urlStr) {
  const raw = String(urlStr || "");
  if (!raw || raw.length > MAX_URL_CHARS) {
    return null;
  }
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "https:" ? parsed : null;
  } catch (_) {
    return null;
  }
}

function classifyStudioHost(urlStr) {
  const parsed = parseHttpsUrl(urlStr);
  if (!parsed) {
    return "";
  }
  const host = parsed.hostname.toLowerCase();
  for (const studio of KNOWN_AI_STUDIO_HOSTS) {
    if (host === studio || host.endsWith("." + studio)) {
      return studio;
    }
  }
  return "";
}

function checkSenderRateLimit(senderKey, nowMs, maxPerSec) {
  const now = typeof nowMs === "number" ? nowMs : Date.now();
  const cap = typeof maxPerSec === "number" && maxPerSec >= 1 ? maxPerSec : MAX_SENDER_EVENTS_PER_SEC;
  const key = String(senderKey || "global").slice(0, MAX_FIELD_CHARS);
  let entry = senderBuckets.get(key);
  if (!entry || now < entry.startMs || now - entry.startMs >= 1000) {
    senderBuckets.delete(key);
    while (senderBuckets.size >= MAX_SENDER_BUCKETS) {
      senderBuckets.delete(senderBuckets.keys().next().value);
    }
    entry = { startMs: now, count: 0 };
    senderBuckets.set(key, entry);
  }
  if (entry.count >= cap) {
    return false;
  }
  entry.count += 1;
  return true;
}

function senderBucketCount() {
  return senderBuckets.size;
}

function serializedLength(value) {
  try {
    const text = JSON.stringify(value);
    return typeof text === "string" ? text.length : Infinity; // unserializable counts as oversize
  } catch (_) {
    return Infinity;
  }
}

// Accepts a message only when sender.id is a string equal to this extension's runtime.id (any string when runtime.id is
// unavailable) and every origin the browser reports (sender.url, sender.origin) is HTTPS and names the same studio.
function validateProvenanceSender(sender, runtimeId) {
  if (!sender || typeof sender !== "object") {
    return { ok: false, error: "MISSING_SENDER" };
  }
  if (typeof sender.id !== "string" || (typeof runtimeId === "string" && runtimeId && sender.id !== runtimeId)) {
    return { ok: false, error: "CROSS_EXTENSION_SENDER" };
  }
  const reported = [sender.url, sender.origin].filter((v) => v !== undefined && v !== null && v !== "");
  if (reported.length === 0) {
    return { ok: false, error: "UNTRUSTED_STUDIO_ORIGIN" };
  }
  const studios = new Set(reported.map((v) => classifyStudioHost(v)));
  if (studios.size !== 1 || studios.has("")) {
    return { ok: false, error: "UNTRUSTED_STUDIO_ORIGIN" };
  }
  const studio = studios.values().next().value;
  const tabKey = sender.tab && Number.isInteger(sender.tab.id) ? `${studio}:${sender.tab.id}` : studio;
  return { ok: true, studio, tabKey };
}

function resolveStorageLocal(storageOverride) {
  if (storageOverride && typeof storageOverride.get === "function" && typeof storageOverride.set === "function") {
    return storageOverride;
  }
  const extApi = getExtApi();
  if (extApi && extApi.storage && extApi.storage.local) {
    return extApi.storage.local;
  }
  return null;
}

function boundedField(value, fallback) {
  return typeof value === "string" || typeof value === "number" ? String(value).slice(0, MAX_FIELD_CHARS) : fallback;
}

function recordShadowProvenanceReceipt(receipt, storageOverride) {
  const rec = receipt && typeof receipt === "object" ? receipt : {};
  if (serializedLength(rec) > MAX_PAYLOAD_CHARS) {
    return Promise.reject(new RangeError("PAYLOAD_TOO_LARGE"));
  }
  const rawEvent = boundedField(rec.event_type, "WEB_MEDIA_CAPTURE").toUpperCase();
  const rawDomain = boundedField(rec.studio_domain, "unknown").toLowerCase();
  const rawSha = boundedField(rec.sha256_hex, "").trim();
  const rawLen = Number(rec.byte_length || 0);

  const safeReceipt = {
    event_type: SAFE_EVENT_RE.test(rawEvent) ? rawEvent : "WEB_MEDIA_CAPTURE",
    studio_domain: SAFE_DOMAIN_RE.test(rawDomain) ? rawDomain : "unknown",
    sha256_hex: SHA256_HEX_RE.test(rawSha) ? rawSha.toLowerCase() : "",
    byte_length: Number.isFinite(rawLen) && rawLen >= 0 ? Math.min(Math.floor(rawLen), Number.MAX_SAFE_INTEGER) : 0,
    zero_raw_pixels_transmitted: true,
    recorded_at_ms: Date.now(),
  };

  const localStore = resolveStorageLocal(storageOverride);
  if (!localStore) {
    return Promise.resolve(safeReceipt);
  }

  const writeOp = storageQueue.then(async () => {
    const existing = await localStore.get({ nomos42_plane1_receipts: [] });
    const list = Array.isArray(existing && existing.nomos42_plane1_receipts)
      ? existing.nomos42_plane1_receipts.slice()
      : [];
    list.push(safeReceipt);
    while (list.length > MAX_RECEIPTS_STORED) {
      list.shift();
    }
    await localStore.set({ nomos42_plane1_receipts: list });
    return safeReceipt;
  });
  storageQueue = writeOp.catch(() => {});
  return writeOp;
}

function handleProvenanceMessage(msg, sender, runtimeId, sendResponse) {
  if (!msg || typeof msg !== "object" || msg.type !== PROVENANCE_MESSAGE_TYPE) {
    return false;
  }
  const verdict = validateProvenanceSender(sender, runtimeId);
  if (!verdict.ok) {
    sendResponse({ ok: false, error: verdict.error });
    return false;
  }
  // Rate limit first, so a flood of oversized messages is throttled before any of them is serialized.
  if (!checkSenderRateLimit(verdict.tabKey)) {
    sendResponse({ ok: false, error: "RATE_LIMIT_EXCEEDED" });
    return false;
  }
  if (serializedLength(msg) > MAX_PAYLOAD_CHARS) {
    sendResponse({ ok: false, error: "PAYLOAD_TOO_LARGE" });
    return false;
  }
  recordShadowProvenanceReceipt({
    event_type: msg.event_type,
    studio_domain: verdict.studio,
    sha256_hex: msg.sha256_hex,
    byte_length: msg.byte_length,
  })
    .then((saved) => sendResponse({ ok: true, receipt: saved }))
    .catch(() => sendResponse({ ok: false, error: "STORAGE_WRITE_FAILED" }));
  return true;
}

// A download counts when its final URL or URL is an HTTPS/blob: studio URL; non-HTTPS/non-blob URLs never fall back to referrer.
function classifyDownloadStudio(item) {
  const it = item && typeof item === "object" ? item : {};
  for (const raw of [it.finalUrl, it.url]) {
    const text = String(raw || "");
    if (!text) continue;
    const target = text.startsWith("blob:") ? text.slice(5) : text;
    if (!target.startsWith("https://")) return "";
    const studio = classifyStudioHost(target);
    if (studio) return studio;
  }
  return classifyStudioHost(String(it.referrer || ""));
}

function backfillDownloadByteLength(downloadId, finalBytes) {
  const meta = pendingDownloads.get(downloadId);
  if (!meta) return Promise.resolve(false);
  pendingDownloads.delete(downloadId);
  const cleanBytes = Number.isFinite(finalBytes) && finalBytes > 0 ? Math.min(Math.floor(finalBytes), Number.MAX_SAFE_INTEGER) : 0;
  if (cleanBytes <= 0) return Promise.resolve(false);
  const localStore = resolveStorageLocal();
  if (!localStore) return Promise.resolve(false);
  const op = storageQueue.then(async () => {
    const existing = await localStore.get({ nomos42_plane1_receipts: [] });
    const list = Array.isArray(existing && existing.nomos42_plane1_receipts) ? existing.nomos42_plane1_receipts.slice() : [];
    const idx = list.findIndex((r) => r && r.event_type === "AI_STUDIO_DOWNLOAD_INTERCEPTED" && r.studio_domain === meta.studio && r.recorded_at_ms === meta.recordedAtMs);
    if (idx < 0 || list[idx].byte_length > 0) return false;
    list[idx] = { ...list[idx], byte_length: cleanBytes };
    await localStore.set({ nomos42_plane1_receipts: list });
    return true;
  });
  storageQueue = op.catch(() => {});
  return op;
}

const activeExtApi = getExtApi();
if (activeExtApi && activeExtApi.runtime && activeExtApi.runtime.onMessage) {
  activeExtApi.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!activeExtApi.runtime.id) {
      sendResponse({ ok: false, error: "CROSS_EXTENSION_SENDER" });
      return false;
    }
    return handleProvenanceMessage(msg, sender, activeExtApi.runtime.id, sendResponse);
  });
}

if (activeExtApi && activeExtApi.downloads && activeExtApi.downloads.onCreated) {
  activeExtApi.downloads.onCreated.addListener((item) => {
    const studio = classifyDownloadStudio(item);
    if (studio && checkSenderRateLimit(`download:${studio}`)) {
      const initialBytes = Math.max(0, Number(item && item.totalBytes) || 0);
      recordShadowProvenanceReceipt({
        event_type: "AI_STUDIO_DOWNLOAD_INTERCEPTED",
        studio_domain: studio,
        sha256_hex: "",
        byte_length: initialBytes,
      })
        .then((saved) => {
          if (initialBytes === 0 && item && Number.isInteger(item.id) && activeExtApi.downloads.onChanged && typeof activeExtApi.downloads.search === "function") {
            while (pendingDownloads.size >= MAX_PENDING_DOWNLOADS) {
              pendingDownloads.delete(pendingDownloads.keys().next().value);
            }
            pendingDownloads.set(item.id, { studio, recordedAtMs: saved.recorded_at_ms });
          }
        })
        .catch(() => {});
    }
  });
}

if (activeExtApi && activeExtApi.downloads && activeExtApi.downloads.onChanged && typeof activeExtApi.downloads.search === "function") {
  activeExtApi.downloads.onChanged.addListener((delta) => {
    if (!delta || !Number.isInteger(delta.id) || !pendingDownloads.has(delta.id)) return;
    if (delta.state && delta.state.current === "interrupted") {
      pendingDownloads.delete(delta.id);
      return;
    }
    if (delta.state && delta.state.current === "complete") {
      activeExtApi.downloads.search({ id: delta.id }, (items) => {
        const hit = Array.isArray(items) && items[0];
        const size = hit ? Number(hit.fileSize > 0 ? hit.fileSize : hit.totalBytes) || 0 : 0;
        backfillDownloadByteLength(delta.id, size).catch(() => {});
      });
    }
  });
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    classifyStudioHost,
    classifyDownloadStudio,
    checkSenderRateLimit,
    recordShadowProvenanceReceipt,
    KNOWN_AI_STUDIO_HOSTS,
    validateProvenanceSender,
    handleProvenanceMessage,
    senderBucketCount,
    MAX_SENDER_BUCKETS,
    MAX_PAYLOAD_CHARS,
  };
}
