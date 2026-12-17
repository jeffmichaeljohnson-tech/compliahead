"use strict";

const STUDIO_DOMAINS = [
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
const PROTECTED_TAB_LABEL = "Protected / Restricted Tab";
const IDLE_TAB_LABEL = "Standard Tab (Idle)";
const MAX_RENDERED_RECEIPTS = 25;

function getExtApi() {
  if (typeof browser !== "undefined" && browser.storage) {
    return browser;
  }
  if (typeof chrome !== "undefined" && chrome.storage) {
    return chrome;
  }
  return null;
}

// Returns null for anything that is not an HTTPS URL (plaintext, javascript:, data:, file:, chrome:, unparsable),
// "" for an HTTPS URL outside the studio list, and the studio domain otherwise.
function detectStudioFromUrl(rawUrl) {
  const urlStr = String(rawUrl || "").trim();
  if (!urlStr) {
    return null;
  }
  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch (_) {
    return null;
  }
  if (parsed.protocol !== "https:") {
    return null;
  }
  const host = parsed.hostname.toLowerCase();
  for (const studio of STUDIO_DOMAINS) {
    if (host === studio || host.endsWith("." + studio)) {
      return studio;
    }
  }
  return "";
}

function classifyTabDisplayLabel(rawUrl) {
  const studio = detectStudioFromUrl(rawUrl);
  if (studio === null) {
    return PROTECTED_TAB_LABEL;
  }
  return studio || IDLE_TAB_LABEL;
}

function formatReceiptSummary(rec) {
  const r = rec && typeof rec === "object" ? rec : {};
  const evt = String(r.event_type || "CAPTURE").slice(0, 32);
  const dom = String(r.studio_domain || "local").slice(0, 48);
  const sha = String(r.sha256_hex || "").slice(0, 64);
  const shortSha = sha.length >= 12 ? sha.slice(0, 12) + "..." : "metadata-only";
  return `${evt} | ${dom} | ${shortSha}`;
}

function normalizeReceipts(raw) {
  return Array.isArray(raw) ? raw.filter((item) => item && typeof item === "object") : [];
}

async function readStoredReceipts(extApi) {
  if (!extApi || !extApi.storage || !extApi.storage.local) {
    return [];
  }
  const res = await extApi.storage.local.get({ nomos42_plane1_receipts: [] });
  return normalizeReceipts(res && res.nomos42_plane1_receipts);
}

// Builds list items with createElement + textContent only; renders at most MAX_RENDERED_RECEIPTS, newest first.
function renderReceiptItems(doc, listEl, countEl, receipts) {
  const items = normalizeReceipts(receipts);
  if (countEl) {
    countEl.textContent = String(items.length);
  }
  if (!listEl || !doc) {
    return 0;
  }
  while (listEl.firstChild) {
    listEl.removeChild(listEl.firstChild);
  }
  if (items.length === 0) {
    const emptyLi = doc.createElement("li");
    emptyLi.className = "receipt-item";
    emptyLi.textContent = "No AI media generation digests recorded in this session.";
    listEl.appendChild(emptyLi);
    return 0;
  }
  const recent = items.slice(-MAX_RENDERED_RECEIPTS).reverse();
  for (const item of recent) {
    const li = doc.createElement("li");
    li.className = "receipt-item";
    li.textContent = formatReceiptSummary(item);
    listEl.appendChild(li);
  }
  return recent.length;
}

function announceStatus(statusEl, message) {
  if (statusEl) {
    statusEl.textContent = String(message || "").slice(0, 160);
  }
}

async function initPopupUi(doc) {
  if (!doc) {
    return;
  }
  const extApi = getExtApi();
  const listEl = doc.getElementById("receiptList");
  const countEl = doc.getElementById("receiptCount");
  const hostEl = doc.getElementById("detectedStudioHost");
  const statusEl = doc.getElementById("popupStatus");
  const capsBtn = doc.getElementById("btnPopupCaps");
  const exportBtn = doc.getElementById("btnExportReceipts");
  const clearBtn = doc.getElementById("btnClearReceipts");

  if (capsBtn) {
    capsBtn.addEventListener("click", () => {
      const active = doc.body.classList.toggle("all-caps-mode");
      capsBtn.setAttribute("aria-pressed", active ? "true" : "false");
    });
  }

  if (extApi && extApi.tabs && typeof extApi.tabs.query === "function" && hostEl) {
    try {
      const tabs = await extApi.tabs.query({ active: true, currentWindow: true });
      const currentUrl = tabs && tabs[0] && tabs[0].url ? tabs[0].url : "";
      hostEl.textContent = classifyTabDisplayLabel(currentUrl);
    } catch (_) {
      hostEl.textContent = PROTECTED_TAB_LABEL;
    }
  }

  const refresh = async () => {
    const receipts = await readStoredReceipts(extApi);
    const shown = renderReceiptItems(doc, listEl, countEl, receipts);
    announceStatus(statusEl, `Showing ${shown} of ${receipts.length} local receipts.`);
    return receipts;
  };

  if (clearBtn) {
    clearBtn.addEventListener("click", async () => {
      if (extApi && extApi.storage && extApi.storage.local) {
        await extApi.storage.local.set({ nomos42_plane1_receipts: [] });
      }
      await refresh();
      announceStatus(statusEl, "Local receipts cleared.");
    });
  }

  if (exportBtn) {
    exportBtn.addEventListener("click", async () => {
      const receipts = await refresh();
      const payload = JSON.stringify(
        {
          schema: "compliahead.plane1.provenance.v23",
          zero_raw_pixels_transmitted: true,
          receipts,
        },
        null,
        2
      );
      if (typeof Blob !== "undefined" && typeof URL !== "undefined" && typeof URL.createObjectURL === "function") {
        const blob = new Blob([payload], { type: "application/json" });
        const blobUrl = URL.createObjectURL(blob);
        const anchor = doc.createElement("a");
        anchor.href = blobUrl;
        anchor.download = "compliahead-provenance-receipts.json";
        anchor.click();
        setTimeout(() => {
          URL.revokeObjectURL(blobUrl);
        }, 1000);
        announceStatus(statusEl, `Exported ${receipts.length} receipts to a local JSON file.`);
      }
    });
  }

  await refresh();
}

if (typeof document !== "undefined") {
  document.addEventListener("DOMContentLoaded", () => {
    initPopupUi(document);
  });
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    detectStudioFromUrl,
    classifyTabDisplayLabel,
    formatReceiptSummary,
    renderReceiptItems,
    initPopupUi,
    STUDIO_DOMAINS,
    MAX_RENDERED_RECEIPTS,
  };
}
