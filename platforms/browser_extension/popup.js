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
const COMPLIANCE_STORAGE_KEY = "compliahead_compliance_mode";
const STUDIO_PORT_STORAGE_KEY = "compliahead_studio_port";
const DEFAULT_STUDIO_PORT = 8432;
const VALID_EXT_MODES = Object.freeze(["skip", "shield", "builder", "enterprise", "emergency"]);
const EXT_MODE_LABELS = Object.freeze({
  skip: "SKIP (NOTIFY-ONLY)",
  shield: "SHIELD (TIER 1)",
  builder: "BUILDER (TIER 2)",
  enterprise: "ENTERPRISE (TIER 3)",
  emergency: "EMERGENCY (TIER 4)",
});
const MAX_RENDERED_RECEIPTS = 25;
const EVENT_LABELS = new Map([
  ["CANVAS_TO_BLOB", "Canvas"],
  ["CANVAS_TO_DATA_URL", "Canvas export"],
  ["OFFSCREEN_CANVAS_CONVERT_TO_BLOB", "Offscreen canvas"],
  ["MSE_SOURCEBUFFER_APPEND", "Media buffer"],
  ["AI_STUDIO_DOWNLOAD_INTERCEPTED", "Download"],
]);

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
  return `${EVENT_LABELS.get(evt) || evt} · ${dom} · ${shortSha}`;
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

async function readComplianceMode(extApi) {
  if (!extApi || !extApi.storage || !extApi.storage.local) {
    return "";
  }
  const res = await extApi.storage.local.get({ [COMPLIANCE_STORAGE_KEY]: "" });
  const mode = String((res && res[COMPLIANCE_STORAGE_KEY]) || "").toLowerCase();
  return VALID_EXT_MODES.includes(mode) ? mode : "";
}

function updateComplianceUi(doc, mode, receiptsCount) {
  const badgeEl = doc.getElementById("extComplianceModeBadge");
  const noticeEl = doc.getElementById("extComplianceNotice");
  if (badgeEl) badgeEl.textContent = EXT_MODE_LABELS[mode] || (mode === null ? "UNAVAILABLE" : "UNSET");
  if (noticeEl) {
    noticeEl.hidden = false;
    const reminder = receiptsCount > 0 && ["builder", "enterprise", "emergency"].includes(mode)
      ? "Review sources before publishing. " : "";
    noticeEl.textContent = reminder + "Check project rules in Studio.";
  }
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
    emptyLi.textContent = "No receipts saved in this browser.";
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

function parseValidStudioPort(raw) {
  const rawStr = String(raw ?? "").trim();
  if (!/^\d{4,5}$/.test(rawStr)) return null;
  const num = Number.parseInt(rawStr, 10);
  return Number.isInteger(num) && num >= 1024 && num <= 65535 ? num : null;
}

function setStudioLinks(doc, validPort) {
  const origin = `http://localhost:${validPort}`;
  for (const [id, href] of [
    ["openStagedFixes", `${origin}/?view=organizer`],
    ["openC2paSandbox", `${origin}/sandbox/c2pa-media`],
    ["openOsLayerGuardian", `${origin}/os-layer`],
  ]) {
    const el = doc.getElementById(id);
    if (el) el.setAttribute("href", href);
  }
}

async function setupStudioPortControls(doc, portInput, storage, statusEl) {
  const applyStudioPort = (raw) => {
    const validPort = parseValidStudioPort(raw) ?? DEFAULT_STUDIO_PORT;
    if (portInput) portInput.value = String(validPort);
    setStudioLinks(doc, validPort);
    return validPort;
  };
  if (portInput) {
    portInput.addEventListener("input", () => {
      const validPort = parseValidStudioPort(portInput.value);
      if (validPort === null) return;
      setStudioLinks(doc, validPort);
      if (storage && typeof storage.set === "function") {
        storage.set({ [STUDIO_PORT_STORAGE_KEY]: validPort }).catch(() => {});
      }
    });
    portInput.addEventListener("change", async () => {
      const validPort = applyStudioPort(portInput.value);
      if (storage && typeof storage.set === "function") {
        try {
          await storage.set({ [STUDIO_PORT_STORAGE_KEY]: validPort });
        } catch {
          announceStatus(statusEl, "Could not save Studio port preference.");
          return;
        }
      }
      announceStatus(statusEl, `Studio links updated to localhost:${validPort}.`);
    });
  }
  if (storage && typeof storage.get === "function") {
    try {
      const pRes = await storage.get({ [STUDIO_PORT_STORAGE_KEY]: DEFAULT_STUDIO_PORT });
      applyStudioPort(pRes && pRes[STUDIO_PORT_STORAGE_KEY]);
    } catch {
      applyStudioPort(DEFAULT_STUDIO_PORT);
    }
  } else {
    applyStudioPort(DEFAULT_STUDIO_PORT);
  }
}

function wireComplianceModeChooser(promptEl, changeModeBtn, storage, refresh, statusEl) {
  let saving = false;
  const showChooser = (open) => {
    if (promptEl) promptEl.hidden = !open;
    if (changeModeBtn) changeModeBtn.setAttribute("aria-expanded", String(open));
    if (open && promptEl && typeof promptEl.querySelector === "function") {
      const firstBtn = promptEl.querySelector("[data-ext-mode]");
      if (firstBtn && typeof firstBtn.focus === "function") firstBtn.focus();
    } else if (!open && changeModeBtn && typeof changeModeBtn.focus === "function") {
      changeModeBtn.focus();
    }
  };
  if (promptEl) promptEl.hidden = true;
  if (changeModeBtn) changeModeBtn.setAttribute("aria-expanded", "false");
  if (changeModeBtn && promptEl) {
    changeModeBtn.addEventListener("click", () => showChooser(promptEl.hidden));
  }
  if (promptEl && typeof promptEl.querySelectorAll === "function") {
    Array.from(promptEl.querySelectorAll("[data-ext-mode]")).forEach((btn) => {
      btn.addEventListener("click", async () => {
        const picked = String(btn.getAttribute("data-ext-mode") || "").toLowerCase();
        if (saving || !VALID_EXT_MODES.includes(picked) || !storage || typeof storage.set !== "function") return;
        saving = true;
        try {
          await storage.set({ [COMPLIANCE_STORAGE_KEY]: picked });
          const current = await refresh();
          if (!current) return;
          if (current.mode !== picked) throw new Error("Preference changed");
          showChooser(false);
          announceStatus(statusEl, "Browser preference saved. Project rules are unchanged.");
        } catch {
          announceStatus(statusEl, "Could not save browser preference. Try again.");
        } finally {
          saving = false;
        }
      });
    });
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
    } catch {
      hostEl.textContent = PROTECTED_TAB_LABEL;
    }
  }

  const changeModeBtn = doc.getElementById("btnChangeExtMode");
  const promptEl = doc.getElementById("extCompliancePrompt");
  const portInput = doc.getElementById("extStudioPort");
  const storage = extApi && extApi.storage && extApi.storage.local;
  await setupStudioPortControls(doc, portInput, storage, statusEl);

  const refresh = async () => {
    let receipts, mode;
    try {
      if (!storage) throw new Error("Storage unavailable");
      [mode, receipts] = await Promise.all([readComplianceMode(extApi), readStoredReceipts(extApi)]);
    } catch {
      updateComplianceUi(doc, null, 0);
      announceStatus(statusEl, "Browser storage unavailable. Reopen the popup to retry.");
      return null;
    }
    const shown = renderReceiptItems(doc, listEl, countEl, receipts);
    updateComplianceUi(doc, mode, receipts.length);
    announceStatus(statusEl, `Showing ${shown} of ${receipts.length} local receipts.`);
    return { receipts, mode };
  };

  wireComplianceModeChooser(promptEl, changeModeBtn, storage, refresh, statusEl);

  if (clearBtn) {
    clearBtn.addEventListener("click", async () => {
      if (!storage || typeof storage.set !== "function") {
        announceStatus(statusEl, "Could not clear local receipts.");
        return;
      }
      try {
        await storage.set({ nomos42_plane1_receipts: [] });
      } catch {
        announceStatus(statusEl, "Could not clear local receipts.");
        return;
      }
      const current = await refresh();
      if (current && !current.receipts.length) announceStatus(statusEl, "Local receipts cleared.");
    });
  }

  if (exportBtn) {
    exportBtn.addEventListener("click", async () => {
      const current = await refresh();
      if (!current) return;
      const { receipts } = current;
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
        if (doc.body && typeof doc.body.appendChild === "function") doc.body.appendChild(anchor);
        anchor.click();
        if (typeof anchor.remove === "function") anchor.remove();
        setTimeout(() => {
          URL.revokeObjectURL(blobUrl);
        }, 10000);
        announceStatus(statusEl, `Exported ${receipts.length} receipts to a local JSON file.`);
      } else {
        announceStatus(statusEl, "Export is unavailable in this browser view.");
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
