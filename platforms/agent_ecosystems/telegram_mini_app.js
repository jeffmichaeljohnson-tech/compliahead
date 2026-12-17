"use strict";

function extractTelegramInitData(win) {
  if (win && win.Telegram && win.Telegram.WebApp && typeof win.Telegram.WebApp.initData === "string" && win.Telegram.WebApp.initData) {
    return win.Telegram.WebApp.initData;
  }
  const rawHash = win && win.location && typeof win.location.hash === "string" ? win.location.hash.replace(/^#/, "") : "";
  if (rawHash) {
    const hashParams = new URLSearchParams(rawHash);
    const tgData = hashParams.get("tgWebAppData");
    if (tgData) {
      return tgData;
    }
  }
  return "";
}

(function initTelegramStepUp() {
  if (typeof window === "undefined" || typeof document === "undefined") {
    return;
  }
  const openedAt = performance.now();
  const params = new URLSearchParams(window.location.search);
  const ticketId = params.get("ticket_id") || "";
  const safeSet = (id, val) => {
    const el = document.getElementById(id);
    if (el) {
      el.textContent = String(val || "");
    }
  };
  safeSet("ticketId", ticketId || "TKT-MISSING");

  const btn = document.getElementById("approveBtn");
  if (!btn || !ticketId) {
    safeSet("statusMsg", "MISSING_TICKET_ID");
    return;
  }

  let serverCsrf = "";
  let authoritativeDiffSha = "";

  const initData = extractTelegramInitData(window);
  fetch(`/v1/telegram-ticket?ticket_id=${encodeURIComponent(ticketId)}`, {
    method: "GET",
    headers: initData ? { "X-Telegram-Init-Data": initData } : {},
  })
    .then((r) => r.json())
    .then((meta) => {
      if (!meta || meta.error) {
        safeSet("statusMsg", (meta && meta.error) || "TICKET_NOT_FOUND");
        return;
      }
      serverCsrf = String(meta.csrf_token || "");
      authoritativeDiffSha = String(meta.diff_sha256 || "");
      safeSet("actionSummary", meta.action_summary || "");
      safeSet("diffSha", authoritativeDiffSha);
      safeSet("semanticTarget", meta.semantic_target || "");
      btn.textContent = "Reviewing (1.5s dwell required)...";
      window.setTimeout(() => {
        btn.disabled = false;
        btn.textContent = "Confirm Human Step-Up Approval";
      }, 1550);
    })
    .catch(() => {
      safeSet("statusMsg", "TICKET_METADATA_FETCH_ERROR");
    });

  btn.addEventListener("click", async () => {
    if (btn.disabled) {
      return;
    }
    btn.disabled = true;
    const dwellMs = Math.round(performance.now() - openedAt);
    const inputEl = document.getElementById("typedTarget");
    const typed = inputEl ? String(inputEl.value || "").trim() : "";
    const headers = { "Content-Type": "application/json" };
    if (serverCsrf) {
      headers["X-CompliAhead-CSRF"] = serverCsrf;
    }
    try {
      const res = await fetch("/v1/telegram-approve", {
        method: "POST",
        headers,
        body: JSON.stringify({
          ticket_id: ticketId,
          diff_sha256: authoritativeDiffSha,
          typed_token: typed,
          dwell_ms: dwellMs,
          init_data: extractTelegramInitData(window),
        }),
      });
      const body = await res.json();
      safeSet("statusMsg", body.status || body.error || "Completed");
      if (!res.ok) {
        btn.disabled = false;
      }
    } catch (_) {
      safeSet("statusMsg", "NETWORK_OR_GATEWAY_ERROR");
      btn.disabled = false;
    }
  });
})();

if (typeof module !== "undefined") {
  module.exports = { extractTelegramInitData };
}
