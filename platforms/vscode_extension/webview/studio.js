"use strict";

(function initSidebarStudio() {
  const vscodeApi = typeof acquireVsCodeApi === "function" ? acquireVsCodeApi() : null;
  const outputEl = document.getElementById("telemetryOutput");
  const badgeEl = document.getElementById("wormStatusBadge");
  const capsBtn = document.getElementById("toggleCapsBtn");
  const brandInput = document.getElementById("brandCandidateInput");

  function setOutputText(text) {
    if (outputEl) {
      outputEl.textContent = String(text || "");
    }
  }

  function postToExtension(payload) {
    if (vscodeApi && payload && typeof payload === "object") {
      vscodeApi.postMessage(payload);
    }
  }

  if (capsBtn) {
    capsBtn.addEventListener("click", () => {
      const enabled = document.body.classList.toggle("all-caps-clarity");
      capsBtn.setAttribute("aria-pressed", enabled ? "true" : "false");
    });
  }

  const btnStatus = document.getElementById("btnCheckStatus");
  if (btnStatus) {
    btnStatus.addEventListener("click", () => {
      setOutputText("Checking WORM ledger status...");
      postToExtension({ type: "status" });
    });
  }

  const btnPublish = document.getElementById("btnPublishGate");
  if (btnPublish) {
    btnPublish.addEventListener("click", () => {
      setOutputText("Evaluating 7-gate publish readiness...");
      postToExtension({ type: "publishCheck" });
    });
  }

  const btnOpenStudio = document.getElementById("btnOpenFullStudio");
  if (btnOpenStudio) {
    btnOpenStudio.addEventListener("click", () => {
      postToExtension({ type: "openStudio" });
    });
  }

  const btnVet = document.getElementById("btnVetBrand");
  if (btnVet) {
    btnVet.addEventListener("click", () => {
      const candidate = brandInput ? String(brandInput.value || "").trim() : "";
      if (!candidate) {
        setOutputText("Enter a candidate brand name first.");
        return;
      }
      setOutputText("Vetting candidate name: " + candidate);
      postToExtension({ type: "vetBrand", candidate });
    });
  }

  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("message", (event) => {
      const msg = event && event.data ? event.data : {};
      if (msg.type === "telemetryResult") {
        if (badgeEl && typeof msg.badgeText === "string") {
          badgeEl.textContent = msg.badgeText;
          if (msg.ok === false) {
            badgeEl.classList.add("warn");
          } else {
            badgeEl.classList.remove("warn");
          }
        }
        setOutputText(JSON.stringify(msg.payload || {}, null, 2));
      }
    });
  }
})();
