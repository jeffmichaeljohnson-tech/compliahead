/**
 * CompliAhead View 2 detail controller (`organizer_detail.js`): inline Audit Binder inspection,
 * single-fix diff & apply, and CPU mode. Text is written with textContent only.
 */
(function () {
  "use strict";

  let csrf = "";
  let previewedFix = null;
  let detailRequest = 0;
  let showingReceipt = false;

  function byId(id) { return document.getElementById(id); }
  function setText(id, val) { const el = byId(id); if (el) el.textContent = String(val); }

  async function ensureCsrf() {
    if (csrf) return csrf;
    const res = await fetch("/api/bootstrap-meta");
    csrf = (await res.json()).csrf_token || "";
    return csrf;
  }

  async function post(route, payload) {
    const token = await ensureCsrf();
    const res = await fetch(route, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CompliAhead-CSRF": token, "X-Nomos-CSRF": token },
      body: JSON.stringify(payload || {})
    });
    return { status: res.status, data: await res.json() };
  }

  function openPanel(title) {
    const panel = byId("org-detail-panel");
    if (panel) panel.classList.remove("is-hidden");
    setText("org-detail-title", title);
  }

  function refreshStatus() {
    if (window.CompliAheadOnboarding && window.CompliAheadOnboarding.refreshStatus) {
      return window.CompliAheadOnboarding.refreshStatus();
    }
    return Promise.resolve();
  }

  function clearDetail() {
    showingReceipt = false;
    previewedFix = null;
    byId("btn-org-apply-fix")?.classList.add("is-hidden");
    setText("org-detail-meta", "");
    setText("org-detail-body", "");
    return ++detailRequest;
  }

  function closeDetail() {
    clearDetail();
    setText("org-detail-title", "");
    byId("org-detail-panel")?.classList.add("is-hidden");
  }

  window.CompliAheadOrganizerDetail = {
    invalidate(hasSavedScan) {
      // Saving a copy also rebuilds the binder. Keep its confirmation through that refresh.
      if (!showingReceipt || !hasSavedScan) closeDetail();
    }
  };

  async function loadDetail(route, id) {
    const request = clearDetail();
    openPanel("Loading " + id);
    byId("org-detail-panel")?.focus?.();
    try {
      const res = await fetch("/api/autopilot/" + route + "?id=" + encodeURIComponent(id));
      const data = await res.json();
      if (request === detailRequest) return { res, data };
    } catch (_) {
      if (request === detailRequest) openPanel("Unable to load preview. Try again.");
    }
    return null;
  }

  async function inspectDeliverable(id) {
    const loaded = await loadDetail("deliverable", id);
    if (!loaded) return;
    const {res, data} = loaded;
    if (res.status !== 200) {
      openPanel("Could not load document");
      setText("org-detail-meta", data.error || res.status);
      setText("org-detail-body", "");
      return;
    }
    openPanel(data.title + " (" + data.standard + ")");
    const m = data.merkle;
    setText(
      "org-detail-meta",
      "SHA-256 computed: " + data.sha256_computed + "\n" +
      "SHA-256 recorded: " + data.sha256_recorded + "\n" +
      "Digest matches manifest: " + data.digest_matches_manifest + "\n" +
      "Merkle root (" + m.leaf_count + " deliverables): " + m.root + "\n" +
      "Inclusion proof verifies: " + m.proof_verifies + " (leaf " + m.leaf_index + ", " + m.proof.length + " siblings)\n" +
      "WORM binding at build: " + JSON.stringify(data.worm_binding_recorded) + "\n" +
      "WORM binding now: " + JSON.stringify(data.worm_binding_current)
    );
    setText("org-detail-body", data.text);
  }

  async function previewFix(id) {
    const loaded = await loadDetail("fix-preview", id);
    if (!loaded) return;
    const {res, data} = loaded;
    const applyBtn = byId("btn-org-apply-fix");
    if (res.status !== 200) {
      openPanel("Could not load fix");
      setText("org-detail-meta", data.error || res.status);
      setText("org-detail-body", "");
      if (applyBtn) applyBtn.classList.add("is-hidden");
      return;
    }
    previewedFix = { id: data.fix_id, sha: data.staged_sha256 };
    openPanel(data.title + " (" + data.standard + ")");
    setText(
      "org-detail-meta",
      "This saves a separate copy. Project files stay unchanged.\nWrites to: " + data.writes_to + "\n" +
      "Modifies project source: " + data.modifies_project_source + "\n" +
      "Staged SHA-256: " + data.staged_sha256 + "\n" +
      "Same copy already saved: " + data.already_applied
    );
    setText("org-detail-body", data.unified_diff || "No difference from the saved copy.");
    if (applyBtn) {
      applyBtn.classList.toggle("is-hidden", Boolean(data.already_applied));
      applyBtn.disabled = false;
    }
  }

  async function applyPreviewedFix() {
    const selected = previewedFix;
    if (!selected) return;
    const request = clearDetail();
    setText("org-detail-meta", "Saving a separate copy…");
    let out;
    try {
      out = await post("/api/autopilot/apply-fix", { id: selected.id, expected_sha256: selected.sha });
    } catch (_) {
      if (request === detailRequest) setText("org-detail-meta", "Save unconfirmed. Review the diff again.");
      return;
    }
    if (out.status === 200) {
      if (request === detailRequest) {
        showingReceipt = true;
        openPanel("Copy saved");
        setText("org-detail-meta", "Applied to " + out.data.writes_to +
          "\nSeparate copy only. Project files unchanged.\nSHA-256: " + out.data.applied_sha256);
      }
      await refreshStatus();
    } else if (request === detailRequest) {
      setText("org-detail-meta", "Copy not saved. Review the diff again.");
    }
  }

  async function setCpuMode(mode) {
    const out = await post("/api/autopilot/cpu-mode", { cpu_mode: mode });
    setText("org-cpu-status", out.status === 200 ? "CPU mode saved: " + mode : "CPU mode refused: " + out.data.error);
    await refreshStatus();
  }

  document.addEventListener("click", function (ev) {
    let el = ev.target;
    if (el && el.nodeType === 3) el = el.parentElement;
    if (!el || typeof el.closest !== "function") return;
    const doc = el.closest("[data-deliverable-id]");
    if (doc) {
      ev.preventDefault();
      inspectDeliverable(doc.getAttribute("data-deliverable-id"));
      return;
    }
    const fix = el.closest("[data-fix-id]");
    if (fix) {
      ev.preventDefault();
      previewFix(fix.getAttribute("data-fix-id"));
      return;
    }
    if (el.closest("#btn-org-apply-fix")) {
      ev.preventDefault();
      applyPreviewedFix();
      return;
    }
    const cpu = el.closest("[data-org-cpu-mode]");
    if (cpu) {
      ev.preventDefault();
      setCpuMode(cpu.getAttribute("data-org-cpu-mode"));
      return;
    }
    if (el.closest("#btn-org-detail-close")) {
      ev.preventDefault();
      closeDetail();
    }
  });
})();
