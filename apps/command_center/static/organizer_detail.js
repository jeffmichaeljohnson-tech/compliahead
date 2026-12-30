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
  const STARTER_TARGETS = { FIX_PRIVACY_SYNC: "PRIVACY.md", FIX_TERMS_ART50: "TERMS.md" };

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
    byId("btn-org-create-starter")?.classList.add("is-hidden");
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

  function changedPreview() {
    openPanel("Preview unavailable or changed");
    setText("org-detail-meta", "Refresh Organizer and review the latest scan.");
  }

  async function inspectDeliverable(id, digest) {
    const loaded = await loadDetail("deliverable", id);
    if (!loaded) return;
    const {res, data} = loaded;
    if (res.status !== 200) {
      openPanel("Could not load document");
      setText("org-detail-meta", data.error || res.status);
      setText("org-detail-body", "");
      return;
    }
    if (!/^[a-f0-9]{64}$/.test(digest) || data.id !== id || data.digest_matches_manifest !== true ||
        data.sha256_recorded !== digest || data.sha256_computed !== digest) return changedPreview();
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

  async function previewFix(id, digest) {
    const loaded = await loadDetail("fix-preview", id);
    if (!loaded) return;
    const {res, data} = loaded;
    const applyBtn = byId("btn-org-apply-fix");
    if (res.status === 409) return changedPreview();
    if (res.status !== 200) {
      openPanel("Could not load fix");
      setText("org-detail-meta", data.error || res.status);
      setText("org-detail-body", "");
      if (applyBtn) applyBtn.classList.add("is-hidden");
      return;
    }
    if (data.fix_id !== id || !/^[a-f0-9]{64}$/.test(data.staged_sha256) ||
        data.staged_sha256.slice(0, 16) !== digest) return changedPreview();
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
    const starterBtn = byId("btn-org-create-starter");
    const starterTarget = STARTER_TARGETS[data.fix_id] || "";
    if (starterBtn) {
      starterBtn.classList.toggle("is-hidden", !starterTarget);
      starterBtn.disabled = false;
      starterBtn.textContent = starterTarget ? "Create " + starterTarget + " if missing" : "Create missing file in project";
    }
  }

  async function createStarterFile() {
    const selected = previewedFix;
    const targetPath = selected ? (STARTER_TARGETS[selected.id] || "") : "";
    if (!targetPath) return;
    const btn = byId("btn-org-create-starter");
    if (btn) btn.disabled = true;
    try {
      const out = await post("/api/autopilot/create-starter-policy", { target_path: targetPath, confirm_create: true });
      if (out.status === 200) {
        showingReceipt = true;
        openPanel("Starter created");
        setText("org-detail-meta", "Created " + targetPath + " (SHA-256 " + (out.data.sha256 || "") + "). Existing files are never overwritten.");
        await refreshStatus();
      } else if (out.status === 409 && out.data?.error === "FILE_ALREADY_EXISTS") {
        setText("org-detail-meta", targetPath + " already exists — left unchanged.");
      } else {
        setText("org-detail-meta", "Could not create " + targetPath + ": " + (out.data?.error || out.status));
      }
    } catch (_) {
      setText("org-detail-meta", "Starter creation unconfirmed. Check project folder.");
    } finally {
      if (btn) btn.disabled = false;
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
    const controls = Array.from(document.querySelectorAll("[data-org-cpu-mode]"));
    if (controls.some(button => button.disabled)) return;
    controls.forEach(button => { button.disabled = true; });
    try {
      const out = await post("/api/autopilot/cpu-mode", { cpu_mode: mode });
      if (out.status !== 200 || out.data?.ok !== true || out.data.service?.cpu_mode !== mode) {
        throw new Error("Unconfirmed CPU setting");
      }
      setText("org-cpu-status", "CPU mode saved: " + (mode === "all_cores" ? "parallel" : "balanced"));
      await refreshStatus();
    } catch (_) {
      setText("org-cpu-status", "Could not confirm the CPU setting. Refresh status and try again.");
    } finally {
      controls.forEach(button => { button.disabled = false; });
    }
  }

  document.addEventListener("click", function (ev) {
    let el = ev.target;
    if (el && el.nodeType === 3) el = el.parentElement;
    if (!el || typeof el.closest !== "function") return;
    const doc = el.closest("[data-deliverable-id]");
    if (doc) {
      ev.preventDefault();
      inspectDeliverable(doc.getAttribute("data-deliverable-id"), doc.getAttribute("data-scan-digest"));
      return;
    }
    const fix = el.closest("[data-fix-id]");
    if (fix) {
      ev.preventDefault();
      previewFix(fix.getAttribute("data-fix-id"), fix.getAttribute("data-scan-digest"));
      return;
    }
    if (el.closest("#btn-org-apply-fix")) {
      ev.preventDefault();
      applyPreviewedFix();
      return;
    }
    if (el.closest("#btn-org-create-starter")) {
      ev.preventDefault();
      createStarterFile();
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
