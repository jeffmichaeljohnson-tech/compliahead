/**
 * CompliAhead 6-Slide CompliAhead v1.0 Onboarding + 24/7 Persistent OS Service Controller (`onboarding.js`)
 * Immediate document-level event delegation, zero unsafe DOM sinks, zero inline CSS mutations.
 */

(function () {
  "use strict";

  let sessionCsrf = "";
  let currentSlide = 1;
  let draftRestored = false;
  let draftSaveTimer = null;
  let draftSaveQueue = Promise.resolve();
  let statusRequest = 0;
  let loadingStatus = 0;
  let scanSnapshot = "";
  let installPending = false;
  let appliedSelections = "";
  let previewOrganizer = {};
  let workerRunning = false;
  let workerFailed = false;

  const SCALE_LABELS = { solo: "Solo / Indie", startup: "Startup Team", enterprise: "Enterprise" };
  const SURFACE_LABELS = {
    code_agents: "AI Code & Agents",
    media_voice: "Media & Voice",
    saas_api: "SaaS & APIs"
  };
  const REGION_LABELS = { us: "US", eu: "EU", global: "Global" };
  let markets = null;
  let marketsEdited = false;
  let userNavigated = false;
  let scanning = false;
  const REPORT_PREFIXES = { gdpr: "01_", sbom: "02_", iso: "03_", euai: "04_", oscal: "05_" };
  const SCAN_STATUS_LABELS = {
    SCANNING: "Scanning project files…",
    PARTIAL: "Partial evidence · Selected project folders",
    SCAN_COMPLETE: "Scan complete",
    SCAN_ERROR: "No current binder. Scan again to enable downloads.",
    FOLDER_UNAVAILABLE: "A selected folder is unavailable. Restore it or update Setup, then scan again.",
    WAITING_FOR_SCAN: "Waiting for the first scan",
    NO_FOLDERS: "No project files selected"
  };

  const state = {
    scale: "startup",
    surface: "code_agents",
    regions: ["us", "eu", "global"],
    watch_scope: "all_files",
    selected_folders: [],
    always_on: false,
    cpu_mode: "balanced",
    auto_stage_fixes: true,
    beliefs_enabled: true,
    core_values_mode: "founder_default",
    last_enabled_cv_mode: "founder_default",
    service_installed: false
  };

  function byId(id) {
    return document.getElementById(id);
  }

  function setText(id, val) {
    const el = byId(id);
    if (el) {
      el.textContent = String(val);
    }
  }

  function clearNode(el) {
    while (el && el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function maxSlideCount() {
    const slides = document.querySelectorAll(".onboard-slide");
    return slides && slides.length > 0 ? slides.length : 5;
  }

  function hydrateStateFromDom() {
    document.querySelectorAll("[data-choice-group]").forEach(function (grp) {
      const key = grp.getAttribute("data-choice-group");
      if (!key) return;
      grp.querySelectorAll(".choice-pill").forEach(function (pill) {
        if (pill.classList.contains("selected")) {
          state[key] = pill.getAttribute("data-val") || state[key];
        }
      });
    });

    const regNodes = document.querySelectorAll("[data-region]");
    if (regNodes.length > 0) {
      const regs = [];
      regNodes.forEach(function (r) {
        if (r.classList.contains("selected")) {
          const code = r.getAttribute("data-region");
          if (code) regs.push(code);
        }
      });
      state.regions = regs;
    }

    const folderNodes = document.querySelectorAll("[data-folder-chip]");
    if (folderNodes.length > 0) {
      const folders = [];
      folderNodes.forEach(function (f) {
        if (f.classList.contains("selected")) {
          const dir = f.getAttribute("data-folder-chip");
          if (dir) folders.push(dir);
        }
      });
      state.selected_folders = folders;
    }

    const autoStageBtn = byId("btn-toggle-autostage");
    if (autoStageBtn) {
      state.auto_stage_fixes = autoStageBtn.classList.contains("ca-switch-on");
    }

    const beliefsBtn = byId("btn-toggle-beliefs");
    if (beliefsBtn) {
      state.beliefs_enabled = beliefsBtn.classList.contains("ca-switch-on");
    }
  }

  function updateSlide1Summary() {
    const scLabel = SCALE_LABELS[state.scale] || state.scale;
    const sfLabel = SURFACE_LABELS[state.surface] || state.surface;
    const rgLabel = state.regions.length > 0
      ? state.regions.map(function (r) { return REGION_LABELS[r] || r.toUpperCase(); }).join(", ")
      : "None";
    setText("slide1-selection-summary", "Selected: " + scLabel + " • " + sfLabel + " • " + rgLabel);

    setText("state-summary", "U.S. states and D.C." + (markets?.states.length ? " · " + markets.states.length + " selected" : ""));
    const noMarketsEl = byId("ca-no-markets");
    if (noMarketsEl) {
      noMarketsEl.classList.toggle("is-hidden", state.regions.length > 0);
    }
  }

  function updateFirstScanDisabled() {
    const start = byId("btn-first-scan");
    if (!start) return;
    const isCustom = state.watch_scope === "workspace_only";
    start.disabled = scanning || installPending || !state.regions.length || (isCustom && !state.selected_folders.length);
  }

  function syncScopeUi() {
    const drawer = byId("ca-custom-folders-panel");
    const isCustom = state.watch_scope === "workspace_only";
    updateFirstScanDisabled();
    const start = byId("btn-first-scan");
    if (start) {
      start.textContent = scanning ? "Scanning…" : isCustom ? "Scan selected folders locally" : "Scan all project files locally";
    }
    if (drawer) {
      drawer.classList.toggle("is-hidden", !isCustom);
    }
    if (isCustom) {
      const count = state.selected_folders.length;
      setText("ca-scope-label", count === 0 ? "No project files selected" : count + (count === 1 ? " folder selected" : " folders selected"));
      setText("ca-scope-action-text", "Use all project files");
    } else {
      setText("ca-scope-label", "All project files");
      setText("ca-scope-action-text", "Choose folders");
    }
  }

  function syncMarkets(data) {
    const box = byId("state-options");
    if (!box || !data || !Array.isArray(data.states) || !data.options) return;
    if (markets && (marketsEdited || markets.revision === data.revision)) return;
    markets = {states: data.states.slice(), revision: data.revision};
    clearNode(box);
    for (const [code, name] of Object.entries(data.options).sort((a, b) => a[1].localeCompare(b[1]))) {
      const label = document.createElement("label");
      const input = document.createElement("input");
      input.type = "checkbox";
      input.value = code;
      input.checked = markets.states.includes(code);
      input.addEventListener("change", () => {
        marketsEdited = true;
        markets.states = Array.from(box.querySelectorAll("input:checked"), el => el.value);
        if (input.checked && !state.regions.some(r => r === "us" || r === "global")) {
          document.querySelector('[data-region="us"]')?.click();
        }
        updateSlide1Summary();
      });
      const caption = document.createElement("span");
      caption.textContent = name;
      label.appendChild(input);
      label.appendChild(caption);
      box.appendChild(label);
    }
    updateSlide1Summary();
  }

  function marketPayload() {
    return markets && marketsEdited ? {state_markets: {revision: markets.revision, states: markets.states.slice()}} : {};
  }

  function confirmMarkets(data) {
    if (!data?.state_markets) return;
    marketsEdited = false;
    syncMarkets(data.state_markets);
  }

  function syncAlwaysOnDom() {
    const btn = byId("btn-toggle-always-on");
    if (btn) {
      btn.classList.toggle("selected", state.always_on);
      btn.setAttribute("aria-checked", state.always_on ? "true" : "false");
    }
    const installBtn = byId("btn-install-os-services");
    if (installBtn) installBtn.disabled = !state.always_on || installPending;
    syncSlide6CompanionBar();
    syncCardChrome();
  }

  function syncCpuButtonsDom() {
    document.querySelectorAll("[data-cpu-mode]").forEach(function (card) {
      const on = card.getAttribute("data-cpu-mode") === state.cpu_mode;
      card.classList.toggle("selected", on);
      card.setAttribute("aria-checked", on ? "true" : "false");
    });
  }

  function syncBeliefsDom() {
    const sw = byId("btn-toggle-beliefs");
    const body = byId("ca-beliefs-body");
    if (sw) {
      sw.classList.toggle("ca-switch-on", state.beliefs_enabled);
      sw.setAttribute("aria-checked", state.beliefs_enabled ? "true" : "false");
    }
    if (body) {
      body.classList.toggle("ca-beliefs-dimmed", !state.beliefs_enabled);
    }
    document.querySelectorAll("[data-cv-mode]").forEach(function (pill) {
      pill.classList.toggle("selected", pill.getAttribute("data-cv-mode") === state.core_values_mode);
    });
    const custP = byId("onb-customize-panel");
    const byoP = byId("onb-byo-panel");
    if (custP) custP.classList.toggle("is-hidden", state.core_values_mode !== "customize_sections");
    if (byoP) byoP.classList.toggle("is-hidden", state.core_values_mode !== "bring_your_own");
  }

  function syncCardChrome() {
    const backBtn = byId("btn-card-back");
    if (backBtn) {
      backBtn.classList.toggle("is-hidden", currentSlide <= 1);
    }

    const counterEl = byId("ca-step-counter");
    if (counterEl) {
      counterEl.classList.toggle("is-hidden", currentSlide === 6);
      if (currentSlide <= 5) {
        counterEl.textContent = currentSlide + " / 5";
      }
    }

    const previewPill = byId("ca-preview-pill");
    if (previewPill) {
      previewPill.classList.toggle("is-hidden", currentSlide !== 6);
    }

    document.querySelectorAll("[data-slide-jump]").forEach(function (dot) {
      const idx = Number(dot.getAttribute("data-slide-jump") || 0);
      if (currentSlide === 6) {
        dot.classList.remove("active");
        dot.classList.toggle("completed", idx <= 5);
      } else {
        dot.classList.toggle("active", idx === currentSlide);
        dot.classList.toggle("completed", idx < currentSlide);
      }
    });

    const secBtn = byId("btn-card-secondary");
    if (secBtn) {
      if (currentSlide === 3) {
        secBtn.classList.remove("is-hidden");
        secBtn.textContent = "Skip optional";
      } else if (currentSlide === 4) {
        secBtn.classList.remove("is-hidden");
        secBtn.textContent = "Set up later";
      } else {
        secBtn.classList.add("is-hidden");
      }
    }

    const primaryLabels = {
      1: "Continue",
      2: "Customize setup",
      3: "Continue",
      4: state.always_on ? "Enable always-on" : "Continue",
      5: installPending ? "Preparing binder…" : "Start first scan",
      6: "Open CompliAhead"
    };
    setText("ca-primary-label", primaryLabels[currentSlide] || "Continue");

    const primBtn = byId("btn-card-primary");
    if (primBtn) {
      const noMarketsEl = byId("ca-no-markets");
      const blockSlide1 = Boolean(noMarketsEl) && currentSlide === 1 && state.regions.length === 0;
      primBtn.disabled = blockSlide1 || (currentSlide >= 5 && installPending);
    }
    updateFirstScanDisabled();
  }

  function renderProjectChecks(box, checks, sources) {
    const states = {review: "Review", unknown: "Unconfirmed", observed: "Observed"};
    const keys = ["credentials", "privacy", "terms", "package", "media"];
    const valid = Array.isArray(checks) && checks.length <= keys.length &&
      checks.every(item => item && keys.includes(item.id) && Object.hasOwn(states, item.state) &&
        ["title", "evidence", "action"].every(key => typeof item[key] === "string" &&
          item[key].trim() && item[key].length <= 400)) &&
      new Set(checks.map(item => item.id)).size === checks.length;
    const panel = document.createElement("section");
    panel.className = "project-checks";
    const add = (parent, tag, text) => {
      const node = document.createElement(tag);
      node.textContent = text;
      parent.appendChild(node);
      return node;
    };
    box.appendChild(panel);
    if (!valid || !checks.length) {
      add(panel, "p", valid ? "No review prompts from the files read. Check the scan scope if you expected AI imports, notices or media."
        : "Project checks unavailable. Scan again for evidence and next steps.");
      return;
    }
    const review = checks.filter(item => item.state === "review").length;
    const unknown = checks.filter(item => item.state === "unknown").length;
    const summary = review ? " · " + review + " to review" : "";
    add(panel, "h3", "Project checks" + summary + (unknown ? " · " + unknown + " unconfirmed" : ""));
    const list = document.createElement("ul");
    panel.appendChild(list);
    for (const item of checks) {
      const row = document.createElement("li");
      list.appendChild(row);
      const heading = document.createElement("div");
      row.appendChild(heading);
      add(heading, "strong", item.title);
      add(heading, "span", states[item.state]).className = "check-" + item.state;
      const body = document.createElement("div");
      row.appendChild(body);
      add(body, "p", item.evidence);
      const refs = sources?.[item.id];
      if (Array.isArray(refs)) {
        for (const ref of refs.slice(0, 3)) {
          if (typeof ref === "string" && ref.length <= 320) add(body, "bdi", ref);
        }
      }
      add(body, "p", item.action).className = "check-action";
    }
  }

  function renderScanEvidence(id, org) {
    const box = byId(id);
    if (!box) return;
    clearNode(box);
    const line = (text) => {
      const node = document.createElement("p");
      node.textContent = text;
      box.appendChild(node);
    };
    if (!["SCAN_COMPLETE", "PARTIAL"].includes(org.status)) {
      line(SCAN_STATUS_LABELS[org.status] || "Scan status unavailable");
      return;
    }
    const e = org.scan_evidence;
    if (!e || !["files_seen", "source_file_count", "text_files_read", "media_count", "policy_count",
        "unreadable_count", "oversized_count", "control_count", "verified_count"].every(k => Number.isSafeInteger(e[k]) && e[k] >= 0)
        || e.verified_count > e.control_count) {
      line("Coverage unavailable. Scan again to record file and control counts.");
      return;
    }
    if (e.files_seen) renderProjectChecks(box, e.project_checks, org.local_review_sources);
    const time = new Date(org.last_organized_iso);
    const limited = org.scan_scope?.mode === "workspace_only" && Array.isArray(org.scan_scope.selected_folders);
    const scope = limited ? "Selected folders (" + org.scan_scope.selected_folders.length + ")" :
      org.scan_scope?.mode === "all_files" ? "Whole project" : "Scope unavailable";
    line(scope + " · Last saved scan: " + (Number.isFinite(time.valueOf()) ? time.toLocaleString() : "Time unavailable"));
    line("Scan again to include newer changes.");
    line("Files seen " + e.files_seen + " · Text files read " + e.text_files_read +
      " · Source files found " + e.source_file_count + " · Media " + e.media_count + " · Policy documents " + e.policy_count);
    if (e.unreadable_count || e.oversized_count) {
      line("Incomplete scan. Read errors " + e.unreadable_count + " · Over size limit " + e.oversized_count + ". Review skipped files and scan again.");
    }
    if (!e.files_seen) line("No eligible files found. Check the project and folder selection, then scan again.");
    else if (!e.source_file_count) line("No source files found. Check the selection if you expected code.");
    if (e.control_count) line(e.verified_count + " of " + e.control_count + " controls verified. Review the details before relying on this binder.");
    else if (limited) line("No whole-project controls checked.");
    else line(e.files_seen ? "No formal controls evaluated. Review the project requirements file." : "No controls checked.");
    const reasons = Array.isArray(org.publish_readiness_summary?.blocking_reasons) ? org.publish_readiness_summary.blocking_reasons : [];
    if (reasons.length) {
      line("Release blockers (" + reasons.length + "): " + reasons.slice(0, 3).join(", ") + (reasons.length > 3 ? "…" : ""));
    }
    line("Local observations and file hashes do not establish compliance.");
  }

  function setBinderRowStatus(li, status) {
    const icoBuild = li.querySelector(".ca-ico-building");
    const icoQueue = li.querySelector(".ca-ico-queued");
    const icoReady = li.querySelector(".ca-ico-ready");
    const st = li.querySelector(".ca-binder-state");
    const isDone = status === "Ready" || status === "Prepared";

    if (icoBuild) icoBuild.classList.toggle("is-hidden", status !== "Building");
    if (icoQueue) icoQueue.classList.toggle("is-hidden", status !== "Queued");
    if (icoReady) icoReady.classList.toggle("is-hidden", !isDone);
    if (st) {
      st.textContent = status;
      st.classList.toggle("is-building", status === "Building");
      st.classList.toggle("is-ready", isDone);
    }
  }

  function filterBinderRowsByMarket() {
    const ul = byId("ca-binder-ul");
    if (!ul) return [];
    const hasEU = state.regions.indexOf("eu") >= 0 || state.regions.indexOf("global") >= 0 || state.regions.length === 0;
    const hasUS = state.regions.indexOf("us") >= 0 || state.regions.indexOf("global") >= 0 || state.regions.length === 0;
    const visible = [];
    ul.querySelectorAll("[data-binder-doc]").forEach(function (li) {
      const doc = li.getAttribute("data-binder-doc") || "";
      let show = true;
      if (doc === "gdpr" || doc === "euai") show = hasEU;
      if (doc === "oscal") show = hasUS;
      li.classList.toggle("is-hidden", !show);
      if (show) visible.push(li);
    });
    return visible;
  }

  function syncSlide6CompanionBar() {
    const dot = byId("ca-companion-dot");
    if (dot) {
      dot.className = workerRunning && !workerFailed ? "ca-dot-live" : "ca-dot-paused";
    }
    setText("ca-companion-text", companionStatus());
    const enableBtn = byId("btn-slide6-enable-alwayson");
    if (enableBtn) {
      enableBtn.classList.toggle("is-hidden", state.service_installed);
      enableBtn.disabled = installPending;
    }
  }

  function companionStatus() {
    if (workerFailed) return "Background monitoring failed";
    if (workerRunning) return "Background worker running";
    return "Background worker idle";
  }

  function showBinderPreview() {
    const visibleRows = filterBinderRowsByMarket();
    syncSlide6CompanionBar();

    const scanStatus = previewOrganizer.status;
    const partial = scanStatus === "PARTIAL";
    const scanComplete = partial || scanStatus === "SCAN_COMPLETE";
    const reports = scanComplete && Array.isArray(previewOrganizer.binder_deliverables) ? previewOrganizer.binder_deliverables : [];
    const hasBinder = reports.length > 0;
    renderScanEvidence("preview-evidence", previewOrganizer);

    visibleRows.forEach(function (li) {
      const prefix = REPORT_PREFIXES[li.getAttribute("data-binder-doc")];
      const hasReport = reports.some(function (item) { return prefix && String(item.filename || "").startsWith(prefix); });
      li.classList.toggle("is-hidden", !hasReport);
      if (hasReport) setBinderRowStatus(li, partial ? "Partial" : "Prepared");
    });
    setText("ca-backoffice-sub", SCAN_STATUS_LABELS[scanStatus] || "Scan results unavailable");
    setText("ca-binder-caption", hasBinder ? reports.length + (reports.length === 1 ? " report available" : " reports available") : "No reports available");

    const openBtn = byId("btn-slide6-open-binder");
    if (openBtn) {
      openBtn.disabled = !hasBinder;
    }
    setBinderDownload(hasBinder);
  }

  function switchTopView(viewName) {
    const vOnb = byId("view-onboarding");
    const vOrg = byId("view-organizer");
    const vAdv = byId("view-advanced-studio");
    const bOnb = byId("btn-view-onboarding");
    const bOrg = byId("btn-view-organizer");
    const bAdv = byId("btn-view-advanced");

    if (vOnb) vOnb.classList.toggle("is-hidden", viewName !== "onboarding");
    if (vOrg) vOrg.classList.toggle("is-hidden", viewName !== "organizer");
    if (vAdv) vAdv.classList.toggle("is-hidden", viewName !== "advanced");

    if (bOnb) bOnb.classList.toggle("active", viewName === "onboarding");
    if (bOrg) bOrg.classList.toggle("active", viewName === "organizer");
    if (bAdv) bAdv.classList.toggle("active", viewName === "advanced");
    if (viewName === "advanced") window.CompliAheadStudio?.ensureLoaded?.();
    window.CompliAheadOverview?.sync();
  }

  function goToSlide(num) {
    const maxS = appliedSelections ? maxSlideCount() : Math.min(5, maxSlideCount());
    const target = Math.max(1, Math.min(maxS, Number(num) || 1));
    if (currentSlide === 1 && target > 1 && state.regions.length === 0) {
      setText("setup-error", "Select at least one market.");
      return;
    }
    if (target !== currentSlide) setText("setup-error", "");
    currentSlide = target;
    if (target === 6) showBinderPreview();
    switchTopView("onboarding");
    document.querySelectorAll(".onboard-slide").forEach(function (sl) {
      const idx = Number(sl.getAttribute("data-slide") || 0);
      sl.classList.toggle("active", idx === target);
    });
    syncCardChrome();
    if (typeof window.scrollTo === "function") {
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  }

  function makeBinderRow(title, sub, pillText, isGood, actionAttr, actionId, actionLabel) {
    const row = document.createElement("div");
    row.className = "binder-row";

    const left = document.createElement("div");
    const t = document.createElement("div");
    t.className = "binder-row-title";
    t.textContent = title;
    const m = document.createElement("div");
    m.className = "binder-row-meta";
    m.textContent = sub;
    left.appendChild(t);
    left.appendChild(m);

    const badge = document.createElement("span");
    badge.className = isGood ? "badge badge-success" : "badge badge-warn";
    badge.textContent = pillText;

    row.appendChild(left);
    row.appendChild(badge);
    if (actionAttr && actionId) {
      const action = document.createElement("button");
      action.className = "btn-ghost";
      action.type = "button";
      action.textContent = actionLabel;
      action.setAttribute(actionAttr, actionId);
      row.appendChild(action);
    }
    return row;
  }

  function setBinderDownload(enabled) {
    for (const key of ["btn-slide6-download-zip", "btn-download-binder-zip"]) {
      const link = byId(key);
      if (!link) continue;
      link.classList.toggle("is-locked", !enabled);
      link.setAttribute("aria-disabled", enabled ? "false" : "true");
      if (enabled) link.setAttribute("href", "/api/autopilot/binder.zip");
      else link.removeAttribute("href");
    }
  }

  function beginScan() {
    statusRequest += 1;
    renderOrganizerPayload({organizer: {status: "SCANNING"}});
  }

  function renderOrganizerPayload(data) {
    data = data || {};
    const host = data.host || {};
    const svc = data.service || {};
    const worker = data.worker || {};
    const org = data.organizer || {};
    const status = org.status;
    if (!status || status === "SCAN_ERROR" || status === "FOLDER_UNAVAILABLE") appliedSelections = "";
    const partial = status === "PARTIAL";
    const scanComplete = partial || status === "SCAN_COMPLETE";
    // Include report digests and findings even when two scans finish in the same second.
    const snapshot = scanComplete ? JSON.stringify(org) : "";
    const changed = !snapshot || scanSnapshot !== snapshot;
    if (changed) window.CompliAheadOrganizerDetail?.invalidate(scanComplete);
    scanSnapshot = snapshot;

    const totalCores = host.cpu_cores_total || svc.total_cpu_cores || 4;
    const halfCores = host.cpu_cores_balanced || Math.max(1, Math.floor(totalCores / 2));
    setText("lbl-all-cores-title", "All idle cores (" + totalCores + ")");
    setText("lbl-balanced-cores-title", "Balanced (" + halfCores + " cores)");

    state.service_installed = Boolean(svc.installed);
    workerRunning = worker.worker_running === true;
    workerFailed = Boolean(worker.last_error);
    const workerHealthy = workerRunning && !workerFailed;
    const workerStatus = !data.service ? "Service status unavailable" :
      svc.installed && !svc.os_registration_confirmed && !workerFailed ?
        companionStatus() + " · Studio session only" : companionStatus();
    previewOrganizer = org;
    renderScanEvidence("scan-evidence", org);
    if (currentSlide === 6) showBinderPreview();
    else syncSlide6CompanionBar();
    const osBadge = byId("os-service-install-badge");
    if (osBadge) {
      osBadge.className = workerHealthy ? "badge badge-success" : "badge badge-warn";
      osBadge.textContent = workerStatus;
    }

    const fdaBadge = byId("files-grant-badge");
    if (fdaBadge) {
      fdaBadge.className = "badge badge-warn";
      fdaBadge.textContent = "Project scope only";
    }

    const daemonPill = byId("org-pill-daemon");
    if (daemonPill) {
      daemonPill.className = workerHealthy ? "badge badge-success" : "badge badge-warn";
      daemonPill.textContent = workerStatus;
    }
    const folders = svc.selected_folders || (svc.onboarding_profile || {}).selected_folders;
    const scopeLabel = svc.watch_scope === "workspace_only"
      ? (Array.isArray(folders) && folders.length ? "Selected project folders" : "No project files selected")
      : (svc.watch_scope === "all_files" ? "All project files" : "Scope unavailable");
    setText("org-pill-files", "Scope: " + scopeLabel);
    const scope = org.scan_scope;
    const canScan = scope && scope.mode === svc.watch_scope && (scope.mode === "all_files" ||
      (scope.mode === "workspace_only" && Array.isArray(scope.selected_folders) && scope.selected_folders.length));
    const scanButton = byId("btn-organizer-scan-now");
    if (scanButton) {
      scanButton.disabled = !canScan;
      scanButton.textContent = !canScan ? "Select files in Setup" :
        (scope.mode === "all_files" ? "Scan all project files" : "Scan selected folders");
    }
    const applyButton = byId("btn-apply-all-fixes");
    if (applyButton) applyButton.disabled = !(canScan && status === "SCAN_COMPLETE" &&
      Array.isArray(org.staged_fixes) && org.staged_fixes.some(fix => !fix.applied));
    setText("org-pill-cloud", "Local scan only");
    setText("org-pill-cpu", svc.allocated_cpu_cores ? "CPU: " + svc.allocated_cpu_cores + " cores" : "CPU: Balanced");

    const togglePowerBtn = byId("btn-toggle-daemon-power");
    if (togglePowerBtn) {
      togglePowerBtn.textContent = state.service_installed ? "Stop background monitoring" : "Enable background monitoring";
      togglePowerBtn.disabled = !data.service || (!state.service_installed && !canScan);
    }

    const result = org.scan_evidence?.result;
    const label = {EMPTY: "No files found", INCOMPLETE: "Incomplete scan", INVENTORY_ONLY: "Inventory only",
      SELECTED_FOLDERS: "Selected folders", PROJECT_CHECKS: "Project checks", CONTROLS_CHECKED: "Checks recorded"}[result];
    const binderList = byId("org-binder-list");
    if (binderList && changed) {
      const items = scanComplete && Array.isArray(org.binder_deliverables) ? org.binder_deliverables : [];
      const count = byId("org-binder-count");
      if (count) {
        count.className = result === "CONTROLS_CHECKED" ? "badge badge-success" : "badge badge-warn";
        count.textContent = scanComplete ? label || "Rescan for coverage" : SCAN_STATUS_LABELS[status] || "Scan status unavailable";
      }
      setBinderDownload(items.length > 0);
      clearNode(binderList);
      items.forEach(function (item) {
        binderList.appendChild(
          makeBinderRow(item.title, item.standard + " • sha256:" + String(item.sha256 || "").slice(0, 10), partial ? "Partial" : "Prepared", !partial, "data-deliverable-id", item.filename, "Inspect")
        );
      });
    }

    const fixesList = byId("org-fixes-list");
    if (fixesList && changed) {
      const fixes = status === "SCAN_COMPLETE" && Array.isArray(org.staged_fixes) ? org.staged_fixes : [];
      clearNode(fixesList);
      fixes.forEach(function (fx) {
        fixesList.appendChild(
          makeBinderRow(fx.title, fx.standard + " • " + fx.filename, fx.applied ? "Saved" : "Draft", Boolean(fx.applied), "data-fix-id", fx.fix_id, "Review Diff")
        );
      });
    }

    const svcMeta = byId("org-services-meta");
    if (svcMeta) {
      clearNode(svcMeta);
      svcMeta.appendChild(
        makeBinderRow("Sign-in registration", String(svc.service_label || ""),
          svc.os_registration_confirmed === true ? "Last registration confirmed" : "Registration unconfirmed", false)
      );
      if (scanComplete && typeof org.elapsed_ms === "number") {
        svcMeta.appendChild(makeBinderRow("Last scan", org.elapsed_ms + " ms", partial ? "Partial" : label || "Coverage unknown", !partial && result === "CONTROLS_CHECKED"));
      }
    }
    const heartbeat = byId("org-worker-heartbeat");
    if (heartbeat) {
      heartbeat.className = workerHealthy ? "badge badge-success" : "badge badge-warn";
      heartbeat.textContent = workerHealthy && worker.pid ? "Worker PID " + worker.pid : workerStatus;
    }
  }

  function refreshSavedScan() {
    if (loadingStatus || scanning || installPending) return;
    return ensureCsrfAndStatus(true);
  }

  async function ensureCsrfAndStatus(savedOnly = false) {
    const request = ++statusRequest;
    const options = {cache: "no-store", signal: globalThis.AbortSignal?.timeout?.(8000)};
    try {
      if (!savedOnly) {
        loadingStatus = request;
        const metaRes = await fetch("/api/bootstrap-meta", options);
        const meta = await metaRes.json();
        if (request !== statusRequest) return;
        sessionCsrf = meta.csrf_token || "";
      }
      const stRes = await fetch("/api/autopilot/status", options);
      const stData = await stRes.json();
      if (request !== statusRequest) return;
      if (stRes.status !== 200) {
        renderOrganizerPayload(null);
        return;
      }
      renderOrganizerPayload(stData);
      if (byId("first-scan")) byId("first-scan").hidden = stData.can_start_scan !== true;
      if (savedOnly) return;
      savedLevel = stData.selected_compliance_mode || null;
      window.CompliAheadOverview?.refresh();
      setText("project-name", stData.project_name || "Current project");
      if (!draftRestored) {
        draftRestored = true;
        const params = new URLSearchParams(window.location.search);
        const onOnboardingPath = window.location.pathname === "/onboarding";
        const autoView = !onOnboardingPath && (!params.get("view") || params.get("view") === "auto");
        const completed = stData.onboarding_state?.v5_setup_completed === true && stData.can_start_scan === false;
        if (!userNavigated) {
          restoreDraft(stData.onboarding_state);
          if (!onOnboardingPath && !window.location.hash && (params.get("tab") === "shields" || autoView)) {
            if (params.get("tab") === "shields" && completed) switchTopView("advanced");
            else if (completed && autoView) switchTopView("organizer");
          }
        }
      }
      syncMarkets(stData.state_markets);
      reflectOnboardingState();
    } catch (_) {
      if (request === statusRequest) renderOrganizerPayload(null);
    } finally {
      if (loadingStatus === request) loadingStatus = 0;
    }
  }

  async function postAutopilot(route, payload) {
    if (!sessionCsrf) {
      const metaRes = await fetch("/api/bootstrap-meta");
      const meta = await metaRes.json();
      sessionCsrf = meta.csrf_token || "";
    }
    const res = await fetch(route, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CompliAhead-CSRF": sessionCsrf,
        "X-Nomos-CSRF": sessionCsrf
      },
      body: JSON.stringify(payload || {})
    });
    return { status: res.status, data: await res.json() };
  }

  const githubResults = {
    cli_missing: "GitHub CLI was not found. Install it and sign in outside Studio, or scan a local folder.",
    sign_in_unconfirmed: "Could not confirm GitHub sign-in. Check your network and run gh auth status in Terminal.",
    repository_unconfirmed: "Repository not confirmed. Check its name and your CLI account’s access.",
    read_unconfirmed: "Metadata found. Branch access was not confirmed. Check read permissions and try again.",
    public_read: "Public repository readable. This does not confirm access to private repositories.",
    private_read: "Private repository read access verified for this check.",
    unavailable: "Access could not be checked. Check your connection and retry."
  };

  function setupGithubCheck() {
    const input = byId("github-repo");
    const button = byId("github-check");
    if (!input || !button) return;
    let revision = 0;
    input.addEventListener("input", () => {
      revision++;
      setText("github-result", "");
    });
    button.addEventListener("click", async () => {
      if (button.disabled) return;
      const repository = input.value.trim();
      if (!/^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9_.-]{1,100}$/.test(repository)
          || /\/\.{1,2}$|gh[pousr]_|github_pat_/i.test(repository)) {
        setText("github-result", "Enter owner/repository only. Never enter a token.");
        input.focus();
        return;
      }
      const request = ++revision;
      button.disabled = true;
      setText("github-result", "Checking GitHub…");
      try {
        const out = await postAutopilot("/api/connections", {action: "github_check", repository, authorized: true});
        if (request !== revision || repository !== input.value.trim()) return;
        const status = out.status === 200 ? out.data.status : "unavailable";
        const time = new Date(out.data.checked_at);
        const verified = status === "private_read" || status === "public_read";
        const text = verified && Number.isFinite(time.valueOf()) ? githubResults[status] + " Checked " + time.toLocaleString() :
          verified ? githubResults.unavailable : githubResults[status] || githubResults.unavailable;
        setText("github-result", text);
      } catch (_) {
        if (request === revision) setText("github-result", githubResults.unavailable);
      } finally {
        button.disabled = false;
      }
    });
  }

  const DRAFT_KEYS = ["scale", "surface", "regions", "watch_scope", "selected_folders", "always_on", "cpu_mode", "auto_stage_fixes", "beliefs_enabled", "core_values_mode"];
  let savedLevel = null;
  let levelEdited = false;
  const SCALE_TO_TIER = { solo: "shield", startup: "builder", enterprise: "enterprise" };
  const SURFACE_TO_PUBLISH = { code_agents: "git_push", saas_api: "vercel_netlify", media_voice: "git_push" };

  function setSelectValue(id, value) {
    const el = byId(id);
    if (el && value) el.value = value;
  }

  function reflectOnboardingState() {
    const team = SCALE_LABELS[state.scale] || state.scale;
    const surface = SURFACE_LABELS[state.surface] || state.surface;
    const marketLabels = state.regions.map(r => REGION_LABELS[r] || r).concat(markets?.states || []).join(", ") || "None";
    setText("org-pill-team", "Team: " + team);
    setText("org-pill-markets", "Markets: " + marketLabels);
    setText(
      "adv-onboarding-summary",
      team + " · " + surface + " · Markets: " + marketLabels +
      " · Scope: " + (state.watch_scope === "workspace_only" ? state.selected_folders.join(", ") || "No project files selected" : "All project files") +
      " · CPU: " + state.cpu_mode + " · Always-on: " + (state.always_on ? "Yes" : "No") +
      " · Stage fixes: " + (state.auto_stage_fixes ? "Yes" : "No") + " · Beliefs: " + state.core_values_mode
    );
    if (!levelEdited) setSelectValue("select-compliance-tier", savedLevel || SCALE_TO_TIER[state.scale]);
    setSelectValue("select-publish-surface", SURFACE_TO_PUBLISH[state.surface]);
    setSelectValue("select-regional-pack", state.surface === "media_voice" ? "creator_c2pa_shield" : "general_software");
  }

  function restoreDraft(draft) {
    if (!draft || typeof draft !== "object") return;
    DRAFT_KEYS.forEach(function (key) {
      // Starting at sign-in requires an explicit selection in this setup session.
      if (key !== "always_on" && draft[key] !== undefined) state[key] = draft[key];
    });
    document.querySelectorAll("[data-choice-group]").forEach(function (grp) {
      const key = grp.getAttribute("data-choice-group");
      grp.querySelectorAll(".choice-pill").forEach(function (pill) {
        const on = pill.getAttribute("data-val") === state[key];
        pill.classList.toggle("selected", on);
        pill.setAttribute("aria-pressed", on ? "true" : "false");
      });
    });
    document.querySelectorAll("[data-region]").forEach(function (pill) {
      const on = state.regions.indexOf(pill.getAttribute("data-region")) >= 0;
      pill.classList.toggle("selected", on);
      pill.setAttribute("aria-pressed", on ? "true" : "false");
    });
    document.querySelectorAll("[data-folder-chip]").forEach(function (chip) {
      const on = state.selected_folders.indexOf(chip.getAttribute("data-folder-chip")) >= 0;
      chip.classList.toggle("selected", on);
      chip.setAttribute("aria-pressed", on ? "true" : "false");
    });
    state.selected_folders.forEach(showWatchedFolderChip);
    syncCpuButtonsDom();
    const autoStage = byId("btn-toggle-autostage");
    if (autoStage) {
      autoStage.classList.toggle("ca-switch-on", state.auto_stage_fixes);
      autoStage.setAttribute("aria-checked", state.auto_stage_fixes ? "true" : "false");
    }
    updateSlide1Summary();
    syncScopeUi();
    syncAlwaysOnDom();
    syncBeliefsDom();
    const params = new URLSearchParams(window.location.search);
    const slide = Number(draft.slide || 0);
    if (!params.get("view") && !params.get("tab") && slide >= 2 && slide <= 5) {
      goToSlide(slide);
    }
  }

  async function saveDraftNow() {
    const out = {};
    DRAFT_KEYS.forEach(function (key) { out[key] = Array.isArray(state[key]) ? state[key].slice() : state[key]; });
    out.slide = currentSlide;
    reflectOnboardingState();
    draftSaveQueue = draftSaveQueue.then(async function () {
      try {
        const response = await postAutopilot("/api/autopilot/onboarding-state", { state: out });
        if (response.status !== 200) setText("org-worker-heartbeat", "Selections not saved");
      } catch (_) {
        setText("org-worker-heartbeat", "Selections not saved");
      }
    });
    await draftSaveQueue;
  }

  function scheduleDraftSave() {
    draftRestored = true;
    if (typeof setTimeout !== "function") return;
    if (draftSaveTimer !== null) clearTimeout(draftSaveTimer);
    draftSaveTimer = setTimeout(function () {
      draftSaveTimer = null;
      saveDraftNow();
    }, 250);
  }

  function buildInstallPayload() {
    const disabled = [];
    document.querySelectorAll(".onb-cv-chk").forEach(function (chk) {
      if (!chk.checked) {
        disabled.push(chk.value);
      }
    });
    const customInput = byId("onb-custom-cv-input");
    const regionsOut = state.regions.length > 0 ? state.regions.slice() : ["us", "eu"];
    return {
      scale: state.scale,
      surface: state.surface,
      regions: regionsOut,
      watch_scope: state.watch_scope,
      selected_folders: state.watch_scope === "workspace_only" ? state.selected_folders.slice() : [],
      cloud_scopes: [],
      ...marketPayload(),
      always_on: state.always_on,
      cpu_mode: state.cpu_mode,
      auto_stage_fixes: state.auto_stage_fixes,
      core_values_mode: state.core_values_mode,
      disabled_core_values_sections: disabled,
      custom_core_values_text: customInput ? customInput.value : ""
    };
  }

  async function runServiceInstall(openOrganizerAfter) {
    if (installPending || scanning) return false;
    setText("setup-error", "");
    if (byId("ca-folder-path") && state.watch_scope === "workspace_only" && (!state.selected_folders.length || byId("ca-folder-path").value.trim())) {
      goToSlide(2);
      setText("first-scan-status", "Select an existing folder before scanning.");
      return false;
    }
    const payload = buildInstallPayload();
    const selections = JSON.stringify(payload);
    if (selections === appliedSelections) {
      if (openOrganizerAfter) switchTopView("organizer");
      refreshSavedScan();
      return true;
    }
    installPending = true;
    beginScan();
    syncAlwaysOnDom();
    const osBadge = byId("os-service-install-badge");
    if (osBadge) {
      osBadge.className = "badge badge-warn";
      osBadge.textContent = state.always_on ? "Checking sign-in setup…" : "Building Initial Binder...";
    }
    const finishBtn = byId("btn-finish-onboarding");
    if (finishBtn && openOrganizerAfter) {
      finishBtn.textContent = "Building Audit Binder...";
    }
    try {
      const out = await postAutopilot("/api/autopilot/onboard-install", payload);
      statusRequest += 1;
      if (selections !== JSON.stringify(buildInstallPayload())) {
        await ensureCsrfAndStatus();
        return false;
      }
      if (out.status === 200 && ["SCAN_COMPLETE", "PARTIAL", "NO_FOLDERS"].includes(out.data?.organizer?.status)) {
        confirmMarkets(out.data);
        appliedSelections = JSON.stringify(buildInstallPayload());
        savedLevel = out.data.selected_compliance_mode || null;
        reflectOnboardingState();
        renderOrganizerPayload(out.data);
        if (openOrganizerAfter) {
          switchTopView("organizer");
        }
        return true;
      } else {
        await ensureCsrfAndStatus();
        const message = out.data?.error === "MARKETS_CHANGED" ? "Markets changed. Reload Studio and review your selections."
          : out.data?.error === "INVALID_FOLDER_OR_MARKETS" ? "Review your folders and markets. Each folder must exist inside this project."
          : "Scan unconfirmed. Check the saved scope and retry. " + (out.data?.error || "");
        setText("setup-error", message);
        setText("os-service-install-badge", message);
      }
    } catch (_) {
      appliedSelections = "";
      renderOrganizerPayload(null);
      setText("setup-error", "Scan unconfirmed. Check Organizer before trying again.");
    } finally {
      installPending = false;
      syncAlwaysOnDom();
      if (finishBtn && openOrganizerAfter) {
        finishBtn.textContent = "Open organizer";
      }
    }
    return false;
  }

  function addWatchedFolderChip(folderLabel) {
    const clean = folderLabel.endsWith("/") ? folderLabel : folderLabel + "/";
    if (state.selected_folders.indexOf(clean) < 0) {
      state.selected_folders.push(clean);
    }
    showWatchedFolderChip(clean);
    state.watch_scope = "workspace_only";
    syncScopeUi();
  }

  function showWatchedFolderChip(clean) {
    const drawer = byId("ca-custom-folders-panel");
    const picker = byId("btn-grant-files-picker");
    if (drawer && typeof document.createElement === "function") {
      let exists = false;
      drawer.querySelectorAll("[data-folder-chip]").forEach(function (ch) {
        if (ch.getAttribute("data-folder-chip") === clean) {
          exists = true;
          ch.classList.add("selected");
          ch.setAttribute("aria-pressed", "true");
        }
      });
      if (!exists) {
        const chip = document.createElement("button");
        chip.className = "ca-folder-chip selected";
        chip.type = "button";
        chip.setAttribute("aria-pressed", "true");
        chip.setAttribute("data-folder-chip", clean);
        chip.textContent = clean;
        if (picker && typeof drawer.insertBefore === "function") {
          drawer.insertBefore(chip, picker);
        } else {
          drawer.appendChild(chip);
        }
      }
    }
  }

  function closestFromEvent(ev, selector) {
    let el = ev.target;
    if (el && el.nodeType === 3) {
      el = el.parentElement;
    }
    return el && typeof el.closest === "function" ? el.closest(selector) : null;
  }

  // Bind delegated click & keyboard listeners immediately (independent of DOMContentLoaded timing)
  document.addEventListener("click", async function (ev) {
    if (closestFromEvent(ev, "#view-onboarding, .view-switch-btn")) userNavigated = true;
    const first = closestFromEvent(ev, "#btn-first-scan");
    if (first) {
      ev.preventDefault();
      if (first.disabled || scanning || installPending || byId("first-scan").hidden) return;
      if (state.watch_scope === "workspace_only" && byId("ca-folder-path")?.value.trim()) {
        setText("first-scan-status", "Check and add the folder you entered, or clear the field.");
        return;
      }
      const scope = {mode: state.watch_scope, selected_folders: state.watch_scope === "workspace_only"
        ? state.selected_folders.slice() : [], regions: state.regions.slice()};
      scanning = true;
      beginScan();
      syncScopeUi();
      setText("first-scan-status", "Building your local evidence binder…");
      try {
        const result = await postAutopilot("/api/autopilot/scan-now", {cpu_mode: "balanced", first_scope: scope, ...marketPayload()});
        if (result.status === 200 && result.data?.ok) confirmMarkets(result.data);
        await ensureCsrfAndStatus();
        if (result.status === 200 && result.data?.ok && ["SCAN_COMPLETE", "PARTIAL"].includes(result.data.organizer?.status)) {
          setText("first-scan-status", "");
          if (currentSlide === 2 && !byId("view-onboarding").classList.contains("is-hidden")) {
            switchTopView("organizer");
            byId("scan-evidence")?.focus();
          }
        } else {
          setText("first-scan-status", result.data?.error === "INSUFFICIENT_DISK_SPACE" ?
            "Scan paused. Free at least 25 GiB total, then retry in Organizer." :
            result.status === 409 ? "Setup changed. Open Organizer to check saved folders."
            : "Scan unavailable. Check your folders and markets, then retry in Organizer.");
        }
      } catch (_) {
        renderOrganizerPayload(null);
        setText("first-scan-status", "Scan unconfirmed. Refresh Organizer to check progress.");
      } finally {
        scanning = false;
        syncScopeUi();
      }
      return;
    }
    if (closestFromEvent(ev, "#view-onboarding")) {
      if (scanning || installPending) { ev.preventDefault(); return; }
      scheduleDraftSave();
    }
    const jumpBtn = closestFromEvent(ev, "[data-slide-jump]");
    if (jumpBtn) {
      ev.preventDefault();
      goToSlide(jumpBtn.getAttribute("data-slide-jump"));
      return;
    }

    const backCardBtn = closestFromEvent(ev, "#btn-card-back");
    if (backCardBtn) {
      ev.preventDefault();
      if (currentSlide > 1) {
        goToSlide(currentSlide - 1);
      }
      return;
    }

    const primCardBtn = closestFromEvent(ev, "#btn-card-primary");
    if (primCardBtn) {
      ev.preventDefault();
      if (primCardBtn.disabled) return;
      if (currentSlide < 5) {
        goToSlide(currentSlide + 1);
      } else if (currentSlide === 5) {
        const ready = await runServiceInstall(false);
        if (ready && currentSlide === 5) goToSlide(6);
      } else {
        switchTopView("organizer");
        refreshSavedScan();
      }
      return;
    }

    const secCardBtn = closestFromEvent(ev, "#btn-card-secondary");
    if (secCardBtn) {
      ev.preventDefault();
      if (currentSlide === 3) {
            goToSlide(4);
      } else if (currentSlide === 4) {
        state.always_on = false;
        syncAlwaysOnDom();
        goToSlide(5);
      }
      return;
    }

    const nextBtn = closestFromEvent(ev, "[data-slide-next]");
    if (nextBtn) {
      ev.preventDefault();
      goToSlide(nextBtn.getAttribute("data-slide-next"));
      return;
    }

    const prevBtn = closestFromEvent(ev, "[data-slide-prev]");
    if (prevBtn) {
      ev.preventDefault();
      goToSlide(prevBtn.getAttribute("data-slide-prev"));
      return;
    }

    const choicePill = closestFromEvent(ev, "[data-choice-group] .choice-pill");
    if (choicePill) {
      ev.preventDefault();
      const grp = choicePill.closest("[data-choice-group]");
      const key = grp ? grp.getAttribute("data-choice-group") : "";
      if (key) {
        state[key] = choicePill.getAttribute("data-val") || "";
        grp.querySelectorAll(".choice-pill").forEach(function (p) {
          p.classList.remove("selected");
          p.setAttribute("aria-pressed", "false");
          if (p.getAttribute("role") === "radio") {
            p.setAttribute("aria-checked", "false");
          }
        });
        choicePill.classList.add("selected");
        choicePill.setAttribute("aria-pressed", "true");
        if (choicePill.getAttribute("role") === "radio") {
          choicePill.setAttribute("aria-checked", "true");
        }
        updateSlide1Summary();
      }
      return;
    }

    const regionPill = closestFromEvent(ev, "[data-region]");
    if (regionPill) {
      ev.preventDefault();
      const reg = regionPill.getAttribute("data-region");
      const idx = state.regions.indexOf(reg);
      if (idx >= 0 && markets?.states.length && !state.regions.some(r => r !== reg && ["us", "global"].includes(r))) {
        setText("setup-error", "Clear the U.S. state selection before removing this market.");
        return;
      }
      setText("setup-error", "");
      const allowZero = Boolean(byId("ca-no-markets"));
      if (idx >= 0 && (allowZero || state.regions.length > 1)) {
        state.regions.splice(idx, 1);
        regionPill.classList.remove("selected");
        regionPill.setAttribute("aria-pressed", "false");
      } else if (idx < 0 && reg) {
        state.regions.push(reg);
        regionPill.classList.add("selected");
        regionPill.setAttribute("aria-pressed", "true");
      }
      updateSlide1Summary();
      syncCardChrome();
      return;
    }

    const scopeBtn = closestFromEvent(ev, "#btn-toggle-scope");
    if (scopeBtn) {
      ev.preventDefault();
      state.watch_scope = state.watch_scope === "all_files" ? "workspace_only" : "all_files";
      syncScopeUi();
      return;
    }

    const folderChip = closestFromEvent(ev, "[data-folder-chip]");
    if (folderChip) {
      ev.preventDefault();
      const dir = folderChip.getAttribute("data-folder-chip") || "";
      const idx = state.selected_folders.indexOf(dir);
      if (idx >= 0) {
        state.selected_folders.splice(idx, 1);
        folderChip.classList.remove("selected");
        folderChip.setAttribute("aria-pressed", "false");
      } else if (idx < 0 && dir) {
        state.selected_folders.push(dir);
        folderChip.classList.add("selected");
        folderChip.setAttribute("aria-pressed", "true");
      }
      syncScopeUi();
      return;
    }

    const toggleAccessBtn = closestFromEvent(ev, "#btn-toggle-access");
    if (toggleAccessBtn) {
      ev.preventDefault();
      const panel = byId("ca-access-panel");
      if (panel) {
        const nextOpen = panel.classList.contains("is-hidden");
        panel.classList.toggle("is-hidden", !nextOpen);
        toggleAccessBtn.setAttribute("aria-expanded", nextOpen ? "true" : "false");
      }
      return;
    }

    if (closestFromEvent(ev, "#setup-editors")) {
      const panel = byId("runtime-connect");
      if (panel) {
        panel.open = true;
        const outer = panel.parentElement.closest("details");
        if (outer) outer.open = true;
        byId("runtime-host")?.focus();
      }
      return;
    }
    if (closestFromEvent(ev, "#setup-destinations")) {
      switchTopView("advanced");
      byId("nav-tab-2")?.click();
      byId("creator-connections")?.focus();
      return;
    }

    const alwaysOnBtn = closestFromEvent(ev, "#btn-toggle-always-on");
    if (alwaysOnBtn) {
      ev.preventDefault();
      state.always_on = !state.always_on;
      syncAlwaysOnDom();
      return;
    }

    const cpuCard = closestFromEvent(ev, "[data-cpu-mode]");
    if (cpuCard) {
      ev.preventDefault();
      state.cpu_mode = cpuCard.getAttribute("data-cpu-mode") || "balanced";
      syncCpuButtonsDom();
      return;
    }

    const toggleInstallBtn = closestFromEvent(ev, "#btn-toggle-install");
    if (toggleInstallBtn) {
      ev.preventDefault();
      const panel = byId("ca-install-panel");
      if (panel) {
        const nextOpen = panel.classList.contains("is-hidden");
        panel.classList.toggle("is-hidden", !nextOpen);
        toggleInstallBtn.setAttribute("aria-expanded", nextOpen ? "true" : "false");
      }
      return;
    }

    const autoStageBtn = closestFromEvent(ev, "#btn-toggle-autostage");
    if (autoStageBtn) {
      ev.preventDefault();
      state.auto_stage_fixes = !state.auto_stage_fixes;
      autoStageBtn.classList.toggle("ca-switch-on", state.auto_stage_fixes);
      autoStageBtn.setAttribute("aria-checked", state.auto_stage_fixes ? "true" : "false");
      return;
    }

    const beliefsBtn = closestFromEvent(ev, "#btn-toggle-beliefs");
    if (beliefsBtn) {
      ev.preventDefault();
      state.beliefs_enabled = !state.beliefs_enabled;
      state.core_values_mode = state.beliefs_enabled
        ? (state.last_enabled_cv_mode || "founder_default")
        : "statutory_floor_only";
      syncBeliefsDom();
      return;
    }

    const beliefsCustomBtn = closestFromEvent(ev, "#btn-toggle-beliefs-custom");
    if (beliefsCustomBtn) {
      ev.preventDefault();
      const drawer = byId("ca-beliefs-custom-drawer");
      if (drawer) {
        const nextOpen = drawer.classList.contains("is-hidden");
        drawer.classList.toggle("is-hidden", !nextOpen);
        beliefsCustomBtn.setAttribute("aria-expanded", nextOpen ? "true" : "false");
      }
      return;
    }

    const cvPill = closestFromEvent(ev, "[data-cv-mode]");
    if (cvPill) {
      ev.preventDefault();
      const mode = cvPill.getAttribute("data-cv-mode") || "founder_default";
      state.core_values_mode = mode;
      if (mode === "statutory_floor_only") {
        state.beliefs_enabled = false;
      } else {
        state.beliefs_enabled = true;
        state.last_enabled_cv_mode = mode;
      }
      syncBeliefsDom();
      return;
    }

    const enableS6Btn = closestFromEvent(ev, "#btn-slide6-enable-alwayson");
    if (enableS6Btn) {
      ev.preventDefault();
      state.always_on = true;
      syncAlwaysOnDom();
      await runServiceInstall(false);
      return;
    }

    const openBinderS6Btn = closestFromEvent(ev, "#btn-slide6-open-binder");
    if (openBinderS6Btn) {
      ev.preventDefault();
      if (openBinderS6Btn.disabled) return;
      switchTopView("organizer");
      refreshSavedScan();
      return;
    }

    const downloadBinderLink = closestFromEvent(ev, "#btn-slide6-download-zip, #btn-download-binder-zip");
    if (downloadBinderLink && downloadBinderLink.getAttribute("aria-disabled") === "true") {
      ev.preventDefault();
      return;
    }

    const topOnb = closestFromEvent(ev, "#btn-view-onboarding");
    if (topOnb) {
      ev.preventDefault();
      switchTopView("onboarding");
      return;
    }
    const topOrg = closestFromEvent(ev, "#btn-view-organizer");
    if (topOrg) {
      ev.preventDefault();
      switchTopView("organizer");
      if (!scanning && !installPending) ensureCsrfAndStatus();
      return;
    }
    const topAdv = closestFromEvent(ev, "#btn-view-advanced");
    if (topAdv) {
      ev.preventDefault();
      switchTopView("advanced");
      return;
    }
    const reopenBtn = closestFromEvent(ev, "#btn-reopen-slides");
    if (reopenBtn) {
      ev.preventDefault();
      goToSlide(1);
      return;
    }

    const pickerBtn = closestFromEvent(ev, "#btn-grant-files-picker");
    if (pickerBtn) {
      ev.preventDefault();
      const input = byId("ca-folder-path");
      const path = input.value.trim();
      if (!path || path.startsWith("/") || path.split("/").some(part => part === "." || part === "..")) {
        setText("first-scan-status", "Enter a folder relative to this project, such as site/images.");
        input.focus();
        return;
      }
      pickerBtn.disabled = true;
      setText("first-scan-status", "Checking folder…");
      try {
        const result = await postAutopilot("/api/autopilot/check-folder", {folder: path});
        if (input.value.trim() !== path || state.watch_scope !== "workspace_only") return;
        if (result.status !== 200 || !result.data?.folder) {
          setText("first-scan-status", "Choose an existing, available folder inside the project. No folders were created.");
          input.focus();
          return;
        }
        addWatchedFolderChip(result.data.folder);
        input.value = "";
        setText("first-scan-status", "Folder selected. No folders were created.");
        scheduleDraftSave();
      } catch (_) {
        setText("first-scan-status", "Folder check unavailable. Try again.");
      } finally {
        pickerBtn.disabled = false;
      }
      return;
    }

    const installBtn = closestFromEvent(ev, "#btn-install-os-services");
    if (installBtn) {
      ev.preventDefault();
      if (state.always_on) await runServiceInstall(false);
      return;
    }

    const finishBtn = closestFromEvent(ev, "#btn-finish-onboarding");
    if (finishBtn) {
      ev.preventDefault();
      await runServiceInstall(true);
      return;
    }

    const scanNowBtn = closestFromEvent(ev, "#btn-organizer-scan-now");
    if (scanNowBtn) {
      ev.preventDefault();
      if (scanning || installPending || scanNowBtn.disabled || !previewOrganizer.scan_scope) return;
      const expectedScope = previewOrganizer.scan_scope;
      scanning = true;
      beginScan();
      scanNowBtn.textContent = "Scanning...";
      try {
        const response = await postAutopilot("/api/autopilot/scan-now", {
          cpu_mode: state.cpu_mode, expected_scope: expectedScope
        });
        await ensureCsrfAndStatus();
        if (response.status !== 200) setText("org-binder-count",
          response.data?.error === "INSUFFICIENT_DISK_SPACE" ? "Scan paused · 25 GiB free space required" :
          response.data?.error === "FOLDER_UNAVAILABLE" ? "Check selected folders in Setup" :
          response.status === 409 ? "Selection changed · review before scanning" : "Scan unavailable");
      } catch (_) {
        renderOrganizerPayload(null);
        setText("org-binder-count", "Scan unavailable");
      } finally {
        scanning = false;
      }
      return;
    }

    const applyFixesBtn = closestFromEvent(ev, "#btn-apply-all-fixes");
    if (applyFixesBtn) {
      ev.preventDefault();
      if (applyFixesBtn.disabled) return;
      applyFixesBtn.disabled = true;
      applyFixesBtn.textContent = "Saving…";
      try {
        const applied = await postAutopilot("/api/autopilot/apply-fixes", {});
        await ensureCsrfAndStatus();
        applyFixesBtn.textContent = applied.status === 200 ? applied.data.applied_count + " copies saved" : "Save failed";
        if (applied.status !== 200) applyFixesBtn.disabled = false;
      } catch (_) {
        applyFixesBtn.textContent = "Save failed";
        applyFixesBtn.disabled = false;
      }
      return;
    }

    const togglePowerBtn = closestFromEvent(ev, "#btn-toggle-daemon-power");
    if (togglePowerBtn) {
      ev.preventDefault();
      if (togglePowerBtn.disabled) return;
      togglePowerBtn.disabled = true;
      const nextEnable = !state.service_installed;
      try {
        await postAutopilot("/api/autopilot/toggle-service", { enable: nextEnable });
        await ensureCsrfAndStatus();
      } catch (_) {
        setText("org-binder-count", "Background watcher toggle unavailable");
      } finally {
        togglePowerBtn.disabled = false;
      }
    }
  });

  document.addEventListener("keydown", function (ev) {
    if (byId("setup-guide")?.open) return;
    const tag = (ev.target && ev.target.tagName) ? ev.target.tagName.toLowerCase() : "";
    if (tag === "input" || tag === "textarea" || tag === "select") return;
    const vOnb = byId("view-onboarding");
    if (!vOnb || vOnb.classList.contains("is-hidden")) return;
    if (scanning || installPending) return;
    if (ev.key === "ArrowRight" && currentSlide < maxSlideCount()) goToSlide(currentSlide + 1);
    if (ev.key === "ArrowLeft" && currentSlide > 1) goToSlide(currentSlide - 1);
    if (ev.key === "ArrowRight" || ev.key === "ArrowLeft") scheduleDraftSave();
  });

  function initOnboardingView() {
    hydrateStateFromDom();
    setupGithubCheck();
    byId("select-compliance-tier")?.addEventListener("change", () => { levelEdited = true; });
    renderOrganizerPayload(null);
    const params = new URLSearchParams(window.location.search);
    window.CompliAheadOnboarding = {
      refreshStatus: () => !scanning && !installPending && ensureCsrfAndStatus(),
      refreshSavedScan, showScope: () => goToSlide(2)
    };
    if (window.location.pathname === "/onboarding") {
      switchTopView("onboarding");
    } else if (params.get("view") === "organizer") {
      switchTopView("organizer");
    } else if (params.get("view") === "advanced" || (params.get("tab") && params.get("tab") !== "shields")) {
      switchTopView("advanced");
    } else {
      switchTopView("onboarding");
    }
    updateSlide1Summary();
    syncScopeUi();
    syncAlwaysOnDom();
    syncCpuButtonsDom();
    ensureCsrfAndStatus();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initOnboardingView);
  } else {
    initOnboardingView();
  }
})();
