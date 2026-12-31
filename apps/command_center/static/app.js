/**
 * CompliAhead Command Center Studio Application Logic (`app.js`)
 * 100% XSS-Safe DOM Manipulation & Zero Inline Style Mutations (zero unsafe sinks).
 */

(function () {
  "use strict";

  let csrfToken = "";
  let currentRpId = "localhost";
  let currentCoreValuesMode = "founder_default";
  let activeChallenge = null;
  let challengeMintedAt = 0;
  let lastChromaEvidence = null;
  let lastAudioEvidence = null;
  let lastWebAuthnAssertion = null;
  let lastOrbTrack = null;
  let activePairSessionId = "";
  let handoffTimer = null;
  let readinessRequest = 0;
  let brandRequest = 0;
  let quorumRequest = 0;

  function setSafeText(id, text) {
    const el = document.getElementById(id);
    if (el) {
      el.textContent = String(text);
    }
  }

  function clearElement(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function syncCoreValuesSubpanels() {
    const custSecPanel = document.getElementById("customize-sections-panel");
    const byoPanel = document.getElementById("custom-charter-panel");
    if (custSecPanel) {
      custSecPanel.classList.toggle("is-hidden", currentCoreValuesMode !== "customize_sections");
    }
    if (byoPanel) {
      byoPanel.classList.toggle("is-hidden", currentCoreValuesMode !== "bring_your_own");
    }
  }

  function updateDwellTimerBadge() {
    const badge = document.getElementById("dwell-timer-badge");
    if (!badge) return;
    if (!activeChallenge || !challengeMintedAt) {
      badge.className = "badge badge-warn";
      badge.textContent = "Dwell: Mint challenge first";
      return;
    }
    const elapsed = Math.max(0, Math.round(performance.now() - challengeMintedAt));
    if (elapsed >= 1500) {
      badge.className = "badge badge-success";
      badge.textContent = "Dwell: " + elapsed + "ms (READY >=1500ms)";
    } else {
      badge.className = "badge badge-warn";
      badge.textContent = "Dwell: " + elapsed + "ms (HOLD >=1500ms)";
    }
  }

  setInterval(updateDwellTimerBadge, 100);

  function initAccessibilityToggle() {
    const btn = document.getElementById("btn-toggle-caps");
    if (!btn) return;
    btn.addEventListener("click", function () {
      const nextState = btn.getAttribute("aria-pressed") !== "true";
      btn.setAttribute("aria-pressed", String(nextState));
      document.body.classList.toggle("all-caps-accessibility", nextState);
    });
  }

  const TAB_ALIASES = {
    questionnaire: "tab-covenant",
    covenant: "tab-covenant",
    readiness: "tab-readiness",
    shield: "tab-shields",
    shields: "tab-shields",
    biometric: "tab-quorum",
    quorum: "tab-quorum",
    "tab-verify": "tab-quorum",
    inchat: "tab-simulator"
  };

  function applyUrlTabParam() {
    const params = new URLSearchParams(window.location.search);
    const pairSid = (params.get("pair_session_id") || "").trim();
    if (pairSid && /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(pairSid)) {
      activePairSessionId = pairSid;
      const badge = document.getElementById("quorum-handoff-status");
      if (badge) {
        badge.className = "badge badge-warn";
        badge.textContent = "ZK Pairing Session: " + pairSid;
      }
    }
    const raw = params.get("tab") || "";
    const panelId = TAB_ALIASES[raw] || raw;
    if (!panelId || !/^tab-[a-z]+$/.test(panelId)) return;
    const panel = document.getElementById(panelId);
    const navBtn = document.querySelector('.nav-item[data-tab="' + panelId + '"]');
    if (panel && navBtn) {
      const advView = document.getElementById("view-advanced-studio");
      const onbView = document.getElementById("view-onboarding");
      if (advView && advView.classList && typeof advView.classList.remove === "function") advView.classList.remove("is-hidden");
      if (onbView && onbView.classList && typeof onbView.classList.add === "function") onbView.classList.add("is-hidden");
      if (typeof ensureAdvancedStudioLoaded === "function") ensureAdvancedStudioLoaded();
      navBtn.click();
    }
  }

  function mountWidgetPreview() {
    const slot = document.getElementById("mcp-widget-slot");
    if (!slot || document.getElementById("mcp-widget-embed")) return;
    const frame = document.createElement("iframe");
    frame.id = "mcp-widget-embed";
    frame.className = "mcp-widget-frame";
    frame.title = "CompliAhead MCP App Widget";
    frame.src = "/widget/mcp-app";
    slot.appendChild(frame);
  }

  function initNavigation() {
    const navItems = document.querySelectorAll(".nav-item");
    const panels = document.querySelectorAll(".tab-panel");

    navItems.forEach(function (btn) {
      btn.addEventListener("click", function () {
        const targetId = btn.getAttribute("data-tab");
        navItems.forEach(function (b) {
          b.classList.remove("active");
          b.setAttribute("aria-selected", "false");
        });
        panels.forEach(function (p) { p.classList.remove("active"); });
        btn.classList.add("active");
        btn.setAttribute("aria-selected", "true");
        const targetPanel = document.getElementById(targetId);
        if (targetPanel) {
          targetPanel.classList.add("active");
          if (targetId === "tab-simulator") mountWidgetPreview();
          window.CompliAheadOverview?.sync();
        }
      });
    });
  }

  async function loadBootstrapMeta() {
    try {
      const res = await fetch("/api/bootstrap-meta");
      const data = await res.json();
      csrfToken = data.csrf_token || "";
      currentRpId = data.rp_id || "localhost";

      if (data.founders_note) {
        setSafeText("founders-note-body", data.founders_note);
      }

      const modesContainer = document.getElementById("core-values-modes-container");
      if (modesContainer && Array.isArray(data.core_values_modes)) {
        clearElement(modesContainer);
        data.core_values_modes.forEach(function (mode) {
          const modeKey = mode.value || mode.id;
          const pill = document.createElement("button");
          pill.type = "button";
          pill.className = "mode-pill" + (modeKey === currentCoreValuesMode ? " selected" : "");
          pill.setAttribute("data-mode-id", modeKey);
          pill.setAttribute("aria-pressed", modeKey === currentCoreValuesMode ? "true" : "false");

          const titleEl = document.createElement("div");
          titleEl.className = "mode-title";
          titleEl.textContent = mode.title || mode.label || modeKey;

          const descEl = document.createElement("div");
          descEl.className = "mode-desc";
          descEl.textContent = mode.summary || mode.description || "";

          pill.appendChild(titleEl);
          pill.appendChild(descEl);

          pill.addEventListener("click", function () {
            currentCoreValuesMode = modeKey;
            document.querySelectorAll(".mode-pill").forEach(function (p) {
              p.classList.remove("selected");
              p.setAttribute("aria-pressed", "false");
            });
            pill.classList.add("selected");
            pill.setAttribute("aria-pressed", "true");
            syncCoreValuesSubpanels();
          });

          modesContainer.appendChild(pill);
        });
        syncCoreValuesSubpanels();
      }
    } catch (err) {
      setSafeText("founders-note-body", "Error loading bootstrap metadata: " + String(err));
    }
  }

  function collectQuestionnairePayload(signCovenant) {
    const disabledSections = [];
    document.querySelectorAll(".cv-section-chk").forEach(function (chk) {
      if (!chk.checked) {
        disabledSections.push(chk.value);
      }
    });
    const customTextEl = document.getElementById("input-custom-core-values");
    const confirmEl = document.getElementById("input-covenant-confirm");
    return {
      project_mode: document.getElementById("select-project-mode").value,
      actor_role: document.getElementById("select-actor-role").value,
      compliance_tier: document.getElementById("select-compliance-tier").value,
      regional_industry_packs: [document.getElementById("select-regional-pack").value],
      publishing_surfaces: [document.getElementById("select-publish-surface").value],
      core_values_mode: currentCoreValuesMode,
      disabled_core_values_sections: disabledSections,
      custom_core_values_text: customTextEl ? customTextEl.value : "",
      covenant_confirmation: confirmEl ? confirmEl.value : "I ACCEPT THE 95/5 COVENANT",
      sign_covenant: Boolean(signCovenant)
    };
  }

  async function evaluateQuestionnaire(signCovenant) {
    setSafeText("questionnaire-status-msg", signCovenant ? "Signing HMAC 95/5 Covenant..." : "Evaluating project scope & covenant...");
    const reqPayload = collectQuestionnairePayload(signCovenant);
    try {
      const res = await fetch("/api/questionnaire-evaluate", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CompliAhead-CSRF": csrfToken,
          "X-Nomos-CSRF": csrfToken
        },
        body: JSON.stringify(reqPayload)
      });
      const data = await res.json();
      if (res.status !== 200) {
        setSafeText("covenant-preview-block", JSON.stringify(data, null, 2));
        setSafeText("questionnaire-status-msg", "Validation error (" + res.status + ")");
        return;
      }
      if (signCovenant && data.signed_covenant) {
        const signedStr = JSON.stringify(data.signed_covenant, null, 2);
        setSafeText("covenant-preview-block", signedStr);
        setSafeText("questionnaire-status-msg", "HMAC-SHA256 Covenant signed (" + data.core_values_mode + ")");
        const blob = new Blob([signedStr + "\n"], { type: "application/json" });
        const dlUrl = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = dlUrl;
        link.download = "HUMAN_AI_COMPLIANCE_COVENANT.json";
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        URL.revokeObjectURL(dlUrl);
      } else {
        setSafeText("covenant-preview-block", JSON.stringify(data.covenant_preview, null, 2));
        setSafeText("questionnaire-status-msg", "Covenant preview generated (" + data.core_values_mode + ")");
      }
    } catch (err) {
      setSafeText("questionnaire-status-msg", "Evaluation error: " + String(err));
    }
  }

  function clearReadiness(status) {
    setSafeText("readiness-pct-val", "–");
    setSafeText("readiness-verified-sub", status);
    setSafeText("oracle-status-pill", status);
    const ringCircle = document.getElementById("readiness-ring-circle");
    if (ringCircle) ringCircle.setAttribute("stroke-dashoffset", String(2 * Math.PI * 66));
    const gateBadge = document.getElementById("gate-decision-badge");
    if (gateBadge) {
      gateBadge.className = "badge badge-warn";
      gateBadge.textContent = "Gate not evaluated";
    }
    setSafeText("gate-guidance", "");
    const tableBody = document.getElementById("reqs-table-body");
    if (tableBody) clearElement(tableBody);
  }

  function showGatePreview(data) {
    const badge = document.getElementById("gate-decision-badge");
    if (!badge || !data || typeof data.allowed !== "boolean") return;
    if (data.is_publishing_command === false && data.allowed) {
      badge.textContent = "No publication detected";
      return;
    }
    if (data.is_publishing_command !== true && data.allowed) return;
    const reasons = data.blocking_reasons;
    if (!Array.isArray(reasons) || data.allowed !== (reasons.length === 0)) return;
    badge.className = data.allowed ? "badge badge-success" : "badge badge-warn";
    badge.textContent = data.allowed ? "Preview · command allowed by this gate" : "Preview · command held";
    if (!data.allowed) {
      const cleanList = (arr) => Array.isArray(arr)
        ? arr.map((item) => String(item || "").trim()).filter((msg, idx, list) => msg && list.indexOf(msg) === idx)
        : [];
      const remediations = cleanList(data.remediations);
      const unique = remediations.length > 0 ? remediations : cleanList(reasons);
      setSafeText("gate-guidance", unique.length > 0 ? unique.join(" · ") : "Review the project checks.");
    }
  }

  async function testPublication() {
    const request = ++readinessRequest;
    const command = document.getElementById("input-test-cmd").value;
    clearReadiness("Static checks not requested");
    try {
      const res = await fetch("/api/compliance-gate/evaluate", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CompliAhead-CSRF": csrfToken },
        body: JSON.stringify({ command_line: command, log_worm: false })
      });
      const data = await res.json();
      if (request !== readinessRequest) return;
      if (res.ok && data && data.ok === true) showGatePreview(data);
      else setSafeText("gate-guidance", data && data.error === "NO_FOLDERS"
        ? "Select project files in Setup." : "Check unavailable. Review your command and try again.");
    } catch (_) {
      if (request === readinessRequest) setSafeText("gate-guidance", "Check unavailable. Try again.");
    }
  }

  async function loadReadiness() {
    const request = ++readinessRequest;
    const testCmd = "git push";
    clearReadiness("Evaluating readiness…");
    try {
      const res = await fetch("/api/readiness-live?cmd=" + encodeURIComponent(testCmd));
      const data = await res.json();
      if (request !== readinessRequest) return;
      if (!res.ok || !data) {
        clearReadiness("Readiness unavailable");
        return;
      }

      if (data.status === "LIMITED_SCOPE" || data.status === "NO_FOLDERS") {
        const status = data.status === "NO_FOLDERS" ? "No project files selected" : "Readiness needs whole-project scope";
        clearReadiness(status);
        setSafeText("gate-decision-badge", "Gate not evaluated · " + status);
        return;
      }

      const pct = window.CompliAheadSensorSDK.readinessScore(data);
      if (pct === null) {
        clearReadiness(data.status === "NO_CHECKS" ? "No checks ran" : "Readiness unavailable");
        if (data.publish_readiness) showGatePreview(data.publish_readiness);
        return;
      }

      setSafeText("readiness-pct-val", pct + "%");
      setSafeText("readiness-verified-sub", data.verified_count + "/" + data.total_count + " static checks passed");
      setSafeText("oracle-status-pill", "Preview · tests not run");

      const ringCircle = document.getElementById("readiness-ring-circle");
      if (ringCircle) {
        const circumference = 2 * Math.PI * 66;
        const offset = circumference * (1 - (pct / 100));
        ringCircle.setAttribute("stroke-dashoffset", String(offset));
      }

      const tableBody = document.getElementById("reqs-table-body");
      if (tableBody && Array.isArray(data.requirements_status)) {
        clearElement(tableBody);
        data.requirements_status.forEach(function (r) {
          const row = document.createElement("tr");
          const isOk = r.status === "VERIFIED_COMPLETE";

          const idCell = document.createElement("td");
          idCell.className = "fw-bold";
          idCell.textContent = r.req_id;

          const phaseCell = document.createElement("td");
          phaseCell.textContent = String(r.phase || "").replace("_", " ");

          const pillarCell = document.createElement("td");
          pillarCell.textContent = String(r.pillar || "").replace("_", " ");

          const statusCell = document.createElement("td");
          const badge = document.createElement("span");
          badge.className = isOk ? "badge badge-success" : "badge badge-danger";
          badge.textContent = r.status;
          statusCell.appendChild(badge);

          const verdictCell = document.createElement("td");
          verdictCell.className = isOk ? "text-emerald" : "text-danger";
          verdictCell.textContent = isOk ? "Deterministic Invariant Verified" : "Verification Incomplete";

          row.appendChild(idCell);
          row.appendChild(phaseCell);
          row.appendChild(pillarCell);
          row.appendChild(statusCell);
          row.appendChild(verdictCell);
          tableBody.appendChild(row);
        });
      }
      if (data.publish_readiness) showGatePreview(data.publish_readiness);
    } catch (_) {
      if (request === readinessRequest) clearReadiness("Readiness unavailable");
    }
  }

  async function vetCandidateBrand(brandName) {
    const req = ++brandRequest;
    const brand = brandName || document.getElementById("input-candidate-brand").value || "CompliAhead";
    const htmlSnippet = document.getElementById("wcag-html-input").value;
    const resultsContainer = document.getElementById("brand-phonetic-results");

    if (resultsContainer) {
      clearElement(resultsContainer);
      const loading = document.createElement("div");
      loading.className = "text-sky";
      loading.textContent = "Running offline 21-feature IPA phonetic pre-check...";
      resultsContainer.appendChild(loading);
    }

    try {
      const res = await fetch("/api/shield-studio", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CompliAhead-CSRF": csrfToken,
          "X-Nomos-CSRF": csrfToken
        },
        body: JSON.stringify({ candidate_brand: brand, html_snippet: htmlSnippet })
      });
      const data = await res.json();
      if (req !== brandRequest) return;
      if (!res.ok || !data || !data.phonetics) {
        throw new Error((data && data.error) || ("HTTP " + res.status));
      }

      if (resultsContainer) {
        clearElement(resultsContainer);

        const headerRow = document.createElement("div");
        headerRow.className = "clearance-header-row";

        const badge = document.createElement("span");
        const isCleared = data.brand_clearance && data.brand_clearance.cleared;
        badge.className = isCleared ? "badge badge-success" : "badge badge-danger";
        badge.textContent = isCleared ? "OFFLINE PRE-CHECK: NO LOCAL FLAGS (NOT LEGAL CLEARANCE)" : "OFFLINE PRE-CHECK: LOCAL CONFLICT FLAGGED";

        const ipaText = document.createElement("span");
        ipaText.className = "ipa-meta-text";
        ipaText.textContent = "IPA: /" + (data.phonetics.ipa_phones || []).join("") + "/ | Soundex: " + data.phonetics.soundex + " | Metaphone: " + data.phonetics.metaphone;

        headerRow.appendChild(badge);
        headerRow.appendChild(ipaText);
        resultsContainer.appendChild(headerRow);

        const table = document.createElement("table");
        table.className = "clean-table";

        const thead = document.createElement("thead");
        const trH = document.createElement("tr");
        ["Protected Mark", "IPA Distance", "Soundex Match", "Metaphone Match", "Conflict Risk"].forEach(function (h) {
          const th = document.createElement("th");
          th.textContent = h;
          trH.appendChild(th);
        });
        thead.appendChild(trH);
        table.appendChild(thead);

        const tbody = document.createElement("tbody");
        (data.phonetics.comparisons || []).forEach(function (comp) {
          const row = document.createElement("tr");

          const markCell = document.createElement("td");
          markCell.className = "fw-bold";
          markCell.textContent = comp.mark;

          const distCell = document.createElement("td");
          distCell.textContent = String(comp.ipa_distance);

          const soundexCell = document.createElement("td");
          soundexCell.textContent = comp.soundex_match ? "MATCH (" + comp.soundex + ")" : "Different (" + comp.soundex + ")";

          const metaCell = document.createElement("td");
          metaCell.textContent = comp.metaphone_match ? "MATCH" : "Different";

          const riskCell = document.createElement("td");
          const rBadge = document.createElement("span");
          rBadge.className = comp.risk_level === "HIGH" ? "badge badge-danger" : (comp.risk_level === "MEDIUM" ? "badge badge-warn" : "badge badge-success");
          rBadge.textContent = comp.risk_level;
          riskCell.appendChild(rBadge);

          row.appendChild(markCell);
          row.appendChild(distCell);
          row.appendChild(soundexCell);
          row.appendChild(metaCell);
          row.appendChild(riskCell);
          tbody.appendChild(row);
        });
        table.appendChild(tbody);
        resultsContainer.appendChild(table);

        const shieldsGrid = document.getElementById("solopreneur-shields-grid");
        if (shieldsGrid && data.solopreneur_shields && Array.isArray(data.solopreneur_shields.shields)) {
          clearElement(shieldsGrid);
          data.solopreneur_shields.shields.forEach(function (s) {
            const card = document.createElement("div");
            card.className = "card shield-mini-card";

            const title = document.createElement("div");
            title.className = "shield-mini-title";
            title.textContent = s.shield.toUpperCase();

            const status = document.createElement("div");
            status.className = "shield-mini-status";
            status.textContent = s.status || "PROTECTED";

            card.appendChild(title);
            card.appendChild(status);
            shieldsGrid.appendChild(card);
          });
        }
      }
    } catch (err) {
      if (resultsContainer) {
        clearElement(resultsContainer);
        const errEl = document.createElement("div");
        errEl.className = "text-danger";
        errEl.textContent = "Vetting error: " + String(err);
        resultsContainer.appendChild(errEl);
      }
    }
  }

  async function screenOfflineDocket() {
    const out = document.getElementById("docket-screen-results");
    if (!out) return;
    clearElement(out);
    const registry = (document.getElementById("docket-registry") || {}).value || "USPTO";
    const candidate = (document.getElementById("input-candidate-brand") || {}).value || "";
    const sourceUrl = (document.getElementById("docket-source-url") || {}).value || "";
    const docketPayload = (document.getElementById("docket-payload") || {}).value || "";
    const status = document.createElement("div");
    status.className = "text-sky";
    status.textContent = "Screening pasted docket offline (zero network)...";
    out.appendChild(status);
    try {
      const res = await fetch("/api/trademark-docket/screen-offline", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CompliAhead-CSRF": csrfToken, "X-Nomos-CSRF": csrfToken },
        body: JSON.stringify({ registry, candidate, source_url: sourceUrl, docket_payload: docketPayload })
      });
      const data = await res.json();
      clearElement(out);
      const summary = document.createElement("div");
      summary.className = res.ok ? "ipa-meta-text" : "text-danger";
      if (!res.ok) {
        summary.textContent = String((data && data.error) || ("HTTP " + res.status));
        out.appendChild(summary);
        return;
      }
      const appNo = (data.docket && data.docket.application_number) || "unknown";
      const conflicts = Array.isArray(data.candidate_conflicts) ? data.candidate_conflicts : [];
      summary.textContent = "Mode: " + String(data.mode || "OFFLINE_PASTED_PAYLOAD") +
        " | Network used: " + String(Boolean(data.network_used)) +
        " | Legal conclusion: " + String(Boolean(data.legal_conclusion)) +
        " | Application: " + String(appNo) +
        " | Conflicts: " + String(data.candidate_conflict_count ?? conflicts.length);
      out.appendChild(summary);
      if (conflicts.length) {
        const list = document.createElement("ul");
        list.className = "mt-6";
        conflicts.forEach(function (c) {
          const li = document.createElement("li");
          li.textContent = typeof c === "string" ? c : JSON.stringify(c);
          list.appendChild(li);
        });
        out.appendChild(list);
      }
    } catch (err) {
      clearElement(out);
      const errEl = document.createElement("div");
      errEl.className = "text-danger";
      errEl.textContent = "Offline docket screening error: " + String(err);
      out.appendChild(errEl);
    }
  }

  async function runWcagAutoFix() {
    const inputHtml = document.getElementById("wcag-html-input").value;
    try {
      const res = await fetch("/api/shield-studio", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CompliAhead-CSRF": csrfToken,
          "X-Nomos-CSRF": csrfToken
        },
        body: JSON.stringify({ candidate_brand: "CompliAhead", html_snippet: inputHtml })
      });
      const data = await res.json();
      if (data.wcag_diff) {
        setSafeText(
          "wcag-diff-output",
          "Fixed HTML:\n" + data.wcag_diff.fixed_html + "\n\nViolations Fixed: " + JSON.stringify(data.wcag_diff.violations || [], null, 2)
        );
      }
    } catch (e) {
      setSafeText("wcag-diff-output", "WCAG Fixer error: " + String(e));
    }
  }

  async function loadQuorumChallenge() {
    const req = ++quorumRequest;
    try {
      const urlParams = new URLSearchParams(window.location.search);
      const ticketParam = urlParams.get("ticket_id") || "";
      const res = await fetch("/api/quorum-challenge?semantic_target=PUBLISH_RELEASE" + (ticketParam ? "&ticket_id=" + encodeURIComponent(ticketParam) : ""));
      const data = await res.json();
      if (req !== quorumRequest) return;
      if (!res.ok || !data || !data.challenge) {
        throw new Error((data && (data.error || data.reason)) || ("HTTP " + res.status));
      }
      activeChallenge = data.challenge;
      challengeMintedAt = performance.now();
      lastWebAuthnAssertion = null;
      lastAudioEvidence = null;
      lastChromaEvidence = null;
      lastOrbTrack = null;
      startHandoffPolling(activeChallenge.challenge_b64url, activeChallenge.confirm_code);
      csrfToken = data.csrf_token || csrfToken;
      updateDwellTimerBadge();

      setSafeText("quorum-challenge-log", JSON.stringify(activeChallenge, null, 2));

      const qrContainer = document.getElementById("qr-svg-container");
      if (qrContainer) {
        clearElement(qrContainer);
        if (data.pairing_qr_svg && window.CompliAheadSensorSDK && typeof window.CompliAheadSensorSDK.sanitizeQrSvg === "function") {
          const safeSvg = window.CompliAheadSensorSDK.sanitizeQrSvg(data.pairing_qr_svg);
          if (safeSvg && !safeSvg.querySelector("script,foreignObject")) {
            safeSvg.setAttribute("width", "180");
            safeSvg.setAttribute("height", "180");
            qrContainer.appendChild(safeSvg);
          }
        }
      }
    } catch (err) {
      if (req === quorumRequest) setSafeText("quorum-challenge-log", "Error minting challenge: " + String(err));
    }
  }

  function startHandoffPolling(challengeId, confirmCode) {
    if (handoffTimer !== null) clearInterval(handoffTimer);
    const badge = document.getElementById("quorum-handoff-status");
    if (badge) {
      badge.className = "badge badge-warn";
      const prefix = activePairSessionId ? ("ZK Pairing " + activePairSessionId + " · ") : "";
      badge.textContent = prefix + "Handoff: waiting for a device" + (confirmCode === undefined ? "" : " (tap " + confirmCode + " on it)");
    }
    handoffTimer = setInterval(async function () {
      try {
        const res = await fetch("/api/challenge-status?challenge_id=" + encodeURIComponent(challengeId));
        const data = await res.json();
        if (!badge) return;
        if (data.status === "PENDING") return;
        clearInterval(handoffTimer);
        handoffTimer = null;
        badge.className = data.status === "VERIFIED" ? "badge badge-success" : "badge badge-warn";
        badge.textContent = "Handoff: " + data.status + (data.liveness_tier ? " (" + data.liveness_tier + ")" : "") + (data.detail ? " " + data.detail : "");
      } catch (e) {
        if (badge) badge.textContent = "Handoff: status unavailable";
      }
    }, 2000);
  }

  async function enrollPasskey() {
    if (!window.CompliAheadSensorSDK) return;
    const res = await window.CompliAheadSensorSDK.registerHardwarePasskey(currentRpId, csrfToken);
    setSafeText("quorum-verdict-log", "Hardware Passkey Enrollment:\n" + JSON.stringify(res, null, 2));
  }

  async function triggerTouchID(standalone) {
    if (standalone === true) {
      return verifyPasskeyStandalone();
    }
    if (!window.CompliAheadSensorSDK) return;
    if (!activeChallenge) {
      await loadQuorumChallenge();
    }
    if (!activeChallenge) {
      setSafeText("quorum-verdict-log", "No server challenge: passkey assertion not attempted.");
      return;
    }
    const challengeB64 = activeChallenge.challenge_b64url;
    const res = await window.CompliAheadSensorSDK.enrollAndAssertHardwarePasskey(currentRpId, challengeB64);
    if (res && res.verified) {
      lastWebAuthnAssertion = {
        credential_id: res.credential_id,
        client_data_json_b64url: res.client_data_json_b64url,
        authenticator_data_b64url: res.authenticator_data_b64url,
        signature_b64url: res.signature_b64url
      };
    }
    setSafeText(
      "quorum-verdict-log",
      "TouchID / Passkey Assertion (bound to activeChallenge; verified by POST /api/quorum-verify; standalone check uses POST /api/verify-passkey):\n"
      + JSON.stringify({ ...res, challenge_b64url: challengeB64, active_challenge_preserved: true }, null, 2)
    );
  }

  async function verifyPasskeyStandalone() {
    if (!window.CompliAheadSensorSDK) return null;
    try {
      const chRes = await fetch("/api/quorum-challenge?semantic_target=PASSKEY_CHECK");
      const chData = await chRes.json();
      if (!chRes.ok || !chData || !chData.challenge || !chData.challenge.challenge_b64url) {
        setSafeText("quorum-verdict-log", "Standalone passkey challenge unavailable.");
        return null;
      }
      const chB64 = chData.challenge.challenge_b64url;
      const token = chData.csrf_token || csrfToken;
      const res = await window.CompliAheadSensorSDK.enrollAndAssertHardwarePasskey(currentRpId, chB64);
      let serverVerdict = null;
      if (res && res.verified) {
        const assertion = {
          credential_id: res.credential_id,
          client_data_json_b64url: res.client_data_json_b64url,
          authenticator_data_b64url: res.authenticator_data_b64url,
          signature_b64url: res.signature_b64url
        };
        const vRes = await fetch("/api/verify-passkey", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Nomos-CSRF": token, "X-CompliAhead-CSRF": token },
          body: JSON.stringify({ challenge_b64url: chB64, webauthn_assertion: assertion })
        });
        const vData = await vRes.json();
        serverVerdict = { status: vRes.status, verified: Boolean(vData && vData.verified), reason: (vData && vData.reason) || "", credential_id: (vData && vData.credential_id) || "", sign_count: vData ? vData.sign_count : null };
      }
      setSafeText("quorum-verdict-log", "Standalone Passkey Verdict (active quorum state untouched):\n" + JSON.stringify({ ...res, server_passkey_verdict: serverVerdict }, null, 2));
      return serverVerdict;
    } catch (vErr) {
      setSafeText("quorum-verdict-log", "Standalone passkey check error: " + String(vErr));
      return null;
    }
  }

  async function runChromaFlash() {
    const stage = document.getElementById("chroma-stage");
    if (!stage || !window.CompliAheadSensorSDK) return;
    try {
      lastChromaEvidence = await window.CompliAheadSensorSDK.captureLiveChromaReflection(stage);
      setSafeText("quorum-verdict-log", lastChromaEvidence
        ? "Captured 3-Frame Chroma Evidence:\n" + JSON.stringify(lastChromaEvidence, null, 2)
        : "No camera: continuing without chroma evidence.");
    } catch (e) {
      stage.textContent = "Chroma error: " + String(e);
    }
  }

  async function captureVoiceLipSync() {
    if (!window.CompliAheadSensorSDK) return;
    if (!activeChallenge) {
      await loadQuorumChallenge();
    }
    const rms = await window.CompliAheadSensorSDK.captureSpokenIntentRMS(2000);
    lastAudioEvidence = rms.audio_rms_series.length > 0 ? rms : null;
    setSafeText("quorum-verdict-log", lastAudioEvidence
      ? "Captured microphone energy (" + rms.audio_rms_series.length + " samples). Energy only: speech content is not recognized.\nSay: " + (activeChallenge ? activeChallenge.spoken_intent_phrase : "")
      : "Microphone unavailable: energy not captured.");
  }

  async function verifyFullQuorum() {
    if (!activeChallenge) {
      await loadQuorumChallenge();
    }
    const missing = [];
    if (!lastWebAuthnAssertion) missing.push("passkey assertion");
    if (!lastAudioEvidence) missing.push("spoken RMS");
    if (!lastOrbTrack) missing.push("orb trace");
    if (missing.length > 0) {
      setSafeText("quorum-verdict-log", "Quorum not submitted. Still needed: " + missing.join(", ") + ".");
      return;
    }
    const realDwellMs = challengeMintedAt > 0
      ? Math.max(0.0, Math.round((performance.now() - challengeMintedAt) * 10) / 10)
      : 0.0;
    const hasGesture = Boolean(lastChromaEvidence && lastChromaEvidence.gesture_evidence);
    const livenessPath = (lastChromaEvidence && hasGesture) ? "CAMERA_MULTIMODAL" : "CAMERALESS";
    const payload = {
      challenge_b64url: activeChallenge.challenge_b64url,
      liveness_path: livenessPath,
      human_dwell_ms: realDwellMs,
      webauthn_assertion: lastWebAuthnAssertion,
      audio_evidence: lastAudioEvidence,
      observed_orb_track: lastOrbTrack
    };
    if (lastChromaEvidence) {
      payload.visual_evidence = Object.assign({}, lastChromaEvidence, { observed_orb_track: lastOrbTrack });
    }
    const chromaAdvisoryNote = (lastChromaEvidence && livenessPath === "CAMERALESS")
      ? " (chroma attached as advisory; gesture evidence absent so path stayed CAMERALESS)"
      : "";

    try {
      const res = await fetch("/api/quorum-verify", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Nomos-CSRF": csrfToken,
          "X-CompliAhead-CSRF": csrfToken
        },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      activeChallenge = null;
      challengeMintedAt = 0;
      lastWebAuthnAssertion = null;
      lastOrbTrack = null;
      lastAudioEvidence = null;
      lastChromaEvidence = null;
      updateDwellTimerBadge();
      setSafeText("quorum-verdict-log", "Quorum Verification Verdict (dwell=" + realDwellMs + "ms" + chromaAdvisoryNote + "):\n" + JSON.stringify(data, null, 2));
    } catch (e) {
      setSafeText("quorum-verdict-log", "Verification error: " + String(e));
    }
  }

  async function issueComplianceWalletPass() {
    const outEl = document.getElementById("wallet-pass-output");
    try {
      const res = await fetch("/api/wallet-pass", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Nomos-CSRF": csrfToken,
          "X-CompliAhead-CSRF": csrfToken
        },
        body: JSON.stringify({
          project_name: "CompliAhead Sovereign Workspace",
          compliance_tier: document.getElementById("select-compliance-tier").value || "enterprise"
        })
      });
      const data = await res.json();
      if (outEl) {
        outEl.classList.remove("is-hidden");
        outEl.textContent = "Minted 3-Mode Compliance Wallet Pass:\n" + JSON.stringify(data, null, 2);
      }
      const dlLink = document.getElementById("wallet-pass-download");
      if (dlLink && data.pkpass_download_url) {
        dlLink.href = data.pkpass_download_url;
        dlLink.classList.remove("is-hidden");
        dlLink.textContent = data.apple_pkpass_pkcs7_signed ? "Download signed .pkpass" : "Download unsigned .pkpass (Apple Wallet will not import it)";
      }
    } catch (err) {
      if (outEl) {
        outEl.classList.remove("is-hidden");
        outEl.textContent = "Wallet Pass error: " + String(err);
      }
    }
  }

  async function runOrbTrace() {
    const canvas = document.getElementById("security-orb-canvas");
    if (!canvas || !window.CompliAheadCameraless) return;
    if (!activeChallenge) {
      await loadQuorumChallenge();
    }
    if (!activeChallenge) return;
    setSafeText("orb-coord-display", "Press and hold, then follow the orb");
    lastOrbTrack = await window.CompliAheadCameraless.traceOrb(canvas, activeChallenge.orb_trajectory, function (step, total) {
      setSafeText("orb-coord-display", "Point " + step + " of " + total);
    });
    setSafeText("orb-coord-display", lastOrbTrack ? "Trace recorded (" + lastOrbTrack.length + " points)" : "Trace not recorded: hold the pointer down until it finishes");
  }

  async function sendChatMessage(promptText) {
    const text = promptText || document.getElementById("input-chat-prompt").value || "Check my app for compliance gaps";
    const container = document.getElementById("chat-messages-container");
    if (!container) return;

    const userBubble = document.createElement("div");
    userBubble.className = "chat-bubble user";
    const userBold = document.createElement("strong");
    userBold.textContent = "You: ";
    const userTextNode = document.createElement("div");
    userTextNode.textContent = text;
    userBubble.appendChild(userBold);
    userBubble.appendChild(userTextNode);
    container.appendChild(userBubble);
    container.scrollTop = container.scrollHeight;

    try {
      const res = await fetch("/api/inchat-simulate", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CompliAhead-CSRF": csrfToken,
          "X-Nomos-CSRF": csrfToken
        },
        body: JSON.stringify({ chat_prompt: text })
      });
      const data = await res.json();
      if (!res.ok || !data || !data.openai_apps_sdk) {
        throw new Error((data && data.error) || ("HTTP " + res.status));
      }

      const assistBubble = document.createElement("div");
      assistBubble.className = "chat-bubble assistant";

      const assistBold = document.createElement("strong");
      assistBold.textContent = "Local chat preview";
      assistBubble.appendChild(assistBold);

      const desc = document.createElement("div");
      const deferred = data.workspace_scan && data.workspace_scan.readiness_pct === null;
      desc.textContent = deferred ? "Whole-project checks were skipped." : "Simulated app card";
      assistBubble.appendChild(desc);

      const card = document.createElement("div");
      card.className = "inchat-app-card";

      const cTitle = document.createElement("div");
      cTitle.className = "inchat-card-title";
      cTitle.textContent = data.openai_apps_sdk.title;

      const cSub = document.createElement("div");
      cSub.className = "inchat-card-sub";
      cSub.textContent = data.openai_apps_sdk.subtitle;

      const cliHint = document.createElement("div");
      cliHint.className = "inchat-cli-hint";
      cliHint.textContent = data.openai_apps_sdk.install_cli_command || "pipx install compliahead && compliahead bootstrap .";

      card.appendChild(cTitle);
      card.appendChild(cSub);
      if (!deferred) card.appendChild(cliHint);

      const btnRow = document.createElement("div");
      btnRow.className = "flex-row-gap8 mt-8";

      const btnMount = document.createElement("button");
      btnMount.className = "btn-primary";
      btnMount.textContent = "Open Compliance Studio";
      btnMount.type = "button";
      btnMount.addEventListener("click", function () {
        document.getElementById("nav-tab-2").click();
      });

      const lockLink = document.createElement("a");
      lockLink.className = "btn-lock-link";
      const rawLockUri = String((data.openai_apps_sdk && data.openai_apps_sdk.stage2_local_lock_uri) || "");
      lockLink.href = rawLockUri.startsWith("compliahead://") ? rawLockUri : "compliahead://bootstrap";
      lockLink.textContent = "Stage-2 Lock Local Repo (compliahead://)";

      btnRow.appendChild(btnMount);
      if (!deferred) btnRow.appendChild(lockLink);
      card.appendChild(btnRow);

      assistBubble.appendChild(card);
      container.appendChild(assistBubble);
      container.scrollTop = container.scrollHeight;

      const widgetFrame = document.getElementById("mcp-widget-embed");
      if (widgetFrame) {
        widgetFrame.src = "/widget/mcp-app?t=" + Date.now();
      }
    } catch (err) {
      const errBubble = document.createElement("div");
      errBubble.className = "chat-bubble assistant";
      errBubble.textContent = "Simulation error: " + String(err);
      container.appendChild(errBubble);
    }
  }

  function initEventListeners() {
    const btnEval = document.getElementById("btn-evaluate-questionnaire");
    if (btnEval) btnEval.addEventListener("click", function () { evaluateQuestionnaire(false); });

    const btnSign = document.getElementById("btn-sign-covenant");
    if (btnSign) btnSign.addEventListener("click", function () { evaluateQuestionnaire(true); });

    const btnRefReqs = document.getElementById("btn-refresh-reqs");
    if (btnRefReqs) btnRefReqs.addEventListener("click", function () { loadReadiness(); });

    const btnRunGate = document.getElementById("btn-run-gate-test");
    if (btnRunGate) btnRunGate.addEventListener("click", testPublication);
    const commandInput = document.getElementById("input-test-cmd");
    if (commandInput) commandInput.addEventListener("input", function () {
      ++readinessRequest;
      clearReadiness("Command changed");
    });

    document.querySelectorAll(".cmd-tester-pill").forEach(function (pill) {
      pill.addEventListener("click", function () {
        const cmd = pill.getAttribute("data-cmd");
        const input = document.getElementById("input-test-cmd");
        if (input) input.value = cmd;
        testPublication();
      });
    });

    const btnVet = document.getElementById("btn-vet-brand");
    if (btnVet) btnVet.addEventListener("click", function () { vetCandidateBrand(); });

    document.querySelectorAll(".brand-preset-pill").forEach(function (pill) {
      pill.addEventListener("click", function () {
        const b = pill.getAttribute("data-brand");
        const input = document.getElementById("input-candidate-brand");
        if (input) input.value = b;
        vetCandidateBrand(b);
      });
    });

    const btnWcag = document.getElementById("btn-run-wcag-fix");
    if (btnWcag) btnWcag.addEventListener("click", runWcagAutoFix);

    const btnLoadQ = document.getElementById("btn-load-quorum-ch");
    if (btnLoadQ) btnLoadQ.addEventListener("click", loadQuorumChallenge);

    const btnEnroll = document.getElementById("btn-enroll-passkey");
    if (btnEnroll) btnEnroll.addEventListener("click", enrollPasskey);

    const btnTouchID = document.getElementById("btn-trigger-touchid");
    if (btnTouchID) btnTouchID.addEventListener("click", function () { triggerTouchID(false); });

    const btnPasskeyStandalone = document.getElementById("btn-verify-passkey-standalone");
    if (btnPasskeyStandalone) btnPasskeyStandalone.addEventListener("click", verifyPasskeyStandalone);

    const btnChroma = document.getElementById("btn-run-chroma-flash");
    if (btnChroma) btnChroma.addEventListener("click", runChromaFlash);

    const btnVoice = document.getElementById("btn-capture-voice");
    if (btnVoice) btnVoice.addEventListener("click", captureVoiceLipSync);

    const btnVerifyQ = document.getElementById("btn-verify-full-quorum");
    if (btnVerifyQ) btnVerifyQ.addEventListener("click", verifyFullQuorum);

    const btnWallet = document.getElementById("btn-issue-wallet-pass");
    if (btnWallet) btnWallet.addEventListener("click", issueComplianceWalletPass);

    const btnSendChat = document.getElementById("btn-send-chat");
    if (btnSendChat) btnSendChat.addEventListener("click", function () { sendChatMessage(); });

    const btnScreenDocket = document.getElementById("btn-screen-docket-offline");
    if (btnScreenDocket) btnScreenDocket.addEventListener("click", screenOfflineDocket);

    document.querySelectorAll(".chat-preset-pill").forEach(function (pill) {
      pill.addEventListener("click", function () {
        const p = pill.getAttribute("data-prompt");
        const input = document.getElementById("input-chat-prompt");
        if (input) input.value = p;
        sendChatMessage(p);
      });
    });
  }

  let advancedLoaded = false;
  async function ensureAdvancedStudioLoaded() {
    if (advancedLoaded) return;
    advancedLoaded = true;
    await loadBootstrapMeta();
  }
  window.CompliAheadStudio = {
    ensureLoaded: ensureAdvancedStudioLoaded,
    verifyPasskeyStandalone: verifyPasskeyStandalone,
    getActivePairSessionId: function () { return activePairSessionId; }
  };

  function initStudioShell() {
    initAccessibilityToggle();
    initNavigation();
    initEventListeners();
    const btnOrb = document.getElementById("btn-start-orb-trace");
    if (btnOrb) btnOrb.addEventListener("click", runOrbTrace);
    applyUrlTabParam();

    const advBtn = document.getElementById("btn-view-advanced");
    if (advBtn) {
      advBtn.addEventListener("click", function () { ensureAdvancedStudioLoaded(); });
    }
    const advView = document.getElementById("view-advanced-studio");
    if (!advView || !advView.classList.contains("is-hidden")) {
      ensureAdvancedStudioLoaded();
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initStudioShell);
  } else {
    initStudioShell();
  }
})();
