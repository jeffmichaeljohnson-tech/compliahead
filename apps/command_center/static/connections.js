(function () {
  "use strict";

  const maxFileBytes = 128 * 1024 * 1024;
  const accountStates = {
    saved: ["Saved locally", "Provider access pending."],
    read_only: ["Read-only access", "The host reports read-only provider access."],
    available: ["Review required", "Review provider access in the host. Publishing remains subject to Studio checks."],
    discovered: ["Host-authorized", "Add this account to use it in Studio."],
    disconnected: ["Disconnected", "Reconnect to use this destination again."],
  };
  const healthStates = {
    local_only: accountStates.saved,
    read_only: accountStates.read_only,
    reported: ["Host permission reported", "The host checks the account, audience and visibility again before delivery."],
    expiring: ["Access expires soon", "Refresh the connection in the host if you plan to publish."],
    expired: ["Access expired", "Renew permission in the host, then refresh."],
    revoked: ["Access revoked", "The host withdrew permission. Reconnect there to continue."],
    unavailable: ["Access unknown", "Couldn’t confirm permission. Retry the host connection."],
    lost: ["Access no longer reported", "The account is still saved. Check the connection in the host."],
    missing: ["Waiting for access", "The host hasn’t supplied access to this account."],
    reduced: ["Now read-only", "The host no longer reports publishing permission."],
    narrowed: ["Scope reduced", "Check the remaining audiences and visibility settings before delivery."],
    identity_changed: ["Connection changed", "Confirm the current project and account in the host."],
    removed: ["Selection changed", "Refresh to load your current destinations."],
  };
  const creditStates = {
    ownership_declared: "Ownership declared",
    licensed: "License recorded",
    conflict: "Conflicting records",
    unresolved: "Permission pending",
  };

  function element(tag, className, value) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (value !== undefined) node.textContent = value;
    return node;
  }

  // Both Studio entry points use this prompt. Its revision belongs to the text
  // shown here, so an older page cannot accept a newer server notice silently.
  function youtubeNotice() {
    const links = element("p", "youtube-notice");
    for (const [name, href] of [
      ["Privacy notice", "https://compliahead.org/privacy#youtube"],
      ["CompliAhead terms", "https://compliahead.org/terms#services"],
      ["YouTube Terms of Service", "https://www.youtube.com/t/terms"],
      ["Google Privacy Policy", "https://policies.google.com/privacy"],
      ["Manage Google access", "https://security.google.com/settings/security/permissions"],
    ]) {
      const link = element("a", "", name);
      link.href = href;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      links.append(link);
    }
    const check = element("input");
    check.type = "checkbox";
    check.autocomplete = "off";
    check.required = true;
    const label = element("label", "youtube-agreement");
    label.append(check, element("span", "", "I agree to the CompliAhead privacy notice and YouTube Terms of Service."));
    function take() {
      if (!check.checked || check.disabled) return null;
      check.checked = false;
      return { privacy_accepted: true, notice_revision: "youtube-2026-12-21" };
    }
    return { links, label, check, take };
  }
  window.createYouTubeNotice = youtubeNotice;

  function option(value, label) {
    const node = element("option", "", label);
    node.value = value;
    return node;
  }

  function field(label, input, className = "") {
    const node = element("label", "connections-field " + className);
    node.append(element("span", "", label), input);
    return node;
  }

  function input(type, maxLength) {
    const node = element("input", "connections-input");
    node.type = type;
    if (maxLength) node.maxLength = maxLength;
    return node;
  }

  function button(label, primary = false) {
    const node = element("button", primary ? "btn-primary" : "btn-secondary", label);
    node.type = "button";
    return node;
  }

  function destinationKey(provider, account) {
    return JSON.stringify([provider, account]);
  }

  function creditDownload(attribution) {
    const url = URL.createObjectURL(new Blob([attribution], { type: "text/plain;charset=utf-8" }));
    const link = element("a");
    link.href = url;
    link.download = "asset-credit.txt";
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function requestSnapshot(options, backgroundOnly = false) {
    const response = await fetch("/api/connections", { cache: "no-store", mode: "same-origin", redirect: "error", ...options });
    const data = await response.json();
    if (!response.ok) throw new Error(typeof data?.error === "string" ? data.error : "Studio could not load destinations.");
    if (backgroundOnly && typeof data?.background?.enabled === "boolean") return data;
    if (!Array.isArray(data?.providers) || !Array.isArray(data.accounts) || !Array.isArray(data.evidence)) {
      throw new Error("Studio received an incomplete destinations response.");
    }
    return data;
  }

  function checkMessage(target, report) {
    const youtube = target === "youtube";
    const time = new Date(report.checked_at * 1000).toLocaleTimeString();
    if (report.source === "unavailable") {
      const next = {
        unconfigured: youtube ? "Configure a YouTube desktop client in Studio, then enable YouTube monitoring." :
          "Connect a local account reader in your host, then refresh.",
        off: "Enable YouTube monitoring under Live monitoring to check channel IDs.",
        expired: "Renew YouTube access under Live monitoring.",
        pending: "Finish signing in to YouTube, then try again.",
        busy: "A YouTube check is running. Try again shortly.",
        cooldown: "Wait 30 seconds after the last YouTube request, then try again.",
      }[report.status] || (youtube ? "Check your YouTube session and try again." :
        "Check your local connectors for missing or conflicting reports, then retry.");
      return (youtube ? "Live YouTube check unavailable. " : "Local check unavailable. ") + next;
    }
    const label = report.source === "simulated" ? "Simulated result" :
      report.source === "local_report" ? "Local host report" : "YouTube API response";
    const count = report.count + (youtube ? " channel" : " account") + (report.count === 1 ? "" : "s");
    const saved = report.selected ? "Matched " + report.matched + " of " + report.selected + " saved." : "None saved.";
    const details = (report.expired ? " Expired access for " + report.expired + "." : "") +
      (report.revoked ? " Access revoked for " + report.revoked + "." : "");
    const next = report.source === "simulated" ? "Use a connected account for a real check." :
      report.status === "missing" || report.status === "empty" ? (youtube ?
        "Confirm the signed-in channel in Live monitoring." : "Confirm access in the host, then refresh.") :
      youtube ? "Only read access to channel IDs was checked." : "Live provider access remains unverified.";
    return label + " · " + time + ". " + count + ". " + saved + details + " " + next;
  }

  function init() {
    const panel = document.getElementById("creator-connections");
    if (!panel) return;

    const tab = panel.closest(".tab-panel");
    const studio = panel.closest("#view-advanced-studio");
    const healthRows = new Map();
    let healthTimer, healthRequest, healthSnapshot, monitorState, healthEpoch = 0;
    let snapshot;
    let busy = false;
    let wasVisible = false;
    let refreshPending = false;
    let actionButtons = [];

    const title = element("h2", "card-title", "Destinations and credits");
    const intro = element("p", "connections-hint", "Save destinations and keep a credit record for each asset you plan to use.");
    const summary = element("p", "connections-hint");
    const healthNotice = element("p", "connections-hint connections-health");
    healthNotice.setAttribute("role", "status");
    const notice = element("p", "connections-notice");
    notice.setAttribute("role", "status");
    const refresh = button("Refresh");
    const heading = element("div", "connections-header");
    const headingText = element("div");
    headingText.append(title, intro);
    heading.append(headingText, refresh);

    const accounts = element("ul", "connections-list");
    const destinationArea = element("div", "connections-group");
    const destinationTitle = element("h3", "", "Destinations");
    const checks = element("div", "connections-actions");
    const localCheck = button("Check local access");
    const youtubeCheck = button("Check YouTube access");
    const checkNote = element("p", "connections-hint",
      "Local checks read host reports. YouTube checks request channel IDs only through an active read-only session.");
    const checkResult = element("p", "connections-hint connections-check");
    checkResult.setAttribute("role", "status");
    checks.append(localCheck, youtubeCheck);
    const monitor = element("div", "connections-actions connections-monitor");
    const remember = input("checkbox");
    const rememberField = element("label", "connections-remember");
    rememberField.append(remember, element("span", "", "Remember for this project"));
    const toggleMonitor = button("Start background checks");
    const monitorNote = element("p", "connections-hint");
    monitorNote.id = "connections-monitor-note";
    toggleMonitor.setAttribute("aria-describedby", monitorNote.id);
    monitor.append(rememberField, toggleMonitor, monitorNote);
    monitor.hidden = true;
    const available = element("section", "connections-group");
    const choices = element("ul", "connections-list");
    available.append(element("h4", "", "Available from this host"),
      element("p", "connections-hint", "Choose an account to save locally. Adding it grants no new permissions."), choices);
    const emptyAccounts = element("p", "connections-hint", "No destinations saved yet.");
    const addForm = element("form");
    const addFields = element("fieldset", "connections-form connections-add");
    addFields.setAttribute("aria-label", "Add a destination");
    const providerInput = element("select");
    providerInput.required = true;
    const accountInput = input("text", 500);
    accountInput.required = true;
    accountInput.autocomplete = "off";
    accountInput.spellcheck = false;
    const accountField = field("Account", accountInput);
    const addButton = button("Add destination", true);
    addButton.type = "submit";
    addFields.append(field("Service", providerInput), accountField, addButton);
    addForm.append(addFields);
    const youtube = element("div", "connections-actions");
    const signIn = button("Find my YouTube channels");
    const clearChannels = button("Forget channel list");
    const discoveryNote = element("p", "connections-hint");
    const privacy = youtubeNotice();
    signIn.disabled = true;
    privacy.check.addEventListener("change", () => { signIn.disabled = busy || !privacy.check.checked; });
    window.addEventListener("pageshow", () => {
      privacy.check.checked = false;
      signIn.disabled = true;
    });
    youtube.append(discoveryNote, privacy.links, privacy.label, signIn, clearChannels);
    youtube.hidden = true;
    destinationArea.append(destinationTitle, summary, checks, checkNote, checkResult, monitor, healthNotice,
      youtube, accounts, emptyAccounts, available, addForm);

    const creditArea = element("div", "connections-group");
    const creditTitle = element("h3", "", "Asset credits");
    const creditIntro = element("p", "connections-hint", "Choose a file up to 128 MiB. Studio computes its SHA-256 fingerprint in this browser and sends only the fingerprint and credit details.");
    const licenseNote = element("p", "connections-hint connections-wide", "License details are supplied by the creator and remain unverified until separately confirmed.");
    licenseNote.hidden = true;
    const creditForm = element("form");
    const creditFields = element("fieldset", "connections-form connections-credit-form");
    creditFields.setAttribute("aria-label", "Record an asset credit");
    const destination = element("select");
    destination.required = true;
    const file = input("file");
    file.required = true;
    const creditType = element("select");
    creditType.required = true;
    creditType.append(option("", "Select a basis"), option("ownership_declared", "I own this asset"),
      option("licensed", "Licensed with credit"));
    creditType.setAttribute("aria-describedby", "connections-license-note");
    licenseNote.id = "connections-license-note";
    const reference = input("text", 500);
    const referenceField = field("Reference (optional)", reference);
    const expiry = input("date");
    const expiryField = field("License valid through (UTC, optional)", expiry);
    expiryField.hidden = true;
    const attribution = element("textarea", "connections-input");
    attribution.rows = 2;
    attribution.maxLength = 2000;
    const attributionField = field("Exact attribution text (optional)", attribution, "connections-wide");
    const saveCredit = button("Save credit", true);
    saveCredit.type = "submit";
    creditFields.append(
      field("Destination", destination),
      field("Asset file", file),
      field("Basis for use", creditType),
      referenceField,
      expiryField,
      attributionField,
      licenseNote,
      saveCredit
    );
    creditForm.append(creditFields);
    const ledger = element("div", "connections-ledger");
    const emptyCredits = element("p", "connections-hint", "No asset credits recorded yet.");
    const noDestination = element("p", "connections-hint", "Add a destination to record an asset credit.");
    creditArea.append(creditTitle, creditIntro, noDestination, creditForm, ledger, emptyCredits);

    const body = element("div", "connections-body");
    body.hidden = true;
    body.append(destinationArea, creditArea);
    panel.append(heading, notice, body);

    function updateAccountLabel() {
      const provider = snapshot?.providers.find((item) => item.id === providerInput.value);
      const website = provider?.id === "website";
      accountField.firstChild.textContent = website ? "Website origin (HTTPS)" : "Account";
      addButton.textContent = provider?.route === "reference" ? "Save local reference" : "Add destination";
      if (provider?.route === "reference") accountField.firstChild.textContent = "Account identifier (no sign-in or access)";
      accountInput.type = website ? "url" : "text";
      accountInput.placeholder = website ? "https://example.com" : "Account handle or identifier";
    }

    function updateCreditFields() {
      const licensed = creditType.value === "licensed";
      referenceField.firstChild.textContent = licensed ? "License reference" : "Reference (optional)";
      reference.required = licensed;
      expiryField.hidden = !licensed;
      attributionField.firstChild.textContent = licensed ? "Exact attribution text" : "Exact attribution text (optional)";
      attribution.required = licensed;
      licenseNote.hidden = !licensed;
    }

    function setBusy(value) {
      busy = value;
      if (busy) pauseHealth();
      refresh.disabled = busy;
      localCheck.disabled = busy;
      youtubeCheck.disabled = busy;
      privacy.check.disabled = busy;
      signIn.disabled = busy || !privacy.check.checked;
      clearChannels.disabled = busy;
      toggleMonitor.disabled = busy;
      remember.disabled = busy;
      addFields.disabled = busy || !providerInput.options.length || providerInput.options.length === 1;
      creditFields.disabled = busy || destination.options.length <= 1;
      actionButtons.forEach((control) => { control.disabled = busy; });
    }

    function refill(select, placeholder, items) {
      const previous = select.value;
      select.replaceChildren(option("", placeholder), ...items);
      if (items.some((item) => item.value === previous)) select.value = previous;
      else if (!previous && items.length === 1) select.value = items[0].value;
    }

    function pauseHealth() {
      healthEpoch++;
      clearTimeout(healthTimer);
      healthRequest?.abort();
      healthRequest = null;
    }

    function showMonitor(state) {
      if (state?.revision !== monitorState?.revision || state?.enabled || state?.paused) remember.checked = false;
      monitorState = state;
      monitor.hidden = !state?.available && !state?.paused;
      if (monitor.hidden) return;
      rememberField.hidden = !state.can_remember || state.enabled || state.paused;
      toggleMonitor.textContent = state.paused ? "Forget preference" : state.remembered ? "Stop and forget" :
        state.enabled ? "Stop background checks" : "Start background checks";
      const count = state.count === 1 ? "1 saved destination" : state.count + " saved destinations";
      const checked = state.checked_at ? new Date(state.checked_at * 1000).toLocaleTimeString() : "";
      const detail = state.status === "unavailable" ? "Host unavailable." :
        state.attention ? state.attention + " for review." : "";
      monitorNote.textContent = state.paused ? "Saved checks paused. Forget the previous selection before starting again." :
        state.enabled ? "Checking " + count + " locally. " +
          (state.remembered ? "Resumes with this host and selection. " : "Stops when Studio exits. ") +
          (checked ? "Last checked " + checked + ". " : "") + detail :
        "Check " + count + " locally while Studio runs, even with this tab closed." +
          (state.can_remember ? " Remembering resumes checks after a restart with the same host, project and destinations." : "");
    }

    function refreshHealth(data) {
      healthSnapshot = data;
      if (data) showMonitor(data.background);
      const count = data?.connector_count;
      const source = data?.simulated ? "Simulated connector reports. These accounts cannot authorize publishing." : {
        available: count ? "Accounts from " + count + (count === 1 ? " local connector." : " local connectors.") +
          " Choose which accounts to save. Studio checks permissions again before delivery." :
          "Includes accounts reported by this host. Publishing remains subject to Studio checks.",
        unavailable: count ? "Couldn’t verify all local connectors. Check them in the host, then refresh." :
          "Provider accounts are unavailable right now. You can still manage local records.",
        local_only: "Local records are available on this host.",
      }[data?.discovery] || "Couldn’t refresh permissions. Local records are shown below.";
      if (summary.textContent !== source) summary.textContent = source;
      if (data?.youtube === "expired") {
        clearChannels.hidden = true;
        discoveryNote.textContent = "Channel list expired. Sign in again to refresh.";
      }
      const entries = new Map(data?.accounts.filter(row => row.saved).map(row => [
        destinationKey(row.provider, row.account), row,
      ]));
      let delay = 30000;
      let attention = 0;
      const notices = new Map();
      for (const [key, fields] of healthRows) {
        const entry = entries.get(key);
        const health = !data ? "unavailable" : !entry ? "removed" :
          Object.hasOwn(healthStates, entry.health) ? entry.health : "unavailable";
        const [label, note] = healthStates[health];
        if (health !== "reported") notices.set(fields.destination, label + ". " + note);
        if (fields.state.textContent !== label) fields.state.textContent = label;
        if (fields.note.textContent !== note) fields.note.textContent = note;
        const review = !["local_only", "reported", "read_only", "missing"].includes(health);
        fields.state.classList.toggle("connections-attention", review);
        if (review) attention++;
        if (entry?.expires && entry.expires > data.checked_at) {
          delay = Math.min(delay, (entry.expires - data.checked_at) * 1000);
        }
      }
      const text = attention ? (attention === 1 ? "1 connection needs review." : attention + " connections need review.") : "";
      if (healthNotice.textContent !== text) healthNotice.textContent = text;
      document.dispatchEvent(new CustomEvent("compliahead-destination-status", {detail: notices}));
      clearTimeout(healthTimer);
      if (healthRows.size && isVisible() && (!data || data.discovery !== "local_only" || data.youtube === "listed")) {
        healthTimer = setTimeout(pollHealth, delay);
      }
    }

    async function pollHealth() {
      if (!isVisible() || busy || healthRequest) return;
      const epoch = healthEpoch;
      const request = new AbortController();
      healthRequest = request;
      const timeout = setTimeout(() => request.abort(), 8000);
      try {
        const response = await fetch("/api/connections?view=health", {
          cache: "no-store", mode: "same-origin", redirect: "error", signal: request.signal,
        });
        if (!response.ok) throw new Error();
        const data = await response.json();
        if (!Array.isArray(data?.accounts) || !Number.isInteger(data.checked_at)) throw new Error();
        if (epoch === healthEpoch && isVisible()) refreshHealth(data);
      } catch {
        if (epoch === healthEpoch && isVisible()) refreshHealth(null);
      } finally {
        clearTimeout(timeout);
        if (healthRequest === request) healthRequest = null;
      }
    }

    function render() {
      checkResult.textContent = "";
      actionButtons = [];
      healthRows.clear();
      healthSnapshot = snapshot;
      const providerLabels = new Map(snapshot.providers.map(({ id, label }) => [id, label]));
      refill(providerInput, "Select a service", snapshot.providers.map(({ id, label }) => option(id, label)));
      updateAccountLabel();

      youtube.hidden = !snapshot.youtube;
      privacy.check.checked = false;
      clearChannels.hidden = !["listed", "pending", "empty", "failed"].includes(snapshot.youtube);
      discoveryNote.textContent = ({
        listed: "Read-only channel list. Add a channel to keep its ID locally.",
        empty: "No channels returned for this Google account.",
        pending: "Sign-in pending. Start again to replace this request.",
        failed: "Sign-in did not finish. Try again when ready.",
        expired: "Channel list expired. Sign in again to refresh.",
      })[snapshot.youtube] || "Studio uses YouTube API Services to request your channel IDs once, with read-only access.";
      accounts.replaceChildren();
      choices.replaceChildren();
      emptyAccounts.hidden = snapshot.accounts.some(row => row.saved);
      available.hidden = !snapshot.accounts.some(row => row.status === "discovered");
      snapshot.accounts.forEach(({ provider, account, status, saved, choice, access }) => {
        const referenceOnly = snapshot.providers.some((item) => item.id === provider && item.route === "reference");
        const [label, detail] = choice && access === "read" ? accountStates.read_only : referenceOnly
          ? ["Reference only", "Use this entry to organize credits. Publishing is unavailable."]
          : accountStates[status] || ["Review required", "Review this destination in the host."];
        const row = element("li", "connections-row");
        const info = element("div", "connections-row-info");
        const providerText = element("strong", "", providerLabels.get(provider) || provider);
        const accountText = element("span", "connections-account", account);
        const state = element("span", "connections-state", label);
        const note = element("p", "connections-hint", detail);
        if (saved && !referenceOnly) healthRows.set(destinationKey(provider, account), {
          state, note, destination: providerText.textContent + " · " + account,
        });
        info.append(providerText, accountText, state, note);
        row.append(info);
        const add = status === "discovered" || status === "disconnected";
        if (add || saved) {
          const control = button(add ? (status === "disconnected" ? "Reconnect" : "Add account") : "Disconnect locally");
          control.setAttribute("aria-label", control.textContent + " " + providerText.textContent + " " + account);
          control.addEventListener("click", () => mutate(
            () => choice ? { action: "add_choice", choice } : { action: add ? "add" : "disconnect", provider, account },
            add ? "Destination saved." : "Destination disconnected locally.",
            destinationTitle,
          ));
          actionButtons.push(control);
          row.append(control);
        }
        (status === "discovered" ? choices : accounts).append(row);
      });

      const eligible = snapshot.accounts.filter(({ saved, status }) => saved && status !== "disconnected");
      refill(destination, "Select a destination", eligible.map(({ provider, account }) => option(
        destinationKey(provider, account), (providerLabels.get(provider) || provider) + " · " + account,
      )));
      noDestination.hidden = eligible.length > 0;

      ledger.replaceChildren();
      emptyCredits.hidden = snapshot.evidence.length > 0;
      const groups = new Map();
      snapshot.evidence.forEach((entry) => {
        const key = destinationKey(entry.provider, entry.account);
        if (!groups.has(key)) {
          const group = element("section", "connections-credit-group");
          const name = (providerLabels.get(entry.provider) || entry.provider) + " · " + entry.account;
          const list = element("ul", "connections-list");
          group.append(element("h4", "", name), list);
          ledger.append(group);
          groups.set(key, list);
        }
        const row = element("li", "connections-credit");
        const head = element("div", "connections-credit-header");
        const digest = element("code", "connections-digest", entry.digest);
        digest.setAttribute("aria-label", "SHA-256 fingerprint " + entry.digest);
        head.append(element("span", "connections-state", creditStates[entry.status] || "Review required"), digest);
        row.append(head);
        if (entry.reference) row.append(element("p", "connections-credit-text", "Reference: " + entry.reference));
        if (entry.expires_at) row.append(element("p", "connections-hint", "License expiry: " + entry.expires_at));
        if (entry.attribution) {
          row.append(element("p", "connections-credit-text connections-attribution", entry.attribution));
        }
        const controls = element("div", "connections-actions");
        if (entry.attribution) {
          const download = button("Download credit text");
          download.addEventListener("click", () => creditDownload(entry.attribution));
          actionButtons.push(download);
          controls.append(download);
        }
        if (entry.removable) {
          const remove = button("Remove record");
          remove.addEventListener("click", () => mutate(
            () => ({ action: "withdraw", id: entry.id }), "Credit record removed.", creditTitle,
          ));
          actionButtons.push(remove);
          controls.append(remove);
        }
        if (controls.childElementCount) row.append(controls);
        groups.get(key).append(row);
      });
      body.hidden = false;
      setBusy(busy);
    }

    function message(text, error = false) {
      notice.textContent = text;
      notice.classList.toggle("connections-error", error);
    }

    function isVisible() {
      return !document.hidden && !panel.hidden && !studio?.hidden && !studio?.classList.contains("is-hidden") &&
        (!tab || tab.classList.contains("active") && !tab.hidden);
    }

    let requestedProvider = "";
    function focusDestination() {
      if (!requestedProvider || !snapshot || busy || !isVisible()) return;
      if (!accountInput.value && snapshot.providers.some(item => item.id === requestedProvider)) {
        providerInput.value = requestedProvider;
        updateAccountLabel();
      }
      requestedProvider = "";
      accountInput.focus();
      accountInput.scrollIntoView({block: "center"});
    }
    window.CompliAheadDestinations = {
      choose(provider) {
        if (!["website", "youtube_studio"].includes(provider)) return;
        requestedProvider = provider;
        focusDestination();
      }
    };
    function finish() {
      setBusy(false);
      if (refreshPending && isVisible()) {
        refreshPending = false;
        void load();
      } else refreshHealth(healthSnapshot);
      focusDestination();
    }

    async function load() {
      if (!isVisible()) return;
      if (busy) {
        refreshPending = true;
        return;
      }
      refreshPending = false;
      setBusy(true);
      message("Loading destinations and credits…");
      try {
        snapshot = await requestSnapshot();
        render();
        message("");
      } catch (error) {
        healthSnapshot = null;
        message(error.message + " Select Refresh to try again.", true);
      } finally {
        finish();
      }
    }

    async function mutate(makePayload, success, fallbackFocus, onSuccess) {
      if (busy || !isVisible()) return;
      const previousFocus = document.activeElement;
      let sent = false;
      setBusy(true);
      message("Saving changes…");
      try {
        const payload = await makePayload();
        const response = await fetch("/api/bootstrap-meta", { cache: "no-store" });
        if (!response.ok) throw new Error("Studio could not prepare this change. Refresh and try again.");
        const { csrf_token: token } = await response.json();
        if (typeof token !== "string" || !token) throw new Error("Studio could not prepare this change. Refresh and try again.");
        sent = true;
        snapshot = await requestSnapshot({
          method: "POST",
          headers: { "Content-Type": "application/json", "X-CompliAhead-CSRF": token },
          body: JSON.stringify(payload),
        });
        render();
        document.dispatchEvent(new Event("compliahead-review-changed"));
        if (onSuccess) onSuccess();
        message(success);
      } catch (error) {
        if (sent) healthSnapshot = null;
        message(error.message, true);
      } finally {
        finish();
        if (!busy && isVisible() && previousFocus !== document.body && document.activeElement === document.body) {
          const target = previousFocus.isConnected ? previousFocus : fallbackFocus;
          if (target) {
            if (target === fallbackFocus) target.tabIndex = -1;
            target.focus();
          }
        }
      }
    }

    refresh.addEventListener("click", load);
    async function runCheck(target) {
      if (busy || !isVisible()) return;
      setBusy(true);
      checkResult.textContent = "Checking read-only access…";
      try {
        const options = { cache: "no-store", mode: "same-origin", redirect: "error" };
        const meta = await fetch("/api/bootstrap-meta", options);
        if (!meta.ok) throw new Error();
        const token = (await meta.json()).csrf_token;
        if (typeof token !== "string" || !token) throw new Error();
        const reply = await fetch("/api/connections", {
          ...options, method: "POST",
          headers: { "Content-Type": "application/json", "X-CompliAhead-CSRF": token },
          body: JSON.stringify({ action: "connector_check", target, authorized: true }),
        });
        if (!reply.ok) throw new Error();
        const report = await reply.json();
        if (!["unavailable", "simulated", target === "youtube" ? "youtube_api" : "local_report"].includes(report?.source)
            || !Number.isInteger(report.checked_at)) throw new Error();
        checkResult.textContent = checkMessage(target, report);
      } catch {
        checkResult.textContent = "Studio couldn’t complete the check. Refresh and try again.";
      } finally {
        finish();
      }
    }
    localCheck.addEventListener("click", () => runCheck("local"));
    youtubeCheck.addEventListener("click", () => runCheck("youtube"));
    toggleMonitor.addEventListener("click", async () => {
      if (busy || !isVisible()) return;
      const state = monitorState;
      if (!state?.paused && (!state?.available || !healthSnapshot && !state.enabled)) {
        message("Refresh destinations to check background settings.", true);
        return;
      }
      setBusy(true);
      try {
        const meta = await fetch("/api/bootstrap-meta", { cache: "no-store", mode: "same-origin", redirect: "error" });
        if (!meta.ok) throw new Error("Refresh and try again.");
        const token = (await meta.json()).csrf_token;
        if (!token) throw new Error("Refresh and try again.");
        const payload = state.enabled || state.paused ? { action: "background_stop" } :
          { action: "background_start", revision: state.revision, authorized: true };
        if (payload.action === "background_start" && state.can_remember && remember.checked) payload.remember = true;
        const result = await requestSnapshot({
          method: "POST", headers: { "Content-Type": "application/json", "X-CompliAhead-CSRF": token },
          body: JSON.stringify(payload),
        }, true);
        if (healthSnapshot) healthSnapshot.background = result.background;
        else showMonitor(result.background);
        message(result.background.paused ? "Check your host identity and saved destinations." :
          result.background.enabled ? "Background checks started." : "Background checks stopped.");
      } catch (error) {
        message(error.message, true);
      } finally {
        finish();
        window.CompliAheadOverview?.refresh();
      }
    });
    clearChannels.addEventListener("click", () => mutate(
      () => ({ action: "youtube_clear" }), "YouTube session and monitoring stopped. Saved destinations stay local.", destinationTitle,
    ));
    signIn.addEventListener("click", async () => {
      if (busy || !isVisible() || youtube.hidden || signIn.disabled) return;
      if (file.files.length || accountInput.value || attribution.value || reference.value) {
        message("Save or clear your edits before leaving Studio to sign in.", true);
        return;
      }
      const agreement = privacy.take();
      if (!agreement) return;
      setBusy(true);
      try {
        const meta = await fetch("/api/bootstrap-meta", { cache: "no-store" });
        if (!meta.ok) throw new Error();
        const token = (await meta.json()).csrf_token;
        if (typeof token !== "string" || !token) throw new Error();
        const reply = await fetch("/api/connections", {
          method: "POST", headers: { "Content-Type": "application/json", "X-CompliAhead-CSRF": token },
          body: JSON.stringify({ action: "youtube_start", ...agreement }),
        });
        if (!reply.ok) throw new Error();
        const target = new URL((await reply.json()).url);
        if (target.origin !== "https://accounts.google.com" || target.pathname !== "/o/oauth2/v2/auth" ||
            target.username || target.password) throw new Error();
        window.location.assign(target.href);
      } catch {
        message("Studio could not start sign-in. Refresh and try again.", true);
      } finally {
        // A successful navigation can return to this same page from browser history.
        finish();
      }
    });
    providerInput.addEventListener("change", updateAccountLabel);
    creditType.addEventListener("change", updateCreditFields);

    addForm.addEventListener("submit", (event) => {
      event.preventDefault();
      void mutate(() => {
        let account = accountInput.value.trim();
        if (!account) throw new Error("Enter an account or website.");
        if (accountInput.type === "url") {
          const url = new URL(account);
          if (url.protocol !== "https:" || url.username || url.password || url.pathname !== "/" || /[?#]/.test(account)) {
            throw new Error("Enter an HTTPS website origin, such as https://example.com.");
          }
          account = url.origin;
        } else if (account.includes("://") || /[/?#]/.test(account)) {
          throw new Error("Enter the channel handle or identifier.");
        }
        return { action: "add", provider: providerInput.value, account };
      }, "Destination saved.", destinationTitle, () => { accountInput.value = ""; });
    });

    creditForm.addEventListener("submit", (event) => {
      event.preventDefault();
      void mutate(async () => {
        const selectedFile = file.files[0];
        if (!selectedFile || !selectedFile.size || selectedFile.size > maxFileBytes) {
          throw new Error("Choose a non-empty file up to 128 MiB.");
        }
        if (!window.crypto?.subtle) throw new Error("File fingerprinting is unavailable in this browser context.");
        const [provider, account] = JSON.parse(destination.value);
        const status = creditType.value;
        const licenseReference = reference.value.trim();
        if (status === "licensed" && !licenseReference) throw new Error("Enter a license reference.");
        if (status === "licensed" && !attribution.value.trim()) throw new Error("Enter the exact attribution text.");
        const expiresAt = status === "licensed" && expiry.value ? new Date(expiry.value + "T23:59:59.999Z").toISOString() : null;
        const fingerprint = await window.crypto.subtle.digest("SHA-256", await selectedFile.arrayBuffer());
        const digest = Array.from(new Uint8Array(fingerprint), (byte) => byte.toString(16).padStart(2, "0")).join("");
        return { action: "record", provider, account, digest, status, reference: licenseReference, attribution: attribution.value, expires_at: expiresAt };
      }, "Asset credit saved.", creditTitle, () => {
        file.value = "";
        creditType.value = "";
        updateCreditFields();
        reference.value = "";
        expiry.value = "";
        attribution.value = "";
      });
    });

    function followTab() {
      const visible = isVisible();
      if (!visible) requestedProvider = "";
      if (!visible) pauseHealth();
      else if (!wasVisible) {
        if (file.files.length || accountInput.value || attribution.value || reference.value || creditType.value) {
          if (healthRows.size) void pollHealth();
        } else void load();
      }
      wasVisible = visible;
    }

    document.addEventListener("visibilitychange", followTab);
    document.addEventListener("compliahead-media-recorded", load);
    document.addEventListener("compliahead-destinations-added", load);
    if (studio) new MutationObserver(followTab).observe(studio, { attributes: true, attributeFilter: ["class", "hidden"] });
    if (tab) new MutationObserver(followTab).observe(tab, { attributes: true, attributeFilter: ["class", "hidden"] });
    followTab();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init, { once: true });
  else init();
}());
