(function () {
  "use strict";
  const get = id => document.getElementById(id);
  const panel = get("creator-overview");
  if (!panel || location.protocol === "file:") return;
  const grid = get("overview-grid"), list = get("overview-sources");
  const next = get("overview-next"), stamp = get("overview-stamp");
  const actions = {
    runtime: "Open setup guide", scope: "Choose folders", scan: "Review scan selection",
    worker: "Check monitoring", destinations: "Review destinations", credits: "Check credits",
    policy: "Review policies", monitor: "Check sources", review: "Review launch"
  };
  const sections = {destinations: "creator-connections", credits: "credit-review",
    policy: "policy-review", monitor: "live-monitor", review: "launch-review", media:"project-media"};
  const labels = {
    unobserved: "Not observed", unconfigured: "Not configured", read_only: "Read only",
    lost: "Access lost", reported: "Host reported access", reference: "Reference only",
    unchecked: "Unchecked", live: "Live read only", simulated: "Simulated", off: "Off",
    stale: "Out of date", current: "Current", scope_changed: "Selection changed"
  };
  function label(state) {
    if (!state) return "Unknown";
    const key = state.toLowerCase();
    return labels[key] || key[0].toUpperCase() + key.slice(1).replaceAll("_", " ");
  }
  function open(step) {
    if (step === "runtime") return get("open-setup-guide").click();
    if (step === "scope") return window.CompliAheadOnboarding.showScope();
    let item;
    if (step === "worker") {
      item = get("runtime-status");
      item.open = true;
    } else if (step === "scan") {
      get("btn-view-organizer").click();
      item = get("btn-organizer-scan-now");
    } else {
      get("btn-view-advanced").click();
      get("nav-tab-2").click();
      item = get(sections[step]);
    }
    if (!item.matches("button")) item.tabIndex = -1;
    item.focus({preventScroll: true});
    item.scrollIntoView({block: "start"});
    if (step === "review") window.CompliAheadLaunch?.open();
    if (step === "media") document.dispatchEvent(new Event("compliahead-inventory-changed"));
  }
  function node(tag, text) {
    const el = document.createElement(tag);
    el.textContent = text;
    return el;
  }
  function tile(title, value, step) {
    const button = node("button", "");
    button.type = "button";
    button.append(node("strong", title), node("span", value));
    button.addEventListener("click", () => open(step));
    return button;
  }
  function render(data) {
    const {destinations: dest, credits, policy, youtube: yt} = data;
    if (!actions[data.next_step] || data.release_check_required !== true) throw Error();
    const scans = {waiting: "No matching scan", selected: "Selected folders scanned",
      recorded: "Project scan on file", unknown: "Scan unconfirmed"};
    const source = dest.source === "simulated" ? "Simulated" : "Local host";
    const rows = dest.platforms.map(row => node("li", source + " account · " + row.label + " · " +
      Object.entries(row.states).map(([key, count]) => count + " " + label(key)).join(", ")));
    if (Number.isInteger(dest.checked_at)) {
      rows.push(node("li", source + " report · " + new Date(dest.checked_at * 1000).toLocaleString()));
    }
    const matches = Number.isInteger(yt.matched) ? " · " + yt.matched + " of " + yt.selected + " selected" : "";
    rows.push(node("li", "YouTube API monitoring · " + label(yt.status) + matches),
      node("li", "Website policy monitoring · " + label(data.website)),
      node("li", "Federal Register monitoring · " + label(data.federal)));
    const scanAction = ["runtime", "scope"].includes(data.next_step) ? data.next_step : "scan";
    const tiles = [
      tile("Evidence", scans[data.scan] || "Unknown", scanAction),
      tile("Monitoring", "Studio · " + label(data.worker) + " / Sign-in · " + label(data.background), "worker"),
      tile("Destinations", dest.total ? dest.total + " saved · " + source + " · " + label(dest.status) :
        "No destinations saved", "destinations"),
      tile("Media credits", credits.unavailable ? "Unavailable" : Number.isInteger(credits.prepared)
        ? credits.prepared + " prepared · " + credits.review + " to review" : "No saved checks", "credits"),
      tile("Policies", label(policy.status) + (policy.changes ? " · " + policy.changes + " updates" : "")
        + (policy.unsupported ? " · " + policy.unsupported + " unsupported" : ""), "policy"),
      tile("Launch review", "Check draft and output permissions", "review")
    ];
    const index = Array.from(grid.children).indexOf(document.activeElement);
    grid.replaceChildren(...tiles);
    if (tiles[index]) tiles[index].focus({preventScroll: true});
    list.replaceChildren(...rows);
    next.textContent = actions[data.next_step];
    next.dataset.step = data.next_step;
    next.hidden = false;
    window.CompliAheadWorkflow?.render(data, open);
    window.CompliAheadProgress?.render(data.media_progress, open);
    stamp.textContent = "Saved checks viewed at " + new Date(data.checked_at * 1000).toLocaleTimeString()
      + " · " + data.sessions + " editor sessions observed";
  }
  let timer, request = 0;
  function container() {
    if (document.hidden) return null;
    if (!get("view-organizer").classList.contains("is-hidden")) return get("view-organizer");
    if (!get("view-advanced-studio").classList.contains("is-hidden") &&
        get("tab-readiness").classList.contains("active")) return get("tab-readiness");
    return null;
  }
  function refreshVisible() {
    if (container() === get("view-organizer")) window.CompliAheadOnboarding?.refreshSavedScan?.();
    return refresh();
  }
  async function refresh() {
    clearTimeout(timer);
    const current = ++request;
    const parent = container();
    if (!parent) return;
    if (panel.parentElement !== parent) parent.prepend(panel);
    try {
      const options = {cache: "no-store", mode: "same-origin", redirect: "error", signal: AbortSignal.timeout(8000)};
      const meta = await fetch("/api/bootstrap-meta", options);
      if (!meta.ok) throw Error();
      const {csrf_token} = await meta.json();
      if (current !== request) return;
      if (!csrf_token) throw Error();
      const response = await fetch("/api/runtime-status", {...options, method: "POST",
        headers: {"Content-Type": "application/json", "X-CompliAhead-CSRF": csrf_token},
        body: JSON.stringify({action: "overview"})});
      if (!response.ok) throw Error();
      const data = await response.json();
      if (current === request) render(data);
    } catch (_) {
      if (current !== request) return;
      grid.replaceChildren();
      list.replaceChildren();
      next.hidden = true;
      window.CompliAheadProgress?.clear();
      window.CompliAheadWorkflow?.clear();
      stamp.textContent = "Status unknown. Refresh to retry.";
    } finally {
      if (current === request && container()) timer = setTimeout(refreshVisible, 30000);
    }
  }
  next.addEventListener("click", () => open(next.dataset.step));
  get("overview-refresh").addEventListener("click", refreshVisible);
  window.CompliAheadOverview = {sync: refresh, refresh};
  for (const name of ["visibilitychange", "compliahead-review-changed"]) {
    document.addEventListener(name, () => {
      window.CompliAheadWorkflow?.clear();
      refreshVisible();
    });
  }
  window.addEventListener("pageshow", refreshVisible);
})();
