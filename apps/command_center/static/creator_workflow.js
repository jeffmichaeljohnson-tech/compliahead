(function () {
  "use strict";
  const get = id => document.getElementById(id);
  const panel = get("creator-workflow");
  if (!panel || location.protocol === "file:") return;
  const check = get("workflow-check"), feedback = get("workflow-result");
  const video = get("workflow-video"), site = get("workflow-site"), monitor = get("workflow-monitor");
  let current, open, serial = 0, timer, busy = false;

  function clear() {
    ++serial;
    clearTimeout(timer);
    panel.hidden = true;
    current = null;
    feedback.textContent = "";
  }
  function render(data, navigate) {
    const plan = data.workflow;
    if (!plan || !["recorded", "selected"].includes(data.scan) || data.runtime !== "available") {
      clear();
      return;
    }
    if (plan.revision !== current?.revision) clear();
    current = plan;
    open = navigate;
    const hasSaved = data.destinations.total > 0;
    const canCheck = plan.targets.length > 0;
    const hints = [];
    if (!hasSaved) {
      hints.push("Save a destination locally to prepare credits. You can also review software on its own.");
    } else {
      if (plan.channels) {
        if (plan.targets.includes("youtube")) hints.push("Check selected YouTube channel IDs with read-only access.");
        else if (data.youtube.status === "unconfigured") hints.push("YouTube sign-in needs a desktop client. Local draft review is available.");
        else if (data.youtube.status === "expired") hints.push("YouTube access expired. Reconnect in monitoring.");
        else hints.push("Use monitoring to manage YouTube channel access.");
      }
      if (plan.websites) {
        if (plan.website_verified) hints.push("Compare the monitored website’s published policy metadata with local copies.");
        else if (data.scan === "selected") hints.push("Website comparison needs a whole-project policy scan. Your selection stays unchanged.");
        else if (plan.website_pending) hints.push("Finish the first website check in monitoring before refreshing here.");
        else hints.push("Set up policy monitoring for a saved website.");
      }
      if (!hints.length) hints.push("Review the saved destinations and prepare your local draft.");
    }
    get("workflow-title").textContent = !hasSaved ? "Where will you publish?" :
      canCheck ? "Refresh connected sources" : "Plan your launch";
    get("workflow-guidance").textContent = hints.join(" ");
    video.hidden = Boolean(plan.channels);
    site.hidden = Boolean(plan.websites);
    monitor.hidden = !plan.channels && !plan.websites;
    monitor.textContent = canCheck || plan.website_pending ? "Manage monitoring" : "Set up monitoring";
    check.hidden = !canCheck;
    check.disabled = busy;
    panel.hidden = false;
  }
  function select(provider) {
    if (!current) return;
    open("destinations");
    window.CompliAheadDestinations?.choose(provider);
  }
  video.addEventListener("click", () => select("youtube_studio"));
  site.addEventListener("click", () => select("website"));
  monitor.addEventListener("click", () => { if (current) open("monitor"); });

  function describe(target, row) {
    if (target === "youtube") {
      if (["youtube_api", "simulated"].includes(row.source) &&
          ["responded", "empty", "missing"].includes(row.status) &&
          Number.isInteger(row.selected) && Number.isInteger(row.matched) &&
          row.selected > 0 && row.matched >= 0 && row.matched <= row.selected) {
        const label = row.source === "youtube_api" ? "YouTube API" : "Simulated YouTube";
        return label + " matched " + row.matched + " of " + row.selected + " selected channels.";
      }
      if (row.status === "expired") return "YouTube access expired.";
      if (row.status === "cooldown" || row.status === "busy") return "YouTube was just checked or is busy. Try again shortly.";
      return "YouTube access unconfirmed.";
    }
    if (row.status === "current") return "Website policy versions match.";
    if (row.status === "changed") return "Website versions differ. Review the policy copies.";
    if (row.status === "cooldown") return "Website checked recently. Try again shortly.";
    return "Website comparison unavailable.";
  }
  check.addEventListener("click", async () => {
    if (busy || !current?.targets.length || document.hidden) return;
    const plan = current, id = ++serial;
    const observed = window.CompliAheadPilot?.begin("sources");
    busy = check.disabled = true;
    clearTimeout(timer);
    feedback.textContent = "Checking enabled sources…";
    try {
      const options = {cache:"no-store", mode:"same-origin", redirect:"error", signal:AbortSignal.timeout(30000)};
      const meta = await fetch("/api/bootstrap-meta", options);
      if (!meta.ok) throw Error();
      const token = (await meta.json()).csrf_token;
      if (id !== serial || !token) throw Error();
      const response = await fetch("/api/runtime-status", {...options, method:"POST",
        headers:{"X-CompliAhead-CSRF":token, "Content-Type":"application/json"},
        body:JSON.stringify({action:"check_sources", revision:plan.revision})});
      if (!response.ok) throw Error();
      const data = await response.json();
      if (id !== serial) return;
      if (data.release_check_required !== true || !data.revision ||
          Object.keys(data.results).length !== plan.targets.length) throw Error();
      const parts = plan.targets.map(target =>
        (target === "website" && data.observations?.website === "simulated" ? "Simulated · " : "") +
        describe(target, data.results[target]));
      observed?.(data.observations);
      current = {...plan, revision:data.revision};
      feedback.textContent = parts.join(" ") + " Publishing permissions still need a final check.";
    } catch {
      if (id === serial) {
        observed?.();
        feedback.textContent = "Check unconfirmed. Review the refreshed settings and try again.";
      }
    } finally {
      busy = check.disabled = false;
      if (id === serial) timer = setTimeout(() => { feedback.textContent = ""; }, 30000);
      window.CompliAheadOverview?.refresh();
    }
  });
  const launch = get("launch-review");
  const stats = document.createElement("details");
  const title = document.createElement("summary");
  title.textContent = "Session activity";
  const values = document.createElement("p"), explanation = document.createElement("p");
  explanation.textContent = "Local counts only. Each completed review counts once, even with several outputs. Marking a hold only changes this count. Reload to clear.";
  const mark = document.createElement("button");
  mark.type = "button";
  mark.className = "btn-secondary";
  stats.className = "launch-note";
  stats.append(title, values, explanation, mark);
  let shortcuts = 0, reviews = 0, holds = 0, unnecessary = 0, canMark = false, marked = false;
  function activity(event) {
    if (!launch) return;
    if (event === "shortcut") shortcuts++;
    if (event === "held" || event === "checked") {
      reviews++;
      if (event === "held") holds++;
      canMark = event === "held";
      marked = false;
    }
    if (event === "clear") canMark = false;
    if (event === "clear" || event === "undo") window.CompliAheadPilot?.event(event);
    const copies = launch.querySelectorAll('[data-credit-copy="yes"]').length;
    values.textContent = "Extra opens skipped " + shortcuts + " · Credited copies shown " + copies +
      " · Reviews " + reviews + " · Reviews held " + holds + " · Marked unnecessary " + unnecessary;
    mark.hidden = !canMark;
    mark.textContent = marked ? "Remove unnecessary mark" : "Mark this hold unnecessary";
  }
  mark.addEventListener("click", () => {
    if (!canMark) return;
    marked = !marked;
    unnecessary += marked ? 1 : -1;
    window.CompliAheadPilot?.event("mark", marked);
    activity("feedback");
  });
  if (launch) {
    launch.append(stats);
    activity("clear");
  }
  window.CompliAheadWorkflow = {render, clear, activity};
})();
