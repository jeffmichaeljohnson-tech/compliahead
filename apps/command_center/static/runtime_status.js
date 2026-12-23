(function () {
  "use strict";
  if (location.protocol === "file:") return;
  const session = document.getElementById("studio-session");
  if (session) {
    session.replaceWith(...session.childNodes);
    document.getElementById("studio-start")?.remove();
  }
  const panel = document.getElementById("runtime-status");
  if (!panel) return;
  const label = panel.querySelector("summary span");
  const summary = panel.querySelector("#runtime-summary");
  const guidance = panel.querySelector("#runtime-guidance");
  const retry = panel.querySelector("#runtime-retry");
  const bridges = panel.querySelector("#runtime-bridges");
  const host = panel.querySelector("#runtime-host");
  const prepare = panel.querySelector("#runtime-prepare");
  const entry = panel.querySelector("#runtime-entry");
  const message = panel.querySelector("#runtime-message");
  const background = document.createElement("section");
  const heading = document.createElement("h3");
  heading.textContent = "Checks after Studio closes";
  const observed = document.createElement("p");
  observed.id = "background-status";
  const details = document.createElement("p");
  details.textContent = "A Mac login item checks the saved project scope while you’re signed in. It also refreshes any website and federal checks you enabled. YouTube and host account checks still need Studio. Only one project can use this login item at a time.";
  const action = document.createElement("button");
  action.type = "button";
  action.className = "btn-secondary";
  action.id = "background-action";
  action.disabled = true;
  const feedback = document.createElement("p");
  feedback.setAttribute("role", "status");
  background.append(heading, observed, details, action, feedback);
  retry.after(background);
  const activity = {
    unobserved: "No separate worker observed.", unknown: "Can’t verify the separate worker.",
    starting: "Separate worker is starting.", error: "Separate worker’s last check failed.",
    waiting: "Waiting for the separate worker’s first scan.", stale: "No recent separate worker update.",
    scope_changed: "Separate worker scope changed. Stop and enable it again.",
    running: "Separate worker checked in within the past minute and has completed a scan."
  };
  const limits = {platform:"Sign-in setup is available on macOS.", scope:"Choose folders in Onboarding first.",
    runtime:"Repair the runtime first.", external:"A separate worker may already be running.",
    occupied:"A login item already exists. Review it before setup.",
    location:"Sign-in setup needs a permanent project and runtime with registration enabled."};
  let choice, changing = false;
  function showBackground(data) {
    choice = data;
    action.disabled = changing || !["start", "stop"].includes(choice?.action);
    action.textContent = choice?.action === "stop" ? "Remove login item" : "Enable at sign-in";
    observed.textContent = (activity[data?.activity] || activity.unknown) +
      (limits[data?.reason] ? " " + limits[data.reason] : "");
  }
  action.addEventListener("click", async () => {
    if (action.disabled || !choice) return;
    const {action: requested, revision} = choice;
    changing = action.disabled = true;
    feedback.textContent = "Checking the saved project scope…";
    const options = {cache:"no-store", mode:"same-origin", redirect:"error", signal:AbortSignal.timeout(15000)};
    try {
      const meta = await fetch("/api/bootstrap-meta", options);
      if (!meta.ok) throw new Error();
      const token = (await meta.json()).csrf_token;
      if (!token || typeof token !== "string" || choice?.revision !== revision) throw new Error();
      const result = await fetch("/api/autopilot/background", {...options, method:"POST",
        headers:{"Content-Type":"application/json","X-CompliAhead-CSRF":token},
        body:JSON.stringify({action:requested, revision})});
      if (!result.ok || (await result.json()).status !== (requested === "start" ? "registered" : "removed")) throw new Error();
      feedback.textContent = requested === "start" ? "Login item registered. Check the separate worker status above." :
        "Login item removed. Checks enabled in Studio can continue while it is open.";
    } catch {
      feedback.textContent = "Couldn’t confirm the change. Recheck the saved scope and Mac login item.";
    } finally {
      changing = false;
      refresh();
    }
  });
  const states = {unobserved:"No session seen", listed:"Tools listed", responded:"Readiness responded",
    unavailable:"Check failed", unknown:"Status unknown"};
  let requestId = 0, available = false;
  function clearEntry() {
    requestId++;
    entry.hidden = true;
    entry.value = message.textContent = "";
    prepare.disabled = !available;
  }
  function showEditors(data) {
    bridges.replaceChildren();
    for (const option of host.options) {
      const status = available ? data?.[option.value] : "unknown";
      const row = document.createElement("div");
      const value = document.createElement("span");
      value.textContent = Object.hasOwn(states, status) ? states[status] : states.unknown;
      row.append(option.textContent, value);
      bridges.append(row);
    }
  }
  host.addEventListener("change", clearEntry);
  prepare.addEventListener("click", async () => {
    clearEntry();
    const id = requestId;
    const editor = host.value;
    prepare.disabled = true;
    const options = {cache:"no-store", mode:"same-origin", redirect:"error", signal:AbortSignal.timeout(8000)};
    try {
      const meta = await fetch("/api/bootstrap-meta", options);
      if (!meta.ok || id !== requestId) throw new Error();
      const token = (await meta.json()).csrf_token;
      if (!token || typeof token !== "string" || id !== requestId) throw new Error();
      const reply = await fetch("/api/runtime-status", {...options, method:"POST",
        headers:{"Content-Type":"application/json","X-CompliAhead-CSRF":token}, body:JSON.stringify({editor})});
      if (!reply.ok) throw new Error();
      const settings = (await reply.json()).entry;
      if (id !== requestId || settings?.env?.COMPLIAHEAD_BRIDGE_NAME !== editor) throw new Error();
      entry.value = JSON.stringify(settings, null, 2);
      entry.hidden = false;
      message.textContent = "Add the command, arguments and environment to your editor’s local MCP server settings. Reconnect and run the readiness check.";
      entry.focus();
      entry.select();
    } catch {
      if (id === requestId) message.textContent = "Couldn’t prepare settings. Check the project folder and runtime, then retry.";
    } finally {
      if (id === requestId) prepare.disabled = !available;
    }
  });
  const scopes = {unset: "Choose folders in Onboarding to start project checks.",
    project: "Scope covers the project.", selected: "Scope covers selected folders."};
  const workers = {
    running: "This Studio worker has a recent heartbeat and a completed scan.",
    starting: "The worker is starting.",
    waiting: "Waiting for a successful scan.",
    stale: "The worker has no recent heartbeat. Check background monitoring in Organizer.",
    error: "The last worker check failed. Check folder access and retry in Organizer.",
    scope_changed: "Check the selected folders and restart monitoring in Organizer.",
    unobserved: "No worker is visible in this Studio session."
  };
  const components = {outdated: "Update runtime", mismatch: "Version mismatch",
    unknown: "Version unknown", incomplete: "Repair runtime", available: "Runtime available"};
  let timer, failures = 0;
  function display(data) {
    if (!Object.hasOwn(components, data.runtime) || !Object.hasOwn(scopes, data.scope) ||
        !Object.hasOwn(workers, data.worker) || data.editor !== "unverified" ||
        !/^\d+\.\d+\.\d+$/.test(data.expected) ||
        (data.runtime === "available" && data.version !== data.expected)) throw new Error();
    const installed = data.runtime === "available";
    if (installed !== available) {
      available = installed;
      clearEntry();
    }
    showEditors(data.bridges);
    if (data.setup?.version === data.expected && Array.isArray(data.setup.steps)) {
      const kit = data.setup.creator_kit === true;
      panel.querySelector("#runtime-instructions").textContent = kit ?
        "Creator kit installation. Keep the launcher and its runtime together." :
        "Place the verified release wheel in an empty folder outside your project. Run one command at a time.";
      panel.querySelector("#runtime-steps").textContent = data.setup.steps.join("\n\n");
      panel.querySelector("#runtime-launch").textContent = kit ? data.setup.repair :
        "After the check reports available, open Terminal in your project. Run the full path to " +
        data.setup.launch + " followed by ui --port 8432 --open-browser. Use the new Studio window to prepare editor settings.";
    }
    showBackground(data.background);
    const concern = ["error", "stale", "scope_changed", "unknown"].includes(data.background?.activity) ||
      ["error", "stale", "scope_changed"].includes(data.worker);
    panel.dataset.attention = String(!installed || concern);
    label.textContent = !installed ? components[data.runtime] : concern ? "Check worker" :
      data.scope === "unset" ? "Setup needed" : (data.worker === "running" || data.background?.activity === "running") ? "Worker active" : "Local checks";
    summary.textContent = (data.version ? "Runtime " + data.version + ". " : "Runtime version unavailable. ") +
      scopes[data.scope] + " " + (installed ? workers[data.worker] : "Worker coverage is unverified.") +
      (data.registration_recorded ? " Sign-in registration was recorded separately." : "");
    guidance.textContent = installed ? "Checks apply only to supported actions and files." :
      data.setup?.creator_kit === true ? data.setup.repair :
      "Use matching plugin and runtime releases (" + data.expected + "). Install the complete runtime in the Python environment used by the plugin, then restart Studio and reconnect the editor.";
  }
  async function refresh() {
    if (document.hidden || retry.disabled) return;
    clearTimeout(timer);
    retry.disabled = true;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 5000);
    try {
      const response = await fetch("/api/runtime-status", {cache: "no-store", mode: "same-origin",
        redirect: "error", signal: controller.signal});
      if (!response.ok) throw new Error();
      display(await response.json());
      failures = 0;
    } catch {
      failures++;
      showBackground();
      available = false;
      clearEntry();
      showEditors();
      label.textContent = "Check connection";
      panel.dataset.attention = "true";
      summary.textContent = "Studio could not confirm the runtime. Background activity is unknown.";
      guidance.textContent = "Retrying automatically. If Studio stopped, restart it in the same project with compliahead ui --port 8432.";
    } finally {
      clearTimeout(timeout);
      retry.disabled = false;
      timer = setTimeout(refresh, failures ? Math.min(30000, 2000 * 2 ** Math.min(4, failures - 1)) :
        panel.open ? 5000 : 30000);
    }
  }
  retry.addEventListener("click", refresh);
  window.addEventListener("online", refresh);
  panel.addEventListener("toggle", () => {
    if (panel.open) refresh();
    else clearEntry();
  });
  document.addEventListener("visibilitychange", refresh);
  document.addEventListener("compliahead-review-changed", refresh);
  panel.addEventListener("keydown", event => {
    if (event.key === "Escape") {
      panel.open = false;
      panel.querySelector("summary").focus();
    }
  });
  document.addEventListener("click", event => { if (!panel.contains(event.target)) panel.open = false; });
  refresh();
}());
