(function () {
  "use strict";
  const get = id => document.getElementById(id);
  const dialog = get("setup-guide");
  if (!dialog || location.protocol === "file:") return;
  const content = get("guide-content");
  const status = get("guide-status");
  const steps = {
    runtime: ["Check your local installation before starting a scan.", "View install steps"],
    scope: ["Choose what CompliAhead can check. Finish onboarding to save your selection.", "Choose project folders"],
    scan: ["Open Organizer to run a scan for your saved folders.", "Open Organizer"],
    review: ["A scan is on file. Review the current draft and its destinations before release.", "Open launch review"]
  };
  const scopes = {unset: "Choose access", project: "Whole project", selected: "Selected folders"};
  const scans = {waiting: "No matching scan", selected: "Limited to selection", recorded: "Project scan on file",
    unknown: "Couldn’t confirm scan"};
  const node = (tag, text) => {
    const element = document.createElement(tag);
    element.textContent = text;
    return element;
  };
  function button(label, run) {
    const element = node("button", label);
    element.type = "button";
    element.addEventListener("click", event => {
      event.stopPropagation();
      run();
    });
    return element;
  }
  function navigate(step) {
    dialog.close();
    let target;
    if (step === "editor" || step === "runtime") {
      get("runtime-status").open = true;
      get("runtime-connect").open = step === "editor";
      get("runtime-install").open = step === "runtime";
      target = step === "editor" ? get("runtime-host") : get("runtime-install").querySelector("summary");
    } else if (step === "scope") {
      window.CompliAheadOnboarding.showScope();
      target = get("btn-toggle-scope");
    } else if (step === "scan") {
      get("btn-view-organizer").click();
      target = get("btn-organizer-scan-now");
    } else {
      get("btn-view-advanced").click();
      get("nav-tab-2").click();
      target = get(step === "review" ? "launch-review" : "creator-connections");
      target.tabIndex = -1;
    }
    target.focus({preventScroll:true});
    target.scrollIntoView({block:"center"});
  }
  function show(data) {
    const {runtime, version, scope, scan, next_step:step, sessions, destinations, setup} = data;
    if (!Object.hasOwn(steps, step) || !Object.hasOwn(scopes, scope) || !Object.hasOwn(scans, scan) ||
        !Number.isInteger(sessions) || !(destinations === null || Number.isInteger(destinations)) ||
        !Array.isArray(setup.steps) || setup.steps.length !== 3) throw new Error();
    const record = node("dl", "");
    const installed = runtime === "available";
    for (const [label, value] of [
      ["Local runtime", installed ? version : "Check installation"],
      ["Project access", scopes[scope]], ["Saved scan", installed ? scans[scan] : "Unavailable"],
      ["Editors responding", String(sessions)], ["Saved destinations", destinations ?? "Unavailable"]
    ]) record.append(node("dt", label), node("dd", value));
    const actions = node("div", "");
    actions.className = "guide-actions";
    const next = button(steps[step][1], () => navigate(step));
    next.className = "guide-next";
    if (installed) {
      actions.append(button("Connect an editor", () => {
        if (window.CompliAheadEditors) window.CompliAheadEditors(dialog, content, status, refresh, () => navigate("editor"));
        else navigate("editor");
      }),
        button("Manage destinations", () => navigate("destinations")));
      if (step !== "review") actions.append(button("Open launch review", () => navigate("review")));
    }
    const tools = node("details", "");
    tools.append(node("summary", "Install, update, repair or remove"));
    if (setup.creator_kit === true) {
      tools.append(node("h3", "Install the creator kit"), ...setup.steps.map(text => node("p", text)),
        node("h3", "Update"), node("p", setup.upgrade),
        node("h3", "Repair"), node("p", setup.repair),
        node("h3", "Before removing the kit"), node("p", setup.remove));
    } else {
      tools.append(node("p", "Use a verified release wheel in an empty folder outside your project. Run one command at a time."));
      for (const [label, command] of [
        ["Install", setup.steps.join("\n\n")],
        ["Update an older installation", setup.upgrade],
        ["Repair or replace a build with the same version", setup.repair],
        ["Check after update or repair", setup.steps[2]],
        ["Remove CompliAhead from this environment", setup.remove]
      ]) {
        if (label.startsWith("Update")) tools.append(node("p", "For an existing installation, close Studio and stop its worker first. Use the original installation folder. Keep the previous wheel for recovery."));
        tools.append(node("h3", label), node("pre", command));
      }
      tools.append(node("p", "Removal asks for confirmation. Project files, saved reports and editor settings stay in place."));
    }
    status.textContent = steps[step][0];
    content.replaceChildren(next, record, actions, tools);
  }
  let revision = 0;
  async function refresh() {
    const id = ++revision;
    status.textContent = "Checking saved setup on this device…";
    content.replaceChildren();
    try {
      const options = {cache:"no-store", mode:"same-origin", redirect:"error", signal:AbortSignal.timeout(8000)};
      const meta = await fetch("/api/bootstrap-meta", options);
      if (!meta.ok || id !== revision) throw new Error();
      const token = (await meta.json()).csrf_token;
      if (typeof token !== "string" || !token || id !== revision) throw new Error();
      const response = await fetch("/api/runtime-status", {...options, method:"POST",
        headers:{"Content-Type":"application/json", "X-CompliAhead-CSRF":token}, body:'{"action":"guide"}'});
      if (!response.ok) throw new Error();
      const data = await response.json();
      if (id === revision && dialog.open) show(data);
    } catch {
      if (id !== revision || !dialog.open) return;
      status.textContent = "Studio couldn’t check setup. Check your local connection and retry.";
      content.replaceChildren(button("Try again", refresh));
    }
  }
  dialog.addEventListener("close", () => { revision++; });
  get("open-setup-guide").addEventListener("click", () => {
    dialog.showModal();
    refresh();
  });
}());
