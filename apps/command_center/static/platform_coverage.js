(function () {
  "use strict";
  const creator = window.CompliAheadCreator ||= {};
  let edited = false;
  const routeNames = {reference:"Tracking only", website:"Website draft", video:"Video draft"};
  creator.platforms = function (panel, data, {el, button, save, open}) {
    const labels = new Map(data.coverage.map(r => [r.id, r.label]));
    const selected = data.coverage.reduce((n,r) => n + r.saved, 0);
    const reported = data.coverage.reduce((n,r) => n + r.matched, 0);
    const message = {local:"Authorized host report", simulated:"Simulated host report",
      unavailable:"Host report unavailable", unconfigured:"No local account reader configured"}[data.source];
    panel.append(el("h3","Platforms"), el("p",message + " · " + selected + " saved · " + reported + " matched"));
    panel.append(el("p","Saving a destination enables local tracking. Publishing requires a separate check.","creator-note"));
    if (data.candidates.length) {
      const group = el("fieldset"), inputs = [];
      group.append(el("legend","Available from this host"));
      const list = el("div", undefined, "creator-account-list");
      const commit = button("Save selected destinations", () => {
        const choices = inputs.filter(input => input.checked).map(input => input.value);
        if (choices.length && choices.length <= data.capacity)
          save({action:"add_destinations", revision:data.revision, choices});
      });
      function count() {
        const total = inputs.filter(input => input.checked).length;
        commit.textContent = total > data.capacity ? "Choose up to " + data.capacity :
          "Save " + total + (total === 1 ? " destination" : " destinations");
        commit.disabled = !total || total > data.capacity;
      }
      for (const row of data.candidates) {
        const label = el("label");
        const input = el("input");
        input.type = "checkbox";
        input.value = row.choice;
        input.addEventListener("change", count);
        inputs.push(input);
        label.append(input, el("span", labels.get(row.provider) + " · " + row.account));
        list.append(label);
      }
      const actions = el("div", undefined, "creator-line");
      actions.append(button("Select all", () => {for (const input of inputs) input.checked = true; edited = true; count();}), commit);
      group.append(list, actions);
      panel.append(group);
      count();
    }
    const details = el("details", undefined, "creator-detail");
    details.append(el("summary","Coverage by platform · " + labels.size));
    const providers = el("ul",undefined,"creator-providers");
    for (const row of data.coverage.slice().sort((a,b) => b.saved-a.saved || a.label.localeCompare(b.label))) {
      const detail = el("li");
      detail.append(el("strong",row.label), el("span",routeNames[row.route] +
        (row.saved ? " · " + row.saved + " saved" : "")));
      providers.append(detail);
    }
    details.append(providers,el("h4","Local editor sessions"));
    const names = {codex:"OpenAI / Codex",cursor:"Cursor",grok:"Grok",windsurf:"Windsurf",claude:"Claude",vscode:"VS Code",antigravity:"Antigravity"};
    for (const [host,state] of Object.entries(data.editors)) {
      details.append(el("p", names[host] + " · " + ({unobserved:"No active session observed",unknown:"Unknown",
        listed:"Tools listed",responded:"Readiness call received",unavailable:"Check unavailable"}[state] || "Unknown")));
    }
    panel.append(details,button("Manage websites and accounts", () => open("creator-connections")));
  };

  const get = id => document.getElementById(id);
  const drawer = get("creator-controls");
  if (!drawer || location.protocol === "file:") return;
  const panels = get("creator-controls-panels"), note = get("creator-controls-status");
  const refresh = get("creator-controls-refresh");
  const sections = {standards:"Creator standard",processing:"Processing",platforms:"Platforms",
                    obligations:"Policy sources",jurisdictions:"Jurisdictions"};
  let busy = false;
  function el(tag,text,css) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = text;
    if (css) node.className = css;
    return node;
  }
  function button(label,run) {
    const node = el("button",label);
    node.type = "button";
    node.addEventListener("click", () => { if (!busy && node.isConnected) run(); });
    return node;
  }
  function open(id) {
    const target = get(id);
    if (!target) return;
    if (!drawer.closest("#tab-readiness")) {
      get("btn-view-advanced").click();
      get("nav-tab-2").click();
    }
    if (target.tagName === "DETAILS") target.open = true;
    target.tabIndex = -1;
    target.focus({preventScroll:true});
    target.scrollIntoView({block:"start"});
  }
  async function request(payload) {
    const options = {mode:"same-origin",redirect:"error",cache:"no-store",signal:AbortSignal.timeout(15000)};
    const meta = await fetch("/api/bootstrap-meta",options);
    if (!meta.ok) throw Error();
    const token = (await meta.json()).csrf_token;
    if (!token || typeof token !== "string") throw Error();
    const response = await fetch("/api/creator-controls",{...options,method:"POST",body:JSON.stringify(payload),
      headers:{"Content-Type":"application/json","X-CompliAhead-CSRF":token}});
    if (!response.ok) throw Error();
    return response.json();
  }
  function render(data) {
    const all = [], failed = [];
    for (const [key,name] of Object.entries(sections)) {
      const panel = el("section",undefined,"creator-section");
      panel.setAttribute("aria-label",name);
      try {
        if (!data[key]) throw Error();
        creator[key](panel,data[key],{el,button,open,save});
      } catch {
        panel.replaceChildren(el("h3",name),el("p","Unavailable. Refresh to retry."));
        failed.push(name);
      }
      all.push(panel);
    }
    panels.replaceChildren(...all);
    edited = false;
    return failed;
  }
  async function save(payload) {
    if (busy || !drawer.open) return;
    busy = true;
    panels.inert = refresh.disabled = true;
    note.textContent = payload ? "Checking the current selection…" : "Reading local settings…";
    let message = "";
    try {
      if (payload) {
        const result = await request(payload);
        if (payload.action === "add_destinations") {
          if (result.added !== payload.choices.length) throw Error();
          message = "Destinations saved.";
          document.dispatchEvent(new Event("compliahead-destinations-added"));
        } else {
          if (result.updated !== true) throw Error();
          message = {run_processing:"Check finished. See processing status.",
                     personal_exception:"Exception sent to the authorized host."}[payload.action] || "Settings updated.";
        }
        document.dispatchEvent(new Event("compliahead-review-changed"));
      }
      const data = await request({action:"overview"});
      if (drawer.open) {
        const failed = render(data);
        note.textContent = [message,failed.length ? "Some checks are unavailable." : ""].filter(Boolean).join(" ");
      }
    } catch {
      panels.replaceChildren();
      note.textContent = "Could not confirm the current settings. Refresh before retrying.";
    } finally {
      panels.inert = refresh.disabled = busy = false;
    }
  }
  refresh.addEventListener("click", () => save());
  for (const name of ["input","change"]) panels.addEventListener(name, () => { edited = true; });
  document.addEventListener("compliahead-review-changed", () => {
    if (busy || !drawer.open) return;
    if (edited || panels.contains(document.activeElement))
      note.textContent = "Project checks changed. Refresh after finishing your edits.";
    else save();
  });
  drawer.addEventListener("toggle", () => {
    if (drawer.open) save();
    else {panels.replaceChildren(); note.textContent = "";}
  });
})();
