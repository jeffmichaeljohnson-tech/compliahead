(function () {
  "use strict";
  const get = id => document.getElementById(id);
  const toggle = get("pilot-toggle"), clear = get("pilot-clear");
  if (!toggle || !clear || location.protocol === "file:") return;
  get("creator-pilot").hidden = false;
  let run, active = false, eligible = false, marked = false;
  const labels = new Map([["matched", "live match"], ["different", "live difference"],
    ["simulated", "simulated"], ["unconfirmed", "unconfirmed"]]);
  function render() {
    get("pilot-title").textContent = active ? "Creator pilot · running" : "Optional creator pilot";
    toggle.textContent = active ? "Stop pilot" : run ? "Start new pilot" : "Start pilot";
    clear.hidden = get("pilot-report").hidden = !run;
    get("pilot-state").textContent = active ? "Running in this tab. Open Launch review and check your outputs. Source checks are optional." :
      run ? "Stopped. Starting again replaces these totals." : "";
    if (!run) {
      for (const key of ["sources","reviews","effort","credits"]) get("pilot-" + key).textContent = "";
      return;
    }
    const r = run;
    get("pilot-sources").textContent = r.sources || "No source checks during this pilot.";
    get("pilot-reviews").textContent = "Reviews " + r.reviews + " · Held " + r.held +
      " · Mixed " + r.mixed + " · Marked unnecessary " + r.unnecessary + " · Errors " + r.errors;
    get("pilot-effort").textContent = "Reviews after a draft edit " + r.edits +
      " · Average check time " + (r.reviews ? Math.round(r.ms / r.reviews) + " ms" : "—");
    get("pilot-credits").textContent = "Working previews " + r.previews + " · Credit copies " + r.copies +
      " · Credit updates undone " + r.undos + " · Download requests prepared " + r.downloads;
  }
  function reset() {
    active = eligible = marked = false;
    run = null;
    render();
  }
  clear.addEventListener("click", reset);
  window.addEventListener("pagehide", reset);
  toggle.addEventListener("click", () => {
    if (!active) run = {reviews:0, held:0, mixed:0, unnecessary:0, errors:0,
      ms:0, previews:0, edits:0, edited:false, copies:0, undos:0, downloads:0, sources:""};
    active = !active;
    eligible = marked = false;
    render();
  });
  // An asynchronous result belongs only to the pilot that initiated the request.
  function begin(kind) {
    if (!active) return;
    const owner = run, start = performance.now();
    let finished = false;
    return info => {
      if (finished || !active || run !== owner) return;
      finished = true;
      if (kind === "sources") {
        const rows = [];
        for (const [key, name] of [["youtube","YouTube"],["website","Website"]]) {
          if (info && Object.hasOwn(info, key)) rows.push(name + " · " + (labels.get(info[key]) || "unconfirmed"));
        }
        run.sources = rows.join(" / ") || "Source check unconfirmed.";
      } else if (kind === "download") {
        run.downloads++;
      } else if (kind === "review") {
        marked = eligible = false;
        if (!info) run.errors++;
        else {
          run.ms += performance.now() - start;
          run.reviews++;
          if (run.edited) run.edits++;
          run.edited = false;
          run.copies += info.copies;
          run.previews += info.previews || 0;
          eligible = info.held > 0;
          if (eligible) run.held++;
          if (eligible && info.passed > 0) run.mixed++;
        }
      }
      render();
    };
  }
  function event(kind, value) {
    if (!active) return;
    if (kind === "edit") { run.edited = true; return; }
    if (kind === "clear") eligible = false;
    if (kind === "undo") run.undos++;
    if (kind === "mark" && eligible && marked !== value) {
      marked = value;
      run.unnecessary += marked ? 1 : -1;
    }
    render();
  }
  window.CompliAheadPilot = {begin, event};
})();
