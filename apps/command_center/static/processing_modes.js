(function () {
  "use strict";
  const creator = window.CompliAheadCreator ||= {};
  const tasks = {check_sources:"Check policy sources", review_notices:"Review changed notices",
    review_regions:"Check regional guidance", check_drafts:"Review policy drafts",
    check_inventory:"Check the local inventory", review_media:"Review permissions",
    view_corrections:"View prepared corrections"};
  creator.processing = (panel, data, api) => {
    const {el, button, save} = api;
    panel.append(el("h3", "Background review"));
    const select = el("select");
    select.setAttribute("aria-label", "Review processing");
    for (const [value, label] of [["local","Local"],["hybrid","Hybrid"],["cloud","Cloud"]]) {
      const ready = data.available.includes(value);
      const choice = new Option(label + (ready ? "" : " · unavailable"), value);
      choice.disabled = !ready;
      select.append(choice);
    }
    select.value = data.mode;
    const message = el("p", "", "creator-note");
    const consent = el("label");
    const allow = el("input");
    allow.type = "checkbox";
    consent.append(allow, " I authorize this processor to evaluate the selected review signals.");
    const apply = button("Save processing", () => {
      save({action:"set_processing", mode:select.value, authorized:allow.checked, revision:data.revision});
    });
    const run = button("Check saved signals", () => save({action:"run_processing", revision:data.revision}));
    function sync() {
      const ready = data.available.includes(select.value);
      const remote = select.value !== "local";
      consent.hidden = !remote || !ready;
      run.disabled = select.value !== data.mode;
      apply.disabled = !ready || remote && !allow.checked;
      const signals = select.value === "hybrid" ? "policy" : "policy and media";
      message.textContent = !remote ? "Evaluate all review signals here." : !ready ?
        "An authorized processor is required. Choose Local to work on this device." :
        "Send only " + signals + " status flags to " + data.provider +
        " while Studio is open. Files, names and evidence stay here.";
    }
    select.addEventListener("change", () => { allow.checked = false; sync(); });
    allow.addEventListener("change", sync);
    sync();
    const controls = el("div", "", "creator-line");
    controls.append(select, apply);
    panel.append(controls, message, consent, el("p", "Inventory and final release checks always run locally.", "creator-note"));
    if (data.status !== "ready") {
      panel.append(el("p", "Review paused. Reauthorize processing or return to Local."));
      return;
    }
    panel.append(run);
    if (!data.last) return;
    const last = data.last;
    const status = last.status === "checked" ? "Review evaluated" :
      last.status === "incomplete" ? "Review incomplete" : "Review unavailable";
    panel.append(el("p", status + " · " + new Date(last.checked * 1000).toLocaleTimeString(), "creator-note"));
    if (last.tasks.length) {
      const list = el("ul");
      for (const code of last.tasks) list.append(el("li", tasks[code] || "Check review details"));
      panel.append(list);
    }
  };
})();
