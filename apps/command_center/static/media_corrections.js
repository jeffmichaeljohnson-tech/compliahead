(function () {
  "use strict";
  function controls(item, el, button, execute, rows) {
    const plan = item.correction;
    const box = el("div", "", "media-draft");
    const swap = plan.kind === "substitute";
    function send(action, extra = {}) {
      if (box.isConnected) execute(action, {revision:plan.revision, ...extra});
    }
    if (plan.paused) {
      box.append(el("strong", "Correction set aside on this device"),
        button("Restore correction", () => send("resume")));
      return box;
    }
    box.append(el("strong", swap ? (plan.preferred ? "Preferred replacement · " : "Replacement prepared · ") +
        plan.path : "Updated credit prepared"),
      el("p", "Local draft only. Download checks the project and permissions again. Originals stay unchanged.", "media-note"));
    box.append(el("p", plan.credits.length ? plan.credits.join("\n") : "The current record specifies no credit text.",
      plan.credits.length ? "media-credit" : "media-note"));
    box.append(button("Download correction ZIP", () => send("correction")),
      button("Undo correction", () => send("pause")));
    if (swap) {
      const details = el("details");
      details.append(el("summary", "Replacement preferences"));
      details.addEventListener("toggle", () => {
        if (!details.open || details.childElementCount > 1) return;
        const select = el("select");
        select.setAttribute("aria-label", "Preferred replacement for " + item.path);
        const current = rows.find(row => row.path === plan.path);
        if (!current?.choice_format) return;
        for (const row of rows) {
          if (row.choice_format === current.choice_format && row.digest !== item.digest) {
            select.append(new Option(row.path, row.revision));
          }
        }
        select.value = current.revision;
        details.append(el("p", "Use this file for this destination while its permission stays current.", "media-note"),
          select, button("Remember replacement", () => send("prefer", {choice: select.value})));
        if (plan.preferred) details.append(button("Use automatic matching", () => send("automatic")));
      });
      box.append(details);
    }
    return box;
  }

  function history(box, entries, el) {
    box.hidden = !entries.length;
    box.replaceChildren();
    if (!entries.length) return;
    box.append(el("summary", "Recent correction ZIPs · " + entries.length),
      el("p", "Prepared on this device for this destination. This does not confirm publication.", "media-note"));
    for (const entry of entries) {
      const label = entry.kind === "credit" ? "Credit update" : "Replacement";
      box.append(el("p", new Date(entry.prepared * 1000).toLocaleString() + " · " + label +
        " · " + (entry.path || "Original no longer in view"), "media-note"));
    }
  }
  window.CompliAheadCorrections = {controls, history};
})();
