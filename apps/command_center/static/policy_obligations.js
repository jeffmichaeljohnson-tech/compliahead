(function () {
  "use strict";
  const creator = window.CompliAheadCreator ||= {};
  const statusText = {
    no_folders: "Choose project folders to start checking policy copies.",
    not_configured: "Set up policy review to compare terms and privacy notices.",
    not_checked: "Check policies again for the current folder selection.",
    incomplete: "Some documents could not be checked. Review folder access and retry.",
    unavailable: "Policy checks are unavailable. Refresh your project checks."
  };
  const labels = {new: "New", changed: "Changed", unavailable: "Unavailable", removed: "Removed", unchanged: "Unchanged"};

  creator.obligations = (panel, data, api) => {
    const {el, button, open} = api;
    const heading = el("div", "", "creator-line");
    heading.append(el("h3", "Terms and privacy"), button("Open policy review", () => open("policy-review")));
    panel.append(heading);
    if (statusText[data.status]) {
      panel.append(el("p", statusText[data.status], "creator-note"));
      return;
    }
    const totals = data.summary;
    const message = totals.copies
      ? totals.copies + (totals.copies === 1 ? " local copy" : " local copies") + " · " + totals.pending + " to review"
      : "No terms or privacy copies on file. Link an authorized copy in policy review.";
    panel.append(el("p", message));
    if (data.holds.website?.some(code => code.startsWith("CHECK_WEBSITE_"))) {
      const line = el("div", "", "creator-line");
      line.append(el("span", "Website confirmation needs attention."),
        button("Check website", () => open("live-monitor")));
      panel.append(line);
    }
    if (!totals.copies) return;
    const details = el("details", "", "creator-detail");
    details.append(el("summary", totals.pending ? "Review affected destinations" : "View monitored copies"));
    for (const row of data.rows) {
      const entry = el("div", "", "creator-detail");
      entry.append(el("strong", [row.label, row.kind, labels[row.event]].join(" · ") +
        (row.count > 1 ? " (" + row.count + " copies)" : "")));
      for (const step of row.actions) entry.append(el("p", step, "creator-note"));
      details.append(entry);
    }
    details.append(el("p", "Based on the last local scan. A text match cannot confirm permission.", "creator-note"));
    panel.append(details);
  };
})();
