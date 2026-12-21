(function () {
  "use strict";
  const creator = window.CompliAheadCreator ||= {};
  function region(row, api) {
    const item = api.el("details", "", "creator-detail");
    const label = [row.label];
    if (!row.supported) label.push("No installed questions");
    else if (!row.selected) label.push("Outside the selected review");
    else {
      if (row.unanswered) label.push(row.unanswered + " unanswered");
      if (row.required) label.push(row.required + " release checks");
      if (row.declined) label.push(row.declined + " marked no");
    }
    if (row.reasons.length) label.push("Review needed");
    item.append(api.el("summary", label.join(" · ")));
    const note = message => item.append(api.el("p", message, "creator-note"));
    if (row.changes) note("Installed guidance changed. Review the new edition and your previous answers.");
    if (row.unavailable) note("Refresh the linked regulation copy or restore access.");
    if (row.changed) note("Compare the linked regulation copy with the prior version.");
    if (row.selected && row.supported) {
      note(row.id === "US" ? "Review for website and video." : "Website review.");
    }
    if (!row.selected) note("Select a region in policy review to see its questions.");
    for (const task of row.tasks) {
      const title = api.el("strong", task.check ? "Release check" : "Open question");
      item.append(title, api.el("p", task.action));
      const citation = api.el("a", task.label);
      if (task.url.startsWith("https://")) {
        citation.href = task.url;
        citation.rel = "noopener noreferrer";
        citation.target = "_blank";
      }
      item.append(citation);
    }
    return item;
  }
  creator.jurisdictions = (panel, data, api) => {
    const {el, button, open} = api;
    const heading = el("div", "", "creator-line");
    heading.append(el("h3", "US review coverage"), button("Review regions", () => open("policy-review")));
    panel.append(heading);
    if (data.status === "unavailable") {
      panel.append(el("p", "Could not verify the local review catalog or project details.", "creator-note"));
      return;
    }
    const counts = data.summary;
    const tally = [counts.states + " states"];
    if (counts.district) tally.push("DC");
    if (counts.federal) tally.push("Federal");
    panel.append(el("p", counts.questions + " installed questions · " + tally.join(" · ")));
    const active = data.rows.filter(row => row.selected || row.reasons.length);
    if (active.length) {
      const details = el("details", "", "creator-detail");
      details.append(el("summary", counts.unanswered + " unanswered · " + counts.required +
        " release checks" + (counts.affected ? " · Changes to review" : "")));
      for (const row of active) details.append(region(row, api));
      panel.append(details);
    } else {
      const pending = ["not_checked", "incomplete"].includes(data.status);
      panel.append(el("p", pending ? "Refresh the project scan before reviewing regions." :
        "Set up policy review to apply these questions to this project.", "creator-note"));
    }
    if (counts.unsupported) panel.append(el("p", counts.unsupported + " regions lack installed questions."));
    const feed = data.federal;
    if (feed.status !== "off") {
      const line = el("div", "", "creator-line");
      line.append(el("span", "Federal Register feed · " + feed.status +
        (feed.gap ? " · Check the observation gap" : "") + (feed.new_rules ? " · " + feed.new_rules + " new" : "")),
        button("View monitoring", () => open("live-monitor")));
      panel.append(line);
    }
    panel.append(el("p", "Checks cover selected topics. Installed questions do not verify current law.", "creator-note"));
  };
})();
