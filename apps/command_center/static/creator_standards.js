(function () {
  "use strict";
  const creator = window.CompliAheadCreator ||= {};
  creator.standards = (panel, data, api) => {
    const {el, button, save} = api;
    panel.append(el("h3", "Creator standards"));
    const labels = {flexible: "Flexible", balanced: "Balanced", strict: "Strict"};
    const help = {
      flexible: "Skip optional description reminders.",
      balanced: "Remind me about missing descriptions and my credit line during launch review.",
      strict: "Hold blank descriptions and missing credit lines. For a local correction ZIP, add the description in Launch review."
    };
    const select = el("select");
    select.setAttribute("aria-label", "Creator standard");
    for (const [value, label] of Object.entries(labels)) select.append(new Option(label, value));
    select.value = data.level;
    const note = el("p", help[select.value], "creator-note");
    select.addEventListener("change", () => { note.textContent = help[select.value]; });
    const details = el("details", "", "creator-detail");
    details.append(el("summary", data.has_line ? "Change saved credit line" : "Optional credit line"));
    const input = el("input");
    input.maxLength = 240;
    input.placeholder = data.has_line ? "Leave blank to keep the current line" : "Credit or disclosure";
    input.setAttribute("aria-label", "Exact credit line");
    input.autocomplete = "off";
    details.append(el("p", "Match one exact line of public text in your description. Only its fingerprint is saved.", "creator-note"), input);
    const remove = el("input");
    remove.type = "checkbox";
    if (data.has_line) {
      const label = el("label");
      label.append(remove, " Remove saved line");
      remove.addEventListener("change", () => { input.disabled = remove.checked; });
      details.append(label);
    }
    const controls = el("div", "", "creator-line");
    controls.append(select, button("Save standard", () => {
      const change = {action:"set_standard", level:select.value, revision:data.revision};
      if (remove.checked || input.value.trim()) change.line = remove.checked ? "" : input.value.trim();
      save(change);
    }));
    panel.append(controls, note, details, el("p", (data.locked_tier ? "Project tier · " + data.locked_tier + ". " : "") +
      "Organization, platform and required checks always apply.", "creator-note"));
    if (data.exception) {
      const {label, revision, max_minutes} = data.exception;
      const minutes = el("input");
      minutes.type = "number";
      minutes.min = 1;
      minutes.max = max_minutes;
      minutes.required = true;
      minutes.setAttribute("aria-label", "Exception duration in minutes");
      minutes.placeholder = "Minutes";
      panel.append(el("p", "Allow the missing description or credit line for " + label +
          " only. Choose 1 to " + max_minutes + " minutes.", "creator-note"),
        minutes, button("Allow this exception", () => {
          if (minutes.reportValidity()) save({action:"personal_exception", revision, minutes:minutes.valueAsNumber});
        }));
    }
  };
})();
