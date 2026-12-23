(function () {
  "use strict";

  const types = { terms: "Terms of service", privacy: "Privacy policy", regulation: "Regulatory source" };
  const statuses = { new: "New", changed: "Changed", removed: "Removed", unavailable: "Unavailable", unchanged: "Unchanged" };
  const placeholders = /\[([^\[\]]+)\]/g;

  function element(tag, className, content) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (content !== undefined) node.textContent = content;
    return node;
  }

  function disclosure(title) {
    const section = element("details", "policy-config policy-source-section");
    section.append(element("summary", "", title));
    return section;
  }

  function field(label, control) {
    const node = element("label", "policy-source-field");
    node.append(element("span", "", label), control);
    return node;
  }

  function button(label) {
    const node = element("button", "btn-secondary", label);
    node.type = "button";
    return node;
  }

  function options(select, entries, prompt) {
    const initial = element("option", "", prompt);
    initial.value = "";
    select.replaceChildren(initial);
    for (const { id, label } of entries) {
      const option = element("option", "", label);
      option.value = id;
      select.append(option);
    }
  }

  function row(title, status, context) {
    const node = element("li", "policy-row");
    const heading = element("div", "policy-actions policy-row-heading");
    heading.append(element("strong", "", title));
    if (Object.hasOwn(statuses, status)) heading.append(element("span", "policy-event", statuses[status]));
    node.append(heading);
    if (context) node.append(element("p", "policy-hint", context));
    return node;
  }

  function linkedSources(data, submit) {
    const pending = data.sources.filter((item) => item.status !== "unchanged").length;
    const title = pending ? "Local policy sources (" + pending + " to review)" : "Local policy sources";
    const section = disclosure(title);
    section.open = pending > 0;
    const list = element("ul", "policy-list");
    for (const item of data.sources) {
      const targets = item.kind === "regulation" ? data.regions : data.providers;
      const target = targets.find(({ id }) => id === item.target)?.label ?? item.target;
      const topics = Array.isArray(item.topics) ? item.topics : [];
      const context = [target, types[item.kind], ...topics.map(topic => topic.replaceAll("_", " "))].filter(Boolean).join(" · ");
      const entry = row(item.path, item.status, context);
      if (item.sequence) {
        const expiry = new Date(item.expires * 1000);
        entry.append(element("p", "policy-hint", "Connector update " + item.sequence +
          (Number.isNaN(expiry.getTime()) ? "" : " · Expires " + expiry.toLocaleString())));
      }
      if (item.status === "changed" || item.status === "new") {
        const task = item.kind === "regulation" ? "Compare the source with the guidance for this region." :
          item.kind === "privacy" ? "Compare the provider's data practices with your privacy notice." :
          "Check the planned distribution and any required credits against the current terms.";
        entry.append(element("p", "policy-hint", task));
      }
      if (item.sha256) entry.append(element("p", "policy-digest", "SHA-256 " + item.sha256));
      list.append(entry);
    }
    if (data.sources.length) section.append(list);

    const description = element("p", "policy-hint", "Link a permitted local or synced copy, such as youtube-conditions.md, in your selected folders. Autopilot checks for file changes while running. Changes to a sealed project file may pause every release.");
    const form = element("form", "policy-group");
    const kind = element("select");
    options(kind, Object.entries(types).map(([id, label]) => ({ id, label })), "Choose a source type");
    kind.required = true;
    const target = element("select");
    target.required = true;
    const targetField = field("Provider or jurisdiction", target);
    const path = element("input");
    path.type = "text";
    path.required = true;
    path.autocomplete = "off";
    path.spellcheck = false;
    path.placeholder = "policies/example.md";
    const authorized = element("input");
    authorized.type = "checkbox";
    authorized.required = true;
    const permission = element("label", "policy-state-option");
    permission.append(authorized, element("span", "", "I have permission to use this copy."));
    const link = button("Link local copy");
    link.type = "submit";
    const notice = element("p", "policy-notice policy-error");
    notice.setAttribute("role", "status");
    let linking = false;

    function chooseTarget() {
      const isRule = kind.value === "regulation";
      targetField.firstElementChild.textContent = isRule ? "Jurisdiction" : "Provider";
      const entries = isRule ? data.regions : data.providers;
      options(target, kind.value ? entries : [], isRule ? "Choose a jurisdiction" : "Choose a provider");
      target.disabled = !kind.value || !entries.length;
      link.disabled = linking || target.disabled;
    }

    chooseTarget();
    kind.addEventListener("change", chooseTarget);
    path.addEventListener("input", () => path.setCustomValidity(""));
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const relative = path.value.trim();
      if (!/\.(md|txt|html?)$/i.test(relative) || /[:\\\u0000-\u001f\u007f]/.test(relative) ||
          relative.split("/").some((part) => !part || part === "." || part === "..")) {
        path.setCustomValidity("Enter a workspace-relative path to a Markdown, text, or HTML file.");
        path.reportValidity();
        return;
      }
      if (link.disabled || !target.value || !authorized.checked || !form.reportValidity()) return;
      linking = true;
      link.disabled = true;
      notice.textContent = "";
      try {
        await submit({
          action: "link", revision: data.revision, kind: kind.value,
          target: target.value, path: relative, authorized: true,
        });
      } catch {
        notice.textContent = "Studio could not link this copy.";
      } finally {
        linking = false;
        link.disabled = target.disabled;
      }
    });

    form.append(field("Source type", kind), targetField, field("Workspace-relative file path", path), permission, link, notice);
    section.append(description, form);
    return section;
  }

  function regulatoryChanges(updates) {
    const section = disclosure(updates.length ? "Regulatory changes (" + updates.length + " to review)" : "Regulatory changes");
    section.open = updates.length > 0;
    section.append(element("p", "policy-hint", "This compares installed guidance for your selected regions. Link a synced regulatory source above to monitor new copies between software updates."));
    if (!updates.length) {
      section.append(element("p", "policy-hint", "No catalog changes to review."));
      return section;
    }
    const list = element("ul", "policy-list");
    for (const item of updates) {
      const entry = row(item.title, item.status, item.jurisdiction);
      if (item.source_url) entry.append(element("p", "policy-hint", item.source_url));
      list.append(entry);
    }
    section.append(list);
    return section;
  }

  function draftEditor(item) {
    const entry = row(item.title, "", item.jurisdiction);
    if (item.source_url) entry.append(element("p", "policy-hint", item.source_url));
    const fields = new Map();
    for (const name of new Set(item.placeholders)) {
      const input = element("input");
      input.type = "text";
      input.autocomplete = "off";
      input.spellcheck = false;
      input.maxLength = 500;
      entry.append(field(name, input));
      fields.set(name, input);
    }
    const preview = element("p", "policy-draft-preview");
    const restore = button("Restore original");
    const copy = button("Copy draft");
    const actions = element("div", "policy-actions");
    actions.append(restore, copy);
    const notice = element("p", "policy-notice");
    notice.setAttribute("role", "status");
    entry.append(preview, actions, notice);

    function previewDraft() {
      const values = new Map();
      let invalid = false;
      for (const [name, input] of fields) {
        const valid = !/[\[\]\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(input.value);
        input.setAttribute("aria-invalid", String(!valid));
        if (valid) values.set(name, input.value.trim());
        else invalid = true;
      }
      const proposed = item.original.replace(placeholders, (token, name) => {
        return values.get(name) || token;
      });
      notice.textContent = invalid ? "Enter single-line text without brackets or control characters." : "";
      preview.textContent = proposed;
      copy.disabled = !proposed || /\[[^\[\]]+\]/.test(proposed);
    }

    previewDraft();
    for (const input of fields.values()) input.addEventListener("input", previewDraft);
    restore.addEventListener("click", () => {
      for (const input of fields.values()) input.value = "";
      previewDraft();
      notice.textContent = "Original draft restored.";
    });
    copy.addEventListener("click", async () => {
      if (copy.disabled) return;
      try {
        await navigator.clipboard.writeText(preview.textContent);
        notice.textContent = "Draft copied.";
      } catch {
        notice.textContent = "Clipboard unavailable. You can select and copy the draft text.";
      }
    });
    return entry;
  }

  function draftSuggestions(drafts) {
    const section = disclosure("Suggested wording");
    if (!drafts.length) {
      section.append(element("p", "policy-hint", "No suggested wording for the current review."));
      return section;
    }
    const list = element("ul", "policy-list");
    for (const item of drafts) list.append(draftEditor(item));
    section.append(element("p", "policy-hint", "Fill every field with verified facts to copy a draft. Edits stay in this view until the next review refresh."), list);
    return section;
  }

  window.renderPolicySources = function (container, data, submit) {
    container.replaceChildren();
    container.hidden = !data.configured || !data.enabled ||
      ![data.sources, data.providers, data.regions, data.updates, data.drafts].every(Array.isArray);
    if (container.hidden) return;
    container.classList.add("policy-source-sections");
    container.append(linkedSources(data, submit), regulatoryChanges(data.updates), draftSuggestions(data.drafts));
  };
}());
