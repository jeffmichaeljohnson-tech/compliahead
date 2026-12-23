(function () {
  "use strict";
  const panel = document.getElementById("project-media");
  if (!panel) return;
  const tab = panel.closest('[role="tabpanel"]') || document.getElementById("tab-readiness");
  const visible = () => !document.hidden && (!tab || (!tab.hidden && tab.classList.contains("active")));
  function el(tag, text, style) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (style) node.className = style;
    return node;
  }
  function button(label, run) {
    const node = el("button", label, "btn-secondary");
    node.type = "button";
    node.addEventListener("click", run);
    return node;
  }
  const head = el("div", "", "media-line");
  const destination = el("select");
  destination.setAttribute("aria-label", "Media destination");
  const refresh = button("Refresh media", () => update());
  head.append(el("h2", "Project media", "card-title"), destination, refresh);
  const note = el("p", "", "media-note");
  note.setAttribute("role", "status");
  const list = el("div");
  const history = el("details");
  history.hidden = true;
  const paging = el("div", "", "media-line");
  const filter = el("input");
  filter.type = "search";
  filter.placeholder = "Find a file";
  filter.setAttribute("aria-label", "Find a media file");
  const range = el("span", "", "media-note");
  range.setAttribute("role", "status");
  const previous = button("Previous files", () => { page--; showPage(); });
  const next = button("Next files", () => { page++; showPage(); });
  paging.append(filter, range, previous, next);
  paging.hidden = true;
  let page = 0, rows = [];
  const pageSize = 40;
  filter.addEventListener("input", () => { page = 0; showPage(); });
  panel.append(head, el("p", "Local files in your selected folders. Embedded details are clues only. Originals stay unchanged.", "media-note"), note, history, paging, list);
  let busy = false, pending = false, shown = false;
  let followUp, previousCount = Infinity;
  const key = () => destination.value ? JSON.parse(destination.value) : null;

  async function request(body) {
    const options = {cache: "no-store", mode: "same-origin", redirect: "error"};
    if (body) {
      const meta = await fetch("/api/bootstrap-meta", options);
      if (!meta.ok) throw new Error();
      const token = (await meta.json()).csrf_token;
      if (!token || typeof token !== "string") throw new Error();
      Object.assign(options, {method: "POST", body: JSON.stringify(body),
        headers: {"Content-Type": "application/json", "X-CompliAhead-CSRF": token}});
    }
    return fetch("/api/project-media", options);
  }

  async function execute(action, fields) {
    if (busy || !visible()) return;
    list.inert = true;
    const [provider, account] = key();
    busy = true;
    panel.setAttribute("aria-busy", "true");
    destination.disabled = refresh.disabled = true;
    note.textContent = "Rechecking the file and permissions…";
    let message;
    try {
      const response = await request({action, provider, account, ...fields});
      if (!response.ok) {
        if (response.status === 400) {
          note.textContent = (await response.json()).error;
          return;
        }
        throw new Error();
      }
      if (action === "download" || action === "correction") {
        if (response.headers.get("Content-Type") !== "application/zip") throw new Error();
        const blob = await response.blob();
        if (!visible() || pending || !blob.size) throw new Error();
        const link = el("a");
        link.href = URL.createObjectURL(blob);
        link.download = action === "correction" ? "media-correction.zip" : "replacement-draft.zip";
        link.click();
        window.setTimeout(() => URL.revokeObjectURL(link.href), 30000);
        message = "Requested a separate draft copy. Check the creative fit before use.";
      } else if (["pause","resume","prefer","automatic"].includes(action)) {
        if ((await response.json()).updated !== true) throw new Error();
        window.CompliAheadOverview?.refresh();
        message = {pause:"Set aside on this device.", resume:"Correction restored.",
          prefer:"Preferred replacement saved.", automatic:"Automatic matching restored."}[action];
      } else {
        if ((await response.json()).recorded !== true) throw new Error();
        document.dispatchEvent(new Event("compliahead-media-recorded"));
        document.dispatchEvent(new Event("compliahead-review-changed"));
        message = fields.status === "licensed" ? "Details saved. License confirmation is pending." : "Declaration saved.";
      }
    } catch {
      message = action === "correction" ? "Correction held. Check project access, launch checks and current permissions." :
        "The selection could not be confirmed. Check the latest files and permissions.";
    } finally {
      busy = false;
      list.inert = false;
      destination.disabled = refresh.disabled = false;
      panel.removeAttribute("aria-busy");
      if (pending || message) update(message);
    }
  }

  function detailsFor(item) {
    const details = el("details");
    const form = el("form", "", "media-form");
    const status = el("select");
    status.required = true;
    const original = "I created and own this original without generated media.";
    status.append(new Option("Select a basis", ""), new Option(original, "original"),
      new Option("I own this file", "ownership_declared"),
      new Option("Licensed with credit", "licensed"));
    const ref = el("input"), words = el("textarea");
    ref.maxLength = 500;
    words.maxLength = 2000;
    ref.value = item.metadata.license || item.metadata.rights;
    words.value = item.metadata.credit;
    const sourceNote = el("p", "", "media-note");
    status.addEventListener("change", () => {
      const declared = status.value === "original";
      ref.disabled = declared;
      ref.placeholder = declared ? "Your declaration is the source record" : "";
      sourceNote.textContent = declared ?
        "Applies to this file and destination only. Conflicting records or stricter requirements can still hold release." :
        status.value === "ownership_declared" ? "Ownership alone leaves the creation method unspecified." : "";
    });
    for (const [label, field] of [["Basis for use", status], ["Reference", ref], ["Exact credit", words]]) {
      const group = el("label", label);
      group.append(field);
      form.append(group);
    }
    const save = el("button", "Save details", "btn-secondary");
    form.append(sourceNote, el("p", "Check the suggested text. Licensed use requires a reference, exact credit and independent confirmation.", "media-note"), save);
    form.addEventListener("submit", event => {
      event.preventDefault();
      const declared = status.value === "original";
      if (!declared && ref.value.trim() === original) {
        sourceNote.textContent = "Choose the original media option to declare how you made this file.";
        return;
      }
      execute("record", {revision: item.revision, status: declared ? "ownership_declared" : status.value,
        reference: declared ? original : ref.value.trim(), attribution: words.value});
    });
    details.append(el("summary", "Record details"), form);
    return details;
  }

  function render(data, message) {
    destination.replaceChildren();
    window.CompliAheadCorrections.history(history, data.correction_history || [], el);
    for (const row of data.accounts) {
      const suffix = row.corrections ? " · " + row.corrections + (row.corrections === 1 ? " correction" : " corrections") : "";
      destination.append(new Option(row.label + " · " + row.account + suffix +
        (row.set_aside ? " · " + row.set_aside + " set aside" : ""), JSON.stringify([row.provider, row.account])));
    }
    destination.hidden = !data.selected;
    if (data.selected) destination.value = JSON.stringify(data.selected);
    const info = [message, data.items.length + (data.items.length === 1 ? " file" : " files")];
    if (data.status === "inactive") info.push("Choose project folders during setup to start discovery.");
    if (data.pending > 0) {
      const progressing = data.pending < previousCount;
      info.push(data.pending + " files awaiting checks. " + (progressing ? "Indexing continues here." : "Refresh media to retry."));
      if (progressing) followUp = setTimeout(() => {
        if (!list.contains(document.activeElement) && !list.querySelector("details[open]")) update(message, true);
        else note.textContent = "Indexing paused while you review. Refresh media to continue.";
      }, 1200);
      previousCount = data.pending;
    } else if (data.status === "partial") info.push("Partial scan. Some items were skipped or a scan limit was reached.");
    if (!data.selected && data.items.length) info.push("Add a website or video destination to check use.");
    note.textContent = info.filter(Boolean).join(" · ");
    rows = data.items.slice().sort((a,b) => Number(Boolean(b.correction)) - Number(Boolean(a.correction)));
    const other = data.accounts.find(row => row.corrections && JSON.stringify([row.provider, row.account]) !== destination.value);
    if (other) note.textContent += " · Select " + other.label + " · " + other.account + " to view corrections.";
    paging.hidden = rows.length <= pageSize;
    if (paging.hidden) filter.value = "";
    showPage();
  }

  function showPage() {
    const query = filter.value.trim().toLowerCase();
    const matches = query ? rows.filter(item => item.path.toLowerCase().includes(query)) : rows;
    page = Math.max(0, Math.min(page, Math.ceil(matches.length / pageSize) - 1));
    const start = page * pageSize;
    const end = Math.min(matches.length, start + pageSize);
    range.textContent = matches.length ? (start + 1) + "–" + end + " of " + matches.length : "No matching files";
    previous.disabled = page === 0;
    next.disabled = end >= matches.length;
    list.replaceChildren();
    for (const item of matches.slice(start, end)) {
      const article = el("article");
      const title = el("div", "", "media-line");
      title.append(el("strong", item.path));
      if (item.awaiting_check) {
        title.append(el("span", "Rechecking local file", "media-note"));
        article.append(title);
        list.append(article);
        continue;
      }
      if (item.status) {
        const label = item.correction?.kind === "substitute" ? "Original on hold" :
          item.status === "prepared" ? "On record" : "Review required";
        title.append(el("span", label, "media-" + item.status));
      }
      article.append(title);
      const hints = item.metadata;
      if (hints.status === "review") article.append(el("p", "Check the original metadata.", "media-note"));
      for (const [label, value] of [[item.sidecar ? "Suggested credit" : "Embedded credit", hints.credit], ["Rights", hints.rights], ["License", hints.license]]) {
        if (value) article.append(el("p", label + " · " + value, "media-note"));
      }
      if (item.documents?.length) {
        const links = el("details");
        links.append(el("summary", "Related documents (" + item.documents.length + ")"));
        const bases = {sha256: "Fingerprint match", filename: "Name match", conflict: "Conflicting match",
          stale: "Different fingerprint", review: "Needs review"};
        for (const document of item.documents) {
          links.append(el("p", document.path + " · " + (bases[document.basis] || "Needs review"), "media-note"));
        }
        links.append(el("p", "Matching a document does not confirm permission.", "media-note"));
        article.append(links);
      }
      if (item.correction) {
        article.append(window.CompliAheadCorrections.controls(item, el, button, execute, rows));
      } else if (item.credits?.length) article.append(el("p", item.credits.join("\n"), "media-credit"));
      if (item.status === "review") {
        const reason = item.reasons[0];
        if (reason === "document_review") article.append(el("p", "Check the related documents for a changed or ambiguous match.", "media-note"));
        else if (reason === "unresolved") article.append(detailsFor(item));
        else article.append(el("p", reason === "conflict" ? "Resolve conflicting records in Asset credits." :
          "Review the saved permission and credit in Asset credits.", "media-note"));
        const alt = item.replacement;
        if (alt && !item.correction) {
          const draft = el("div", "", "media-draft");
          draft.append(el("strong", "Same-format draft · " + alt.path),
            el("p", "Check the fit. This separate copy won’t change or publish your original.", "media-note"));
          if (alt.credits.length) draft.append(el("p", alt.credits.join("\n"), "media-credit"));
          draft.append(button("Download draft ZIP", () => execute("download", {revision: alt.revision})));
          article.append(draft);
        }
      }
      list.append(article);
    }
  }

  async function update(message, continuing = false) {
    if (!visible()) return;
    clearTimeout(followUp);
    if (!continuing) previousCount = Infinity;
    if (busy) { pending = true; return; }
    pending = false;
    busy = true;
    destination.disabled = refresh.disabled = true;
    list.inert = true;
    try {
      const selected = key();
      let response = await request(selected && {action: "preview", provider: selected[0], account: selected[1]});
      if (selected && response.status === 400) response = await request();
      if (!response.ok) throw new Error();
      const data = await response.json();
      if (visible()) render(data, message);
    } catch {
      rows = [];
      history.hidden = true;
      history.replaceChildren();
      paging.hidden = true;
      filter.value = "";
      list.replaceChildren();
      note.textContent = "Media unavailable. Check folder access and refresh.";
    } finally {
      busy = false;
      list.inert = false;
      destination.disabled = refresh.disabled = false;
      if (pending && visible()) update(message);
    }
  }

  function follow() {
    const current = visible();
    if (current && !shown) update();
    shown = current;
  }
  destination.addEventListener("change", () => update());
  let deferred = false;
  function refreshInventory() {
    if (!visible()) return;
    deferred = list.contains(document.activeElement) || Boolean(list.querySelector("details[open]"));
    if (deferred) note.textContent = "Media changed. Finish reviewing this entry to update the list.";
    else update();
  }
  document.addEventListener("compliahead-inventory-changed", refreshInventory);
  for (const event of ["focusout", "toggle"]) list.addEventListener(event, () => {
    if (deferred) queueMicrotask(() => { if (deferred) refreshInventory(); });
  }, true);
  document.addEventListener("compliahead-review-changed", () => update());
  document.addEventListener("visibilitychange", follow);
  if (tab) new MutationObserver(follow).observe(tab, {attributes:true, attributeFilter:["class", "hidden"]});
  follow();
}());
