(function () {
  "use strict";
  const panel = document.getElementById("launch-review");
  if (!panel) return;
  const make = (tag, text, style) => {
    const node = document.createElement(tag);
    if (text) node.textContent = text;
    if (style) node.className = style;
    return node;
  };
  const reasons = {
    ACCOUNT_CHANGED: "Refresh the saved account.",
    REFERENCE_ONLY: "This account is saved for reference. Check it separately.",
    SCOPE_REQUIRED: "Confirm whole-project access before the release check.",
    HOST_CHECKS: "Confirm the applicable checks with the publishing host.",
    CREATOR_DESCRIPTION_REQUIRED: "Add a description including your required creator line, if set.",
    POLICY_REVIEW: "Check the project’s current terms and privacy notice in Policy review.",
    CHECK_POLICY_VERSION: "Check the project’s current terms and privacy notice in Policy review.",
    GATE_1_GOVERNANCE_ARTIFACTS: "Finish project setup in Onboarding before distribution.",
    GATE_2_WORM_LEDGER_MISSING: "Finish project setup in Onboarding before distribution.",
    GATE_7_STEPUP_SPOOL_UNAVAILABLE: "Check approval access in Readiness after setup.",
    MISSING_CREDITS: "Review the corrected draft below.",
    MEDIA_CHANGED: "Files or documents changed. Check the current selection.",
    DOCUMENT_REVIEW: "Check the related documents in Project media.",
    MEDIA_INCOMPLETE: "Some files or documents could not be checked.",
    CHECK_UNAVAILABLE: "Project check unavailable. Try again after checking setup.",
    EVIDENCE_UNAVAILABLE: "Check access to the local permission records.",
    GATE_4_ORIGINAL_REQUIRED: "Review the source in Project media. If you made the original without generated media, select that declaration. An existing ownership record can be withdrawn in Asset credits.",
    GATE_4_MEDIA_CONFLICT: "Check the credit, rights and source records for this file and its copies.",
    GATE_4_MEDIA_RECHECK: "Refresh Project media and check that the file, destination and records are still current.",
    GATE_4_UNSIGNED_SYNTHETIC_MEDIA: "The project requires provenance for some media. Review source records before release. File type alone cannot identify how media was made.",
    GATE_2_WORM_FIM_DRIFT: "Project changes need an integrity review. Studio rechecks this launch while it’s open.",
    unresolved: "Confirm the usage permission in Project media.",
    conflict: "Resolve conflicting records in Asset credits.",
    evidence_expired: "Renew the expired permission.",
    attribution_required: "Add the required credit wording."
  };
  const header = make("div", "", "launch-bar");
  const open = make("button", "Review a launch", "btn-secondary");
  open.type = "button";
  open.setAttribute("aria-expanded", "false");
  header.append(make("h2", "Launch review", "card-title"), open);
  const form = make("form");
  form.hidden = true;
  const choices = make("div", "", "launch-options");
  const plain = make("input");
  plain.type = "checkbox";
  const plainLabel = make("label");
  plainLabel.append(plain, "Text only");
  const draftLabel = make("label", "Finished description or caption");
  const draft = make("textarea");
  draft.maxLength = 32768;
  draft.rows = 4;
  draft.placeholder = "Use your original wording. Studio prepares separate credit drafts locally.";
  draftLabel.append(draft);
  const submit = make("button", "Check selected outputs", "btn-primary");
  const status = make("p", "", "launch-note");
  status.setAttribute("role", "status");
  const output = make("div");
  const updates = make("div", "", "launch-updates");
  const mediaNote = make("p", "", "launch-note");
  mediaNote.setAttribute("role", "status");
  mediaNote.hidden = true;
  form.append(choices, mediaNote, plainLabel, draftLabel, updates, submit);
  panel.append(header, make("p", "Check a shared draft across saved accounts and software releases. No command runs and nothing is published.", "launch-note"), form, status, output);
  let generation = 0, loaded = false;
  let mediaVersion, mediaField;
  const changes = window.CompliAheadMediaChanges;
  const visible = () => !document.hidden && !form.hidden && panel.getClientRects().length > 0;
  let timer, watcher, resumeReview = false, running = false, queued = false;
  const undone = new Set();
  const kept = new Set();
  let notices = new Map();
  const destinationNotes = new Map();
  function syncNotices() {
    for (const [label, element] of destinationNotes) {
      const message = notices.get(label) || "";
      if (element.textContent !== message) element.textContent = message;
      element.hidden = !message;
    }
  }
  document.addEventListener("compliahead-destination-status", event => {
    if (!(event.detail instanceof Map)) return;
    notices = event.detail;
    syncNotices();
  });

  function values(group) {
    return Array.from(choices.querySelectorAll('input[name="' + group + '"]:checked'), node => node.value);
  }
  function invalidate() {
    resumeReview = false;
    watcher?.stop();
    watcher = null;
    generation++;
    clearTimeout(timer);
    queued = false;
    updates.replaceChildren();
    destinationNotes.clear();
    output.replaceChildren();
    window.CompliAheadWorkflow?.activity("clear");
    status.textContent = "";
    submit.disabled = false;
    open.disabled = false;
  }
  function options(group, title, rows, previous) {
    const field = make("fieldset");
    field.append(make("legend", title));
    for (const row of rows) {
      const label = make("label");
      const box = make("input");
      box.type = "checkbox";
      box.name = group;
      box.value = row.id;
      box.checked = previous.includes(row.id) || (!loaded && group === "accounts" && row.supported && rows.length <= 8);
      label.append(box, row.label + (row.supported === false ? " (reference only)" : ""));
      field.append(label);
    }
    if (!rows.length) field.append(make("p", group === "files" ? "No media found." : "Add a destination below.", "launch-note"));
    return field;
  }
  async function readOptions() {
    const response = await fetch("/api/launch-review", {mode:"same-origin", cache:"no-store", redirect:"error"});
    if (!response.ok) throw Error();
    return response.json();
  }
  function updateFiles(data, reset = false) {
    const state = changes.reconcile(data, mediaVersion, values("files"));
    if (state.changed || reset) {
      const next = options("files", "Media in this draft", data.files, state.kept);
      const focus = mediaField?.contains(document.activeElement) ? document.activeElement.value : null;
      if (mediaField) mediaField.replaceWith(next);
      mediaField = next;
      if (focus) {
        const target = Array.from(next.querySelectorAll("input")).find(box => box.value === focus);
        (target || open).focus({preventScroll:true});
      }
      mediaNote.textContent = state.message;
      mediaNote.hidden = !state.message;
      if (mediaVersion && state.changed) document.dispatchEvent(new Event("compliahead-inventory-changed"));
      mediaVersion = state.version;
    }
    return state;
  }
  async function load(shortcut = false) {
    invalidate();
    const serial = generation;
    open.disabled = true;
    submit.disabled = true;
    status.textContent = "Checking project folders…";
    try {
      const data = await readOptions();
      if (serial !== generation) return;
      const accounts = values("accounts");
      const changed = updateFiles(data, true).lost ||
        accounts.some(id => !data.accounts.some(r => r.id === id));
      choices.replaceChildren(options("accounts", "Saved accounts", data.accounts, accounts),
        mediaField,
        options("software", "Software distribution", data.software, values("software")));
      form.hidden = false;
      loaded = true;
      open.textContent = "Refresh options";
      open.setAttribute("aria-expanded", "true");
      if (shortcut === true) window.CompliAheadWorkflow?.activity("shortcut");
      status.textContent = changed ? "A previous selection changed. Check the remaining outputs." :
        data.status === "ready" ? "" : "Check the folder selection and any skipped items in Project media.";
      if (!changed) schedule();
    } catch {
      if (serial === generation) {
        form.hidden = true;
        open.setAttribute("aria-expanded", "false");
        status.textContent = "Launch options unavailable. Refresh to try again.";
      }
    } finally {
      if (serial === generation) open.disabled = submit.disabled = false;
    }
  }
  async function requestReview(input, serial) {
    const options = {mode:"same-origin", redirect:"error", cache:"no-store"};
    const meta = await fetch("/api/bootstrap-meta", options);
    if (!meta.ok) throw new Error();
    const token = (await meta.json()).csrf_token;
    if (serial !== generation || !token || typeof token !== "string") throw new Error();
    const reply = await fetch("/api/launch-review", {...options, method:"POST",
      headers: {"Content-Type":"application/json", "X-CompliAhead-CSRF":token}, body:JSON.stringify(input)});
    if (!reply.ok) throw new Error();
    return reply;
  }
  function schedule() {
    if (!loaded || form.hidden || plain.checked || document.hidden) return;
    const accounts = values("accounts"), files = values("files");
    if (!accounts.length || accounts.length > 32 || !files.length || files.length > 32) return;
    const serial = generation;
    timer = setTimeout(async () => {
      if (serial !== generation || document.hidden) return;
      // A slow local review must not create a queue of scans while the creator types.
      if (running) { queued = true; return; }
      running = true;
      const original = draft.value;
      try {
        const reply = await requestReview({preview:true, accounts, files, draft:original,
          software:[], text_only:false}, serial);
        const data = await reply.json();
        if (serial !== generation || document.hidden || original !== draft.value) return;
        if (data.preview_only !== true || !Array.isArray(data.updates)) throw new Error();
        const ids = new Set();
        const cards = data.updates.map(row => {
          if (!accounts.includes(row.id) || ids.has(row.id) || typeof row.label !== "string" ||
              typeof row.append !== "string" || !row.append.trim()) throw new Error();
          ids.add(row.id);
          const card = make("article");
          creditCopy(card, row, original, row.append, false);
          return card;
        });
        updates.replaceChildren(...cards);
        window.CompliAheadWorkflow?.activity("preview");
      } catch {
        if (serial === generation) updates.replaceChildren(make("p",
          "Credit preview unavailable. Check selected outputs to retry.", "launch-note"));
      } finally {
        running = false;
        if (queued) { queued = false; schedule(); }
      }
    }, 600);
  }

  function creditCopy(card, row, original, suffix, manual) {
    const serial = generation;
    const preview = make("label");
    const title = make("span");
    const text = make("textarea");
    text.readOnly = true;
    text.rows = 4;
    text.addEventListener("focus", () => text.select());
    preview.append(title, text);
    const bar = make("div", "", "launch-bar");
    const note = make("span", "", "launch-note");
    const toggle = make("button", "", "btn-secondary");
    toggle.type = "button";
    function draw() {
      const paused = undone.has(row.id);
      title.textContent = (paused ? "Original draft for " : "Corrected draft for ") + row.label;
      text.value = paused ? original : original + suffix;
      text.dataset.creditCopy = paused ? "no" : "yes";
      note.textContent = paused ? "Required credits still missing." :
        "Required wording checked on this local copy. Original unchanged.";
      toggle.textContent = paused ? "Restore credit update" : "Undo credit update";
      toggle.setAttribute("aria-label", toggle.textContent + " for " + row.label);
    }
    toggle.addEventListener("click", () => {
      if (serial !== generation || draft.value !== original || !toggle.isConnected) return;
      if (!undone.has(row.id)) {
        undone.add(row.id);
        draw();
        window.CompliAheadWorkflow?.activity("undo");
        card.querySelector(".launch-downloads")?.remove();
        card.querySelector(".launch-package")?.remove();
        if (manual) form.requestSubmit();
      } else {
        // Restore only from a fresh review, never from a previously prepared copy.
        undone.delete(row.id);
        if (manual) form.requestSubmit();
        else { invalidate(); schedule(); }
      }
    });
    draw();
    bar.append(note, toggle);
    card.append(preview, bar);
  }
  const labels = {"ATTRIBUTION.txt":"Download credits", "ATTRIBUTION.html":"Download website credits",
    "VIDEO-CAPTION.txt":"Download corrected caption"};
  function downloadButton(row, input, filename, revision) {
    const bundle = filename === "launch-draft.zip";
    const archive = bundle || filename === "replacement-draft.zip";
    const label = bundle ? "Download launch ZIP" : archive ? "Download alternative ZIP" : labels[filename];
    const button = make("button", label, "btn-secondary");
    button.type = "button";
    button.addEventListener("click", async () => {
      const serial = generation;
      const prepared = window.CompliAheadPilot?.begin("download");
      button.disabled = true;
      try {
        const operation = bundle ? {package:{action:"download", revision}} : {export:{filename, revision}};
        const reply = await requestReview({...input, accounts:[row.id], software:[], ...operation}, serial);
        if (reply.headers.get("Content-Type") !== (archive ? "application/zip" : "application/octet-stream")) throw new Error();
        const blob = await reply.blob();
        if (serial !== generation || !button.isConnected || !blob.size) return;
        const url = URL.createObjectURL(blob);
        const link = make("a");
        link.href = url;
        link.download = filename;
        link.click();
        prepared?.();
        setTimeout(() => URL.revokeObjectURL(url), 2000);
      } catch {
        if (serial === generation) {
          invalidate();
          status.textContent = "Couldn’t confirm this copy. Check selected outputs again.";
        }
      } finally { button.disabled = false; }
    });
    return button;
  }
  function downloads(card, row, input) {
    const buttons = make("div", "", "launch-bar launch-downloads");
    for (const [filename, revision] of Object.entries(row.formats || {})) {
      if (!Object.hasOwn(labels, filename) || !input.accounts.includes(row.id)) continue;
      buttons.append(downloadButton(row, input, filename, revision));
    }
    if (buttons.childElementCount) card.append(buttons);
  }
  function showWorkingCopy(card, row, input) {
    const copy = row.working_copy;
    if (!copy || !input.accounts.includes(row.id)) return;
    const {selected, markers_detected: found, append} = copy;
    if (!Number.isInteger(selected) || !selected || selected !== input.files.length ||
        !Number.isInteger(found) || found < 0 || found > selected || typeof append !== "string") {
      throw new Error("Refresh the preview.");
    }
    const originals = copy.originals_declared ?? 0;
    if (!Number.isInteger(originals) || originals < 0 || originals > selected) throw new Error("Refresh the preview.");
    const basis = originals === selected ? "Original media declared" :
      originals ? "Ownership declared · " + originals + " declared original" : "Ownership declared";
    const note = basis + " · Provenance markers detected in " + found + " of " + selected +
      (selected === 1 ? " file." : " files.") + " Origin has not been verified.";
    card.append(make("p", note, "launch-note"));
    if (row.status !== "held" || row.bundle || row.append) return;
    const area = make("details");
    area.append(make("summary", "Local working copy · Release on hold"));
    const text = make("textarea");
    text.readOnly = true;
    text.rows = 4;
    text.setAttribute("aria-label", "Working copy for " + row.label);
    text.value = input.draft + append;
    area.append(text, make("p", "Edit the shared description above to revise this preview. No release or download is authorized here.", "launch-note"));
    card.append(area);
  }

  function render(data, input, automatic = false) {
    if (data.preview_only !== true || data.rows.length !== input.accounts.length + input.software.length) throw new Error();
    const fragment = document.createDocumentFragment();
    if (data.assistance && window.CompliAheadAssistance) {
      fragment.append(window.CompliAheadAssistance.summary(data));
    }
    if (data.coordination && window.CompliAheadCoordinator && window.CompliAheadAuditPacket) {
      const serial = generation;
      const include = copy => !(copy.kind === "credited" && undone.has(copy.id)) &&
        !(copy.kind === "replacement" && kept.has(JSON.stringify([copy.id, ...input.files])));
      fragment.append(window.CompliAheadCoordinator.render(make, data, input,
        body => requestReview(body, serial), () => serial === generation && visible(), include));
    }
    for (const incoming of data.rows) {
      const row = {...incoming};
      const card = make("article");
      const bar = make("div", "", "launch-bar");
      const held = row.status !== "checked";
      const state = row.append ? "Original missing credits" : held ? "Needs review" : "Local checks passed";
      bar.append(make("strong", row.label), make("span", state, held ? "launch-held" : "launch-ok"));
      card.append(bar);
      if (input.accounts.includes(row.id)) {
        const note = make("p", "", "launch-note launch-held");
        note.setAttribute("role", "status");
        destinationNotes.set(row.label, note);
        card.append(note);
      }
      showWorkingCopy(card, row, input);
      if (row.attribution === "present") card.append(make("p", "Required credits found.", "launch-note"));
      if (row.attribution === "none") card.append(make("p", input.text_only ? "No media selected." : "No credit specified in the matched records.", "launch-note"));
      const messages = new Set();
      for (const reason of row.reasons) {
        if (reason === "MISSING_CREDITS" && (row.append || row.missing.length)) continue;
        messages.add(reasons[reason] || "Review " + reason.replaceAll("_", " ").toLowerCase() + " in Readiness.");
      }
      for (const message of messages) card.append(make("p", message, "launch-note"));
      if (row.checks.length) card.append(make("p", row.checks.map(c => c.replaceAll("_", " ").toLowerCase()).join(" · "), "launch-note"));
      if (row.missing.length && row.formats?.["ATTRIBUTION.txt"] && row.append) {
        creditCopy(card, row, input.draft, row.append, true);
        if (!undone.has(row.id)) downloads(card, row, input);
      } else if (row.missing.length && !row.working_copy) {
        card.append(make("p", "Required credit wording. Resolve the other checks before preparing a copy.", "launch-note"));
        for (const line of row.missing) card.append(make("p", line, "launch-wording"));
      } else downloads(card, row, input);
      const serial = generation;
      const key = JSON.stringify([row.id, ...input.files]);
      if (row.alternative && row.bundle?.swaps.length &&
          row.alternative.path !== row.bundle.swaps[0].replacement) {
        delete row.alternative;
      }
      if (row.alternative && input.accounts.includes(row.id) && input.files.length === 1) {
        window.CompliAheadAssistance?.alternate(card, row, kept.has(key), pause => {
          if (serial !== generation || input.draft !== draft.value) return false;
          if (pause) { kept.add(key); form.requestSubmit(); return false; }
          kept.delete(key);
          form.requestSubmit();
          return false;
        }, () => downloadButton(row, input, "replacement-draft.zip", row.alternative.revision));
      }
      if (row.bundle && window.CompliAheadBundles && input.accounts.includes(row.id) &&
          !(undone.has(row.id) && row.append)) {
        const refresh = ok => {
          if (serial !== generation) return;
          if (ok) form.requestSubmit();
          else { invalidate(); status.textContent = "Choice unconfirmed. Check the current outputs again."; }
        };
        const choice = async action => {
          const reply = await requestReview({...input, accounts:[row.id], software:[],
            package:{action, revision:row.bundle.revision}}, serial);
          return reply.json();
        };
        const toggle = pause => {
          if (pause) kept.add(key);
          else kept.delete(key);
          refresh(true);
        };
        card.append(window.CompliAheadBundles.controls(row, choice, refresh,
          () => downloadButton(row, input, "launch-draft.zip", row.bundle.revision), toggle,
          row.bundle.swaps.length > 0 && kept.has(key)));
      }
      fragment.append(card);
    }
    output.replaceChildren(fragment);
    window.CompliAheadWorkflow?.activity(automatic ? "clear" :
      data.rows.some(row => row.status !== "checked") ? "held" : "checked");
    syncNotices();
    status.textContent = "The host still checks access and the final export before delivery.";
    const passed = data.rows.filter(row => row.status === "checked").length;
    return {passed, held:data.rows.length - passed,
      previews:data.rows.filter(row => row.working_copy && row.status === "held" && !row.bundle).length,
      copies:output.querySelectorAll('[data-credit-copy="yes"]').length};
  }
  form.addEventListener("input", event => {
    if (event.target.name === "files") mediaNote.hidden = true;
    if (event.target === draft) window.CompliAheadPilot?.event("edit");
    if (event.target === plain && plain.checked) {
      for (const box of choices.querySelectorAll('input[name="files"]')) box.checked = false;
    } else if (event.target.name === "files" && event.target.checked) plain.checked = false;
    invalidate();
    schedule();
  });
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const automatic = resumeReview;
    invalidate();
    const serial = generation;
    const accounts = values("accounts"), files = values("files"), software = values("software");
    if ((!accounts.length && !software.length) || accounts.length > 32 || files.length > 32) {
      status.textContent = "Choose outputs, up to 32 accounts and 32 files.";
      return;
    }
    if (accounts.length && !files.length && !plain.checked) {
      status.textContent = "Choose the files in your draft or select Text only.";
      return;
    }
    if (!accounts.length && (files.length || plain.checked || draft.value)) {
      status.textContent = "Choose a saved account to check draft text or media.";
      return;
    }
    const input = {accounts, files, software, draft:draft.value, text_only:plain.checked};
    open.disabled = submit.disabled = true;
    status.textContent = "Reviewing selected outputs…";
    const measured = automatic ? null : window.CompliAheadPilot?.begin("review");
    const current = () => serial === generation && visible();
    async function review() {
      const data = await (await requestReview(input, serial)).json();
      if (!current()) return null;
      if (files.length && !data.media) throw Error();
      const list = files.length ? await changes.sync(data.media, mediaVersion, readOptions, current) : null;
      return {data, list};
    }
    try {
      const result = await review();
      if (!result) return;
      const {data, list} = result;
      if (serial === generation) {
        const lost = list && updateFiles(list).lost;
        const counts = render(data, input, automatic);
        measured?.(counts);
        if (lost) return;
        let prior = JSON.stringify(data);
        watcher = window.CompliAheadBundles?.watch(
          review,
          ({data:next, list}) => {
            if (serial !== generation || JSON.stringify(next) === prior) return;
            const lost = list && updateFiles(list).lost;
            render(next, input, true);
            if (lost) { watcher.stop(); watcher = null; }
            if (!list) document.dispatchEvent(new Event("compliahead-inventory-changed"));
            prior = JSON.stringify(next);
            status.textContent = "Results refreshed after a change. Check each output before publishing.";
          },
          () => {
            if (serial !== generation) return;
            // Keep watching the same selection, with no prior download actions available.
            prior = null;
            output.replaceChildren();
            destinationNotes.clear();
            window.CompliAheadWorkflow?.activity("clear");
            status.textContent = "Recheck unavailable. Studio will retry while this review is open.";
          },
          current);
      }
    } catch {
      if (serial === generation) {
        measured?.();
        status.textContent = "No current result. Refresh the options and retry.";
      }
    } finally {
      if (serial === generation) open.disabled = submit.disabled = false;
    }
  });
  open.addEventListener("click", load);
  // When no media review is active, keep the picker current without sending any draft.
  const idle = () => loaded && visible() && !submit.disabled && (!watcher || !values("files").length);
  window.CompliAheadBundles.watch(async () => {
    const serial = generation;
    return {serial, data:await readOptions()};
  }, ({serial, data}) => {
    if (serial !== generation || !idle()) return;
    const state = updateFiles(data);
    if (state.changed && !watcher) {
      invalidate();
      if (!state.lost && state.kept.length) schedule();
    }
  }, () => {
    if (!idle()) return;
    if (!watcher) invalidate();
    mediaNote.hidden = false;
    mediaNote.textContent = "Media refresh unavailable. Check folder access and refresh options.";
  }, idle);
  window.CompliAheadLaunch = {
    open() {
      if (!open.disabled && form.hidden) void load(true);
    }
  };
  document.addEventListener("compliahead-review-changed", () => {
    if (watcher) void watcher.refresh();
    else if (loaded) load();
  });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden && loaded) {
      const active = Boolean(watcher);
      invalidate();
      resumeReview = active;
    } else if (loaded && resumeReview) form.requestSubmit();
    else if (loaded) schedule();
  });
}());
