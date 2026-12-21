(function () {
  "use strict";

  const reasons = {
    unresolved: "Add the missing record in Asset credits or confirm the pending permission.",
    conflict: "Compare the conflicting records and resolve the differences.",
    evidence_expired: "Update the expired permission record.",
    evidence_required: "Check the permission reference and the uses it covers.",
    credit_text_review: "Review the saved wording against the original credit instructions.",
    attribution_required: "Add the exact attribution required for this use.",
    selection_too_large: "Choose up to 32 files to narrow the preview.",
  };

  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function button(label, id) {
    const control = element("button", "btn-secondary", label);
    control.type = "button";
    if (id) control.id = "credit-review-" + id;
    return control;
  }

  function strings(values) {
    return Array.isArray(values) && values.every(value => typeof value === "string" && value.trim());
  }

  function validRow(row, digests) {
    return row && strings([row.provider, row.account, row.label]) &&
      Number.isSafeInteger(row.count) && row.count > 0 && (!digests || row.count === digests.length) &&
      Number.isSafeInteger(row.unresolved) && row.unresolved >= 0 && row.unresolved <= row.count &&
      strings(row.reasons) && strings(row.credits) &&
      (row.expires === null || Number.isSafeInteger(row.expires)) &&
      (row.status === "review" || (row.status === "prepared" && row.count <= 32 &&
        !row.unresolved && !row.reasons.length));
  }

  async function preview(digests) {
    const options = { cache: "no-store", mode: "same-origin", redirect: "error" };
    if (digests) {
      const meta = await fetch("/api/bootstrap-meta", options);
      if (!meta.ok) throw new Error();
      const { csrf_token: token } = await meta.json();
      if (typeof token !== "string" || !token) throw new Error();
      options.method = "POST";
      options.headers = { "Content-Type": "application/json", "X-CompliAhead-CSRF": token };
      options.body = JSON.stringify({ digests });
    }
    const response = await fetch("/api/media-credits", options);
    if (!response.ok) throw new Error();
    const data = await response.json();
    if (data?.mode !== (digests ? "selection" : "library") ||
        !Number.isSafeInteger(data.unsupported) || data.unsupported < 0 ||
        !Array.isArray(data.rows) || !data.rows.every(row => validRow(row, digests))) throw new Error();
    const accounts = new Set(data.rows.map(row => JSON.stringify([row.provider, row.account])));
    if (accounts.size !== data.rows.length) throw new Error();
    return data;
  }

  async function fingerprints(files, notice) {
    const mib = 1024 * 1024;
    if (!files.length || files.length > 32 || files.some(file => !file.size || file.size > 128 * mib) ||
        files.reduce((total, file) => total + file.size, 0) > 256 * mib) {
      notice.textContent = "Choose 1–32 non-empty files up to 128 MiB each and 256 MiB in total.";
      return [];
    }
    if (!window.crypto?.subtle) {
      notice.textContent = "This browser cannot calculate file fingerprints here.";
      return [];
    }
    const unique = new Set();
    for (const [index, file] of files.entries()) {
      notice.textContent = "Checking file " + (index + 1) + " of " + files.length + " locally…";
      const hash = await window.crypto.subtle.digest("SHA-256", await file.arrayBuffer());
      unique.add(Array.from(new Uint8Array(hash), byte => byte.toString(16).padStart(2, "0")).join(""));
    }
    return Array.from(unique);
  }

  function wording(row) {
    return Array.from(new Set(row.credits)).join("\n\n");
  }

  function init() {
    const panel = document.getElementById("credit-review");
    if (!panel) return;
    const tab = panel.closest(".tab-panel");
    let digests = null;
    let busy = false;
    let pending = false;
    let wasVisible = false;
    let expiryTimer;

    const heading = element("div", "credit-bar");
    const refresh = button("Refresh credits", "refresh");
    heading.append(element("h2", "card-title", "Media credits"), refresh);
    const intro = element("p", "credit-muted",
      "Local proposals for saved websites, YouTube and TikTok accounts. Confirm permissions and complete final checks before publishing.");
    const controls = element("div", "credit-controls");
    const picker = element("label", "btn-secondary credit-picker", "Choose original files");
    const files = element("input");
    files.id = "credit-review-files";
    files.type = "file";
    files.multiple = true;
    const hint = element("p", "credit-muted",
      "Choose up to 32 unmodified files, 128 MiB each and 256 MiB total. Only SHA-256 fingerprints go to local Studio.");
    hint.id = "credit-review-hint";
    files.setAttribute("aria-describedby", hint.id);
    picker.append(files);
    const clear = button("Clear selection", "clear");
    clear.hidden = true;
    controls.append(picker, clear);
    const summary = element("p");
    summary.id = "credit-review-summary";
    const notice = element("p");
    notice.id = "credit-review-status";
    notice.setAttribute("role", "status");
    const rows = element("div", "credit-rows");
    panel.append(heading, intro, controls, hint, summary, notice, rows);

    function visible() {
      return !document.hidden && !panel.hidden && (!tab || (!tab.hidden && tab.classList.contains("active")));
    }

    function accountRow(row) {
      const section = element("section", "credit-row");
      const head = element("div", "credit-bar");
      const name = row.label + " · " + row.account;
      head.append(element("h3", "", name));
      section.append(head);
      const details = row.count + (row.count === 1 ? " file" : " files");
      if (row.status === "review") {
        head.append(element("strong", "credit-review-needed", "Review required"));
        section.append(element("p", "credit-muted", details + " · " + row.unresolved + " unresolved"));
        const steps = element("ul");
        const advice = row.reasons.map(code => Object.hasOwn(reasons, code) ? reasons[code] : "");
        for (const step of new Set(advice.length ? advice : [""])) {
          steps.append(element("li", "", step || "Review the records for this account in Asset credits."));
        }
        section.append(steps);
        return section;
      }
      const expiry = row.expires === null ? "" : " · Earliest expiry " + new Date(row.expires * 1000).toLocaleString();
      section.append(element("p", "credit-muted", details + expiry));
      if (!row.credits.length) {
        section.append(element("p", "", "No credit specified"));
        return section;
      }
      const copy = button("Copy credits");
      copy.classList.add("credit-copy");
      copy.setAttribute("aria-label", "Copy credits for " + name);
      copy.addEventListener("click", () => {
        if (copy.isConnected) void check(row);
      });
      head.append(element("strong", "", "Prepared"));
      section.append(element("pre", "credit-wording", wording(row)), copy);
      return section;
    }

    function render(data) {
      let text = digests
        ? "Selection · " + digests.length + (digests.length === 1 ? " distinct file" : " distinct files") + " across all supported accounts."
        : "Library · Saved records for each account.";
      if (!data.rows.length) text += digests
        ? " Add a supported destination above."
        : " Choose files or save an asset credit above to preview the wording.";
      if (data.unsupported) text += " Other destinations omitted (" + data.unsupported + ").";
      summary.textContent = text;
      rows.replaceChildren(...data.rows.map(accountRow));
    }

    function refreshAtExpiry(data) {
      window.clearTimeout(expiryTimer);
      const now = Date.now();
      let delay = Infinity;
      // The server returns whole Unix seconds. Allow the remaining fraction to pass.
      for (const { expires } of data.rows) {
        if (expires === null) continue;
        const remaining = (expires + 1) * 1000 - now;
        if (remaining > 0) delay = Math.min(delay, remaining);
      }
      if (Number.isFinite(delay)) expiryTimer = window.setTimeout(update, Math.min(delay, 2147483647));
    }

    function setBusy(value) {
      busy = value;
      rows.setAttribute("aria-busy", String(value));
      for (const control of panel.querySelectorAll("button, input")) control.disabled = value;
    }

    async function check(copyRow, selected) {
      if (!visible() || busy) return;
      const focus = document.activeElement;
      const focusedCopy = rows.contains(focus) && focus.getAttribute("aria-label");
      pending = false;
      setBusy(true);
      try {
        if (selected) {
          window.clearTimeout(expiryTimer);
          digests = [];
          clear.hidden = false;
          summary.textContent = "";
          rows.replaceChildren();
          digests = await fingerprints(selected, notice);
        }
        if (digests && !digests.length) return;
        if (pending || !visible()) return;
        notice.textContent = copyRow ? "Rechecking credits…" : "Checking credits…";
        const data = await preview(digests);
        if (pending || !visible()) return;
        refreshAtExpiry(data);
        if (!copyRow) {
          notice.textContent = "";
        } else if ((copyRow.expires === null || (copyRow.expires + 1) * 1000 > Date.now()) &&
                   data.rows.some(row => JSON.stringify(row) === JSON.stringify(copyRow))) {
          try {
            await navigator.clipboard.writeText(wording(copyRow));
            notice.textContent = "Credits copied for " + copyRow.account + ".";
          } catch {
            notice.textContent = "Clipboard unavailable. Select the prepared text to copy it manually.";
          }
        } else {
          notice.textContent = "Credits changed. Review the updated preview before copying.";
        }
        render(data);
      } catch {
        rows.replaceChildren();
        summary.textContent = "";
        notice.textContent = digests && !digests.length
          ? "Studio could not read the selection. Choose the original files again."
          : "Studio could not check credits. Select Refresh credits to try again.";
      } finally {
        setBusy(false);
        if (pending && visible()) void check();
        else if (visible() && document.activeElement === document.body) {
          if (focusedCopy) {
            const next = Array.from(rows.querySelectorAll(".credit-copy")).find(
              control => control.getAttribute("aria-label") === focusedCopy);
            (next || refresh).focus({ preventScroll: true });
          } else if (panel.contains(focus)) focus.focus({ preventScroll: true });
        }
      }
    }

    function update() {
      if (busy) pending = true;
      else void check();
    }

    function followTab() {
      const current = visible();
      if (current && !wasVisible) update();
      if (!current) window.clearTimeout(expiryTimer);
      wasVisible = current;
    }

    files.addEventListener("change", () => {
      const selected = Array.from(files.files);
      files.value = "";
      if (selected.length) void check(null, selected);
    });
    function showLibrary() {
      digests = null;
      clear.hidden = true;
      files.focus();
      summary.textContent = "";
      rows.replaceChildren();
      void check();
    }
    clear.addEventListener("click", showLibrary);
    refresh.addEventListener("click", () => {
      if (digests && !digests.length) showLibrary();
      else update();
    });
    document.addEventListener("compliahead-review-changed", update);
    document.addEventListener("compliahead-inventory-changed", () => {
      if (visible() && !digests) update();
    });
    document.addEventListener("visibilitychange", followTab);
    const observer = new MutationObserver(followTab);
    if (tab) observer.observe(tab, { attributes: true, attributeFilter: ["class", "hidden"] });
    observer.observe(panel, { attributes: true, attributeFilter: ["hidden"] });
    followTab();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init, { once: true });
  else init();
}());
