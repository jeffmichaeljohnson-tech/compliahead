(function () {
  "use strict";
  const get = id => document.getElementById("media-progress" + id);
  const panel = get(""), detail = get("-detail"), notice = get("-notice"), button = get("-review");
  if (!panel || !detail || !notice || !button) return;
  let lastPass;
  const count = n => Number.isSafeInteger(n) && n >= 0 && n <= 100000;
  function display(data) {
    if (data?.state === "inactive") return ["", ""];
    if (data?.state === "waiting") return ["Waiting for a local check.", ""];
    if (data?.state === "stale") return ["Last check is out of date. Open monitoring to check the worker.", "", "worker"];
    if (!data || !["checked","indexing","incomplete"].includes(data.state) ||
        ![data.files, data.pending, data.prepared, data.review].every(count) ||
        data.prepared > data.files || data.review > data.files || !Number.isSafeInteger(data.checked)) {
      return ["Local check unavailable. Check folder access.", "", "media"];
    }
    const when = new Date(data.checked * 1000).toLocaleTimeString();
    const files = data.files + (data.files === 1 ? " file" : " files");
    if (data.state === "indexing") return [files + " scanned · " + data.pending + " checks pending", ""];
    if (data.state === "incomplete") return [files + " scanned · " + when, "Some items could not be checked.", "media"];
    const total = count(data.corrections) ? data.corrections : 0;
    const paused = count(data.set_aside) ? Math.min(data.set_aside, total) : 0;
    const drafts = total - paused;
    const description = files + " scanned · " + data.prepared + " matched local records for at least one destination · " + when +
      (drafts ? " · " + drafts + (drafts === 1 ? " correction prepared" : " corrections prepared") : "") +
      (paused ? " · " + paused + " set aside" : "");
    return data.review ? [description, data.review + (data.review === 1 ? " file needs" : " files need") +
      " a permission or document review.", "media"] : [description, "", total ? "media" : null];
  }
  function render(data, open) {
    const [line, message, step] = display(data);
    panel.hidden = !line;
    if (detail.textContent !== line) detail.textContent = line;
    // A new timestamp alone should never announce the same decision again.
    if (notice.textContent !== message) notice.textContent = message;
    button.hidden = !step;
    button.textContent = step === "worker" ? "Check monitoring" : data?.corrections && !message ? "View corrections" : "Review media";
    button.onclick = step ? () => open(step) : null;
    // Keep the library and credit panel aligned even when Launch review is closed.
    // The existing inventory listener defers replacement during a record edit.
    const pass = JSON.stringify([data?.state, data?.revision, data?.files, data?.pending,
      data?.prepared, data?.review, data?.corrections]);
    const changed = lastPass !== undefined && lastPass !== pass;
    lastPass = pass;
    if (changed) document.dispatchEvent(new Event("compliahead-inventory-changed"));
  }
  window.CompliAheadProgress = {render, clear:() => render({state:"inactive"})};
})();
