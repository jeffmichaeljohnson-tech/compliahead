/** Auditor page controller (`auditor.js`). Results are written with textContent only. */
(function () {
  "use strict";

  /* Each click starts a new run; a slower earlier run never overwrites a later verdict. */
  let runSeq = 0;

  function byId(id) { return document.getElementById(id); }

  function setBadge(badge, ok, text, margin) {
    if (!badge) return;
    badge.className = (ok ? "badge badge-success " : "badge badge-warn ") + margin;
    badge.textContent = text;
  }

  const confEl = byId("auditor-conformity");
  const initialConformity = confEl ? confEl.textContent : "";

  function beginRun(message) {
    const token = ++runSeq;
    const covEl = byId("auditor-coverage");
    if (covEl) covEl.textContent = "";
    if (confEl) confEl.textContent = initialConformity;
    for (const prefix of ["auditor-", "auditor-offline-"]) {
      const outEl = byId(prefix + "output");
      if (outEl) outEl.textContent = "";
      setBadge(byId(prefix + "integrity"), false, message, prefix === "auditor-" ? "mt-12" : "mt-8");
    }
    return token;
  }

  function verdict(report) {
    const draft = report.project_review_draft ? " Project draft. Frameworks have not been assessed." : "";
    if (report.integrity_ok === true) return "File hashes and ledger history verified." + draft;
    if (report.error === "SCAN_REQUIRED") return "Run a scan in Studio before verifying this binder.";
    if (report.error === "FOLDER_UNAVAILABLE") return "Restore the selected folders and scan again.";
    if (report.error === "BINDER_CHANGED") return "Binder files changed or are missing. Scan again before verifying.";
    if (report.error === "SCAN_UNCONFIRMED") return "The last scan did not finish. Scan again.";
    if (report.digests_ok === false) return "Files could not be matched to the manifest. Review the file details.";
    if (report.digests_ok !== true) return "Verification unavailable. Check the ZIP and try again.";
    const gaps = [];
    if (report.worm_chain?.reason === "EMPTY_LEDGER") gaps.push("no ledger checkpoints to verify");
    else if (report.worm_chain?.reason === "NO_EMBEDDED_SNAPSHOT") gaps.push("ledger history is unavailable in this ZIP");
    else if (report.chain_binding_ok !== true) gaps.push("ledger history could not be verified");
    if (report.clauses_ok === false) gaps.push("some report sections are missing");
    const sigTampered = Boolean(report.manifest_signature && report.manifest_signature.present === true && report.manifest_signature.valid === false);
    if (sigTampered) gaps.push("signature invalid");
    else if (report.manifest_signature?.present && !report.manifest_authenticated) gaps.push("signature unconfirmed");
    const detail = gaps.length
      ? gaps[0][0].toUpperCase() + gaps[0].slice(1) + (gaps.length > 1 ? " · " + gaps.slice(1).join(" · ") : "") + "."
      : "Review the remaining verification details.";
    return "File hashes match. " + detail + draft;
  }

  async function submit(payload, token) {
    const output = byId("auditor-output");
    const badge = byId("auditor-integrity");
    if (output) output.textContent = "Verifying...";
    setBadge(badge, false, "Verifying...", "mt-12");
    let data;
    try {
      const meta = await (await fetch("/api/bootstrap-meta")).json();
      if (token !== runSeq) return;
      const res = await fetch("/api/auditor/verify-binder", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CompliAhead-CSRF": meta.csrf_token, "X-Nomos-CSRF": meta.csrf_token },
        body: JSON.stringify(payload)
      });
      data = await res.json();
      if (!res.ok || !data || typeof data !== "object") data = { error: data?.error || "VERIFY_UNAVAILABLE" };
    } catch (e) {
      data = { integrity_ok: false, error: "SERVER_VERIFY_FAILED:" + String(e && e.name || "Error") };
    }
    if (token !== runSeq) return;
    const coverage = byId("auditor-coverage");
    if (coverage) {
      const e = data.reported_scan;
      const label = data.manifest_authenticated ? "Signed manifest" : "Unconfirmed manifest";
      coverage.textContent = e ? label + " · Files seen " + e.files_seen + " · Text files read " + e.text_files_read +
        " · Source files " + e.source_file_count + " · Media " + e.media_count + " · Policy documents " + e.policy_count +
        " · Read errors " + e.unreadable_count + " · Over size limit " + e.oversized_count + " · " +
        (e.control_count ? e.verified_count + " of " + e.control_count + " controls verified" : "No controls checked") +
        (!e.files_seen ? ". Check the project folder and scan again." : "")
        : "Scan coverage unavailable. Generate a new binder to include counts.";
    }
    if (output) output.textContent = JSON.stringify(data, null, 2);
    setBadge(badge, data.integrity_ok === true, verdict(data), "mt-12");
    if (confEl && data.conformity) confEl.textContent = data.conformity;
  }

  async function verifyInBrowser(bytes, token) {
    const verifier = window.CompliAheadOfflineVerifier;
    const output = byId("auditor-offline-output");
    const badge = byId("auditor-offline-integrity");
    if (!output || !badge) return;
    if (!verifier?.verifyBinderZip) {
      setBadge(badge, false, "Browser verification unavailable", "mt-8");
      return;
    }
    output.textContent = "Verifying in this browser...";
    setBadge(badge, false, "Verifying in this browser...", "mt-8");
    let report;
    try {
      report = await verifier.verifyBinderZip(bytes) || {};
    } catch (e) {
      report = { integrity_ok: false, error: "CLIENT_VERIFY_FAILED:" + String(e && e.name || "Error") };
    }
    if (token !== runSeq) return;
    output.textContent = JSON.stringify(report, null, 2);
    const ok = report.integrity_ok === true;
    setBadge(badge, ok, "Browser check · " + verdict(report), "mt-8");
  }

  async function localBinderBytes() {
    try {
      const res = await fetch("/api/autopilot/binder.zip");
      return res.ok ? new Uint8Array(await res.arrayBuffer()) : null;
    } catch (e) {
      return null;
    }
  }

  function fileToBase64(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i += 32768) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 32768));
    }
    return window.btoa(bin);
  }

  const fileInput = byId("auditor-file");
  if (fileInput) fileInput.addEventListener("change", () => beginRun("Not run"));

  byId("btn-auditor-verify-local").addEventListener("click", async function () {
    const token = beginRun("Loading workspace binder…");
    submit({ use_local_binder: true }, token);
    const bytes = await localBinderBytes();
    if (token !== runSeq) return;
    if (bytes) verifyInBrowser(bytes, token);
    else setBadge(byId("auditor-offline-integrity"), false, "Browser check unavailable. No binder downloaded.", "mt-8");
  });
  byId("btn-auditor-verify-file").addEventListener("click", async function () {
    const file = fileInput ? fileInput.files[0] : null;
    const token = beginRun(file ? "Reading ZIP…" : "No file selected");
    if (!file) {
      if (byId("auditor-output")) byId("auditor-output").textContent = "Choose a ZIP file first.";
      return;
    }
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (token !== runSeq) return;
      submit({ binder_zip_b64: fileToBase64(bytes) }, token);
      verifyInBrowser(bytes, token);
    } catch (_) {
      if (token !== runSeq) return;
      beginRun("File could not be read");
      if (byId("auditor-output")) byId("auditor-output").textContent = "The selected file could not be read.";
    }
  });
})();
