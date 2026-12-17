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

  async function submit(payload, token) {
    const output = byId("auditor-output");
    const badge = byId("auditor-integrity");
    output.textContent = "Verifying...";
    setBadge(badge, false, "Verifying...", "mt-12");
    let data;
    try {
      const meta = await (await fetch("/api/bootstrap-meta")).json();
      const res = await fetch("/api/auditor/verify-binder", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CompliAhead-CSRF": meta.csrf_token, "X-Nomos-CSRF": meta.csrf_token },
        body: JSON.stringify(payload)
      });
      data = await res.json();
    } catch (e) {
      data = { integrity_ok: false, error: "SERVER_VERIFY_FAILED:" + String(e && e.name || "Error") };
    }
    if (token !== runSeq) return;
    output.textContent = JSON.stringify(data, null, 2);
    setBadge(badge, data.integrity_ok === true, data.integrity_ok === true ? "Digests and chain binding checked" : "Integrity check did not pass", "mt-12");
    if (data.conformity) byId("auditor-conformity").textContent = data.conformity;
  }

  async function verifyInBrowser(bytes, token) {
    const verifier = window.CompliAheadOfflineVerifier;
    const output = byId("auditor-offline-output");
    const badge = byId("auditor-offline-integrity");
    if (!verifier || !output || !badge) return;
    output.textContent = "Verifying in this browser...";
    setBadge(badge, false, "Verifying in this browser...", "mt-8");
    let report;
    try {
      report = await verifier.verifyBinderZip(bytes);
    } catch (e) {
      report = { integrity_ok: false, error: "CLIENT_VERIFY_FAILED:" + String(e && e.name || "Error") };
    }
    if (token !== runSeq) return;
    output.textContent = JSON.stringify(report, null, 2);
    const ok = report.integrity_ok === true;
    setBadge(badge, ok, ok ? "Client-side: digests, chain, Merkle, signature and timestamp structure (if present) checked" : "Client-side check did not pass" + (report.error ? ": " + report.error : ""), "mt-8");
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

  byId("btn-auditor-verify-local").addEventListener("click", async function () {
    const token = ++runSeq;
    submit({ use_local_binder: true }, token);
    const bytes = await localBinderBytes();
    if (bytes) verifyInBrowser(bytes, token);
    else if (token === runSeq) setBadge(byId("auditor-offline-integrity"), false, "Client-side check did not run: binder download failed", "mt-8");
  });
  byId("btn-auditor-verify-file").addEventListener("click", async function () {
    const token = ++runSeq;
    const file = byId("auditor-file").files[0];
    if (!file) {
      byId("auditor-output").textContent = "Choose a ZIP file first.";
      setBadge(byId("auditor-integrity"), false, "No file selected", "mt-12");
      setBadge(byId("auditor-offline-integrity"), false, "No file selected", "mt-8");
      return;
    }
    let bytes;
    try {
      bytes = new Uint8Array(await file.arrayBuffer());
    } catch (e) {
      byId("auditor-output").textContent = "The selected file could not be read.";
      setBadge(byId("auditor-integrity"), false, "File could not be read", "mt-12");
      return;
    }
    submit({ binder_zip_b64: fileToBase64(bytes) }, token);
    verifyInBrowser(bytes, token);
  });
})();
