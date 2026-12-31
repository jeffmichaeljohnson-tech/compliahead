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

  const initialConformity = byId("auditor-conformity").textContent;

  function beginRun(message) {
    const token = ++runSeq;
    byId("auditor-coverage").textContent = "";
    byId("auditor-conformity").textContent = initialConformity;
    for (const prefix of ["auditor-", "auditor-offline-"]) {
      byId(prefix + "output").textContent = "";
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
    if (report.error === "SCAN_UNCONFIRMED") return "The last scan could not be confirmed. Scan again.";
    if (report.digests_ok === false) return "Files could not be matched to the manifest. Review the file details.";
    if (report.digests_ok !== true) return "Verification unavailable. Check the ZIP and try again.";
    if (report.draft_inventory_ok === false) {
      return "Report list does not match the saved markets, scope or files. Generate a new ZIP.";
    }
    if (report.clauses?.some(row => row.missing_sections?.includes("scan_consistency"))) {
      return "Cannot confirm the reports describe the same scan. Generate a new ZIP.";
    }
    const gaps = [];
    if (report.worm_chain?.reason === "EMPTY_LEDGER") gaps.push("no ledger checkpoints to verify");
    else if (report.worm_chain?.reason === "NO_EMBEDDED_SNAPSHOT") gaps.push("ledger history is unavailable in this ZIP");
    else if (report.chain_binding_ok !== true) gaps.push("ledger history could not be verified");
    if (report.clauses_ok === false) gaps.push("some report sections are missing");
    const sigTampered = Boolean(report.manifest_signature && report.manifest_signature.present === true && report.manifest_signature.valid === false);
    if (sigTampered) gaps.push("signature invalid");
    else if (report.manifest_signature?.present && !report.manifest_authenticated) gaps.push("signature unconfirmed");
    return (gaps.length ? "File hashes match, but " + gaps.join(" · ") + "." :
      "File hashes match. Review the remaining verification details.") + draft;
  }

  async function submit(payload, token) {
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
      if (!res.ok || !data || typeof data !== "object") data = {error: data?.error || "VERIFY_UNAVAILABLE"};
    } catch (e) {
      data = { integrity_ok: false, error: "SERVER_VERIFY_FAILED:" + String(e && e.name || "Error") };
    }
    if (token !== runSeq) return;
    return data;
  }

  function showServer(data) {
    const output = byId("auditor-output");
    const badge = byId("auditor-integrity");
    const coverage = byId("auditor-coverage");
    if (coverage) {
      const format = window.CompliAheadOfflineVerifier?.coverageText;
      const e = data.reported_scan;
      coverage.textContent = format ? format(data) : e ?
        "Files seen " + e.files_seen + " · Text files read " + e.text_files_read + ". See verification details for the remaining counts." :
        "Scan coverage unavailable. Check the report details.";
    }
    output.textContent = JSON.stringify(data, null, 2);
    setBadge(badge, data.integrity_ok === true, verdict(data), "mt-12");
    if (data.conformity) byId("auditor-conformity").textContent = data.conformity;
  }

  async function verifyInBrowser(bytes) {
    const verifier = window.CompliAheadOfflineVerifier;
    if (!verifier?.verifyBinderZip) return null;
    try {
      return await verifier.verifyBinderZip(bytes);
    } catch (e) {
      return { integrity_ok: false, error: "CLIENT_VERIFY_FAILED:" + String(e && e.name || "Error") };
    }
  }

  function showPair(data, report, token) {
    if (token !== runSeq) return;
    const badge = byId("auditor-offline-integrity");
    const output = byId("auditor-offline-output");
    if (report && ((data.zip_sha256 && report.zip_sha256 && data.zip_sha256 !== report.zip_sha256) ||
        (data.digests_ok && !data.zip_sha256) || (report.digests_ok && !report.zip_sha256))) {
      beginRun("Could not confirm both checks used the same ZIP. Verify again.");
      return;
    }
    showServer(data);
    if (!report) {
      setBadge(badge, false, "Browser check unavailable", "mt-8");
      return;
    }
    output.textContent = JSON.stringify(report, null, 2);
    setBadge(badge, report.integrity_ok === true, "Browser check · " + verdict(report), "mt-8");
  }

  function fileToBase64(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i += 32768) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 32768));
    }
    return window.btoa(bin);
  }

  byId("auditor-file").addEventListener("change", () => beginRun("Not run"));

  byId("btn-auditor-verify-local").addEventListener("click", async function () {
    // Do not leave a previously selected upload next to a workspace verdict.
    byId("auditor-file").value = "";
    const token = beginRun("Loading workspace binder…");
    // Packaging twice can cross a rescan or produce two different signatures.
    const result = await submit({ use_local_binder: true, include_local_zip: true }, token);
    if (token !== runSeq) return;
    const { local_zip_b64, ...data } = result;
    if (data.error) return showPair(data, null, token);
    let bytes;
    try {
      if (!local_zip_b64) throw new Error("No snapshot");
      bytes = Uint8Array.from(atob(local_zip_b64), c => c.charCodeAt(0));
    } catch (_) {
      beginRun("Workspace ZIP unavailable. Reload Studio and verify again.");
      return;
    }
    showPair(data, await verifyInBrowser(bytes), token);
  });

  byId("btn-auditor-verify-file").addEventListener("click", async function () {
    const file = byId("auditor-file").files[0];
    const token = beginRun(file ? "Reading ZIP…" : "No file selected");
    if (!file) {
      byId("auditor-output").textContent = "Choose a ZIP file first.";
      return;
    }
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (token !== runSeq) return;
      const [data, report] = await Promise.all([
        submit({ binder_zip_b64: fileToBase64(bytes) }, token), verifyInBrowser(bytes)
      ]);
      showPair(data, report, token);
    } catch (_) {
      if (token !== runSeq) return;
      beginRun("File could not be read");
      byId("auditor-output").textContent = "The selected file could not be read.";
    }
  });
  byId("btn-auditor-export-full-pack")?.addEventListener("click", async function () {
    const confirmBox = byId("auditor-confirm-path-disclosure");
    const statusBadge = byId("auditor-integrity");
    if (!confirmBox || !confirmBox.checked) {
      setBadge(statusBadge, false, "Check path & WORM disclosure confirmation first.", "mt-12");
      confirmBox?.focus();
      statusBadge?.scrollIntoView?.({ block: "nearest" });
      return;
    }
    try {
      const meta = await (await fetch("/api/bootstrap-meta")).json();
      const res = await fetch("/api/auditor/export-full-pack", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CompliAhead-CSRF": meta.csrf_token, "X-Nomos-CSRF": meta.csrf_token },
        body: JSON.stringify({ confirm_path_disclosure: true })
      });
      if (res.status === 413) {
        setBadge(statusBadge, false, "Full pack exceeds 6 MiB limit (PAYLOAD_TOO_LARGE).", "mt-12");
        return;
      }
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        setBadge(statusBadge, false, "Export refused: " + (err.error || res.status), "mt-12");
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "compliahead_full_auditor_pack.zip";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      setBadge(statusBadge, true, "Full Auditor Pack exported (includes WORM snapshot).", "mt-12");
    } catch (_) {
      setBadge(statusBadge, false, "Full Auditor Pack export failed.", "mt-12");
    }
  });
})();
