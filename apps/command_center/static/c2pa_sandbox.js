/** C2PA sandbox page controller (`c2pa_sandbox.js`). Results are written with textContent only. */
(function () {
  "use strict";

  document.getElementById("btn-c2pa-inspect").addEventListener("click", async function () {
    const output = document.getElementById("c2pa-output");
    const file = document.getElementById("c2pa-file").files[0];
    if (!file) {
      output.textContent = "Choose a file first.";
      return;
    }
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      let bin = "";
      for (let i = 0; i < bytes.length; i += 32768) {
        bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 32768));
      }
      const metaRes = await fetch("/api/bootstrap-meta");
      if (!metaRes.ok) {
        output.textContent = "Bootstrap metadata unavailable (HTTP " + metaRes.status + ").";
        return;
      }
      const meta = await metaRes.json();
      const res = await fetch("/api/sandbox/c2pa-media", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CompliAhead-CSRF": meta.csrf_token,
          "X-Nomos-CSRF": meta.csrf_token
        },
        body: JSON.stringify({ filename: file.name, media_b64: window.btoa(bin) })
      });
      let payload = null;
      try {
        payload = await res.json();
      } catch (_) {
        payload = null;
      }
      if (!res.ok && !payload) {
        output.textContent = "C2PA inspection refused (HTTP " + res.status + ").";
        return;
      }
      output.textContent = JSON.stringify(payload, null, 2);
    } catch (err) {
      output.textContent = "C2PA inspection failed: " + String(err && err.message ? err.message : err);
    }
  });
})();
