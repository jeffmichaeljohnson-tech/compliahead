(function () {
  "use strict";
  // One local POST per explicit click. A review change during the request retires the button.
  function controls(make, title, send, current) {
    const section = make("div", "", "launch-bar");
    const note = make("span", "", "launch-note");
    note.setAttribute("role", "status");
    const audit = make("button", "Download audit ZIP", "btn-secondary");
    const drafts = title ? make("button", title, "btn-primary") : null;
    let busy = false;
    function bind(button, action, filename) {
      button.type = "button";
      const valid = () => button.isConnected && current() && !document.hidden;
      button.addEventListener("click", async () => {
        if (busy || !valid()) return;
        const prepared = window.CompliAheadPilot?.begin("download");
        busy = true;
        audit.disabled = true;
        if (drafts) drafts.disabled = true;
        note.textContent = "Checking current outputs…";
        try {
          const reply = await send(action);
          if (reply.headers.get("Content-Type") !== "application/zip" ||
              reply.headers.get("Content-Disposition") !== 'attachment; filename="' + filename + '"') {
            throw new Error();
          }
          const blob = await reply.blob();
          if (!blob.size || !valid()) throw new Error();
          const link = make("a");
          link.href = URL.createObjectURL(blob);
          link.download = filename;
          try { link.click(); }
          finally { setTimeout(() => URL.revokeObjectURL(link.href), 30000); }
          prepared?.();
          note.textContent = "Requested " + filename + ". Nothing was published.";
        } catch {
          if (valid()) note.textContent = "Couldn’t confirm this copy. Check selected outputs again or try individual drafts.";
        } finally {
          busy = false;
          audit.disabled = false;
          if (drafts) drafts.disabled = false;
        }
      });
      section.append(button);
    }
    if (drafts) bind(drafts, "drafts", "launch-drafts.zip");
    bind(audit, "audit", "launch-audit.zip");
    section.append(note);
    return section;
  }
  window.CompliAheadAuditPacket = {controls};
}());
