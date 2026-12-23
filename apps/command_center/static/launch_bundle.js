(function () {
  "use strict";
  function node(tag, text, style) {
    const el = document.createElement(tag);
    el.textContent = text;
    el.className = style;
    if (tag === "button") el.type = "button";
    return el;
  }
  function controls(row, request, refresh, download, pause, paused) {
    const box = node("section", "", "launch-package");
    const info = row.bundle;
    const count = info.count + (info.count === 1 ? " file" : " files");
    const changed = info.swaps.length > 0;
    const title = paused ? "Originals kept" : info.remembered ? "Saved alternatives applied" : "Local launch package";
    box.append(node("strong", title + " · " + count, ""));
    if (!paused) {
      if (changed && !row.alternative) {
        for (const pair of info.swaps) box.append(node("p", pair.original + " → " + pair.replacement, "launch-wording"));
        for (const credit of info.credits) box.append(node("p", credit, "launch-wording"));
        box.append(node("p", "Check the creative fit. Original files stay unchanged.", "launch-note"));
      }
      box.append(node("p", "Includes media, destination text, applicable credits and a local check record. Review before sharing.", "launch-note"));
      box.append(download());
    }
    if (changed && (!paused || info.remembered)) {
      const button = node("button", info.remembered ? "Forget choices" : "Remember these choices", "btn-secondary");
      button.addEventListener("click", async () => {
        if (!button.isConnected || button.disabled) return;
        button.disabled = true;
        try {
          const value = await request(info.remembered ? "forget" : "remember");
          if (value.preview_only !== true || value.remembered !== !info.remembered) throw Error();
          refresh(true);
        } catch { refresh(false); }
      });
      box.append(button, node("p", "For these files and this destination in this project. Permissions are checked again each time.", "launch-note"));
    }
    if (changed && !row.alternative) {
      const toggle = node("button", paused ? "Restore alternatives" : "Undo alternatives", "btn-secondary");
      toggle.addEventListener("click", () => { if (toggle.isConnected) pause(!paused); });
      box.append(toggle);
    }
    return box;
  }
  function watch(read, changed, failed, visible) {
    let stopped = false, timer, busy = false;
    function schedule() {
      if (!stopped) timer = setTimeout(refresh, 30000);
    }
    async function refresh() {
      if (stopped || busy) return;
      clearTimeout(timer);
      if (!visible()) { schedule(); return; }
      busy = true;
      try {
        const value = await read();
        if (!stopped && visible()) changed(value);
      } catch {
        if (!stopped) failed();
      } finally { busy = false; schedule(); }
    }
    schedule();
    return {refresh, stop() { stopped = true; clearTimeout(timer); }};
  }
  window.CompliAheadBundles = {controls, watch};
})();
