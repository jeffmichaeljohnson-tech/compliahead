(function () {
  "use strict";
  const editors = {codex: "Codex", cursor: "Cursor", grok: "Grok", windsurf: "Windsurf", claude: "Claude", vscode: "VS Code", antigravity: "Antigravity"};
  const locations = {codex: "~/.codex/config.toml", cursor: "~/.cursor/mcp.json"};
  const messages = {
    configured: "Settings saved. Restart or reconnect the editor and run compliahead_readiness_status to verify it.",
    already_configured: "Matching settings already exist. Run compliahead_readiness_status in the editor.",
    removed: "The added settings were removed. Restart the editor to finish."
  };
  function element(tag, text, style) {
    const node = document.createElement(tag);
    node.textContent = text;
    if (style) node.className = style;
    return node;
  }
  function action(label, handler) {
    const button = element("button", label);
    button.type = "button";
    button.addEventListener("click", event => {
      event.stopPropagation();
      handler();
    });
    return button;
  }
  async function request(payload, current) {
    const options = {cache:"no-store", mode:"same-origin", redirect:"error", signal:AbortSignal.timeout(9000)};
    const meta = await fetch("/api/bootstrap-meta", options);
    if (!meta.ok) throw new Error();
    const token = (await meta.json()).csrf_token;
    if (!current() || !token || typeof token !== "string") throw new Error();
    const response = await fetch("/api/runtime-status", {...options, method:"POST",
      headers:{"Content-Type":"application/json","X-CompliAhead-CSRF":token}, body:JSON.stringify(payload)});
    if (!response.ok) throw new Error();
    return response.json();
  }
  window.CompliAheadEditors = function (dialog, content, status, back, manual) {
    const panel = element("section", "", "editor-setup");
    const active = () => dialog.open && panel.isConnected;
    content.replaceChildren(panel);
    function manualSetup(editor) {
      if (editor) {
        const host = document.getElementById("runtime-host");
        host.value = editor;
        host.dispatchEvent(new Event("change"));
      }
      manual();
    }
    function footer() {
      const actions = element("div", "", "guide-actions");
      actions.append(action("Back to guide", back), action("Manual settings", () => manualSetup()));
      return actions;
    }
    function retry() {
      if (!active()) return;
      status.textContent = "Couldn’t confirm editor settings. Refresh to check them or use manual setup.";
      panel.replaceChildren(action("Refresh editors", () => load()), footer());
    }
    async function apply(row) {
      panel.replaceChildren();
      status.textContent = "Checking current settings…";
      try {
        const result = await request({...row, confirmed:true}, active);
        if (result.editor !== row.editor || !Object.hasOwn(messages, result.status)) throw new Error();
        if (active()) await load(messages[result.status]);
      } catch { retry(); }
    }
    function review({editor, action: op, revision}) {
      const name = editors[editor];
      const add = op === "connect";
      status.textContent = add ? "Connect " + name + " to this project?" : "Undo setup for " + name + "?";
      const copy = element("p", add ?
        "Studio will read your user settings and add a local MCP entry for this project. The entry is visible across the editor, even in other projects. It uses your installed Python and this project’s path." :
        "Studio will remove its addition only if the settings are unchanged. This leaves the project and installed runtime in place.");
      const file = element("code", locations[editor]);
      const note = element("p", "Undo is available in this Studio session while the file stays unchanged. Publishing hooks are separate.");
      const confirm = action((add ? "Save settings for " : "Remove settings for ") + name,
        () => apply({editor, action:op, revision}));
      confirm.className = "guide-next";
      const cancel = action("Cancel", () => load());
      panel.replaceChildren(copy, file, note, confirm, cancel);
      cancel.focus();
    }
    async function load(message) {
      panel.replaceChildren();
      status.textContent = "Looking for local editor folders…";
      try {
        const {editors: rows} = await request({action:"editors"}, active);
        if (!active()) return;
        if (!Array.isArray(rows) || rows.length !== 4 || new Set(rows.map(row => row.editor)).size !== 4) throw new Error();
        status.textContent = message || "Connect an editor";
        panel.append(element("p", "A local folder helps identify an editor. It doesn’t confirm a working connection."));
        for (const row of rows.sort((a,b) => Number(b.detected) - Number(a.detected))) {
          if (!Object.hasOwn(editors, row.editor)) throw new Error();
          const name = editors[row.editor];
          const group = element("div", "", "editor-option");
          const label = element("div", "");
          label.append(element("strong", name), element("small", row.detected ? "Folder found" : "Folder not found"));
          const auto = Object.hasOwn(locations, row.editor) && ["connect","disconnect"].includes(row.action);
          const button = auto ? action((row.action === "connect" ? "Review " : "Undo ") + name, () => review(row)) :
            action("Set up " + name, () => manualSetup(row.editor));
          group.append(label, button);
          panel.append(group);
        }
        panel.append(footer());
      } catch { retry(); }
    }
    void load();
  };
}());
