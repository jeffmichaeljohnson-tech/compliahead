/**
 * CompliAhead View 3 wiring (`studio_wiring.js`): Tab 3 Shield Lab and the Tab 5 postMessage
 * JSON-RPC 2.0 bridge to `/api/mcp-jsonrpc`. Text is written with textContent only.
 */
(function () {
  "use strict";

  let csrf = "";
  let labLoaded = false;

  function byId(id) { return document.getElementById(id); }

  async function post(route, payload) {
    if (!csrf) {
      const meta = await (await fetch("/api/bootstrap-meta")).json();
      csrf = meta.csrf_token || "";
    }
    const res = await fetch(route, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CompliAhead-CSRF": csrf, "X-Nomos-CSRF": csrf },
      body: JSON.stringify(payload)
    });
    if (res.status === 204) return { status: 204, data: null };
    return { status: res.status, data: await res.json() };
  }

  function buildShieldRow(item) {
    const row = document.createElement("div");
    row.className = "binder-row shield-lab-row";
    row.setAttribute("data-shield-row", item.name);

    const left = document.createElement("div");
    const title = document.createElement("div");
    title.className = "binder-row-title";
    title.textContent = item.name;
    const meta = document.createElement("div");
    meta.className = "binder-row-meta";
    meta.textContent = item.runnable ? item.doc : item.not_runnable_reason;
    left.appendChild(title);
    left.appendChild(meta);
    row.appendChild(left);

    if (item.runnable) {
      const btn = document.createElement("button");
      btn.className = "btn-secondary";
      btn.type = "button";
      btn.textContent = "Run";
      btn.setAttribute("data-shield-run", item.name);
      btn.setAttribute("data-shield-editable", item.editable ? "true" : "false");
      btn.setAttribute("data-shield-sample", JSON.stringify(item.sample_args));
      row.appendChild(btn);
    } else {
      const badge = document.createElement("span");
      badge.className = "badge badge-warn";
      badge.textContent = "Not directly runnable";
      row.appendChild(badge);
    }
    return row;
  }

  async function loadShieldLab() {
    const list = byId("shield-lab-list");
    if (!list || labLoaded) return;
    labLoaded = true;
    const data = await (await fetch("/api/shield-lab")).json();
    while (list.firstChild) list.removeChild(list.firstChild);
    data.shields.forEach(function (item) { list.appendChild(buildShieldRow(item)); });
    const count = byId("shield-lab-count");
    if (count) count.textContent = data.runnable_count + " runnable of " + data.count + " exported callables";
    const scope = byId("shield-lab-scope");
    if (scope) scope.textContent = data.result_scope;
    const shieldsGrid = byId("solopreneur-shields-grid");
    if (shieldsGrid && !shieldsGrid.children.length) {
      try {
        const res = await post("/api/shield-studio", { candidate_brand: "CompliAhead" });
        const rows = res.data && res.data.solopreneur_shields && res.data.solopreneur_shields.shields;
        if (Array.isArray(rows)) {
          rows.forEach(function (s) {
            const card = document.createElement("div");
            card.className = "card shield-mini-card";
            const t = document.createElement("div");
            t.className = "shield-mini-title";
            t.textContent = String(s.shield || "").toUpperCase();
            const st = document.createElement("div");
            st.className = "shield-mini-status";
            st.textContent = s.status || "PROTECTED";
            card.appendChild(t);
            card.appendChild(st);
            shieldsGrid.appendChild(card);
          });
        }
      } catch (_) {}
    }
  }

  async function runShield(btn) {
    const name = btn.getAttribute("data-shield-run");
    const output = byId("shield-lab-output");
    const argsInput = byId("shield-lab-args");
    const selected = byId("shield-lab-selected");
    const isSameShield = selected && selected.textContent === name;
    const editable = btn.getAttribute("data-shield-editable") === "true";
    let args = null;
    if (isSameShield && editable && argsInput && argsInput.value.trim()) {
      try {
        args = JSON.parse(argsInput.value);
      } catch (err) {
        if (output) output.textContent = "Arguments are not valid JSON: " + err.message;
        return;
      }
    }
    if (selected) selected.textContent = name;
    if (argsInput) {
      argsInput.disabled = !editable;
      if (!isSameShield) argsInput.value = editable ? btn.getAttribute("data-shield-sample") : "";
    }
    const out = await post("/api/shield-lab/run", { shield: name, args: args });
    if (output) output.textContent = JSON.stringify(out.data, null, 2);
    const row = btn.closest("[data-shield-row]");
    if (row) {
      row.classList.toggle("shield-run-ok", out.status === 200 && out.data.ok === true);
      row.classList.toggle("shield-run-error", !(out.status === 200 && out.data.ok === true));
    }
  }

  async function handleRpcMessage(ev) {
    const frame = byId("mcp-widget-embed");
    if (!frame || !frame.contentWindow || ev.source !== frame.contentWindow || ev.origin !== window.location.origin) return;
    const msg = ev.data;
    if (!msg || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") return;
    const log = byId("mcp-rpc-log");
    if (log) log.textContent = "-> " + JSON.stringify(msg) + "\n";
    if (msg.method === "ui/initialize") {
      const reply = {
        jsonrpc: "2.0",
        id: msg.id ?? null,
        result: {
          protocolVersion: "2025-03-26",
          hostCapabilities: { tools: true },
          hostInfo: { name: "CompliAhead Studio", version: "23.16.2" }
        }
      };
      if (log) log.textContent += "<- " + JSON.stringify(reply);
      ev.source.postMessage(reply, ev.origin);
      return;
    }
    if (msg.method.indexOf("ui/") === 0) {
      if (log) log.textContent += "<- not forwarded: host-side ui/ method";
      return;
    }
    const out = await post("/api/mcp-jsonrpc", msg);
    if (log) log.textContent += "<- HTTP " + out.status + " " + JSON.stringify(out.data, null, 2);
    if (out.data) ev.source.postMessage(out.data, ev.origin);
  }

  document.addEventListener("click", function (ev) {
    let el = ev.target;
    if (el && el.nodeType === 3) el = el.parentElement;
    if (!el || typeof el.closest !== "function") return;
    const run = el.closest("[data-shield-run]");
    if (run) {
      ev.preventDefault();
      runShield(run);
      return;
    }
    if (el.closest("#nav-tab-3")) {
      loadShieldLab();
    }
  });
  window.addEventListener("message", handleRpcMessage);

  function init() {
    const tab = byId("tab-shields");
    if (tab && tab.classList.contains("active")) loadShieldLab();
  }
  window.CompliAheadStudioWiring = { loadShieldLab: loadShieldLab };
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
