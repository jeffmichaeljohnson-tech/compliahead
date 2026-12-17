"use strict";

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const STUDIO_STANDALONE_URL = "http://localhost:8432/";

class CompliAheadStudioViewProvider {
  constructor(extensionPath, getRootFn, vscodeApi, getConfiguredPythonFn, runCliFn, isSafeStringFn) {
    this.extensionPath = extensionPath;
    this.getRootFn = getRootFn;
    this.vscodeApi = vscodeApi;
    this.getConfiguredPythonFn = getConfiguredPythonFn || (() => "");
    this.runCliFn = runCliFn;
    this.isSafeStringFn = isSafeStringFn;
  }

  isTrusted() {
    if (this.vscodeApi && this.vscodeApi.workspace && typeof this.vscodeApi.workspace.isTrusted === "boolean") {
      return this.vscodeApi.workspace.isTrusted;
    }
    return true;
  }

  renderWebviewMarkup(webview) {
    const webviewDir = path.join(this.extensionPath, "webview");
    const templatePath = path.join(webviewDir, "studio.html");
    const rawTemplate = fs.readFileSync(templatePath, "utf8");
    const nonce = crypto.randomBytes(16).toString("base64");
    const cspSource = webview && typeof webview.cspSource === "string" ? webview.cspSource : "'self'";
    const toUri = (fileName) => {
      const fullPath = path.join(webviewDir, fileName);
      if (this.vscodeApi && this.vscodeApi.Uri && webview && typeof webview.asWebviewUri === "function") {
        return String(webview.asWebviewUri(this.vscodeApi.Uri.file(fullPath)));
      }
      return fileName;
    };
    return rawTemplate
      .replace(/__NONCE__/g, () => nonce)
      .replace(/__CSP_SOURCE__/g, () => cspSource)
      .replace(/__CSS_URI__/g, () => toUri("studio.css"))
      .replace(/__JS_URI__/g, () => toUri("studio.js"));
  }

  resolveWebviewView(webviewView) {
    const webviewDir = path.join(this.extensionPath, "webview");
    const localRoots =
      this.vscodeApi && this.vscodeApi.Uri ? [this.vscodeApi.Uri.file(webviewDir)] : [];
    webviewView.webview.options = {
      enableScripts: true,
      localResourceRoots: localRoots,
    };
    webviewView.webview.html = this.renderWebviewMarkup(webviewView.webview);
    if (typeof webviewView.webview.onDidReceiveMessage === "function") {
      webviewView.webview.onDidReceiveMessage(async (msg) => {
        if (!msg || typeof msg !== "object") {
          return;
        }
        if (msg.type === "openStudio") {
          if (this.vscodeApi && this.vscodeApi.env && this.vscodeApi.Uri) {
            await this.vscodeApi.env.openExternal(this.vscodeApi.Uri.parse(STUDIO_STANDALONE_URL));
          }
          return;
        }
        if (!this.isTrusted()) {
          webviewView.webview.postMessage({
            type: "telemetryResult",
            ok: false,
            badgeText: "UNTRUSTED WORKSPACE",
            payload: { error: "WORKSPACE_TRUST_REQUIRED" },
          });
          return;
        }
        const root = this.getRootFn();
        if (!root) {
          webviewView.webview.postMessage({
            type: "telemetryResult",
            ok: false,
            badgeText: "NO WORKSPACE",
            payload: { error: "OPEN_WORKSPACE_REQUIRED" },
          });
          return;
        }
        const pyPath = this.getConfiguredPythonFn();
        if (msg.type === "status") {
          const res = await this.runCliFn(root, ["status"], pyPath);
          const ok = Boolean(res.parsed && res.parsed.status === "CLEAN");
          webviewView.webview.postMessage({
            type: "telemetryResult",
            ok,
            badgeText: ok ? "WORM CLEAN" : "DRIFT DETECTED",
            payload: res.parsed || { stderr: res.stderr },
          });
        } else if (msg.type === "publishCheck") {
          const res = await this.runCliFn(root, ["publish-check"], pyPath);
          const ok = res.exitCode === 0;
          webviewView.webview.postMessage({
            type: "telemetryResult",
            ok,
            badgeText: ok ? "PUBLISH READY" : "GATE BLOCKED",
            payload: res.parsed || { stderr: res.stderr },
          });
        } else if (msg.type === "vetBrand") {
          const candidate = String(msg.candidate || "").trim();
          if (!this.isSafeStringFn(candidate, 80)) {
            webviewView.webview.postMessage({
              type: "telemetryResult",
              ok: false,
              badgeText: "INVALID INPUT",
              payload: { error: "INVALID_CANDIDATE_NAME" },
            });
            return;
          }
          const res = await this.runCliFn(root, ["trademark", "--", candidate], pyPath);
          const cleared = Boolean(res.parsed && res.parsed.cleared);
          webviewView.webview.postMessage({
            type: "telemetryResult",
            ok: cleared,
            badgeText: cleared ? "BRAND CLEARED" : "CONFLICT FLAGGED",
            payload: res.parsed || { stderr: res.stderr },
          });
        }
      });
    }
  }
}

module.exports = { CompliAheadStudioViewProvider, STUDIO_STANDALONE_URL };
