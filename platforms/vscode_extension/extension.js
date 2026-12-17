"use strict";

const path = require("path");
const childProcess = require("child_process");
const { CompliAheadStudioViewProvider: BaseStudioViewProvider } = require("./webview_provider");
const {
  isSafeString,
  resolvePythonBinary,
  resolveCliBinary,
  buildCliInvocation,
} = require("./cli_runner");
const { createComplianceChatHandler } = require("./chat_participant");
const { createAutopilotCommands } = require("./autopilot_commands");

const EXEC_TIMEOUT_MS = 10000;
const EXEC_MAX_BUFFER_BYTES = 1048576;

function buildCleanSubprocEnv(workspaceFolder) {
  const clean = {
    PATH: process.env.PATH || "/usr/bin:/bin:/usr/sbin:/sbin",
    HOME: process.env.HOME || "",
    LANG: process.env.LANG || "C.UTF-8",
    PYTHONSAFEPATH: "1",
    PYTHONNOUSERSITE: "1",
    PYTHONUTF8: "1",
    COMPLIAHEAD_ROOT: workspaceFolder,
  };
  for (const envKey of ["USERPROFILE", "LOCALAPPDATA", "XDG_DATA_HOME", "SYSTEMROOT", "SystemRoot", "COMSPEC"]) {
    if (isSafeString(process.env[envKey], 512)) {
      clean[envKey] = process.env[envKey];
    }
  }
  return clean;
}

function parseJsonStreams(stdout, stderr) {
  for (const raw of [stdout, stderr]) {
    const trimmed = String(raw || "").trim();
    if (!trimmed) {
      continue;
    }
    try {
      const obj = JSON.parse(trimmed);
      if (obj && typeof obj === "object") {
        return obj;
      }
    } catch (_) {
      // continue to fallback stream
    }
  }
  return null;
}

function runNomosCli(workspaceFolder, args, configuredPython) {
  return new Promise((resolve) => {
    if (!isSafeString(workspaceFolder, 4096) || !path.isAbsolute(workspaceFolder) || !Array.isArray(args)) {
      resolve({ exitCode: 2, parsed: null, stderr: "INVALID_WORKSPACE_OR_ARGS" });
      return;
    }
    const safeArgs = [];
    for (const arg of args) {
      const s = String(arg);
      if (s.includes("\0") || s.length > 4096) {
        resolve({ exitCode: 2, parsed: null, stderr: "INVALID_CLI_ARGUMENT" });
        return;
      }
      safeArgs.push(s);
    }
    const invocation = buildCliInvocation(configuredPython, workspaceFolder);
    if (!invocation) {
      resolve({ exitCode: 2, parsed: null, stderr: "MISSING_VERIFIED_PYTHON_OR_CLI_BINARY" });
      return;
    }
    childProcess.execFile(
      invocation.file,
      [...invocation.prefixArgs, ...safeArgs],
      {
        cwd: workspaceFolder,
        env: buildCleanSubprocEnv(workspaceFolder),
        shell: false,
        timeout: EXEC_TIMEOUT_MS,
        maxBuffer: EXEC_MAX_BUFFER_BYTES,
        windowsHide: true,
      },
      (err, stdout, stderr) => {
        const parsed = parseJsonStreams(stdout, stderr);
        resolve({
          exitCode: err && typeof err.code === "number" ? err.code : (err ? 1 : 0),
          parsed,
          stderr: String(stderr || ""),
        });
      }
    );
  });
}

class CompliAheadStudioViewProvider extends BaseStudioViewProvider {
  constructor(extensionPath, getRootFn, vscodeApi, getConfiguredPythonFn) {
    super(extensionPath, getRootFn, vscodeApi, getConfiguredPythonFn, runNomosCli, isSafeString);
  }
}

const handleComplianceChatRequest = createComplianceChatHandler(runNomosCli, isSafeString);

function mapSeverity(vscodeApi, nomosSeverity) {
  if (nomosSeverity === "CRITICAL" || nomosSeverity === "HIGH") {
    return vscodeApi.DiagnosticSeverity.Error;
  }
  if (nomosSeverity === "WARN") {
    return vscodeApi.DiagnosticSeverity.Warning;
  }
  return vscodeApi.DiagnosticSeverity.Information;
}

function activate(context) {
  const vscode = require("vscode");
  const diagnostics = vscode.languages.createDiagnosticCollection("compliahead");
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  statusBar.text = "$(shield) CompliAhead: Checking...";
  statusBar.command = "compliahead.verifyWorkspaceIntegrity";
  statusBar.show();

  const isWorkspaceTrusted = () => (typeof vscode.workspace.isTrusted === "boolean" ? vscode.workspace.isTrusted : true);
  const getRoot = () => {
    const folders = vscode.workspace.workspaceFolders;
    return folders && folders.length > 0 ? folders[0].uri.fsPath : "";
  };
  const getConfiguredPython = () =>
    vscode.workspace && typeof vscode.workspace.getConfiguration === "function"
      ? vscode.workspace.getConfiguration("compliahead").get("pythonPath") || ""
      : "";
  const isScanOnSaveEnabled = () =>
    vscode.workspace && typeof vscode.workspace.getConfiguration === "function"
      ? Boolean(vscode.workspace.getConfiguration("compliahead").get("scanOnSave", true))
      : true;

  async function refreshStatus() {
    if (!isWorkspaceTrusted()) {
      statusBar.text = "$(shield) CompliAhead: Untrusted Workspace";
      return;
    }
    const root = getRoot();
    if (!root) {
      return;
    }
    const res = await runNomosCli(root, ["status"], getConfiguredPython());
    statusBar.text =
      res.parsed && res.parsed.status === "CLEAN"
        ? `$(verified) CompliAhead [${String(res.parsed.profile || "shield").toUpperCase()}]`
        : "$(warning) CompliAhead: DRIFT / REVIEW";
  }

  async function scanDocument(doc) {
    const root = getRoot();
    if (!isWorkspaceTrusted() || !root || !doc || doc.uri.scheme !== "file" || !isSafeString(doc.uri.fsPath, 4096)) {
      return;
    }
    const res = await runNomosCli(root, ["scan", "--", doc.uri.fsPath], getConfiguredPython());
    if (!res.parsed || !Array.isArray(res.parsed.findings)) {
      return;
    }
    const items = res.parsed.findings.map((f) => {
      const diag = new vscode.Diagnostic(
        new vscode.Range(0, 0, 0, 80),
        `[${f.code}] ${f.message} — ${f.remediation || ""}`,
        mapSeverity(vscode, f.severity)
      );
      diag.source = "CompliAhead";
      return diag;
    });
    diagnostics.set(doc.uri, items);
  }

  const runPublishGateCommand = async () => {
    const root = getRoot();
    if (!isWorkspaceTrusted() || !root) {
      return;
    }
    const res = await runNomosCli(root, ["publish-check"], getConfiguredPython());
    vscode.window.showInformationMessage(
      res.exitCode !== 0
        ? `Publish Gate Blocked: ${res.stderr || JSON.stringify(res.parsed || {})}`
        : "CompliAhead Publish Gate: READY"
    );
  };

  const launchQuestionnaireCommand = () => {
    const root = getRoot();
    if (!isWorkspaceTrusted() || !root) {
      return;
    }
    const invocation = buildCliInvocation(getConfiguredPython(), root);
    if (!invocation) {
      return;
    }
    vscode.window
      .createTerminal({
        name: "CompliAhead Questionnaire",
        shellPath: invocation.file,
        shellArgs: [...invocation.prefixArgs, "questionnaire"],
        cwd: root,
        env: buildCleanSubprocEnv(root),
      })
      .show();
  };

  const scanActiveCommand = () =>
    vscode.window.activeTextEditor ? scanDocument(vscode.window.activeTextEditor.document) : undefined;

  const vetBrandCommand = async () => {
    const root = getRoot();
    if (!isWorkspaceTrusted() || !root || typeof vscode.window.showInputBox !== "function") {
      return;
    }
    const candidate = await vscode.window.showInputBox({ prompt: "Enter candidate app or brand name to vet" });
    if (!isSafeString(candidate, 80)) {
      return;
    }
    const res = await runNomosCli(root, ["trademark", "--", candidate], getConfiguredPython());
    vscode.window.showInformationMessage(
      res.parsed && res.parsed.cleared ? `Brand '${candidate}': CLEARED` : `Brand '${candidate}': CONFLICT IDENTIFIED`
    );
  };

  const autopilot = createAutopilotCommands(vscode, runNomosCli, getRoot, getConfiguredPython, isWorkspaceTrusted);

  context.subscriptions.push(
    diagnostics,
    statusBar,
    vscode.workspace.onDidSaveTextDocument((doc) => {
      if (isScanOnSaveEnabled()) {
        scanDocument(doc);
      }
    }),
    vscode.commands.registerCommand("nomos42.scanActiveFile", scanActiveCommand),
    vscode.commands.registerCommand("compliahead.scanActiveFile", scanActiveCommand),
    vscode.commands.registerCommand("nomos42.verifyWorkspaceIntegrity", refreshStatus),
    vscode.commands.registerCommand("compliahead.verifyWorkspaceIntegrity", refreshStatus),
    vscode.commands.registerCommand("nomos42.checkPublishReadiness", runPublishGateCommand),
    vscode.commands.registerCommand("compliahead.checkPublishReadiness", runPublishGateCommand),
    vscode.commands.registerCommand("nomos42.launchQuestionnaire", launchQuestionnaireCommand),
    vscode.commands.registerCommand("compliahead.launchQuestionnaire", launchQuestionnaireCommand),
    vscode.commands.registerCommand("compliahead.vetBrandName", vetBrandCommand),
    vscode.commands.registerCommand("compliahead.openAuditBinder", autopilot.openAuditBinder),
    vscode.commands.registerCommand("compliahead.reviewStagedFix", autopilot.reviewStagedFix),
    vscode.commands.registerCommand("compliahead.openOsLayer", autopilot.openOsLayer)
  );

  if (typeof vscode.workspace.onDidCloseTextDocument === "function") {
    context.subscriptions.push(vscode.workspace.onDidCloseTextDocument((doc) => diagnostics.delete(doc.uri)));
  }
  if (typeof vscode.workspace.onDidGrantWorkspaceTrust === "function") {
    context.subscriptions.push(vscode.workspace.onDidGrantWorkspaceTrust(() => refreshStatus()));
  }

  const extPath = (context && context.extensionPath) || __dirname;
  if (vscode.window && typeof vscode.window.registerWebviewViewProvider === "function") {
    const provider = new CompliAheadStudioViewProvider(extPath, getRoot, vscode, getConfiguredPython);
    context.subscriptions.push(vscode.window.registerWebviewViewProvider("compliahead.studioView", provider));
  }
  if (vscode.chat && typeof vscode.chat.createChatParticipant === "function") {
    context.subscriptions.push(
      vscode.chat.createChatParticipant("compliahead.compliance-gate", (req, chatCtx, stream, token) =>
        handleComplianceChatRequest(req, chatCtx, stream, token, getRoot(), getConfiguredPython(), isWorkspaceTrusted())
      )
    );
  }
  refreshStatus();
}

function deactivate() {}

module.exports = {
  activate,
  deactivate,
  runNomosCli,
  resolvePythonBinary,
  resolveCliBinary,
  isSafeString,
  CompliAheadStudioViewProvider,
  handleComplianceChatRequest,
};
