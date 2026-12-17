"use strict";

/** Autopilot Binder and Staged Fix commands. Every action goes through the verified CLI runner. */
function createAutopilotCommands(vscode, runNomosCli, getRoot, getConfiguredPython, isWorkspaceTrusted) {
  const runAutopilot = async (args) => {
    const root = getRoot();
    if (!isWorkspaceTrusted() || !root) {
      vscode.window.showErrorMessage("CompliAhead: open a trusted workspace first.");
      return null;
    }
    const res = await runNomosCli(root, ["autopilot", ...args], getConfiguredPython());
    if (res.exitCode !== 0 || !res.parsed) {
      const detail = res.parsed && res.parsed.error ? res.parsed.error : res.stderr || `exit ${res.exitCode}`;
      vscode.window.showErrorMessage(`CompliAhead Autopilot: ${String(detail).slice(0, 300)}`);
      return null;
    }
    return res.parsed;
  };

  const showText = async (content, language) => {
    const doc = await vscode.workspace.openTextDocument({ content, language });
    await vscode.window.showTextDocument(doc, { preview: true });
  };

  const openAuditBinder = async () => {
    const summary = await runAutopilot(["binder"]);
    if (!summary) return;
    const items = (summary.binder_deliverables || []).map((d) => ({
      label: d.title || d.filename,
      description: d.standard || "",
      id: d.filename,
    }));
    const picked = await vscode.window.showQuickPick(items, { placeHolder: "Audit Binder document to inspect" });
    if (!picked) return;
    const doc = await runAutopilot(["binder", "--id", picked.id]);
    if (!doc) return;
    await showText(doc.text, "markdown");
    vscode.window.showInformationMessage(
      `${picked.id}: digest matches manifest ${doc.digest_matches_manifest}; Merkle proof verifies ${doc.merkle.proof_verifies}.`
    );
  };

  const reviewStagedFix = async () => {
    const summary = await runAutopilot(["binder"]);
    if (!summary) return;
    const items = (summary.staged_fixes || []).map((f) => ({
      label: f.title || f.fix_id,
      description: f.applied ? "Applied" : "Staged",
      id: f.fix_id,
    }));
    const picked = await vscode.window.showQuickPick(items, { placeHolder: "Staged fix to review" });
    if (!picked) return;
    const preview = await runAutopilot(["fix-preview", "--id", picked.id]);
    if (!preview) return;
    await showText(preview.unified_diff || "No difference from the applied copy.", "diff");
    if (preview.already_applied) return;
    const choice = await vscode.window.showWarningMessage(
      `Copy this fix to ${preview.writes_to}? Project source files are not modified.`,
      { modal: true },
      "Apply This Fix"
    );
    if (choice !== "Apply This Fix") return;
    const applied = await runAutopilot(["apply-fix", "--id", picked.id, "--sha", preview.staged_sha256]);
    if (applied) vscode.window.showInformationMessage(`Applied to ${applied.writes_to}.`);
  };

  const openOsLayer = async (preferDeepLink) => {
    const deepLink = "compliahead://studio?view=os-layer";
    const targetUrl = preferDeepLink === true ? deepLink : "http://localhost:8432/os-layer";
    let opened = false;
    if (vscode && vscode.env && typeof vscode.env.openExternal === "function" && vscode.Uri && typeof vscode.Uri.parse === "function") {
      opened = Boolean(await vscode.env.openExternal(vscode.Uri.parse(targetUrl)));
    }
    return { ok: true, opened_external: opened, target_url: targetUrl, deep_link: deepLink };
  };

  return { openAuditBinder, reviewStagedFix, openOsLayer };
}

module.exports = { createAutopilotCommands };
