"use strict";

function createComplianceChatHandler(runCliFn, isSafeStringFn) {
  return async function handleComplianceChatRequest(
    request,
    _chatContext,
    stream,
    _token,
    workspaceRoot,
    configuredPython,
    isTrusted = true
  ) {
    if (!isTrusted || !workspaceRoot) {
      stream.markdown("Open a trusted workspace folder to run CompliAhead checks.");
      return { metadata: { command: "untrusted_or_missing_workspace", ok: false } };
    }
    const cmd = request && typeof request.command === "string" ? request.command : "";
    const promptText = request && typeof request.prompt === "string" ? request.prompt.trim() : "";

    if (cmd === "trademark") {
      const candidate = promptText.slice(0, 80);
      if (!isSafeStringFn(candidate, 80)) {
        stream.markdown(
          "Provide a valid candidate brand name (1-80 safe characters), e.g. `@compliance /trademark Zephyr`."
        );
        return { metadata: { command: "trademark", ok: false } };
      }
      const safeLabel = candidate.replace(/[`\r\n]/g, "");
      const res = await runCliFn(workspaceRoot, ["trademark", "--", candidate], configuredPython);
      const data = res.parsed || { error: res.stderr || "CLI_EXECUTION_FAILED" };
      const findingsCount = Array.isArray(data.findings) ? data.findings.length : 0;
      stream.markdown(
        `### Brand Clearance: \`${safeLabel}\`\n` +
          `- **Cleared:** \`${Boolean(data.cleared)}\`\n` +
          `- **Engine Mode:** \`${String(data.engine_mode || "Mode_B_pure_stdlib")}\` (\`${findingsCount}\` conflicts)\n` +
          "```json\n" +
          JSON.stringify(data, null, 2) +
          "\n```"
      );
      return { metadata: { command: "trademark", ok: Boolean(data.cleared) } };
    }

    if (cmd === "check") {
      const res = await runCliFn(workspaceRoot, ["status"], configuredPython);
      const data = res.parsed || { error: res.stderr || "CLI_EXECUTION_FAILED" };
      stream.markdown(
        `### WORM Integrity Status: \`${data.status || "UNKNOWN"}\`\n` +
          "```json\n" +
          JSON.stringify(data, null, 2) +
          "\n```"
      );
      return { metadata: { command: "check", ok: data.status === "CLEAN" } };
    }

    const res = await runCliFn(workspaceRoot, ["publish-check"], configuredPython);
    const data = res.parsed || { error: res.stderr || "CLI_EXECUTION_FAILED" };
    stream.markdown(
      `### CompliAhead 7-Gate Readiness: \`${res.exitCode === 0 ? "READY" : "BLOCKED"}\`\n` +
        "```json\n" +
        JSON.stringify(data, null, 2) +
        "\n```"
    );
    return { metadata: { command: cmd || "gaps", ok: res.exitCode === 0 } };
  };
}

module.exports = { createComplianceChatHandler };
