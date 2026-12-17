"use strict";

const { execCliJson, isValidInputString } = require("../check-compliance");

/**
 * @typedef {Object} Input
 * @property {string} candidateName Candidate app or brand name to vet across Class 9/42 IPA phonetics.
 * @property {string} [workspaceRoot] Optional absolute path to target workspace directory.
 */

/**
 * Vet candidate app or brand name for trademark, homoglyph, and Class 9/42 IPA phonetic conflicts.
 * @param {Input} input
 */
async function vetBrandNameTool(input) {
  const params = input && typeof input === "object" ? input : {};
  const candidateName = typeof params.candidateName === "string" ? params.candidateName.trim() : "";
  const workspaceRoot = typeof params.workspaceRoot === "string" && params.workspaceRoot.trim()
    ? params.workspaceRoot.trim()
    : process.cwd();

  if (!isValidInputString(candidateName, 80)) {
    return {
      cleared: false,
      candidate_name: "",
      error: "INVALID_CANDIDATE_BRAND_NAME",
      conflicts: [],
    };
  }

  const res = await execCliJson(workspaceRoot, ["trademark", "--", candidateName]);
  const payload = res.data && typeof res.data === "object" ? res.data : {};
  const conflicts = Array.isArray(payload.findings)
    ? payload.findings
    : (Array.isArray(payload.conflicts) ? payload.conflicts : []);
  return {
    cleared: Boolean(payload.cleared) && !payload.error,
    candidate_name: String(payload.candidate_name || candidateName),
    engine_mode: String(payload.engine_mode || "Mode_B_pure_stdlib"),
    conflicts,
    error: (!res.ok && !Array.isArray(payload.findings)) ? (res.error || "CLI_EXECUTION_FAILED") : null,
  };
}

module.exports = {
  vetBrandNameTool,
  default: vetBrandNameTool,
};
