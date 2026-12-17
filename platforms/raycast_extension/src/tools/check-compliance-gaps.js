"use strict";

const { checkComplianceGaps, execCliJson } = require("../check-compliance");

/**
 * @typedef {Object} Input
 * @property {string} [workspaceRoot] Optional absolute path to target workspace directory.
 */

/**
 * Evaluate workspace compliance gaps across ISO 42001, EU AI Act, GDPR, and NIST AI RMF.
 * @param {Input} input
 */
async function checkComplianceGapsTool(input) {
  const params = input && typeof input === "object" ? input : {};
  const workspaceRoot = typeof params.workspaceRoot === "string" && params.workspaceRoot.trim()
    ? params.workspaceRoot.trim()
    : process.cwd();

  const [pubRes, statusRes] = await Promise.all([
    checkComplianceGaps(workspaceRoot),
    execCliJson(workspaceRoot, ["status"]),
  ]);
  const pubData = pubRes.data && typeof pubRes.data === "object" ? pubRes.data : {};
  const statusData = statusRes.data && typeof statusRes.data === "object" ? statusRes.data : {};

  return {
    ready: Boolean(pubRes.ready),
    worm_status: String(statusData.status || "UNKNOWN"),
    active_profile: String(statusData.profile || "shield"),
    readiness_score_pct: Number(pubData.readiness_score_pct ?? (pubRes.ready ? 100.0 : 0.0)),
    blocking_reasons: Array.isArray(pubData.blocking_reasons) ? pubData.blocking_reasons : [],
    remediations: Array.isArray(pubData.remediations) ? pubData.remediations : [],
    error: pubRes.error || statusRes.error || null,
  };
}

module.exports = {
  checkComplianceGapsTool,
  default: checkComplianceGapsTool,
};
