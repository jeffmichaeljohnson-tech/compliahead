"""
Nomos-42 Enterprise Hyperscaler Agent Gateways (`hyperscaler_gateways.py`):
1. Microsoft M365 Copilot Declarative Agent & Teams Adaptive Card v1.5 Step-Up Renderer.
2. Google Cloud Vertex AI / Gemini Extension Action Handler.
3. Amazon Bedrock Agent Action Group Envelope Handler + Deterministic AWS Cedar Policy Evaluator.
"""

from __future__ import annotations

import hashlib
import json
import math
import posixpath
import re
from pathlib import Path
from typing import Any

from engine import ScanContext, WORKSPACE_ROOT
from engine.exporters import EvidenceExporter
from engine.integrity_ledger import IMMUTABLE_PROTECTED_PREFIXES, PersistentWormLedgerFIM
from engine.ledger_verify import is_immutable_protected_path as _ledger_is_immutable_protected_path
from engine.policy_gate import PolicyGate

ALLOWED_CEDAR_ACTIONS: frozenset[str] = frozenset(
    {"ModifyFile", "DelegateSubagent", "ApproveStepUpTicket", "ExecuteGovernedTool", "ReadGovernanceStatus"}
)
_HEX64_RE: re.Pattern[str] = re.compile(r"[0-9a-f]{64}")


def normalize_cedar_target_path(target_path: str) -> tuple[str, bool]:
    """Normalize a Cedar resource path (backslash-, `./`-, and leading-`/`-safe) and flag `..` traversal."""
    raw_tp = str(target_path or "").replace("\\", "/")
    if not raw_tp:
        return "", False
    traversal = ".." in raw_tp.split("/")
    norm_tp = posixpath.normpath(raw_tp)
    if norm_tp == ".." or norm_tp.startswith("../") or norm_tp.startswith("/../"):
        traversal = True
    while norm_tp.startswith("./"):
        norm_tp = norm_tp[2:]
    norm_tp = norm_tp.lstrip("/")
    return ("" if norm_tp == "." else norm_tp), traversal


def is_immutable_protected_path(norm_tp: str) -> bool:
    """Match exact file entries, directory prefixes, and `**/` suffixes via `engine.ledger_verify`."""
    return bool(norm_tp) and _ledger_is_immutable_protected_path(norm_tp, IMMUTABLE_PROTECTED_PREFIXES)


class HyperscalerAgentGateways:
    """Unified runtime adapter for M365 Copilot, Google Vertex AI Extensions, and Amazon Bedrock/Cedar."""

    def __init__(self, workspace_root: Path | None = None) -> None:
        self.workspace_root = Path(workspace_root or WORKSPACE_ROOT).resolve()
        self.ledger = PersistentWormLedgerFIM(self.workspace_root)
        self.gate = PolicyGate(self.workspace_root, self.ledger)
        self.base_dir = Path(__file__).resolve().parent

    def build_m365_adaptive_card(
        self,
        *,
        ticket_id: str,
        profile: str,
        diff_sha256: str,
        semantic_target: str,
    ) -> dict[str, Any]:
        """Render a populated Microsoft Teams Adaptive Card v1.5 for consequential step-up review."""
        template_raw = (self.base_dir / "adaptive_card.json").read_text(encoding="utf-8")
        replacements = {
            "${ticket_id}": ticket_id,
            "${profile}": profile,
            "${diff_sha256}": diff_sha256,
            "${semantic_target}": semantic_target,
        }
        rendered = template_raw
        for placeholder, val in replacements.items():
            escaped_json_str = json.dumps(str(val))[1:-1]
            rendered = rendered.replace(placeholder, escaped_json_str)
        return json.loads(rendered)

    def handle_vertex_extension_call(self, operation_id: str, parameters: dict[str, Any]) -> dict[str, Any]:
        """Execute a Vertex AI / Gemini Extension OpenAPI operation against local Nomos-42."""
        if operation_id in ("getNomosLedgerStatus", "getNomosGovernanceStatus"):
            alerts = self.ledger.verify_and_self_heal(auto_restore=False, fast_path=True)
            return {
                "status": "CLEAN" if not alerts else "DRIFT_DETECTED",
                "profile": self.gate.get_active_profile(),
                "alerts": alerts,
            }
        if operation_id == "evaluateNomosPolicyScan":
            ctx = ScanContext(
                action_type="VERTEX_EXTENSION_SCAN",
                tool_name=str(parameters.get("tool_name", "vertex_tool")),
                target_path=str(parameters.get("target_path", "")),
                content_text=str(parameters.get("content_text", "")),
                actor_id="google:vertex-extension",
                vendor_model="google/gemini",
                delegation_depth=int(parameters.get("delegation_depth", 0)),
                metadata=dict(parameters.get("metadata") or {}),
            )
            dec = self.gate.evaluate_context(ctx)
            tkt = ""
            if dec.requires_stepup:
                d_hash = hashlib.sha256(f"{ctx.tool_name}|{ctx.content_text}".encode("utf-8")).hexdigest()
                tkt = self.ledger.spool_stepup_ticket(dec.stepup_reason, d_hash, dec.semantic_target)
            return {
                "allowed": dec.allowed,
                "requires_stepup": dec.requires_stepup,
                "profile": dec.profile,
                "conformity_banner": dec.conformity_banner,
                "stepup_ticket_id": tkt,
                "findings": [f.__dict__ for f in dec.findings],
            }
        if operation_id == "exportComplianceEvidence":
            fmt = str(parameters.get("format", "oscal") or "oscal")
            return EvidenceExporter(self.workspace_root).export_artifact(fmt)
        if operation_id == "spoolHumanStepUpTicket":
            summary = str(parameters.get("action_summary", "Consequential Vertex action"))[:256]
            target = str(parameters.get("semantic_target", "consequential-action"))[:128]
            raw_diff = str(parameters.get("diff_sha256", "")).strip().lower()
            diff_sha = raw_diff if _HEX64_RE.fullmatch(raw_diff) else hashlib.sha256(f"{summary}|{target}".encode("utf-8")).hexdigest()
            tkt_id = self.ledger.spool_stepup_ticket(summary, diff_sha, target)
            return {"status": "SPOOLED", "ticket_id": tkt_id, "diff_sha256": diff_sha, "semantic_target": target}
        raise ValueError(f"Unsupported Vertex operationId: {operation_id}")

    @staticmethod
    def evaluate_cedar_guardrail(
        action: str,
        *,
        target_path: str = "",
        delegation_depth: int = 0,
        token_amplification_ratio: float = 1.0,
        obo_principal_bound: bool = True,
        human_dwell_ms: float = 1500.0,
        semantic_target_matched: bool = True,
        critical_findings_count: int = 0,
        high_findings_count: int = 0,
        owner_stepup_approved: bool = False,
    ) -> dict[str, Any]:
        """Deterministic evaluator enforcing exact semantics of `bedrock_cedar_policies.cedar`."""
        reasons: list[str] = []
        if action not in ALLOWED_CEDAR_ACTIONS:
            reasons.append(f"CEDAR_FORBID_UNKNOWN_ACTION:{action}")
        norm_tp, traversal = normalize_cedar_target_path(target_path)
        if traversal:
            reasons.append("CEDAR_FORBID_PATH_TRAVERSAL")
        is_protected = is_immutable_protected_path(norm_tp)
        if action == "ModifyFile" and is_protected and not owner_stepup_approved:
            reasons.append("CEDAR_FORBID_IMMUTABLE_PROTECTED_PREFIX")
        if action == "DelegateSubagent":
            if isinstance(delegation_depth, bool) or isinstance(token_amplification_ratio, bool):
                reasons.append("CEDAR_FORBID_UNBOUNDED_OR_CONFUSED_DELEGATION")
            else:
                amp_ok = math.isfinite(token_amplification_ratio) and int(round(token_amplification_ratio * 100)) <= 400
                if delegation_depth > 3 or not amp_ok or not obo_principal_bound:
                    reasons.append("CEDAR_FORBID_UNBOUNDED_OR_CONFUSED_DELEGATION")
        if action == "ApproveStepUpTicket":
            if isinstance(human_dwell_ms, bool) or not math.isfinite(human_dwell_ms) or human_dwell_ms < 1500.0 or not semantic_target_matched:
                reasons.append("CEDAR_FORBID_RUBBER_STAMP_APPROVAL")
        if action == "ExecuteGovernedTool":
            if critical_findings_count > 0:
                reasons.append("CEDAR_FORBID_CRITICAL_FINDING")
            elif high_findings_count > 0 and not owner_stepup_approved:
                reasons.append("CEDAR_FORBID_UNAPPROVED_HIGH_FINDING")

        decision = "ALLOW" if not reasons else "DENY"
        return {"decision": decision, "action": action, "reasons": reasons}

    def handle_bedrock_action_group(self, event: dict[str, Any]) -> dict[str, Any]:
        """Process an Amazon Bedrock Agent Action Group Lambda invocation envelope."""
        action_group = str(event.get("actionGroup", "NomosGovernanceGroup"))
        api_path = str(event.get("apiPath", "/v1/scan"))
        http_method = str(event.get("httpMethod", "POST")).upper()
        props = {
            p["name"]: p["value"]
            for p in event.get("requestBody", {}).get("content", {}).get("application/json", {}).get("properties", [])
            if isinstance(p, dict) and "name" in p and "value" in p
        }
        ctx = ScanContext(
            action_type="BEDROCK_ACTION_GROUP",
            tool_name=f"{action_group}:{api_path}",
            target_path=str(props.get("target_path", "")),
            content_text=str(props.get("content_text", "")),
            actor_id="aws:bedrock-agent",
            vendor_model="aws/bedrock",
        )
        dec = self.gate.evaluate_context(ctx)
        crit_cnt = sum(1 for f in dec.findings if f.severity == "CRITICAL")
        high_cnt = sum(1 for f in dec.findings if f.severity == "HIGH")
        stepup_tkt = str(props.get("stepup_ticket_id", "")).strip()
        diff_hash = hashlib.sha256(f"{ctx.tool_name}|{ctx.target_path}|{ctx.content_text}".encode("utf-8")).hexdigest()
        verified_stepup = bool(stepup_tkt) and self.ledger.is_ticket_approved(stepup_tkt, diff_hash)
        cedar = self.evaluate_cedar_guardrail(
            "ExecuteGovernedTool",
            target_path=ctx.target_path,
            critical_findings_count=crit_cnt,
            high_findings_count=high_cnt,
            owner_stepup_approved=verified_stepup,
        )
        body = {
            "allowed": dec.allowed and cedar["decision"] == "ALLOW",
            "cedar_decision": cedar["decision"],
            "cedar_reasons": cedar["reasons"],
            "requires_stepup": dec.requires_stepup,
            "profile": dec.profile,
            "finding_codes": [f.code for f in dec.findings],
        }
        return {
            "messageVersion": "1.0",
            "response": {
                "actionGroup": action_group,
                "apiPath": api_path,
                "httpMethod": http_method,
                "httpStatusCode": 200 if body["allowed"] else 403,
                "responseBody": {"application/json": {"body": json.dumps(body, sort_keys=True)}},
            },
        }
