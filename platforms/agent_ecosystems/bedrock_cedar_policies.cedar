// Nomos-42 Deterministic AWS Cedar Guardrail Policies for Amazon Bedrock Automated Reasoning & AgentCore
// Enforces WORM path immutability, delegation depth <= 3, human dwell >= 1500ms, and step-up approval.
// Cedar is default-deny: every allowed action requires an explicit conditional `permit`, and every
// `forbid` overrides any matching `permit`. Semantics mirror `HyperscalerAgentGateways.evaluate_cedar_guardrail`.
// `resource.has_path_traversal` is true when the normalized target path contains a `..` segment.
// `context.token_amplification_ratio` is expressed as an integer percentage (ratio x 100).

forbid (
    principal,
    action,
    resource
)
when {
    resource.has_path_traversal == true
};

forbid (
    principal,
    action == Nomos::Action::"ModifyFile",
    resource
)
when {
    resource.is_immutable_protected_prefix == true &&
    context.owner_stepup_approved != true
};

permit (
    principal,
    action == Nomos::Action::"ModifyFile",
    resource
)
when {
    resource.is_immutable_protected_prefix != true ||
    context.owner_stepup_approved == true
};

forbid (
    principal,
    action == Nomos::Action::"DelegateSubagent",
    resource
)
when {
    context.delegation_depth > 3 ||
    context.token_amplification_ratio > 400 ||
    context.obo_principal_bound != true
};

permit (
    principal,
    action == Nomos::Action::"DelegateSubagent",
    resource
)
when {
    context.delegation_depth <= 3 &&
    context.token_amplification_ratio <= 400 &&
    context.obo_principal_bound == true
};

forbid (
    principal,
    action == Nomos::Action::"ApproveStepUpTicket",
    resource
)
when {
    context.human_dwell_ms < 1500 ||
    context.semantic_target_matched != true
};

permit (
    principal,
    action == Nomos::Action::"ApproveStepUpTicket",
    resource
)
when {
    context.human_dwell_ms >= 1500 &&
    context.semantic_target_matched == true
};

permit (
    principal,
    action == Nomos::Action::"ExecuteGovernedTool",
    resource
)
when {
    context.critical_findings_count == 0 &&
    (context.high_findings_count == 0 || context.owner_stepup_approved == true)
};

permit (
    principal,
    action == Nomos::Action::"ReadGovernanceStatus",
    resource
);
