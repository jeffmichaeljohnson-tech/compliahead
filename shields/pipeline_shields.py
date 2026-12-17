"""
Nomos-42 Phase 6 Pillar 4: Solopreneur 6-Shield Suite (F26).

Covers:
- VoiceShield (TCPA / Cal. Penal Code § 632 two-party consent)
- FlowShield (n8n/Make/Zapier credential & PII scrubbing)
- VibeShield (CVE-2025-48757 missing RLS & service_role exposure)
- GrowthShield (FTC 16 CFR Part 465 synthetic review / UGC guard)
- AgencyShield (Moffatt v. Air Canada ungrounded commercial commitment prevention)
- SwarmShield (Multi-agent budget, recursion & spend circuit breakers)
"""

from __future__ import annotations

import copy
import math
import re
from dataclasses import dataclass
from typing import Any

from shields.redaction_primitives import SSN_RE

inferred_anger_or_yelling: bool = False

MAX_FLOW_SCRUB_DEPTH: int = 32

VOICE_DISCLOSURE_PREFIX = (
    "Notice: This call may be recorded and processed by an automated AI assistant. "
)
SQL_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/|--[^\r\n]*")
_SQL_IDENT_PART = r'(?:"([^"]+)"|\[([^\]]+)\]|`([^`]+)`|([a-zA-Z_][a-zA-Z0-9_]*))'
CREATE_TABLE_RE = re.compile(
    rf"CREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:{_SQL_IDENT_PART}\s*\.\s*)?{_SQL_IDENT_PART}",
    re.IGNORECASE,
)
ENABLE_RLS_RE = re.compile(
    rf"ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:{_SQL_IDENT_PART}\s*\.\s*)?{_SQL_IDENT_PART}\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY",
    re.IGNORECASE,
)
SERVICE_ROLE_EXPOSURE_RE = re.compile(
    r"(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_)?SUPABASE_SERVICE_ROLE(?:_KEY)?|service_role",
    re.IGNORECASE,
)
SENSITIVE_FLOW_EXPR_RE = re.compile(
    r"(\{\{[^}]*\b(?:ssn|tax_id|credit_card|api_key|apikey|secret|password|authorization|bearer)\b[^}]*\}\}"
    rf"|{SSN_RE.pattern}|Bearer\s+[A-Za-z0-9._\-]{{12,}}|(?:sk|rk)_[A-Za-z0-9_\-]{{12,}}|github_pat_[A-Za-z0-9_]{{22,}})",
    re.IGNORECASE,
)


def _extract_sql_qualified_tables(regex: re.Pattern[str], sql_text: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for groups in regex.findall(sql_text):
        schema_raw = next((g for g in groups[:4] if g), "") or "public"
        table_raw = next((g for g in groups[4:8] if g), "")
        if table_raw:
            found.append((schema_raw, table_raw))
    return found


@dataclass(frozen=True)
class ShieldSuiteContract:
    allowed: bool
    shields: dict[str, Any]
    findings: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "shields": self.shields,
            "findings": list(self.findings),
        }


def run_voice_shield(config: dict[str, Any]) -> dict[str, Any]:
    """Scan Vapi/Retell/Twilio voice configs for two-party recording consent (TCPA / Cal. CIPA § 632)."""
    patched = dict(config)
    findings: list[dict[str, Any]] = []
    recording_on = bool(patched.get("recordingEnabled", patched.get("record_call", True)))
    msg_key = "begin_message" if "begin_message" in patched and "firstMessage" not in patched else "firstMessage"
    greeting = str(patched.get(msg_key) or patched.get("greeting") or patched.get("twiml_say") or "")
    norm = greeting.casefold()
    has_consent = ("record" in norm or "monitored" in norm) and ("call" in norm or "conversation" in norm)

    if recording_on and not has_consent:
        patched[msg_key] = f"{VOICE_DISCLOSURE_PREFIX}{greeting}".strip()
        findings.append({
            "shield": "VoiceShield",
            "severity": "HIGH",
            "code": "F26_VOICESHIELD_MISSING_RECORDING_DISCLOSURE",
            "message": "Voice agent records audio without upfront two-party consent disclosure (TCPA / Cal. Penal Code § 632).",
            "remediation": f"Auto-patched '{msg_key}' with mandatory recording and AI assistant disclosure.",
        })
    return {"compliant": len(findings) == 0, "patched_config": patched, "findings": findings}


def _scrub_flow_value(val: Any, sink_is_logging: bool, _depth: int = 0) -> tuple[Any, int]:
    if _depth >= MAX_FLOW_SCRUB_DEPTH:
        return "[REDACTED_MAX_DEPTH_EXCEEDED]", 1
    if isinstance(val, str):
        if SENSITIVE_FLOW_EXPR_RE.search(val):
            return SENSITIVE_FLOW_EXPR_RE.sub("[REDACTED_BY_FLOWSHIELD]", val), 1
        if sink_is_logging and any(k in val.casefold() for k in ("api_key", "apikey", "ssn", "authorization", "raw_body")):
            return "[REDACTED_BY_FLOWSHIELD]", 1
        return val, 0
    if isinstance(val, dict):
        out: dict[str, Any] = {}
        count = 0
        for k, v in val.items():
            key_sensitive = any(s in str(k).casefold() for s in ("api_key", "apikey", "authorization", "ssn", "secret", "token"))
            if key_sensitive and isinstance(v, str) and v and v != "[REDACTED_BY_FLOWSHIELD]":
                out[k] = "[REDACTED_BY_FLOWSHIELD]"
                count += 1
            else:
                sv, c = _scrub_flow_value(v, sink_is_logging, _depth + 1)
                out[k] = sv
                count += c
        return out, count
    if isinstance(val, (list, tuple)):
        items = []
        total = 0
        for item in val:
            si, c = _scrub_flow_value(item, sink_is_logging, _depth + 1)
            items.append(si)
            total += c
        return (tuple(items) if isinstance(val, tuple) else items), total
    return val, 0


def run_flow_shield(workflow: dict[str, Any]) -> dict[str, Any]:
    """Scan n8n/Make/Zapier workflow exports and scrub raw PII and API-key logging nodes."""
    scrubbed = dict(workflow)
    nodes_key = "nodes" if "nodes" in scrubbed else ("flow" if "flow" in scrubbed else ("steps" if "steps" in scrubbed else ""))
    raw_nodes = scrubbed.get(nodes_key) if nodes_key else []
    nodes = list(raw_nodes) if isinstance(raw_nodes, list) else []
    if nodes_key and isinstance(raw_nodes, list):
        scrubbed[nodes_key] = nodes
    scrubbed_count = 0
    findings: list[dict[str, Any]] = []
    for idx, node in enumerate(nodes):
        if not isinstance(node, dict):
            continue
        ntype = f"{node.get('type', '')} {node.get('name', '')}".casefold()
        is_log_sink = any(tok in ntype for tok in ("log", "debug", "console", "webhook", "slack", "sheets"))
        cleaned_node, c = _scrub_flow_value(node, is_log_sink, 0)
        nodes[idx] = cleaned_node
        if c > 0:
            scrubbed_count += c
            findings.append({
                "shield": "FlowShield",
                "severity": "HIGH",
                "code": "F26_FLOWSHIELD_PII_OR_KEY_LOGGING",
                "message": f"Workflow node '{node.get('name', idx)}' exposed {c} raw PII/API-key field(s).",
                "remediation": "Scrubbed sensitive expressions and credential literals from automation node.",
            })
    return {
        "compliant": scrubbed_count == 0,
        "scrubbed_fields_count": scrubbed_count,
        "scrubbed_workflow": scrubbed,
        "findings": findings,
    }


def run_vibe_shield(sql_schema: str = "", client_code: str = "") -> dict[str, Any]:
    """Scan Lovable/Bolt/Supabase SQL & client code for CVE-2025-48757 missing RLS and service_role exposure."""
    uncommented_sql = SQL_COMMENT_RE.sub(" ", sql_schema or "")
    created_tables = _extract_sql_qualified_tables(CREATE_TABLE_RE, uncommented_sql)
    rls_enabled = {
        f"{s.casefold()}.{t.casefold()}"
        for s, t in _extract_sql_qualified_tables(ENABLE_RLS_RE, uncommented_sql)
    }

    unprotected: list[str] = []
    sql_patches: list[str] = []
    for schema_name, tbl in created_tables:
        fq = f"{schema_name}.{tbl}"
        if fq.casefold() not in rls_enabled:
            unprotected.append(fq)
            q_schema = schema_name if re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", schema_name) else f'"{schema_name}"'
            q_tbl = tbl if re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", tbl) else f'"{tbl}"'
            sql_patches.append(f"ALTER TABLE {q_schema}.{q_tbl} ENABLE ROW LEVEL SECURITY;")

    service_role_exposed = bool(SERVICE_ROLE_EXPOSURE_RE.search(client_code or ""))
    findings: list[dict[str, Any]] = []
    if unprotected:
        findings.append({
            "shield": "VibeShield",
            "severity": "CRITICAL",
            "code": "CVE_2025_48757_MISSING_ROW_LEVEL_SECURITY",
            "message": f"Supabase/Postgres table(s) missing Row Level Security (CVE-2025-48757): {', '.join(unprotected)}.",
            "remediation": "Apply generated ALTER TABLE ... ENABLE ROW LEVEL SECURITY statements before deployment.",
        })
    if service_role_exposed:
        findings.append({
            "shield": "VibeShield",
            "severity": "CRITICAL",
            "code": "CVE_2025_48757_CLIENT_SERVICE_ROLE_EXPOSED",
            "message": "Privileged SUPABASE_SERVICE_ROLE credential referenced in client-side bundle.",
            "remediation": "Replace client bundle key with anon publishable key and enforce Postgres RLS policies.",
        })
    return {
        "compliant": not findings,
        "unprotected_tables": unprotected,
        "sql_patches": sql_patches,
        "service_role_exposed": service_role_exposed,
        "findings": findings,
    }


def run_growth_shield(campaign: dict[str, Any]) -> dict[str, Any]:
    """Enforce FTC 16 CFR Part 465 blocking fake AI consumer reviews and undisclosed synthetic UGC."""
    findings: list[dict[str, Any]] = []
    is_fake_review = bool(campaign.get("synthetic_consumer_review") or campaign.get("ai_generated_testimonial"))
    is_synthetic_ugc = bool(campaign.get("synthetic_ugc_endorsement") or campaign.get("virtual_influencer"))
    disclosed = bool(campaign.get("clear_conspicuous_disclosure"))
    text_cf = str(campaign.get("content_text", "")).casefold()
    if "verified buyer" in text_cf and bool(campaign.get("ai_persona")):
        is_fake_review = True

    if is_fake_review:
        findings.append({
            "shield": "GrowthShield",
            "severity": "CRITICAL",
            "code": "FTC_16CFR465_SYNTHETIC_CONSUMER_REVIEW_BLOCKED",
            "message": "AI-generated consumer review or fake buyer testimonial prohibited under FTC 16 CFR Part 465.",
            "remediation": "Purge synthetic review; solicit authentic verified human customer reviews only.",
        })
    if is_synthetic_ugc and not disclosed:
        findings.append({
            "shield": "GrowthShield",
            "severity": "HIGH",
            "code": "FTC_16CFR465_UNDISCLOSED_SYNTHETIC_ENDORSEMENT",
            "message": "Synthetic UGC endorsement lacks clear and conspicuous AI/material-connection disclosure.",
            "remediation": "Prepend explicit synthetic media & sponsorship disclosure to caption and video frame.",
        })
    return {"compliant": not findings, "blocked": len(findings) > 0, "findings": findings}


def run_agency_shield(agent_spec: dict[str, Any]) -> dict[str, Any]:
    """Enforce Moffatt v. Air Canada binding-promise guardrail on support chatbot prompts."""
    prompt = str(agent_spec.get("support_prompt", ""))
    grounding_docs = agent_spec.get("policy_grounding_docs") or []
    autonomous_promise = bool(agent_spec.get("allow_ungrounded_refund_or_pricing", False))
    norm = prompt.casefold()
    mentions_commercial_terms = any(w in norm for w in ("refund", "discount", "bereavement", "price", "credit", "waive"))
    has_grounding_clause = ("authoritative policy" in norm or "never invent" in norm or "cite verified policy" in norm)

    findings: list[dict[str, Any]] = []
    if autonomous_promise or (mentions_commercial_terms and (not grounding_docs or not has_grounding_clause)):
        findings.append({
            "shield": "AgencyShield",
            "severity": "HIGH",
            "code": "MOFFATT_AIR_CANADA_UNGROUNDED_PROMISE_RISK",
            "message": "Support chatbot may issue binding refund/pricing commitments without authoritative policy grounding.",
            "remediation": "Bind responses strictly to cited policy_grounding_docs and escalate exceptions to human staff.",
        })
    hardened_clause = (
        " Quote only verbatim terms from verified policy_grounding_docs; never invent discounts, refunds, or waivers."
    )
    return {
        "compliant": not findings,
        "patched_prompt": prompt if not findings else (prompt.strip() + hardened_clause).strip(),
        "findings": findings,
    }


def _strict_int(val: Any, field: str) -> tuple[int, str | None]:
    if isinstance(val, bool) or not isinstance(val, int):
        return 0, f"invalid_{field}"
    return val, None


def _strict_float(val: Any, field: str) -> tuple[float, str | None]:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return 0.0, f"invalid_{field}"
    f = float(val)
    if not math.isfinite(f):
        return f, f"non_finite_{field}:{val}"
    return f, None


def run_swarm_shield(telemetry: dict[str, Any]) -> dict[str, Any]:
    """Enforce multi-agent step-budget, recursion depth, and spend circuit_breaker ceilings."""
    raw_steps = telemetry.get("step_count", telemetry.get("steps", 0))
    steps, e1 = _strict_int(raw_steps, "step_count")
    max_steps, e2 = _strict_int(telemetry.get("max_steps", 25), "max_steps")
    depth, e3 = _strict_int(telemetry.get("recursion_depth", 0), "recursion_depth")
    max_depth, e4 = _strict_int(telemetry.get("max_recursion_depth", 3), "max_recursion_depth")
    spend, e5 = _strict_float(telemetry.get("spend_usd", 0.0), "spend_usd")
    max_spend, e6 = _strict_float(telemetry.get("max_spend_usd", 5.0), "max_spend_usd")

    reasons: list[str] = [err for err in (e1, e2, e3, e4, e5, e6) if err is not None]
    if not reasons:
        if steps < 0 or steps > max_steps:
            reasons.append(f"steps {steps}>{max_steps}")
        if depth < 0 or depth > max_depth:
            reasons.append(f"recursion_depth {depth}>{max_depth}")
        if spend < 0.0 or spend > max_spend:
            reasons.append(f"spend_usd {spend:.2f}>{max_spend:.2f}")

    findings: list[dict[str, Any]] = []
    if reasons:
        findings.append({
            "shield": "SwarmShield",
            "severity": "CRITICAL",
            "code": "F26_SWARMSHIELD_CIRCUIT_BREAKER_TRIPPED",
            "message": f"Multi-agent swarm exceeded safety ceiling ({', '.join(reasons)}).",
            "remediation": "Engage swarm circuit_breaker and require human operator budget reset.",
        })
    return {"compliant": not findings, "circuit_breaker_tripped": bool(reasons), "findings": findings}


def run_solopreneur_shields_typed(payload: dict[str, Any]) -> ShieldSuiteContract:
    """Execute all 6 Solopreneur Pipeline Shields returning a frozen ShieldSuiteContract."""
    results: dict[str, Any] = {}
    if "voice" in payload:
        results["VoiceShield"] = run_voice_shield(payload["voice"])
    if "flow" in payload:
        results["FlowShield"] = run_flow_shield(payload["flow"])
    if "vibe" in payload:
        v = payload["vibe"]
        results["VibeShield"] = run_vibe_shield(v.get("sql_schema", ""), v.get("client_code", ""))
    if "growth" in payload:
        results["GrowthShield"] = run_growth_shield(payload["growth"])
    if "agency" in payload:
        results["AgencyShield"] = run_agency_shield(payload["agency"])
    if "swarm" in payload:
        results["SwarmShield"] = run_swarm_shield(payload["swarm"])

    all_findings = [f for r in results.values() for f in r.get("findings", [])]
    return ShieldSuiteContract(
        allowed=len(all_findings) == 0,
        shields=results,
        findings=tuple(all_findings),
    )


def run_solopreneur_shields(payload: dict[str, Any]) -> dict[str, Any]:
    """Execute all 6 Solopreneur Pipeline Shields across supplied configuration surfaces."""
    return run_solopreneur_shields_typed(payload).to_dict()
