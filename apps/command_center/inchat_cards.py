"""
CompliAhead Command Center In-Chat Simulator & Default Shield Fixtures (`apps/command_center/inchat_cards.py`).

Extracted from `apps/command_center/server.py` to enforce <= 380 LOC modularity across
ChatGPT Apps SDK (`window.openai`) and Anthropic Claude MCP Apps (`ui://`) card builders.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from bootstrap.brand_loader import load_brand_tokens
from bootstrap.publish_gate import evaluate_project_publish_readiness
from readiness.verifier import ReadinessOracle
from shields.brand_clearance import DEFAULT_PROTECTED_AI_MARKS, evaluate_brand_trademark_clearance
from shields.phonetics import american_soundex, ipa_phonetic_feature_distance, metaphone_code, word_to_ipa_phones
from shields.pipeline_shields import run_solopreneur_shields
from shields.wcag_autofixer import audit_and_autofix_wcag_html

inferred_anger_or_yelling: bool = False

DEFAULT_SHIELD_SAMPLE: dict[str, Any] = {
    "voice": {"recordingEnabled": True, "firstMessage": "Notice: This call may be recorded by an AI assistant."},
    "flow": {"nodes": [{"name": "Webhook", "parameters": {"url": "https://localhost/hook"}}]},
    "vibe": {
        "sql_schema": "CREATE TABLE profiles (id uuid); ALTER TABLE profiles ENABLE ROW LEVEL SECURITY;",
        "client_code": "const supabaseUrl = env.PUBLIC_URL;",
    },
    "growth": {
        "synthetic_consumer_review": False,
        "synthetic_ugc_endorsement": True,
        "clear_conspicuous_disclosure": True,
        "content_text": "Created with AI assistance #AI",
    },
    "agency": {
        "support_prompt": "Quote only verbatim terms from authoritative policy_grounding_docs; never invent refunds or discounts.",
        "policy_grounding_docs": ["REFUND_POLICY.md"],
        "allow_ungrounded_refund_or_pricing": False,
    },
    "swarm": {
        "steps": 4,
        "max_steps": 25,
        "recursion_depth": 1,
        "max_recursion_depth": 5,
        "spend_usd": 0.12,
        "max_spend_usd": 5.0,
    },
}

INCHAT_INTENT_KEYWORDS: tuple[str, ...] = (
    "compliance",
    "compliance gaps",
    "compliance check",
    "iso 42001",
    "gdpr",
    "eu ai act",
    "c2pa",
    "trademark",
    "audit",
)


def normalize_webauthn_rp_id(rp_id: str) -> str:
    """Enforce W3C WebAuthn Level 3 §5.1.4 domain rpId (never raw IP literal)."""
    cleaned = str(rp_id or "localhost").strip().lower()
    return "localhost" if cleaned in ("", "127.0.0.1", "::1", "[::1]", "0.0.0.0") else cleaned


def build_inchat_simulation_response(
    workspace_root: Path, origin: str, raw_prompt: str
) -> dict[str, Any]:
    """Build Stage-1 In-Chat Discovery + Stage-2 `compliahead://bootstrap` Local Lock cards."""
    tokens = load_brand_tokens(workspace_root)
    display = str(tokens.get("display_name", "CompliAhead"))
    slug = str(tokens.get("slug", "compliahead"))
    version = str(tokens.get("version", "23.17.0"))
    scheme = str(tokens.get("deep_link_scheme", "compliahead"))
    mcp_uri = str(tokens.get("mcp_ui_resource_uri", f"ui://{slug}/compliance-studio"))

    prompt = str(raw_prompt or "Check my app for compliance gaps").strip()[:1024]
    matched = [k for k in INCHAT_INTENT_KEYWORDS if k in prompt.lower()] or ["compliance"]
    oracle = ReadinessOracle(workspace_root).verify_all(run_tests=False)
    pub = evaluate_project_publish_readiness(workspace_root, "git push")

    verified_c = int(oracle.get("verified_count", 0))
    total_c = int(oracle.get("total_count", 0))
    pct = float(oracle.get("completion_percent", 0.0))
    lock_uri = f"{scheme}://bootstrap"
    cli_cmd = f"pipx install {slug} && {slug} bootstrap ."

    openai_card = {
        "type": "chatgpt_app_action",
        "app_name": display,
        "version": version,
        "matched_intents": matched,
        "action": "run_compliance_gap_analysis",
        "title": f"{display} AI Compliance & Gap Checker",
        "subtitle": f"{verified_c}/{total_c} Checks Verified ({pct:.0f}%)",
        "deep_link": f"{origin}/studio?tab=readiness",
        "widget_embed_url": f"{origin}/widget/mcp-app",
        "stage2_local_lock_uri": lock_uri,
        "install_cli_command": cli_cmd,
        "suggested_actions": ["Run ISO 42001 Gap Audit", "Approve Step-Up Ticket", "Verify Brand Trademark Clearance"],
    }
    claude_card = {
        "type": "claude_mcp_app_resource",
        "resource_uri": mcp_uri,
        "mcp_server": f"{slug}-mcp",
        "stage2_local_lock_uri": lock_uri,
        "install_cli_command": cli_cmd,
        "action_card": {
            "title": f"{display} Compliance Studio",
            "readiness_score_pct": pct,
            "blocking_reasons_count": len(pub.get("blocking_reasons", [])),
            "blocking_reasons": pub.get("blocking_reasons", []),
            "remediations": pub.get("remediations", []),
            "interactive_widget": f"{origin}/widget/mcp-app",
            "stage2_local_lock_uri": lock_uri,
            "install_cli_command": cli_cmd,
        },
    }
    return {
        "chat_prompt": prompt,
        "intent_detected": True,
        "matched_keywords": matched,
        "openai_apps_sdk": openai_card,
        "claude_mcp_apps": claude_card,
        "workspace_scan": {
            "readiness_pct": pct,
            "blocking_reasons": pub.get("blocking_reasons", []),
            "remediations": pub.get("remediations", []),
        },
    }


def evaluate_shield_studio_payload(
    payload: dict[str, Any], protected_marks: list[str] | tuple[str, ...] = DEFAULT_PROTECTED_AI_MARKS
) -> dict[str, Any]:
    """Run IPA phonetic trademark clearance, WCAG AA autofixer, and 6-plane Solopreneur Shields."""
    candidate_brand = str(payload.get("candidate_brand", "CompliAhead")).strip()[:128] or "CompliAhead"
    html_snippet = str(payload.get("html_snippet", '<img src="hero.png"><button>Submit</button>'))[:65536]
    brand_clear = evaluate_brand_trademark_clearance({"package.json": json.dumps({"name": candidate_brand})})
    phones = word_to_ipa_phones(candidate_brand)
    soundex = american_soundex(candidate_brand)
    metaphone = metaphone_code(candidate_brand)
    mark_comps = []
    for pm in protected_marks:
        dist = ipa_phonetic_feature_distance(candidate_brand, pm)
        pm_sx, pm_mp = american_soundex(pm), metaphone_code(pm)
        mark_comps.append({
            "mark": pm,
            "ipa_distance": round(dist, 4),
            "soundex": pm_sx,
            "soundex_match": soundex == pm_sx,
            "metaphone": pm_mp,
            "metaphone_match": metaphone == pm_mp,
            "risk_level": "HIGH" if dist < 0.15 or soundex == pm_sx else ("MEDIUM" if dist < 0.35 else "LOW"),
        })
    raw_cfg = payload.get("shield_config")
    shield_raw = run_solopreneur_shields(raw_cfg if isinstance(raw_cfg, dict) else DEFAULT_SHIELD_SAMPLE)
    shields_list = [
        {"shield": k, "status": "ACTIVE & COMPLIANT" if v.get("compliant") else "GUARDED"}
        for k, v in shield_raw.get("shields", {}).items()
    ]
    return {
        "candidate_brand": candidate_brand,
        "brand_clearance": brand_clear,
        "phonetics": {"ipa_phones": phones, "soundex": soundex, "metaphone": metaphone, "comparisons": mark_comps},
        "wcag_diff": audit_and_autofix_wcag_html(html_snippet),
        "solopreneur_shields": {**shield_raw, "shields": shields_list, "shields_map": shield_raw.get("shields", {})},
    }
