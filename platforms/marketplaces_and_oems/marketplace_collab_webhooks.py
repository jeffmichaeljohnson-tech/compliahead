"""
Nomos-42 Collaboration, CI/CD & Automation Webhook Marketplace Connectors (`marketplace_collab_webhooks.py`):
- Slack Governance App (`X-Slack-Signature` `v0` HMAC-SHA256 replay-guarded verifier + Block Kit step-up modal)
- GitHub Actions Gate (OASIS SARIF 2.1.0 report compiler + workflow status check)
- Notion Workspace Compliance Sync (GDPR Art. 30 RoPA & ISO 42001 Annex A property builder + PII pre-scrubber)
- Linear Issue Escalation Connector (automated remediation ticket payload with EU Art. 73 / GDPR Art. 33 SLA hours)
- Automation Workflow Connector (`Zapier` / `Make` / `n8n` depth-bounded outbound webhook PII scrubber + PolicyGate)
"""

from __future__ import annotations

import hashlib, hmac, re, time
from typing import Any

from engine import ScanContext
from engine.domains.media_ip_and_legal_engine import compute_incident_sla_hours
from engine.domains.privacy_data_and_explainability_engine import detect_unredacted_pii
from engine.policy_gate import PolicyGate
from shields.redaction_primitives import scrub_pii_string

MAX_WEBHOOK_SCRUB_DEPTH: int = 32


def _scrub_text_field(value: str) -> tuple[str, int]:
    cleaned, count = scrub_pii_string(str(value))
    if detect_unredacted_pii(cleaned):
        cleaned_card = re.sub(r"\b(?:\d[ -]*?){13,19}\b", "[REDACTED_PAYMENT_CARD]", cleaned)
        cleaned = cleaned_card if cleaned_card != cleaned else "[REDACTED_PII]"
        count += 1
    return cleaned, (max(1, count) if cleaned != value else 0)


class MarketplaceCollabWebhooksMixin:
    """Collaboration suites, CI/CD SARIF exporters, and depth-capped automation webhook scrubbers."""

    gate: PolicyGate

    # 3. Slack Governance App (`X-Slack-Signature` + Block Kit Step-Up Modal)
    @staticmethod
    def verify_slack_webhook_signature(
        signing_secret: str,
        timestamp_header: str,
        raw_body: str,
        signature_header: str,
        *,
        now_epoch: int | None = None,
    ) -> bool:
        if not isinstance(signing_secret, str) or not signing_secret.strip():
            return False
        if not isinstance(signature_header, str) or not signature_header.startswith("v0="):
            return False
        try:
            ts = int(timestamp_header)
        except (TypeError, ValueError):
            return False
        now_val = int(time.time()) if now_epoch is None else int(now_epoch)
        if abs(now_val - ts) > 300:
            return False
        basestring = f"v0:{ts}:{raw_body}".encode("utf-8")
        expected = "v0=" + hmac.new(signing_secret.encode("utf-8"), basestring, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature_header)

    @staticmethod
    def _escape_slack_mrkdwn(text: str) -> str:
        return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("`", "'")

    @staticmethod
    def build_slack_stepup_modal(ticket_id: str, summary: str, semantic_target: str) -> dict[str, Any]:
        safe_tkt = MarketplaceCollabWebhooksMixin._escape_slack_mrkdwn(ticket_id)[:64]
        safe_sum = MarketplaceCollabWebhooksMixin._escape_slack_mrkdwn(summary)[:512]
        return {
            "type": "modal",
            "callback_id": "nomos42_stepup_modal",
            "private_metadata": str(ticket_id)[:128],
            "title": {"type": "plain_text", "text": "Nomos-42 Step-Up Gate"},
            "submit": {"type": "plain_text", "text": "Approve (>=1.5s Dwell)"},
            "blocks": [
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": f"*Ticket:* `{safe_tkt}`\n*Action:* {safe_sum}"},
                },
                {
                    "type": "input",
                    "block_id": "semantic_target_block",
                    "label": {"type": "plain_text", "text": f"Type '{str(semantic_target)[:64]}' to confirm:"},
                    "element": {"type": "plain_text_input", "action_id": "typed_token"},
                },
            ],
        }

    # 4. GitHub Actions SARIF 2.1.0 Gate
    def compile_github_sarif_report(self, target_path: str, content_text: str) -> dict[str, Any]:
        dec = self.gate.evaluate_context(
            ScanContext(
                action_type="GITHUB_ACTIONS_CI",
                tool_name="github_code_scanning",
                target_path=target_path,
                content_text=content_text,
            )
        )
        results = []
        for f in dec.findings:
            level = "error" if f.severity in ("CRITICAL", "HIGH") else ("warning" if f.severity == "WARN" else "note")
            results.append(
                {
                    "ruleId": f.code,
                    "level": level,
                    "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": target_path or "WORKSPACE"},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            )
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "Nomos-42", "version": "23.16.2"}},
                    "results": results,
                }
            ],
            "ci_gate_passed": dec.allowed,
        }

    # 6. Notion Workspace Compliance Sync (RoPA / Annex A)
    @staticmethod
    def build_notion_ropa_page_payload(
        database_id: str,
        *,
        system_name: str,
        purpose: str,
        lawful_basis: str,
        notes: str,
    ) -> dict[str, Any]:
        clean_system, _ = _scrub_text_field(system_name)
        clean_purpose, _ = _scrub_text_field(purpose)
        clean_notes, _ = _scrub_text_field(notes)
        return {
            "parent": {"database_id": database_id},
            "properties": {
                "System": {"title": [{"text": {"content": clean_system}}]},
                "Purpose": {"rich_text": [{"text": {"content": clean_purpose}}]},
                "GDPR Lawful Basis": {"select": {"name": lawful_basis}},
                "Scrubbed Notes": {"rich_text": [{"text": {"content": clean_notes}}]},
            },
        }

    # 7. Linear Issue Escalation Connector
    @staticmethod
    def build_linear_escalation_issue(
        team_id: str,
        *,
        finding_code: str,
        incident_class: str,
        summary: str,
    ) -> dict[str, Any]:
        sla_hours = compute_incident_sla_hours(incident_class)
        priority = 1 if sla_hours <= 72 else 2
        return {
            "teamId": team_id,
            "title": f"[Nomos-42 {finding_code}] Remediation Required ({sla_hours}h Statutory Window)",
            "description": f"{summary}\n\nStatutory Reporting Window: {sla_hours} hours.",
            "priority": priority,
            "sla_hours": sla_hours,
        }

    # 8. Zapier / Make / n8n Webhook Payload Scrubber
    def _scrub_webhook_node(self, node: Any, _depth: int = 0) -> tuple[Any, int]:
        if _depth >= MAX_WEBHOOK_SCRUB_DEPTH:
            return "[REDACTED_MAX_DEPTH_EXCEEDED]", 1
        if isinstance(node, str):
            return _scrub_text_field(node)
        if isinstance(node, dict):
            out: dict[str, Any] = {}
            total = 0
            sensitive_keys = ("ssn", "tax_id", "api_key", "secret", "password", "authorization")
            for k, v in node.items():
                key_cf = str(k).casefold()
                if isinstance(v, str) and v and any(s in key_cf for s in sensitive_keys):
                    sv, c = self._scrub_webhook_node(v, _depth + 1)
                    if c == 0 and not sv.startswith("[REDACTED_"):
                        sv, c = "[REDACTED_SENSITIVE_FIELD]", 1
                    out[k] = sv
                    total += c
                else:
                    sv, c = self._scrub_webhook_node(v, _depth + 1)
                    out[k] = sv
                    total += c
            return out, total
        if isinstance(node, (list, tuple)):
            items: list[Any] = []
            total = 0
            for item in node:
                si, c = self._scrub_webhook_node(item, _depth + 1)
                items.append(si)
                total += c
            return (tuple(items) if isinstance(node, tuple) else items), total
        return node, 0

    def scrub_automation_webhook(self, platform_name: str, payload: dict[str, Any]) -> dict[str, Any]:
        scrubbed, redactions = self._scrub_webhook_node(payload, 0)
        dec = self.gate.evaluate_context(
            ScanContext(
                action_type="WEBHOOK_EGRESS",
                tool_name=platform_name,
                content_text=str(scrubbed),
                metadata={"pii_redacted": True},
            )
        )
        return {
            "platform": platform_name,
            "allowed": dec.allowed,
            "redactions_applied": redactions,
            "payload": scrubbed,
        }
