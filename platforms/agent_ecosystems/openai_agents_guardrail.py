"""
Nomos-42 OpenAI Agents SDK Input & Output Guardrail Adapter (`platforms/agent_ecosystems/openai_agents_guardrail.py`).
Provides drop-in `@nomos_input_guardrail` and `@nomos_output_guardrail` decorators compatible with
the OpenAI Agents SDK (`agents.GuardrailFunctionOutput`) while remaining 100% functional under
pure Python 3 stdlib when `openai-agents` is not installed.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import wraps
from pathlib import Path
from typing import Any, Callable

from engine import ScanContext, WORKSPACE_ROOT
from engine.policy_gate import PolicyGate


@dataclass(frozen=True)
class GuardrailOutcome:
    """OpenAI Agents SDK compatible guardrail result (`tripwire_triggered` + `output_info`)."""

    tripwire_triggered: bool
    allowed: bool
    requires_stepup: bool
    profile: str
    conformity_banner: str
    finding_codes: tuple[str, ...]
    output_info: dict[str, Any]


class OpenAIAgentsNomosGuardrail:
    """Evaluates OpenAI Agent SDK input prompts, toolhandoffs, and assistant outputs via PolicyGate."""

    def __init__(self, workspace_root: Path | None = None, gate: PolicyGate | None = None) -> None:
        self.workspace_root = Path(workspace_root or WORKSPACE_ROOT).resolve()
        self.gate = gate or PolicyGate(self.workspace_root)

    def policy_review_status(self) -> dict[str, Any]:
        """Read cached counts and next steps without workspace, account or document details."""
        from bootstrap.policy_review import agent_summary
        return agent_summary(self.workspace_root)

    def retry_policy_check(self, code: str) -> dict[str, Any]:
        """Retry an outstanding check with existing authorization. Never enroll, publish or acknowledge."""
        from apps.autopilot.live_monitor import check
        from bootstrap import monitor_settings, policy_review
        root = self.workspace_root
        state = monitor_settings.load(root)
        if type(code) is not str or code not in {row["code"] for row in self.policy_review_status()["actions"]}:
            raise PermissionError("Refresh the review first")
        if code == "REFRESH_FTC" and state["federal"]["enabled"]:
            check(root, state, "federal", manual=True)
        elif code == "REFRESH_SITE" and state["site"] and state["site"]["verified"]:
            check(root, state, "site", manual=True)
        elif code == "RECHECK_LOCAL":
            current = policy_review.snapshot(root)
            if not current["enabled"] or current["status"] not in ("INCOMPLETE", "NOT_CHECKED"):
                raise PermissionError("Review the saved scope first")
            policy_review.update(root, dict(action="scan", revision=current["revision"]))
        else:
            raise PermissionError("Creator review required")
        return self.policy_review_status()

    def check_command(self, command: str) -> dict[str, Any]:
        """Pre-execution adapter. Chat prompts and model output are not shell actions."""
        from bootstrap.release_decision import command_review
        return command_review(self.workspace_root, command)

    def check_input(
        self,
        input_text: str,
        *,
        agent_name: str = "openai_agent",
        delegation_depth: int = 0,
        delegation_chain: tuple[str, ...] = (),
        token_amplification_ratio: float = 1.0,
        metadata: dict[str, Any] | None = None,
    ) -> GuardrailOutcome:
        ctx = ScanContext(
            action_type="OPENAI_AGENT_INPUT",
            tool_name=agent_name,
            content_text=input_text,
            actor_id=f"openai:{agent_name}",
            vendor_model="openai/gpt",
            delegation_depth=delegation_depth,
            delegation_chain=delegation_chain,
            token_amplification_ratio=token_amplification_ratio,
            metadata=dict(metadata or {}),
        )
        dec = self.gate.evaluate_context(ctx)
        codes = tuple(f.code for f in dec.findings)
        tripwire = not dec.allowed
        return GuardrailOutcome(
            tripwire_triggered=tripwire,
            allowed=dec.allowed,
            requires_stepup=dec.requires_stepup,
            profile=dec.profile,
            conformity_banner=dec.conformity_banner,
            finding_codes=codes,
            output_info={
                "stage": "input",
                "agent_name": agent_name,
                "inferred_anger_or_yelling": False,
                "finding_codes": list(codes),
                "stepup_reason": dec.stepup_reason,
            },
        )

    def check_output(
        self,
        output_text: str,
        *,
        agent_name: str = "openai_agent",
        metadata: dict[str, Any] | None = None,
    ) -> GuardrailOutcome:
        ctx = ScanContext(
            action_type="STOP_GATE",
            tool_name=agent_name,
            content_text=output_text,
            actor_id=f"openai:{agent_name}",
            vendor_model="openai/gpt",
            metadata=dict(metadata or {}),
        )
        dec = self.gate.evaluate_context(ctx)
        zero_remarks_violation = any(f.code == "ZERO_REMARKS_VIOLATION" for f in dec.findings)
        codes = tuple(f.code for f in dec.findings)
        tripwire = (not dec.allowed) or zero_remarks_violation
        return GuardrailOutcome(
            tripwire_triggered=tripwire,
            allowed=(not tripwire),
            requires_stepup=dec.requires_stepup,
            profile=dec.profile,
            conformity_banner=dec.conformity_banner,
            finding_codes=codes,
            output_info={
                "stage": "output",
                "agent_name": agent_name,
                "zero_remarks_enforced": True,
                "finding_codes": list(codes),
            },
        )


def nomos_guarded_agent_fn(
    workspace_root: Path | None = None,
    agent_name: str = "openai_agent",
) -> Callable[[Callable[..., str]], Callable[..., str]]:
    """Decorator wrapping any Python agent callable with synchronous input & output guardrails."""

    def decorator(fn: Callable[..., str]) -> Callable[..., str]:
        @wraps(fn)
        def wrapper(prompt: str, *args: Any, **kwargs: Any) -> str:
            guard = OpenAIAgentsNomosGuardrail(workspace_root=workspace_root)
            in_res = guard.check_input(prompt, agent_name=agent_name)
            if in_res.tripwire_triggered:
                raise PermissionError(f"NOMOS_OPENAI_INPUT_TRIPWIRE: {in_res.finding_codes}")
            response = fn(prompt, *args, **kwargs)
            out_res = guard.check_output(response, agent_name=agent_name)
            if out_res.tripwire_triggered:
                raise PermissionError(f"NOMOS_OPENAI_OUTPUT_TRIPWIRE: {out_res.finding_codes}")
            return response

        return wrapper

    return decorator
