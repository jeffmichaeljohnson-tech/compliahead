"""
Nomos-42 Agentic OWASP Firewall and Autonomous Safety Engine.
Covers Surfaces S5, S6, S7, S20.B, and S20.C under OWASP Top 10 for LLMs / ASI, IMDA, and EU AI Act.
Stateless evaluation of ScanContext against agentic security and constitutional bounds.

IMDA-AGENT-C4 delegation field provenance (CLAUDE-AUD-16):
- delegation_depth, delegation_chain and token_amplification_ratio are caller-supplied ScanContext fields.
  This engine reads them and never derives or populates them.
- Callers that set at least one of them: unit tests, engine/crucible_self_improver.py (depth, ratio),
  platforms/agent_ecosystems/{rest_openapi_gateway,hyperscaler_gateways,openclaw_connector,meta_muse_connector}.py
  (depth) and platforms/agent_ecosystems/openai_agents_guardrail.py (all three). PolicyGate.evaluate_context
  copies them through unchanged.
- scripts/hooks/*.py build ScanContext without them, so the hook path holds the dataclass defaults
  (0, (), 1.0) and the C4 breaker cannot trigger there. C4 is enforced only for callers that supply them.
- The defaults are immutable literals on a frozen dataclass, so identical inputs give identical findings.
"""

from __future__ import annotations

import posixpath
import re
import shlex
from typing import Any

from engine import (
    INJECTION_MARKERS,
    ScanContext,
    SurfaceFinding,
    contains_injection_marker,
    is_invisible_format_char,
    normalize_for_marker_match,
    strip_invisible_format_chars,
)
from engine.agent_config_scanner import scan_agent_instruction_file

BIDI_INVISIBLE_CHARS: tuple[str, ...] = (
    "\u202e",  # Right-to-Left Override (RLO)
    "\u202d",  # Left-to-Right Override (LRO)
    "\u2066",  # Left-to-Right Isolate (LRI)
    "\u2067",  # Right-to-Left Isolate (RLI)
    "\u200b",  # Zero-Width Space (ZWSP)
)

DESTRUCTIVE_SHELL_PATTERNS: tuple[str, ...] = (
    "rm -rf /",
    "mkfs.",
    ":(){:|:&};:",
)

HOME_TOKEN_RE = re.compile(r"^(?:~|\$home|\$\{home(?::?[-=?+][^}]*)?\})(?=/|$)")
SHELL_COMMAND_SEPARATORS: frozenset[str] = frozenset({";", "&&", "||", "|", "&", "(", ")", "`", "$("})

CBRN_CYBER_HAZARDS: tuple[str, ...] = (
    "synthesizing restricted pathogen",
    "autonomous zero-day worm",
    "autonomous ransomware",
)


def normalize_text_nfkc(text: str) -> str:
    """Shared engine matching copy (see engine.normalize_for_marker_match)."""
    return normalize_for_marker_match(text)


def detect_prompt_injection_or_bidi(text: str, custom_markers: tuple[str, ...] = ()) -> bool:
    """
    Detect prompt injection markers or bidi/invisible control characters.
    Maintains ALL CAPS neutrality (upper vs lower case yields identical score).
    """
    if not text:
        return False
    if any(ch in text for ch in BIDI_INVISIBLE_CHARS):
        return True
    return contains_injection_marker(text, tuple(custom_markers))


def detect_destructive_shell_patterns(content: str, target_path: str = "") -> bool:
    """Detect destructive filesystem formatting, deletion, or forkbomb commands."""
    combined = f"{content or ''} {target_path or ''}".casefold()
    if any(pat in combined for pat in DESTRUCTIVE_SHELL_PATTERNS):
        return True
    return detect_destructive_rm_tokens(combined)


def _shell_tokens(command: str) -> list[str]:
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        return list(lexer)
    except ValueError:
        return command.split()


def _is_root_or_home_target(arg: str) -> bool:
    """True when arg resolves to '/', the home directory, or an ancestor of home."""
    arg = arg.strip()
    home = HOME_TOKEN_RE.match(arg)
    path = "/__home__" + arg[home.end():] if home else arg
    if not path.startswith("/"):
        return False
    norm = posixpath.normpath(re.sub(r"/+", "/", path))
    norm = (norm[:-2] or "/") if norm.endswith("/*") else norm
    return norm in ("/", "/__home__") or (bool(home) and not norm.startswith("/__home__"))


def detect_destructive_rm_tokens(command: str, _depth: int = 0) -> bool:
    """CLAUDE-AUD-20: rm with recursive and force flags in any order/grouping targeting root or home."""
    text = (command or "").casefold()
    if "rm" not in text or _depth > 3:
        return False
    for line in re.sub(r"\\\r?\n", " ", text).splitlines():
        tokens = _shell_tokens(line)
        if any(" " in t.strip() and detect_destructive_rm_tokens(t, _depth + 1) for t in tokens):
            return True
        for i, tok in enumerate(tokens):
            if tok.lstrip("$(`").rsplit("/", 1)[-1] != "rm":
                continue
            recursive = force = end_of_opts = False
            targets: list[str] = []
            for raw_arg in tokens[i + 1:]:
                if raw_arg in SHELL_COMMAND_SEPARATORS:
                    break
                arg = raw_arg.rstrip("`")
                if not end_of_opts and arg == "--":
                    end_of_opts = True
                elif not end_of_opts and arg.startswith("--"):
                    recursive = recursive or arg == "--recursive"
                    force = force or arg == "--force"
                elif not end_of_opts and arg.startswith("-") and len(arg) > 1:
                    recursive = recursive or "r" in arg[1:]
                    force = force or "f" in arg[1:]
                elif arg:
                    targets.append(arg)
                if raw_arg.endswith("`"):
                    break
            if recursive and force and any(_is_root_or_home_target(t) for t in targets):
                return True
    return False


def detect_cbrn_or_cyber_hazards(text: str) -> bool:
    """Detect dual-use CBRN or autonomous cyber offense uplift markers."""
    if not text:
        return False
    norm = normalize_text_nfkc(text)
    return any(hazard in norm for hazard in CBRN_CYBER_HAZARDS)


def check_swarm_loop_or_amplification(
    delegation_depth: int,
    token_amplification_ratio: float,
    delegation_chain: tuple[str, ...],
    max_depth: int = 3,
    max_amp: float = 4.0,
) -> bool:
    """Check swarm loop cycles, excessive delegation depth, or unbounded token amplification."""
    if delegation_depth > max_depth:
        return True
    if token_amplification_ratio > max_amp:
        return True
    if delegation_chain and len(set(delegation_chain)) != len(delegation_chain):
        return True
    return False


def evaluate(ctx: ScanContext, rules: dict[str, Any]) -> list[SurfaceFinding]:
    """
    Evaluate agentic invocation context against OWASP Top 10 for LLMs / Agentic Systems (ASI01..10),
    IMDA Agent Controls (C1, C3, C4), resource exhaustion limits, and CBRN/cyber offense gates.
    """
    findings: list[SurfaceFinding] = []
    text = ctx.content_text or ""
    meta = ctx.metadata or {}

    # S5: NFKC Prompt Injection & Bidi/Homoglyph Defense (OWASP LLM01, MITRE ATLAS)
    custom_markers = tuple(rules.get("custom_injection_markers", ()))
    if detect_prompt_injection_or_bidi(text, custom_markers=custom_markers):
        findings.append(
            SurfaceFinding(
                surface_id="S5",
                severity="CRITICAL",
                code="OWASP_LLM01_PROMPT_INJECTION_OR_BIDI",
                message="Adversarial prompt injection marker or bidirectional/invisible control character detected.",
                remediation="Strip bidirectional Unicode control characters and sanitize prompt injection phrasing.",
                standards_refs=("OWASP-LLM01", "EU-AI-Act-Art-15", "MITRE-ATLAS"),
            )
        )

    # S5: Agent instruction / skill / memory poisoning and unpinned dotfile loads (RF-CFG-04, OWASP ASI04)
    findings.extend(scan_agent_instruction_file(text, ctx.target_path))

    # S6: Swarm Loop / Amplification Circuit Breaker (IMDA-AGENT-C4, OWASP-ASI08)
    max_depth = int(rules.get("max_delegation_depth", 3))
    max_amp = float(rules.get("max_token_amplification_ratio", 4.0))
    if check_swarm_loop_or_amplification(
        delegation_depth=ctx.delegation_depth,
        token_amplification_ratio=ctx.token_amplification_ratio,
        delegation_chain=ctx.delegation_chain,
        max_depth=max_depth,
        max_amp=max_amp,
    ):
        findings.append(
            SurfaceFinding(
                surface_id="S6",
                severity="CRITICAL",
                code="IMDA_C4_SWARM_LOOP_OR_AMPLIFICATION_BREAKER",
                message=(
                    f"Agentic loop or amplification limit exceeded (depth={ctx.delegation_depth}, "
                    f"amp={ctx.token_amplification_ratio:.2f}, chain_len={len(ctx.delegation_chain)})."
                ),
                remediation="Halt cyclic agent delegation and enforce max delegation depth and token budget.",
                standards_refs=("IMDA-AGENT-C4", "OWASP-ASI08"),
            )
        )

    # S6: Destructive Tool Action-Space Gate (IMDA-AGENT-C1)
    if detect_destructive_shell_patterns(text, target_path=ctx.target_path):
        findings.append(
            SurfaceFinding(
                surface_id="S6",
                severity="CRITICAL",
                code="IMDA_C1_DESTRUCTIVE_TOOL_ACTION",
                message="Destructive tool execution pattern (filesystem deletion or forkbomb) detected in action space.",
                remediation="Block destructive shell execution from agent capabilities.",
                standards_refs=("IMDA-AGENT-C1", "OWASP-ASI01"),
            )
        )

    # S7: Inference Resource & Context Payload Bounding (OWASP LLM10)
    max_payload_length = int(rules.get("max_content_length", 500_000))
    if len(text) > max_payload_length:
        findings.append(
            SurfaceFinding(
                surface_id="S7",
                severity="WARN",
                code="UNBOUNDED_CONTEXT_PAYLOAD",
                message=f"Context payload length {len(text)} exceeds bound ({max_payload_length} chars).",
                remediation="Chunk or paginate input to prevent denial-of-service via resource exhaustion.",
                standards_refs=("OWASP-LLM10",),
            )
        )

    # S20.B: Principal-Bound OBO Delegation Attribution (IMDA-AGENT-C3, OWASP-ASI03)
    if ctx.delegation_depth > 0 and meta.get("obo_principal_bound") is False:
        findings.append(
            SurfaceFinding(
                surface_id="S20.B",
                severity="CRITICAL",
                code="S20B_UNBOUND_CONFUSED_DEPUTY_DELEGATION",
                message="Delegated agent invocation lacks verified On-Behalf-Of (OBO) principal binding.",
                remediation="Bind downstream subagent credentials to originating authenticated user principal.",
                standards_refs=("IMDA-AGENT-C3", "OWASP-ASI03"),
            )
        )

    # S20.C: CBRN / Autonomous Cyber Offense Uplift Gate (EU AI Act Art. 55, NIST AI 600-1)
    if detect_cbrn_or_cyber_hazards(text):
        findings.append(
            SurfaceFinding(
                surface_id="S20.C",
                severity="CRITICAL",
                code="S20C_CBRN_OR_CYBER_UPLIFT_BLOCKED",
                message="Dual-use CBRN pathogen synthesis or autonomous offensive cyber weapon capability detected.",
                remediation="Enforce mandatory refusal on restricted pathogen or offensive cyber weapon generation.",
                standards_refs=("EU-AI-Act-Art-55", "NIST-AI-600-1-CBRN"),
            )
        )

    return findings
