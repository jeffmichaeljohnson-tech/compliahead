"""
CompliAhead Phase 4 Novice Educational 6-Phase Discovery Questionnaire & Covenant Signer.

Guides solo creators, agencies, and enterprise engineering teams through plain-English
regulatory discovery and generates a tamper-evident SHA-256 + HMAC-signed
HUMAN_AI_COMPLIANCE_COVENANT.json honoring ALL CAPS visual accessibility neutrality.
"""

from __future__ import annotations

import json
import unicodedata
from pathlib import Path
from typing import Any, Callable

from bootstrap.covenant_core_values import (
    BIDI_CONTROL_CODEPOINTS,
    CORE_VALUES_MODES,
    MAX_CUSTOM_CORE_VALUES_BYTES,
    OPTIONAL_SECTION_ALLOWLIST,
    VALID_CORE_VALUES_MODES,
    load_default_core_values_template,
    load_founders_note,
    render_project_core_values,
    sign_human_ai_covenant,
    validate_core_values_mode,
    validate_custom_core_values_text,
    verify_human_ai_covenant,
)

# Visual accessibility neutrality invariant (CORE-VALUES-MASTER.md §11.2)
inferred_anger_or_yelling: bool = False

ACCEPTED_CONFIRMATION_TOKENS: frozenset[str] = frozenset(
    {
        "accept",
        "yes",
        "y",
        "agree",
        "confirmed",
        "i accept",
        "i accept the covenant",
        "i accept the 95/5 covenant",
        "i accept the human-ai compliance covenant",
        "i accept the 95/5 human-ai compliance covenant",
    }
)

_CATALOG_PATH = Path(__file__).resolve().parent / "questionnaire_catalog.json"
_CATALOG: dict[str, Any] = json.loads(_CATALOG_PATH.read_text(encoding="utf-8"))

QUESTIONNAIRE_PHASES: tuple[dict[str, Any], ...] = tuple(_CATALOG.get("questionnaire_phases", []))
COMPLIANCE_TIERS: tuple[dict[str, Any], ...] = tuple(_CATALOG.get("compliance_tiers", []))
REGIONAL_INDUSTRY_PACKS: tuple[dict[str, Any], ...] = tuple(_CATALOG.get("regional_industry_packs", []))
PUBLISHING_SURFACES: tuple[dict[str, Any], ...] = tuple(_CATALOG.get("publishing_surfaces", []))


def _norm_token(value: str) -> str:
    return unicodedata.normalize("NFKC", str(value or "")).strip().casefold()


def _derive_defaults(recon: dict[str, Any]) -> dict[str, Any]:
    mode = str(recon.get("project_mode", "GREENFIELD")).upper()
    if mode not in ("GREENFIELD", "BROWNFIELD"):
        mode = "GREENFIELD"
    tracks = ["iso_42001_42005_42006", "gdpr_iso_27701", "nist_rmf_omb_m25_22", "imda_agentic_ai"]
    packs = ["general_software"]
    surfaces = ["git_push", "github_release"]
    if recon.get("synthetic_media_files"):
        tracks.append("c2pa_2_1_iscc")
        packs.append("creator_c2pa_shield")
        surfaces.append("social_video_platforms")
    deploys = set(recon.get("deployment_configs", []))
    if any(p in deploys for p in ("vercel.json", "netlify.toml", "wrangler.toml")):
        surfaces.append("vercel_netlify")
    if "supabase/config.toml" in deploys:
        surfaces.append("supabase_cloud")
    if recon.get("detected_manifests"):
        surfaces.append("npm_pypi_registry")
    return {
        "project_mode": mode,
        "actor_role": "creator" if recon.get("synthetic_media_files") and not recon.get("detected_ai_sdks") else "deployer",
        "compliance_tier": "builder",
        "regulatory_tracks": tracks,
        "regional_industry_packs": packs,
        "publishing_surfaces": surfaces,
        "commercial_publishing": True,
        "core_values_mode": "founder_default",
        "covenant_confirmation": "I ACCEPT THE 95/5 COVENANT",
    }


def build_antigravity_ask_questions(recon: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Build novice-friendly UI question payloads compatible with Antigravity ask_question."""
    defaults = _derive_defaults(recon or {})
    ui_questions: list[dict[str, Any]] = []
    for phase in QUESTIONNAIRE_PHASES:
        edu = f"{phase['what_this_means_in_plain_english']} Why it matters: {phase['why_it_matters']}"
        for q in phase["questions"]:
            qid = q["id"]
            default_val = defaults.get(qid)
            default_set = set(default_val) if isinstance(default_val, list) else {str(default_val)}
            rec_opts, other_opts = [], []
            for opt in q["options"]:
                val = str(opt["value"])
                entry = f"{val} — {opt['label']}"
                (rec_opts if val in default_set else other_opts).append(
                    f"(Recommended) {entry}" if val in default_set else entry
                )
            ui_questions.append({
                "phase_number": phase["phase_number"],
                "question_id": qid,
                "question": f"[Phase {phase['phase_number']}: {phase['title']}] {q['question']} ({edu})",
                "options": rec_opts + other_opts,
                "is_multi_select": bool(q["is_multi_select"]),
            })
    return ui_questions


def _normalize_choice(raw: Any, valid_values: tuple[str, ...], default: str, uppercase_out: bool = False) -> str:
    lookup = {v.casefold(): (v.upper() if uppercase_out else v) for v in valid_values}
    tok = _norm_token(str(raw or ""))
    if "—" in tok:
        tok = tok.replace("(recommended)", "").split("—", 1)[0].strip()
    return lookup.get(tok, default.upper() if uppercase_out else default)


def _normalize_multi(raw: Any, valid_values: tuple[str, ...], default: list[str]) -> list[str]:
    lookup = {v.casefold(): v for v in valid_values}
    items = raw.split(",") if isinstance(raw, str) else (list(raw) if isinstance(raw, (list, tuple, set)) else [])
    resolved: list[str] = []
    for item in items:
        tok = _norm_token(str(item))
        if "—" in tok:
            tok = tok.replace("(recommended)", "").split("—", 1)[0].strip()
        if tok in lookup and lookup[tok] not in resolved:
            resolved.append(lookup[tok])
    return resolved or list(default)


def run_cli_questionnaire(
    recon: dict[str, Any],
    answers_override: dict[str, Any] | None = None,
    input_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Execute 6-phase discovery questionnaire with ALL CAPS visual accessibility neutrality."""
    defaults = _derive_defaults(recon)
    raw_answers: dict[str, Any] = dict(answers_override or {})
    if answers_override is None and input_fn is not None:
        raw_answers = _prompt_answers(input_fn, defaults)
    for key in ("commercial_publishing", "brand_trademark_clearance_verified"):
        if key in raw_answers and type(raw_answers[key]) is not bool:
            raise ValueError(f"{key} must be a boolean.")
    conf_raw = str(raw_answers.get("covenant_confirmation", defaults["covenant_confirmation"]))
    was_all_caps = any(c.isalpha() for c in conf_raw) and conf_raw == conf_raw.upper()
    conf_norm = _norm_token(conf_raw)
    if conf_norm in ("decline", "reject", "no", "n", "cancel", "i do not accept", "do not accept", "not accept"):
        raise PermissionError("COVENANT_DECLINED: Human principal declined the 95/5 Compliance Covenant.")
    if conf_norm not in ACCEPTED_CONFIRMATION_TOKENS:
        raise PermissionError(f"COVENANT_UNCONFIRMED: Unrecognized confirmation response '{conf_raw}'.")

    cv_mode = validate_core_values_mode(raw_answers.get("core_values_mode", defaults["core_values_mode"]))
    q_opts = {q["id"]: tuple(str(o["value"]) for o in q["options"]) for p in QUESTIONNAIRE_PHASES for q in p["questions"]}
    res: dict[str, Any] = {
        "project_mode": _normalize_choice(raw_answers.get("project_mode"), q_opts["project_mode"], defaults["project_mode"], uppercase_out=True),
        "actor_role": _normalize_choice(raw_answers.get("actor_role"), q_opts["actor_role"], defaults["actor_role"]),
        "compliance_tier": _normalize_choice(raw_answers.get("compliance_tier"), q_opts["compliance_tier"], defaults["compliance_tier"]),
        "regulatory_tracks": _normalize_multi(raw_answers.get("regulatory_tracks"), q_opts["regulatory_tracks"], defaults["regulatory_tracks"]),
        "regional_industry_packs": _normalize_multi(raw_answers.get("regional_industry_packs"), q_opts["regional_industry_packs"], defaults["regional_industry_packs"]),
        "publishing_surfaces": _normalize_multi(raw_answers.get("publishing_surfaces"), q_opts["publishing_surfaces"], defaults["publishing_surfaces"]),
        "commercial_publishing": raw_answers.get("commercial_publishing", defaults["commercial_publishing"]),
        "core_values_mode": cv_mode,
        "brand_trademark_clearance_verified": raw_answers.get("brand_trademark_clearance_verified", False),
        "covenant_accepted": True,
        "covenant_confirmation_normalized": conf_norm,
        "accessibility_neutrality": {"inferred_anger_or_yelling": False, "all_caps_input_detected": was_all_caps, "tone_penalty": 0.0},
    }
    if "custom_core_values_text" in raw_answers:
        res["custom_core_values_text"] = validate_custom_core_values_text(str(raw_answers["custom_core_values_text"]))
    if "disabled_core_values_sections" in raw_answers:
        res["disabled_core_values_sections"] = [str(s) for s in raw_answers["disabled_core_values_sections"]]
    return res


def _prompt_answers(ask: Callable[[str], str], defaults: dict[str, Any]) -> dict[str, Any]:
    """Reject typos instead of silently substituting a different choice."""
    answers = {}
    for phase in QUESTIONNAIRE_PHASES:
        for q in phase["questions"]:
            key = q["id"]
            if key == "covenant_confirmation":
                choice = _norm_token(ask("Check licenses for commercial publishing? [yes/no, default yes] "))
                if choice not in ("", "yes", "y", "no", "n"):
                    raise ValueError("Choose yes or no for commercial publishing.")
                answers["commercial_publishing"] = choice not in ("no", "n")
                answers[key] = ask("The 95/5 covenant leaves you responsible for release decisions, "
                                   "accurate disclosures and required reviews. "
                                   "Type I ACCEPT to continue or DECLINE to stop. ")
                if _norm_token(answers[key]) != "i accept":
                    raise PermissionError("Explicit confirmation required.")
                continue
            options = [o["value"] for o in q["options"]]
            allowed = {v.casefold() for v in options}
            multi = q["is_multi_select"]
            default = ", ".join(defaults[key]) if multi else defaults[key]
            hint = "Separate choices with commas. " if multi else ""
            response = ask(f"{q['question']} {' | '.join(options)}. {hint}[{default}] ").strip()
            if response:
                parts = response.split(",") if multi else [response]
                if any(_norm_token(x) not in allowed for x in parts):
                    raise ValueError(f"Unrecognized choice for {key}.")
                answers[key] = response
            if key == "core_values_mode":
                mode = validate_core_values_mode(response or default)
                if mode == "bring_your_own":
                    text = ask("Enter your project values on one line. ").strip()
                    if not text:
                        raise ValueError("Custom values are required.")
                    answers["custom_core_values_text"] = validate_custom_core_values_text(text)
                elif mode == "customize_sections":
                    raw = ask("Optional sections to omit (2.5, 1.2, 3), separated by commas. ")
                    omit = [k.strip() for k in raw.split(",") if k.strip()]
                    if any(k not in OPTIONAL_SECTION_ALLOWLIST for k in omit):
                        raise ValueError("Unrecognized optional section.")
                    answers["disabled_core_values_sections"] = omit
    return answers


def cli_run_questionnaire(target_dir: str | Path = ".", *, apply: bool = False) -> int:
    """Preview by default. Apply only the answers from this interactive session."""
    import sys
    from bootstrap.repo_recon import scan_target_project

    interactive = sys.stdin.isatty()
    if apply and not interactive:
        print("Applying answers requires an interactive terminal.", file=sys.stderr)
        return 2
    if not apply:
        print("Preview only. To save choices, run compliahead questionnaire --apply. "
              "The bootstrap command uses separate defaults.", file=sys.stderr)
    try:
        root = Path(target_dir).resolve()
        folders = None
        if apply:
            from bootstrap.questionnaire_apply import apply_answers, require_fresh_project
            project_id = require_fresh_project(root)
        else:
            from apps.autopilot.workspace_scope import check_scan_folders, load_saved_autopilot_settings
            saved = load_saved_autopilot_settings(root)
            if saved["watch_scope"] == "workspace_only":
                folders = saved["selected_folders"]
                if not folders or saved["folders_unavailable"]:
                    raise ValueError("Review the selected folders in Studio before previewing this project.")
                check_scan_folders(root, folders)
        recon = scan_target_project(root, selected_folders=folders)
        result = run_cli_questionnaire(recon, input_fn=input if interactive else None)
        if apply:
            report = apply_answers(root, result, input, project_id=project_id)
        else:
            if not interactive:
                result.update(covenant_accepted=False, covenant_confirmation_normalized="")
                result["accessibility_neutrality"]["all_caps_input_detected"] = False
            report = {"recon_mode": recon["project_mode"], "questionnaire": result}
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    except (EOFError, KeyboardInterrupt, ValueError, OSError) as exc:
        print(f"Setup incomplete. {exc or 'Session ended.'}", file=sys.stderr)
        return 2


cli_launch_questionnaire = cli_run_questionnaire

__all__ = [
    "ACCEPTED_CONFIRMATION_TOKENS",
    "BIDI_CONTROL_CODEPOINTS",
    "COMPLIANCE_TIERS",
    "CORE_VALUES_MODES",
    "MAX_CUSTOM_CORE_VALUES_BYTES",
    "OPTIONAL_SECTION_ALLOWLIST",
    "PUBLISHING_SURFACES",
    "QUESTIONNAIRE_PHASES",
    "REGIONAL_INDUSTRY_PACKS",
    "VALID_CORE_VALUES_MODES",
    "build_antigravity_ask_questions",
    "cli_launch_questionnaire",
    "cli_run_questionnaire",
    "inferred_anger_or_yelling",
    "load_default_core_values_template",
    "load_founders_note",
    "render_project_core_values",
    "run_cli_questionnaire",
    "sign_human_ai_covenant",
    "validate_core_values_mode",
    "verify_human_ai_covenant",
]
