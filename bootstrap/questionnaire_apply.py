"""Single-session CLI setup through Studio's manual scan and confirmed baseline."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Callable

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors

inferred_anger_or_yelling: bool = False


def require_unconfigured(root: Path) -> None:
    """Do not overwrite an existing setup with new CLI defaults."""
    if any(os.path.lexists(root / name) for name in ("governance", ".nomos42_data", ".compliahead_data")):
        raise ValueError("This project has existing governance or local state. Review settings in Studio.")


def require_fresh_project(root: Path) -> tuple[tuple[int, int], ...]:
    """Reject existing settings before discovery and detect project replacement while answering."""
    git = root / ".git"
    verify_no_symlink_ancestors(git, boundary=root)
    if not git.is_dir():
        raise ValueError("Start in the top directory of a standard Git repository.")
    require_unconfigured(root)
    return tuple((st.st_dev, st.st_ino) for st in (root.stat(), git.stat()))


def _checked(response: tuple, step: str) -> dict:
    status, _, body = response
    data = json.loads(body)
    if status != 200 or data.get("ok") is not True:
        reason = data.get("error", "Unconfirmed response")
        raise ValueError(f"{step} failed ({reason}). Review saved settings and Git hooks in Studio before retrying.")
    return data


def _scan_settings(ask: Callable[[str], str], answers: dict[str, Any]) -> dict:
    from apps.autopilot.workspace_scope import ALLOWED_REGIONS, validate_regions
    from apps.command_center.autopilot_detail_routes import ONBOARDING_ENUMS

    def choice(field: str, label: str, default: str) -> str:
        options = ONBOARDING_ENUMS[field]
        selected = ask(f"{label} ({', '.join(options)}) [{default}] ").strip().lower() or default
        if selected not in options:
            raise ValueError(f"Unrecognized choice for {field}.")
        return selected

    raw = ask(f"Scan regions ({', '.join(ALLOWED_REGIONS)}), separated by commas [global] ")
    regions, error = validate_regions([v.strip().lower() for v in (raw.strip() or "global").split(",")])
    if error or not regions:
        raise ValueError(error or "Choose at least one region.")
    settings = {k: answers[k] for k in ("compliance_tier", "commercial_publishing", "core_values_mode",
                                       "custom_core_values_text", "disabled_core_values_sections") if k in answers}
    settings.update(watch_scope="all_files", always_on=False, auto_stage_fixes=False, regions=regions,
                    cpu_mode=choice("cpu_mode", "Worker mode", "balanced"),
                    scale=choice("scale", "Team", "solo"),
                    surface=choice("surface", "Main activity", "code_agents"))
    return settings


def _identity(ask: Callable[[str], str]) -> tuple[str, str]:
    name = ask("Accountable name for project records. ").strip()
    email = ask("Accountable email for project records. ").strip()
    local, _, domain = email.partition("@")
    if (not name or len(name) > 120 or not name.isprintable() or not email.isprintable()
            or len(email) > 160 or not local or not domain or "@" in domain or any(c.isspace() for c in email)):
        raise ValueError("Enter a name (up to 120 characters) and an email like name@example.org (up to 160).")
    return name, email


def apply_answers(root: Path, answers: dict[str, Any], ask: Callable[[str], str],
                  *, project_id: tuple[tuple[int, int], ...] | None = None) -> dict:
    from apps.command_center.initial_git_hooks import hook_conflict
    from apps.command_center.onboarding_bootstrap_bridge import initialize_governance_baseline
    from apps.command_center.onboarding_routes import dispatch_autopilot_post
    from apps.command_center.server import CommandCenterStudio
    from bootstrap.publish_gate import evaluate_project_publish_readiness

    confirmation = answers.get("covenant_confirmation_normalized", "")
    if answers.get("covenant_accepted") is not True or confirmation != "i accept" or answers["compliance_tier"] == "skip":
        raise ValueError("An accepted covenant and an enforced tier are required.")
    if project_id is None:
        project_id = require_fresh_project(root)
    if reason := hook_conflict(root):
        raise ValueError(reason)
    settings = _scan_settings(ask, answers)
    name, email = _identity(ask)
    choices = {k: answers[k] for k in ("project_mode", "actor_role", "regulatory_tracks",
                                      "regional_industry_packs", "publishing_surfaces")}
    print(json.dumps({"project": str(root), **choices, **settings}, indent=2))
    print("Scan the whole project, create private state and install pre-commit and pre-push hooks. "
          "Governance files include your name and email. Review them before sharing. "
          "No background service or automatic staging.")
    if ask("Type APPLY to save and install. ").strip() != "APPLY":
        raise ValueError("Cancelled before installation.")
    if require_fresh_project(root) != project_id:
        raise ValueError("The project changed during setup. Start again.")
    if reason := hook_conflict(root):
        raise ValueError(reason)

    studio = CommandCenterStudio(root)
    scan = _checked(dispatch_autopilot_post(studio, "/api/autopilot/onboard-install", settings), "Scan")
    if scan["organizer"]["status"] != "SCAN_COMPLETE":
        raise ValueError("Scan incomplete. Review the saved scan in Studio before installing hooks.")
    payload = dict(settings, install_git_hooks=True, level_revision=scan["level_revision"],
                   accountable_human_name=name, accountable_human_email=email, covenant_confirmation=confirmation.upper())
    baseline = _checked(initialize_governance_baseline(studio, payload, cli_answers=answers), "Governance setup")
    if not baseline["git_hooks_installed"]:
        raise ValueError("Baseline created without Git hooks. Check setup in Studio.")
    gate = evaluate_project_publish_readiness(root, command_line="git push")
    return {"scan": scan["organizer"]["status"], "baseline": baseline,
            "git_push_allowed": gate["allowed"], "blocking_reasons": gate["blocking_reasons"]}
