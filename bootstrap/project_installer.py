#!/usr/bin/env python3
"""
CompliAhead Universal Project Bootstrapper & Global Skill Bundle Builder (`bootstrap/project_installer.py`).
Turns any Greenfield or Brownfield repository into a real-time audited, publish-gated ISO 42001 /
EU AI Act / GDPR / NIST AI RMF / C2PA 2.1 compliant workspace, and generates the global Skill bundle
for `~/.gemini/config/skills/ai-governance-architect/` and `~/.claude/skills/ai-governance-architect/`.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import shlex
import sys
from pathlib import Path
from typing import Any

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

NOMOS_ROOT = Path(__file__).resolve().parents[1]
if str(NOMOS_ROOT) not in sys.path:
    sys.path.insert(0, str(NOMOS_ROOT))

from bootstrap.fs_atomic_writer import (  # noqa: E402
    backup_existing_git_hook,
    merge_claude_hook_settings,
    verify_no_symlink_ancestors,
    write_regular_file_atomic,
)
from bootstrap.installer_templates import (  # noqa: E402
    PINNED_PYTHON,
    _render_ci_workflow,
    _render_git_hook,
    build_global_skill_bundle,
)
from bootstrap.publish_gate import evaluate_project_publish_readiness  # noqa: E402
from bootstrap.questionnaire_wizard import (  # noqa: E402
    load_founders_note,
    render_project_core_values,
    run_cli_questionnaire,
    sign_human_ai_covenant,
)
from bootstrap.repo_recon import scan_target_project  # noqa: E402
from engine.integrity_ledger import PersistentWormLedgerFIM, derive_fim_hmac_key  # noqa: E402

inferred_anger_or_yelling: bool = False


def _write_regular_file(
    path: Path, content: str, executable: bool = False, root_boundary: Path | None = None
) -> None:
    write_regular_file_atomic(path, content, executable=executable, root_boundary=root_boundary)


def _build_project_charter(questionnaire: dict[str, Any], target_root: Path | None = None) -> dict[str, Any]:
    template_path = NOMOS_ROOT / "governance" / "AIMS_AND_GDPR_CHARTER.json"
    charter = copy.deepcopy(json.loads(template_path.read_text(encoding="utf-8")))
    charter["workspace_root"] = str(target_root.resolve()) if target_root is not None else "."
    tier = str(questionnaire.get("compliance_tier", "builder")).lower()
    charter["active_governance_profile"] = {
        "shield": "shield",
        "builder": "builder",
        "enterprise": "enterprise",
        "emergency": "enterprise",
    }.get(tier, "shield")
    charter["compliance_rigor_tier"] = tier
    charter["actor_role"] = questionnaire.get("actor_role", "deployer")
    charter["project_mode"] = questionnaire.get("project_mode", "GREENFIELD")
    charter["selected_regulatory_tracks"] = list(questionnaire.get("regulatory_tracks", []))
    charter["selected_regional_industry_packs"] = list(questionnaire.get("regional_industry_packs", []))
    charter["selected_publishing_surfaces"] = list(questionnaire.get("publishing_surfaces", []))
    charter["core_values_mode"] = questionnaire.get("core_values_mode", "founder_default")
    charter.setdefault("upstream_constitutional_bindings", {})["core_values_master_sha256"] = ""
    if questionnaire.get("core_values_sha256"):
        charter["core_values_sha256"] = questionnaire["core_values_sha256"]
    charter["epistemic_status"] = "Bootstrapped CompliAhead Project Governance & WORM Ledger Charter"
    return charter


def _render_starter_privacy_md(recon: dict[str, Any]) -> str:
    sdks = ", ".join(recon.get("detected_ai_sdks", [])) or "local sovereign governance engines"
    vdbs = ", ".join(recon.get("detected_vector_dbs", [])) or "none"
    return (
        "# Privacy Notice & Data Protection Disclosure (`PRIVACY.md`)\n\n"
        "## 1. Personal Data & Processing Purpose\n"
        "This project processes user inputs strictly to deliver application features under GDPR Art. 6 & Art. 25\n"
        "privacy-by-design controls, envelope-encrypted storage, and per-subject key-shredding erasure.\n\n"
        "## 2. Artificial Intelligence & Subprocessor Transparency\n"
        f"- Active AI model/SDK integrations detected at bootstrap: `{sdks}`.\n"
        f"- Active vector/embedding retention stores: `{vdbs}`.\n"
        "- Zero unconsented third-party behavioral telemetry trackers are permitted.\n"
    )


def _render_starter_terms_md(recon: dict[str, Any]) -> str:
    sdks = ", ".join(recon.get("detected_ai_sdks", [])) or "automated AI assistance"
    return (
        "# Terms of Service & AI Transparency Disclosure (`TERMS.md`)\n\n"
        "## 1. AI-Assisted Output & Human Oversight\n"
        f"Portions of this service utilize artificial intelligence (`{sdks}`). Outputs are subject to\n"
        "tamper-evident auditability, C2PA synthetic media provenance where applicable, and accountable\n"
        "human oversight in accordance with our signed 95/5 Human-AI Compliance Covenant.\n"
    )


def bootstrap_project(
    target_dir: str | Path,
    questionnaire_result: dict[str, Any] | None = None,
    answers_override: dict[str, Any] | None = None,
    scaffold_missing_legal_docs: bool = False,
) -> dict[str, Any]:
    """Bootstrap any Greenfield or Brownfield directory with WORM ledger, Covenant, and publish gates."""
    raw_target = Path(target_dir)
    verify_no_symlink_ancestors(raw_target)
    root = raw_target.resolve()
    root.mkdir(parents=True, exist_ok=True)

    recon = scan_target_project(root)
    q_res = dict(questionnaire_result or run_cli_questionnaire(recon, answers_override=answers_override))

    if os.name == "nt":
        # The ledger's ordinary mkdir would inherit the parent project's ACL.
        from bootstrap.windows_storage import initialize_metadata
        initialize_metadata(root)
    from bootstrap.local_metadata import exclude_local_metadata
    exclude_local_metadata(root)
    ledger = PersistentWormLedgerFIM(root)
    raw_key = ledger.key_path.read_bytes()
    hmac_key = derive_fim_hmac_key(raw_key[:32], raw_key[32:])

    core_values_mode = str(q_res.get("core_values_mode", "founder_default")).strip().lower()
    core_values_content = render_project_core_values(
        mode=core_values_mode,
        custom_text=str(q_res.get("custom_core_values_text", "")),
        disabled_sections=q_res.get("disabled_core_values_sections"),
        workspace_root=root,
    )
    core_values_path = root / "governance" / "CORE_VALUES.md"
    _write_regular_file(core_values_path, core_values_content, root_boundary=root)
    core_values_sha256 = hashlib.sha256(core_values_content.encode("utf-8")).hexdigest()

    q_res["core_values_mode"] = core_values_mode
    q_res["core_values_sha256"] = core_values_sha256

    if core_values_mode != "statutory_floor_only":
        founders_note_content = load_founders_note(workspace_root=root)
        _write_regular_file(root / "governance" / "FOUNDERS_NOTE.md", founders_note_content, root_boundary=root)

    charter = _build_project_charter(q_res, target_root=root)
    charter_path = root / "governance" / "AIMS_AND_GDPR_CHARTER.json"
    _write_regular_file(charter_path, json.dumps(charter, indent=2, sort_keys=True) + "\n", root_boundary=root)

    git_hooks_dir = root / ".git" / "hooks"
    verify_no_symlink_ancestors(git_hooks_dir, boundary=root)
    git_hooks_dir.mkdir(parents=True, exist_ok=True)
    pre_commit_path = git_hooks_dir / "pre-commit"
    pre_push_path = git_hooks_dir / "pre-push"
    backup_existing_git_hook(pre_commit_path, root_boundary=root)
    backup_existing_git_hook(pre_push_path, root_boundary=root)
    pre_commit_src = _render_git_hook("pre-commit", root)
    pre_push_src = _render_git_hook("pre-push", root)
    _write_regular_file(pre_commit_path, pre_commit_src, executable=True, root_boundary=root)
    _write_regular_file(pre_push_path, pre_push_src, executable=True, root_boundary=root)
    q_res["git_hook_digests"] = {
        "pre-commit": hashlib.sha256(pre_commit_src.encode("utf-8")).hexdigest(),
        "pre-push": hashlib.sha256(pre_push_src.encode("utf-8")).hexdigest(),
    }

    covenant = sign_human_ai_covenant(q_res, hmac_key=hmac_key, workspace_root=root)
    covenant_path = root / "governance" / "HUMAN_AI_COMPLIANCE_COVENANT.json"
    _write_regular_file(covenant_path, json.dumps(covenant, indent=2, sort_keys=True) + "\n", root_boundary=root)

    if q_res.get("brand_trademark_clearance_verified"):
        tm_path = root / "governance" / "BRAND_TRADEMARK_CLEARANCE.json"
        _write_regular_file(
            tm_path,
            json.dumps({"status": "CLEARED", "cleared": True, "verified_by_covenant": True}, indent=2, sort_keys=True) + "\n",
            root_boundary=root,
        )

    if scaffold_missing_legal_docs:
        if not recon["has_privacy_policy"]:
            _write_regular_file(root / "PRIVACY.md", _render_starter_privacy_md(recon), root_boundary=root)
        if not recon["has_terms_policy"]:
            _write_regular_file(root / "TERMS.md", _render_starter_terms_md(recon), root_boundary=root)

    gate_cmd = (
        f"PYTHONPATH={shlex.quote(str(NOMOS_ROOT))} {shlex.quote(PINNED_PYTHON)} -I -B "
        f"{shlex.quote(str(NOMOS_ROOT / 'bootstrap' / 'publish_gate.py'))} "
        f"--project-root {shlex.quote(str(root))} --hook-stdin"
    )
    agy_hooks = {"hooks": {"PreToolUse": [{"matcher": "run_command", "hooks": [{"type": "command", "command": gate_cmd}]}]}}
    _write_regular_file(
        root / ".agents" / "plugins" / "nomos42" / "hooks.json",
        json.dumps(agy_hooks, indent=2, sort_keys=True) + "\n",
        root_boundary=root,
    )

    claude_settings_path = root / ".claude" / "settings.json"
    verify_no_symlink_ancestors(claude_settings_path, boundary=root)
    claude_settings = merge_claude_hook_settings(claude_settings_path, gate_cmd)
    _write_regular_file(
        claude_settings_path,
        json.dumps(claude_settings, indent=2, sort_keys=True) + "\n",
        root_boundary=root,
    )

    ci_path = root / ".github" / "workflows" / "nomos42-publish-gate.yml"
    _write_regular_file(ci_path, _render_ci_workflow(), root_boundary=root)

    anchor = ledger.create_checkpoint(event_type="PROJECT_BOOTSTRAPPED_COVENANT_SEALED")
    readiness = evaluate_project_publish_readiness(root, command_line="git push")

    return {
        "status": "BOOTSTRAPPED",
        "target_dir": str(root),
        "project_mode": recon["project_mode"],
        "compliance_tier": q_res["compliance_tier"],
        "core_values_mode": core_values_mode,
        "core_values_path": str(core_values_path),
        "covenant_path": str(covenant_path),
        "charter_path": str(charter_path),
        "git_hooks": [str(pre_commit_path), str(pre_push_path)],
        "ci_workflow": str(ci_path),
        "worm_anchor": anchor,
        "initial_publish_readiness": readiness,
    }


def cli_bootstrap_project(target_dir: str = ".", profile: str = "shield") -> int:
    """CLI helper invoked by `./compliahead bootstrap <target_dir> --profile <tier>`."""
    os.umask(0o077)
    from bootstrap.questionnaire_apply import require_unconfigured
    try:
        require_unconfigured(Path(target_dir).resolve())
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    rep = bootstrap_project(
        target_dir=target_dir,
        answers_override={
            "compliance_tier": profile,
            "covenant_confirmation": "I ACCEPT THE 95/5 COVENANT",
        },
    )
    sys.stdout.write(json.dumps(rep, indent=2, sort_keys=True) + "\n")
    return 0
