"""
CompliAhead installer templates: Git hook and CI workflow renderers plus the global Skill bundle builder.
"""

from __future__ import annotations

import shlex
from pathlib import Path
from typing import Any

from bootstrap.brand_loader import load_brand_tokens, resolve_portable_python
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic

inferred_anger_or_yelling: bool = False
NOMOS_ROOT = Path(__file__).resolve().parents[1]
PINNED_PYTHON = resolve_portable_python()


def _render_git_hook(hook_kind: str, target_root: Path) -> str:
    gate_script = NOMOS_ROOT / "bootstrap" / "publish_gate.py"
    return (
        "#!/bin/sh\n"
        "set -eu\n"
        f"PYTHONPATH={shlex.quote(str(NOMOS_ROOT))} {shlex.quote(PINNED_PYTHON)} -I {shlex.quote(str(gate_script))} "
        f"--project-root {shlex.quote(str(target_root))} --git-hook {shlex.quote(hook_kind)}\n"
        'if [ -f "$0.pre_compliahead" ] && [ ! -L "$0.pre_compliahead" ] && [ -x "$0.pre_compliahead" ]; then\n'
        '  exec "$0.pre_compliahead" "$@"\n'
        "fi\n"
    )


def _render_ci_workflow() -> str:
    tokens = load_brand_tokens()
    display = str(tokens.get("display_name", "CompliAhead"))
    slug = str(tokens.get("slug", "compliahead"))
    return (
        f"name: {display} Unfailing Compliance & Publish Gate\n"
        "on:\n"
        "  push:\n"
        "    branches: [main, production, release]\n"
        "  pull_request:\n"
        "  release:\n"
        "    types: [created, published]\n"
        "jobs:\n"
        f"  {slug}-compliance-gate:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - uses: actions/setup-python@v5\n"
        "        with:\n"
        "          python-version: '3.12'\n"
        f"      - name: Verify {display} 7-Gate Publish Readiness\n"
        "        run: |\n"
        f"          if [ -f ./{slug} ] && [ ! -L ./{slug} ]; then\n"
        f"            python3 -I ./{slug} publish-check --command 'gh release create'\n"
        f"          elif [ -f .{slug}/requirements.lock ]; then\n"
        f"            python3 -m pip install --no-index --require-hashes --find-links .{slug}/wheels -r .{slug}/requirements.lock\n"
        "            python3 -I -m bootstrap.publish_gate --project-root . --command 'gh release create'\n"
        "          else\n"
        f"            echo '{slug}: vendor ./{slug} or a hash-locked wheel in .{slug}/wheels; registry installs are refused' >&2\n"
        "            exit 1\n"
        "          fi\n"
    )


def build_global_skill_bundle(output_dir: str | Path) -> dict[str, Any]:
    """Generate globally installable `ai-governance-architect` Skill bundle."""
    raw_out = Path(output_dir)
    verify_no_symlink_ancestors(raw_out)
    out = raw_out.resolve()
    skill_dir = out / "ai-governance-architect"
    scripts_dir = skill_dir / "scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)
    tokens = load_brand_tokens()

    skill_md = (
        "---\n"
        "name: ai-governance-architect\n"
        "description: Use this skill whenever the user asks about compliance, compliance gaps, compliance check, "
        "ISO 42001, EU AI Act, GDPR, NIST AI RMF, C2PA, trademark clearance, or safe publishing. "
        "Launches the 6-Phase CompliAhead Discovery Questionnaire in any new or existing repository, installs real-time "
        "WORM auditability, and blocks publishing until configured local checks pass (Conformity: NOT CLAIMED).\n"
        "---\n\n"
        f"# {tokens['display_name']} Global AI Governance & Publish-Gate Skill\n\n"
        "## Workflow When Invoked in Any New or Existing Project\n"
        "1. Run repository reconnaissance and generate novice-friendly discovery questions:\n"
        f"   `{PINNED_PYTHON} -I {scripts_dir / 'launch_nomos_questionnaire.py'} --target-dir . --emit-questions`\n"
        "2. Present the 6-Phase Discovery Questionnaire to the user (`ask_question` in Antigravity or CLI prompts),\n"
        "   preserving `inferred_anger_or_yelling = False` for ALL CAPS accessibility input.\n"
        "3. Bootstrap the repository with WORM auditability, signed 95/5 Covenant, and multi-vector publish gates:\n"
        f"   `{PINNED_PYTHON} -I {scripts_dir / 'launch_nomos_questionnaire.py'} --target-dir . --bootstrap`\n"
        "4. Before any `git push`, `gh release`, `vercel --prod`, `netlify deploy`, `npm publish`, `twine`, `wrangler`,\n"
        "   `supabase`, or `docker push`, verify 7-gate compliance readiness:\n"
        f"   `PYTHONPATH={NOMOS_ROOT} {PINNED_PYTHON} -I -m bootstrap.publish_gate --project-root . --command 'git push'`\n"
    )
    skill_md_path = skill_dir / "SKILL.md"
    write_regular_file_atomic(skill_md_path, skill_md, root_boundary=out)

    launcher_py = (
        f"#!{PINNED_PYTHON} -I\n"
        '"""Global launcher for CompliAhead 6-Phase Discovery Questionnaire & Project Bootstrapper."""\n'
        "from __future__ import annotations\n"
        "import argparse\n"
        "import json\n"
        "import sys\n"
        "from pathlib import Path\n\n"
        f"NOMOS_HOME = Path({repr(str(NOMOS_ROOT))})\n"
        "if str(NOMOS_HOME) not in sys.path:\n"
        "    sys.path.insert(0, str(NOMOS_HOME))\n\n"
        "from bootstrap.project_installer import bootstrap_project\n"
        "from bootstrap.questionnaire_wizard import build_antigravity_ask_questions\n"
        "from bootstrap.repo_recon import scan_target_project\n\n"
        "def main() -> int:\n"
        "    ap = argparse.ArgumentParser()\n"
        "    ap.add_argument('--target-dir', default='.')\n"
        "    ap.add_argument('--emit-questions', action='store_true')\n"
        "    ap.add_argument('--bootstrap', action='store_true')\n"
        "    ap.add_argument('--tier', default='builder')\n"
        "    args = ap.parse_args()\n"
        "    target = Path(args.target_dir).resolve()\n"
        "    recon = scan_target_project(target)\n"
        "    if args.emit_questions:\n"
        "        out = {'recon': recon, 'questions': build_antigravity_ask_questions(recon)}\n"
        "        sys.stdout.write(json.dumps(out, indent=2, sort_keys=True) + '\\n')\n"
        "        return 0\n"
        "    if args.bootstrap:\n"
        "        rep = bootstrap_project(target, answers_override={'compliance_tier': args.tier, 'covenant_confirmation': 'I ACCEPT THE 95/5 COVENANT'})\n"
        "        sys.stdout.write(json.dumps(rep, indent=2, sort_keys=True) + '\\n')\n"
        "        return 0\n"
        "    sys.stdout.write(json.dumps(recon, indent=2, sort_keys=True) + '\\n')\n"
        "    return 0\n\n"
        "if __name__ == '__main__':\n"
        "    raise SystemExit(main())\n"
    )
    launcher_path = scripts_dir / "launch_nomos_questionnaire.py"
    write_regular_file_atomic(launcher_path, launcher_py, executable=True, root_boundary=out)

    return {
        "skill_dir": str(skill_dir),
        "skill_md": str(skill_md_path),
        "launcher_script": str(launcher_path),
        "recommended_global_targets": [
            "~/.gemini/config/skills/ai-governance-architect",
            "~/.claude/skills/ai-governance-architect",
        ],
    }
