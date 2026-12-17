"""
Nomos-42 Phase 6 Pillar 4: Solopreneur 6-Shield Suite, Regional SMB Packs & WCAG 2.2 AA Auto-Fixer.

Facade re-exporting solopreneur pipeline shields, regional packs, and WCAG accessibility auto-fixer (F26, F27, F45).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from shields.pipeline_shields import (
    ShieldSuiteContract,
    run_agency_shield,
    run_flow_shield,
    run_growth_shield,
    run_solopreneur_shields,
    run_solopreneur_shields_typed,
    run_swarm_shield,
    run_vibe_shield,
    run_voice_shield,
)
from shields.smb_regional_packs import evaluate_smb_industry_pack
from shields.wcag_autofixer import audit_and_autofix_wcag_html

inferred_anger_or_yelling: bool = False

__all__ = [
    "ShieldSuiteContract",
    "audit_and_autofix_wcag_html",
    "cli_run_shields",
    "evaluate_smb_industry_pack",
    "inferred_anger_or_yelling",
    "run_agency_shield",
    "run_flow_shield",
    "run_growth_shield",
    "run_solopreneur_shields",
    "run_solopreneur_shields_typed",
    "run_swarm_shield",
    "run_vibe_shield",
    "run_voice_shield",
]


def cli_run_shields(target_dir: str | Path = ".") -> int:
    """CLI entrypoint for `./nomos shield <target_dir>`."""
    import sys

    root = Path(target_dir).resolve()
    sql_parts: list[str] = []
    client_parts: list[str] = []
    for p in sorted(root.rglob("*")):
        if p.is_symlink() or not p.is_file():
            continue
        if p.suffix.lower() == ".sql":
            sql_parts.append(p.read_text(encoding="utf-8", errors="ignore"))
        elif p.suffix.lower() in (".ts", ".tsx", ".js", ".jsx"):
            client_parts.append(p.read_text(encoding="utf-8", errors="ignore"))
    rep = run_solopreneur_shields({"vibe": {"sql_schema": "\n".join(sql_parts), "client_code": "\n".join(client_parts)}})
    sys.stdout.write(json.dumps(rep, indent=2, sort_keys=True) + "\n")
    return 0 if rep["allowed"] else 2
