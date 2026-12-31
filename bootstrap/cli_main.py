#!/usr/bin/env python3
"""
CompliAhead (`compliahead` / `nomos`) Portable Unified Governance & Compliance CLI (`bootstrap/cli_main.py`).
Provides PEP 621 console_scripts entrypoint `main(argv)` across local checkouts and PEP 427 wheel installs.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import sys
from pathlib import Path
from typing import Sequence

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

from bootstrap.authority_signer import cli_enroll_authority  # noqa: E402
from bootstrap.cli_core_commands import (  # noqa: E402,F401 - re-exported for callers
    cmd_approve,
    cmd_approve_or_reject,
    cmd_export,
    cmd_init,
    cmd_intake,
    cmd_lease,
    cmd_profile,
    cmd_reject,
    cmd_scan,
    cmd_status,
)
from bootstrap.cli_subcommands import register_extended_subcommands  # noqa: E402
from bootstrap.cli_v1_commands import EXIT_REFUSED, V1_SUBCOMMANDS, resolve_noninteractive_authority_signer  # noqa: E402,F401 - re-exported
from engine.arena_runner import ArenaRunner  # noqa: E402
from engine.crucible_self_improver import CrucibleSelfImprover  # noqa: E402

inferred_anger_or_yelling: bool = False


def resolve_cli_workspace_root() -> Path:
    """Resolve target workspace root across `COMPLIAHEAD_ROOT`, repo checkout, or PEP 427 wheel installs."""
    env_root = os.environ.get("COMPLIAHEAD_ROOT", "").strip()
    if env_root:
        if "\x00" in env_root:
            raise ValueError("COMPLIAHEAD_ROOT_INVALID")
        cand = Path(env_root)
        if cand.is_symlink():
            raise ValueError("COMPLIAHEAD_ROOT_SYMLINK_FORBIDDEN")
        resolved = cand.resolve()
        if resolved.exists() and not resolved.is_dir():
            raise ValueError("COMPLIAHEAD_ROOT_NOT_A_DIRECTORY")
        return resolved
    if (PACKAGE_ROOT / "governance" / "CORE-VALUES-MASTER.md").is_file():
        return PACKAGE_ROOT
    return Path.cwd().resolve()


def cmd_ui(args: argparse.Namespace) -> int:
    ws = resolve_cli_workspace_root()
    if getattr(args, "legacy_stepup", False):
        from engine.ui.localhost_approval_server import run_localhost_portal

        return run_localhost_portal(args.port, ws) or 0
    mod = importlib.import_module("apps.command_center.server")
    cli_argv = ["--host", getattr(args, "host", "127.0.0.1"), "--port", str(args.port), "--workspace", str(ws)]
    if getattr(args, "open_browser", False):
        cli_argv.append("--open-browser")
    if getattr(args, "once_json", False):
        cli_argv.append("--once-json")
    return mod.cli_launch_command_center(cli_argv) or 0


def cmd_mcp_http(args: argparse.Namespace) -> int:
    mod = importlib.import_module("platforms.agent_ecosystems.remote_mcp_apps_server")
    cli_argv = ["--host", args.host, "--port", str(args.port), "--workspace", str(resolve_cli_workspace_root())]
    if getattr(args, "allow_remote", False):
        cli_argv.append("--allow-remote")
    if getattr(args, "require_auth", False):
        cli_argv.append("--require-auth")
    if getattr(args, "public_base_url", ""):
        cli_argv.extend(["--public-base-url", str(args.public_base_url)])
    for allowed_host in getattr(args, "allowed_hosts", None) or ():
        cli_argv.extend(["--allowed-host", str(allowed_host)])
    return mod.cli_launch_remote_mcp_server(cli_argv) or 0


def cmd_readiness(_: argparse.Namespace) -> int:
    mod = importlib.import_module("readiness.verifier")
    rep = mod.ReadinessOracle(resolve_cli_workspace_root()).verify_all()
    print(json.dumps(rep, indent=2, sort_keys=True))
    return 0 if rep.get("all_verified") else 1


def cmd_arena_live(_: argparse.Namespace) -> int:
    mod = importlib.import_module("arena.live_arena_runner")
    rep = mod.LiveGladiatorialArenaRunner(resolve_cli_workspace_root()).run_live_gladiatorial_benchmarks()
    print(json.dumps(rep, indent=2, sort_keys=True))
    return 0 if rep.get("status") == "PASS" else 1


def build_parser(prog_name: str = "compliahead") -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=prog_name,
        description="CompliAhead v23.16.2 Multi-Platform Sovereign AI Governance CLI",
        epilog=f"v1 JSON subcommands ({', '.join(V1_SUBCOMMANDS)}) print one sorted-key JSON document and exit 0 on pass, "
        f"{EXIT_REFUSED} on a validation or verification refusal. Network use needs --enable-network.",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    s_init = sub.add_parser("init")
    s_init.add_argument("--event", default="CLI_CHECKPOINT")
    s_init.add_argument("--ticket", default="")
    s_init.set_defaults(func=cmd_init)

    s_st = sub.add_parser("status")
    s_st.add_argument("--heal", action="store_true")
    s_st.add_argument("--seal", default="")
    s_st.add_argument("--ticket", default="")
    s_st.set_defaults(func=cmd_status)

    s_sc = sub.add_parser("scan")
    s_sc.add_argument("path", nargs="?", default="")
    s_sc.add_argument("--text", default="")
    s_sc.set_defaults(func=cmd_scan)

    s_ap = sub.add_parser("approve")
    s_ap.add_argument("ticket_id")
    s_ap.set_defaults(func=cmd_approve)

    s_rj = sub.add_parser("reject")
    s_rj.add_argument("ticket_id")
    s_rj.set_defaults(func=cmd_reject)

    for ui_alias in ("ui", "studio"):
        s_ui = sub.add_parser(ui_alias)
        s_ui.add_argument("--host", default="127.0.0.1")
        s_ui.add_argument("--port", type=int, default=8432)
        s_ui.add_argument("--open-browser", action="store_true")
        s_ui.add_argument("--once-json", action="store_true")
        s_ui.add_argument("--legacy-stepup", action="store_true")
        s_ui.set_defaults(func=cmd_ui)

    s_mcp = sub.add_parser("mcp-http")
    s_mcp.add_argument("--host", default="127.0.0.1")
    s_mcp.add_argument("--port", type=int, default=8431)
    s_mcp.add_argument("--allow-remote", action="store_true")
    s_mcp.add_argument("--require-auth", action="store_true")
    s_mcp.add_argument("--public-base-url", default="")
    s_mcp.add_argument("--allowed-host", dest="allowed_hosts", action="append", default=[])
    s_mcp.set_defaults(func=cmd_mcp_http)

    s_pr = sub.add_parser("profile")
    s_pr.add_argument("target", nargs="?", default="")
    s_pr.add_argument("--ticket", default="")
    s_pr.set_defaults(func=cmd_profile)

    s_ls = sub.add_parser("lease")
    s_ls.add_argument("action", choices=("grant", "clear", "show"))
    s_ls.add_argument("--globs", nargs="*", default=[])
    s_ls.add_argument("--label", default="external_lane")
    s_ls.add_argument("--ttl", type=int, default=7200)
    s_ls.add_argument("--ticket", default="")
    s_ls.set_defaults(func=cmd_lease)

    s_ea = sub.add_parser("enroll-authority")
    s_ea.add_argument("--store", choices=("external", "keychain"), default="")
    s_ea.add_argument("--ticket", default="")
    s_ea.set_defaults(func=lambda a: cli_enroll_authority(resolve_cli_workspace_root(), a.store, a.ticket))

    s_ex = sub.add_parser("export")
    s_ex.add_argument("--format", default="oscal")
    s_ex.set_defaults(func=cmd_export)

    sub.add_parser("arena").set_defaults(func=lambda _: (print(json.dumps(ArenaRunner(resolve_cli_workspace_root()).run_arena_verification(), indent=2, sort_keys=True)) or 0))
    sub.add_parser("arena-live").set_defaults(func=cmd_arena_live)
    sub.add_parser("readiness").set_defaults(func=cmd_readiness)

    s_cr = sub.add_parser("crucible")
    s_cr.add_argument("--simulations", type=int, default=500)
    s_cr.add_argument("--self-improve", action="store_true")
    s_cr.set_defaults(func=lambda a: (print(json.dumps(CrucibleSelfImprover(resolve_cli_workspace_root()).run_simulations(a.simulations, self_improve=a.self_improve), indent=2, sort_keys=True)) or 0))

    s_in = sub.add_parser("intake")
    s_in.add_argument("file")
    s_in.set_defaults(func=cmd_intake)

    register_extended_subcommands(sub, resolve_cli_workspace_root)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    os.umask(0o077)
    parsed = build_parser().parse_args(list(argv) if argv is not None else None)
    return int(parsed.func(parsed))


if __name__ == "__main__":
    raise SystemExit(main())
