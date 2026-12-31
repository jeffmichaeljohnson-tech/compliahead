"""
Extended Subcommand Registration for the CompliAhead Unified Governance CLI.

Extracted from `bootstrap/cli_main.py` to maintain <= 380 LOC modularity across
bootstrap, verification, shields, packaging, ZK bridge, deep-link, and oracle commands.
The nine v1 JSON subcommands (`bootstrap/cli_v1_commands.py`: `tsa-timestamp`, `trademark-docket`, `statutory-delta`,
`updater-manifest`, `optical-qr`, `zk-companion`, `verify-binder`, `export-auditor-html`, `readiness-doctor`) are attached
last; `compliahead -h` lists them with their help text and the root epilog names them from `V1_SUBCOMMANDS`.
`compliahead readiness-doctor [--online] [--offline-fixtures] [--require-production-ready]` is the read-only Category B
tier 1/2/3 check (exit 0 structurally valid, 2 corrupt or, on request, not production-ready; conformity NOT CLAIMED).
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from pathlib import Path
from typing import Any, Callable

from bootstrap.cli_v1_commands import register_v1_subcommands

inferred_anger_or_yelling: bool = False


def add_autopilot_arguments(parser: argparse.ArgumentParser, *, action: str = "action", workspace: str = ".") -> None:
    """Both entry points must distinguish omitted preferences from explicit overrides."""
    parser.add_argument(action, nargs="?", default="status", choices=("install", "status", "run-once", "daemon", "uninstall", "binder", "fix-preview", "apply-fix"))
    parser.add_argument("--id", default="")
    parser.add_argument("--sha", default="")
    # The rendered LaunchAgent / systemd / Task Scheduler entries pass `--workspace`; without it every launch exits 2.
    parser.add_argument("--workspace", default=workspace)
    parser.add_argument("--cpu-mode", choices=("all_cores", "balanced"))
    parser.add_argument("--watch-scope", choices=("all_files", "workspace_only"))
    parser.add_argument("--dry-os", action="store_true")


def _check_scan_settings(state: dict, saved: dict) -> None:
    """Refuse a broken saved selection before installing or scanning with fallback defaults."""
    from apps.autopilot.workspace_scope import validate_regions
    if not saved["configured"]:
        return
    profile = state.get("onboarding_profile", {})
    if (state.get("watch_scope") != saved["watch_scope"] or not isinstance(profile, dict)
            or state.get("cpu_mode", saved["cpu_mode"]) != saved["cpu_mode"]
            or any(type(profile.get(k, False)) is not bool for k in ("commercial_publishing", "auto_stage_fixes"))
            or ("regions" in profile and validate_regions(profile["regions"])[1])
            or not isinstance(state.get("cloud_scopes", []), list)):
        raise ValueError("INVALID_AUTOPILOT_SETTINGS")
    if saved["folders_unavailable"]:
        raise ValueError("FOLDER_UNAVAILABLE")


def autopilot_scan_command(ws: Path, args: argparse.Namespace) -> tuple[int, dict]:
    """Resolve the selected scope once, under the same lock used by Studio setup."""
    from apps.autopilot import os_service as service
    from apps.autopilot.binder_inspection import apply_single_fix, build_fix_preview, inspect_deliverable
    from apps.autopilot.binder_organizer import AutopilotOrganizer, binder_synthesis_lock
    from apps.autopilot.workspace_scope import check_scan_folders, load_saved_autopilot_settings

    with binder_synthesis_lock(ws, service._autopilot_dir(ws)):
        saved = load_saved_autopilot_settings(ws)
        state = service._load_raw_state(ws)
        _check_scan_settings(state, saved)
        scope = args.watch_scope or saved["watch_scope"]
        if scope != saved["watch_scope"] and (saved["configured"] or args.action != "install"):
            raise ValueError("SCAN_SCOPE_CHANGED")
        if scope == "workspace_only":
            check_scan_folders(ws, saved["selected_folders"])
        if args.action == "install":
            service.check_cli_registration(state, args.dry_os)
            installed = service.install_persistent_os_services(
                ws, cpu_mode=args.cpu_mode or saved["cpu_mode"], watch_scope=scope,
                cloud_scopes=state.get("cloud_scopes", []), dry_os_register=args.dry_os,
            )
        organizer = AutopilotOrganizer.from_saved_state(ws, cpu_mode=args.cpu_mode)
        if args.action == "fix-preview":
            return build_fix_preview(organizer, args.id)
        if args.action == "apply-fix":
            return apply_single_fix(organizer, args.id, args.sha)
        if args.action == "binder":
            return inspect_deliverable(organizer, args.id) if args.id else (200, organizer.get_cached_or_build_summary())
        summary = organizer.build_full_audit_binder()
        return 200, {"service": installed, "binder": summary} if args.action == "install" else summary


def register_extended_subcommands(sub: Any, resolve_ws_fn: Callable[[], Path]) -> None:
    """Attach Phase 4–13 extended subcommands to the root ArgumentParser subparsers."""
    s_boot = sub.add_parser("bootstrap")
    s_boot.add_argument("target_dir", nargs="?", default=".")
    s_boot.add_argument("--profile", default="shield")
    s_boot.set_defaults(
        func=lambda a: importlib.import_module("bootstrap.project_installer").cli_bootstrap_project(a.target_dir, a.profile)
    )

    questions = sub.add_parser("questionnaire", help="Preview answers or apply them to a fresh Git project")
    questions.add_argument("--apply", action="store_true", help="Scan this project and confirm governance and Git hook installation")
    questions.set_defaults(
        func=lambda a: importlib.import_module("bootstrap.questionnaire_wizard").cli_run_questionnaire(apply=a.apply)
    )

    s_pub = sub.add_parser("publish-check")
    s_pub.add_argument("--workspace", default=".")
    s_pub.add_argument("--command", default="")
    s_pub.add_argument("target", nargs="?", default="")
    s_pub.add_argument("--target", dest="target_opt", default="")
    s_pub.set_defaults(  # [W6-F16] `publish-check "git push"` == `publish-check --target "git push"`; --command keeps precedence
        func=lambda a: importlib.import_module("bootstrap.publish_gate").cli_check_publish(
            a.workspace, a.command or a.target_opt or a.target or "git push"
        )
    )

    s_vh = sub.add_parser("verify-human")
    s_vh.add_argument("--port", type=int, default=8421)
    s_vh.add_argument("--ticket-id", default="")
    s_vh.set_defaults(
        func=lambda a: importlib.import_module("apps.verification.portal_server").cli_launch_multimodal_portal(
            a.port, resolve_ws_fn(), ticket_id=a.ticket_id
        )
    )

    s_sh = sub.add_parser("shield")
    s_sh.add_argument("target_dir", nargs="?", default=".")
    s_sh.set_defaults(
        func=lambda a: importlib.import_module("shields.solopreneur_smb_shield").cli_run_shields(a.target_dir)
    )

    s_om = sub.add_parser("shadow")
    s_om.add_argument("target_dir", nargs="?", default=".")
    s_om.set_defaults(
        func=lambda a: importlib.import_module("shields.shadow_daemon").cli_scan_once(a.target_dir)
    )

    s_tm = sub.add_parser("trademark")
    s_tm.add_argument("candidate_name")
    s_tm.set_defaults(
        func=lambda a: importlib.import_module("shields.ip_trademark_engine").cli_check_trademark(a.candidate_name)
    )

    s_lg = sub.add_parser("legal-sync")
    s_lg.add_argument("target_dir", nargs="?", default=".")
    s_lg.set_defaults(
        func=lambda a: importlib.import_module("shields.legal_policy_sync_gate").cli_check_legal_sync(a.target_dir)
    )

    s_dist = sub.add_parser("dist")
    s_dist.add_argument("--output-dir", default="")
    s_dist.set_defaults(
        func=lambda a: importlib.import_module("scripts.build_release_distributions").cli_build_distributions(
            a.output_dir or None
        )
    )

    sub.add_parser("clean-room-verify").set_defaults(
        func=lambda _: importlib.import_module("readiness.clean_room_smoke").cli_run_clean_room_smoke()
    )

    s_zk = sub.add_parser("zk-bridge")
    s_zk.add_argument("zk_action", nargs="?", default="status", choices=("status", "pair", "push", "pull", "shred"))
    s_zk.add_argument("--session-id", default="")
    s_zk.add_argument("--workspace", default="")
    s_zk.add_argument("--pub-sha256", default="")
    s_zk.add_argument("--output-pem", default="")
    s_zk.add_argument("--peer-pub", default="")
    s_zk.add_argument("--seq-no", type=int, default=1)
    s_zk.add_argument("--envelope-file", default="")
    s_zk.add_argument("--relay-url", default="")
    s_zk.add_argument("--write-token", default="")
    s_zk.add_argument("--replace", action="store_true")
    s_zk.add_argument("--enable-network", action="store_true")
    s_zk.set_defaults(
        func=lambda a: importlib.import_module("cloud.zk_local_bridge").cli_run_zk_bridge(
            [
                a.zk_action,
                "--workspace",
                a.workspace or str(resolve_ws_fn()),
                *(["--session-id", a.session_id] if a.session_id else []),
                *(["--pub-sha256", a.pub_sha256] if a.pub_sha256 and a.zk_action == "pair" else []),
                *(["--output-pem", a.output_pem] if a.output_pem else []),
                *(["--peer-pub", a.peer_pub] if a.peer_pub else []),
                *(["--seq-no", str(a.seq_no)] if a.zk_action == "push" else []),
                *(["--envelope-file", a.envelope_file] if a.envelope_file else []),
                *(["--relay-url", a.relay_url] if a.relay_url else []),
                *(["--write-token", a.write_token] if a.write_token else []),
                *(["--replace"] if a.replace else []),
                *(["--enable-network"] if a.enable_network else []),
            ]
        )
    )

    s_dl = sub.add_parser("deep-link")
    s_dl.add_argument("uri", nargs="?", default="compliahead://studio?tab=readiness")
    s_dl.add_argument("--emit-manifests", action="store_true")
    s_dl.set_defaults(
        func=lambda a: importlib.import_module("apps.desktop_shell.deep_link_router").cli_route_deep_link(
            [a.uri, *(["--emit-manifests"] if a.emit_manifests else [])]
        )
    )

    def _cmd_brand_sync(a: argparse.Namespace) -> int:
        if a.check and a.dry_run is not None:
            sys.stderr.write("Cannot combine --check and --dry-run in one command.\n")
            return 2
        flags = ["--dry-run", a.dry_run] if a.dry_run is not None else ["--check"]
        return importlib.import_module("bootstrap.brand_sync").cli_run_brand_sync(["--workspace", str(resolve_ws_fn()), *flags])

    s_bs = sub.add_parser("brand-sync")
    s_bs.add_argument("--check", action="store_true")
    s_bs.add_argument("--dry-run", default=None)
    s_bs.set_defaults(func=_cmd_brand_sync)

    s_mac = sub.add_parser("macos-app")
    s_mac.add_argument("--manifest-only", action="store_true")
    s_mac.add_argument("--output-dir", default="")
    s_mac.set_defaults(
        func=lambda a: importlib.import_module("scripts.build_macos_app_bundle").cli_build_macos_app(
            ["--workspace", str(resolve_ws_fn()), *(["--manifest-only"] if a.manifest_only else []), *(["--output-dir", a.output_dir] if a.output_dir else [])]
        )
    )

    def _cmd_oracles(_: argparse.Namespace) -> int:
        runner = importlib.import_module("standards.acceptance_oracles.oracle_runner")
        report = runner.run_all_acceptance_oracles(resolve_ws_fn())
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
        return 0 if report.get("all_passed") else 1

    sub.add_parser("oracles").set_defaults(func=_cmd_oracles)

    s_ap = sub.add_parser("autopilot")
    add_autopilot_arguments(s_ap, action="ap_action", workspace="")
    s_ap.set_defaults(
        func=lambda a: importlib.import_module("apps.autopilot.os_service").cli_run_autopilot(
            [
                a.ap_action,
                "--workspace",
                a.workspace or str(resolve_ws_fn()),
                *(["--cpu-mode", a.cpu_mode] if a.cpu_mode else []),
                *(["--watch-scope", a.watch_scope] if a.watch_scope else []),
                "--id",
                a.id,
                "--sha",
                a.sha,
                *(["--dry-os"] if a.dry_os else []),
            ]
        )
    )

    s_ps = sub.add_parser("publish-shims")
    s_ps.add_argument("ps_args", nargs=argparse.REMAINDER)
    s_ps.set_defaults(
        func=lambda a: importlib.import_module("bootstrap.publish_shims").cli_run_publish_shims(a.ps_args)
    )

    s_gdpr = sub.add_parser("gdpr", help="GDPR Art. 17 subject vault (store, decrypt, erase, status)")
    s_gdpr.add_argument("gdpr_args", nargs=argparse.REMAINDER)
    s_gdpr.set_defaults(
        func=lambda a: importlib.import_module("bootstrap.gdpr_subject_vault").cli_run_gdpr_vault(
            [*a.gdpr_args, *([] if any(x == "--workspace" or x.startswith("--workspace=") for x in a.gdpr_args) else ["--workspace", str(resolve_ws_fn())])]
        )
    )

    s_nt = sub.add_parser("notices", help="OSS license notices (status, preview, apply)")
    s_nt.add_argument("nt_args", nargs=argparse.REMAINDER)
    s_nt.set_defaults(func=lambda a: importlib.import_module("apps.autopilot.oss_notice_applier").cli_run_notices(a.nt_args, workspace_root=resolve_ws_fn()))

    register_v1_subcommands(sub, resolve_ws_fn)
