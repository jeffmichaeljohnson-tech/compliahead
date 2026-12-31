#!/usr/bin/env python3
"""
CompliAhead External Clean-Room Wheel Install & Dogfood Verifier (`readiness/clean_room_smoke.py`).

Installs the PEP 427 `.whl` into a temporary site-packages outside the source checkout and audits an external project there (zero
source imports, every `RECORD` SHA-256 verified, no `CORE-VALUES-MASTER.md` leakage, publish readiness 100.0%). The unpacked
`compliahead_mcp.compliahead_mcp_server` answers `initialize` + `tools/list` (exactly the source's `compliahead_*` tools) and a `tools/call`
of the policy-gate tool `compliahead_scan_content` on a clean factual string (`isError` falsy, allowed); the wheel's `compliahead` entry
point then runs three V1 subcommands. No source path (bytecode caches aside) may appear, vanish or change during the run (zero residue).
Wave-6 probes (`readiness/clean_room_v1_probes.py`) add `0o755` bridge modes, `export-binder`, uninitialized `status` and the MCP
`site-packages` guard, each once the unpacked wheel carries that change.
"""

from __future__ import annotations

import base64, configparser, csv, hashlib  # noqa: E401
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.brand_loader import resolve_portable_python  # noqa: E402
from engine import SAFE_ENV_PATH  # noqa: E402
from readiness.clean_room_v1_probes import extract_wheel_preserving_modes, run_wave6_wheel_probes  # noqa: E402
from scripts.creator_distribution import build_packages  # noqa: E402

inferred_anger_or_yelling: bool = False

MCP_MODULE = "compliahead_mcp.compliahead_mcp_server"
MCP_TOOL_PREFIX = "compliahead_"
V1_CLI_SMOKE: tuple[tuple[str, ...], ...] = (("tsa-timestamp", "--synthetic-self-test"), ("updater-manifest", "--help"), ("verify-binder", "--help"))
MCP_CALL_TOOL, MCP_CALL_TEXT = "compliahead_scan_content", "The audit binder lists 12 acceptance oracles and 55 locked requirements."
_HANDSHAKE = ({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {},
               "clientInfo": {"name": "compliahead-clean-room", "version": "1"}}}, {"jsonrpc": "2.0", "method": "notifications/initialized"})
_CALL = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": MCP_CALL_TOOL, "arguments": {"content_text": MCP_CALL_TEXT}}}
MCP_STDIO_REQUESTS, MCP_CALL_REQUESTS = ("".join(json.dumps(m) + "\n" for m in (*_HANDSHAKE, last)) for last in ({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, _CALL))


def _run_bounded(argv: list[str], timeout: int, **kwargs: Any) -> subprocess.CompletedProcess[str]:
    """A hung child is reported as returncode -9 with a TIMEOUT stderr instead of raising past the report."""
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False, **kwargs)
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")  # bytes even with text=True
        return subprocess.CompletedProcess(argv, -9, out, f"TIMEOUT_AFTER_{timeout}s")


def verify_wheel_record_digests(wheel_path: Path) -> dict[str, Any]:
    """Verify every member of a PEP 427 `.whl` matches its `RECORD` SHA-256 and byte length."""
    with zipfile.ZipFile(wheel_path, "r") as zf:
        names = set(zf.namelist())
        rec_candidates = [n for n in names if n.endswith(".dist-info/RECORD")]
        if len(names) != len(zf.infolist()):
            raise ValueError("Duplicate wheel member")
        if len(rec_candidates) != 1:
            raise ValueError(f"Expected exactly 1 .dist-info/RECORD in {wheel_path.name}, found {rec_candidates}")
        rec_name, verified_entries, seen_files = rec_candidates[0], 0, set()
        for fname, digest_spec, size_spec in csv.reader(io.StringIO(zf.read(rec_name).decode("utf-8"))):
            if fname in seen_files or (fname == rec_name and (digest_spec or size_spec)):
                raise ValueError(f"Duplicate or invalid RECORD entry: {fname}")
            seen_files.add(fname)
            if fname == rec_name:
                continue
            if fname not in names:
                raise ValueError(f"RECORD references missing member: {fname}")
            raw = zf.read(fname)
            if int(size_spec) != len(raw):
                raise ValueError(f"RECORD size mismatch for {fname}: {size_spec} != {len(raw)}")
            if digest_spec != "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("="):
                raise ValueError(f"RECORD sha256 mismatch for {fname}")
            verified_entries += 1
        if names - seen_files:
            raise ValueError(f"Unlisted files in wheel outside RECORD: {sorted(names - seen_files)}")
    return {"record_verified": True, "verified_files_count": verified_entries}


def extract_wheel_safely(wheel_path: Path, dest: Path) -> None:
    """Unpack a wheel, refusing symlink or special members, absolute or `..` paths and escapes; executable members become `0o755`."""
    extract_wheel_preserving_modes(wheel_path, dest)


_CLEAN_ROOM_PROBE_CODE = """
import io, json, os, site, sys
from contextlib import redirect_stdout
from pathlib import Path
clean_pkgs = os.environ["CLEAN_SITE_PACKAGES"]
ext_repo = Path(os.environ["CLEAN_EXT_REPO"]).resolve()
forbidden_src = os.environ["FORBIDDEN_SOURCE_REPO"]
sys.path[:] = [p for p in sys.path if forbidden_src not in os.path.realpath(p)]
site.addsitedir(clean_pkgs)
import bootstrap
import bootstrap.cli_main as cli_main
from bootstrap.project_installer import bootstrap_project
from bootstrap.publish_gate import evaluate_project_publish_readiness
from shields.brand_clearance import evaluate_brand_trademark_clearance
mod_file = str(Path(bootstrap.__file__).resolve())
assert mod_file.startswith(str(Path(clean_pkgs).resolve())), f"Loaded from outside wheel: {mod_file}"
assert all(forbidden_src not in os.path.realpath(p) for p in sys.path), f"Source repo leaked in sys.path: {sys.path}"
tm_bad, tm_good = (evaluate_brand_trademark_clearance({"package.json": json.dumps({"name": n})}) for n in ("NomosStudio", "ZephyrAudit"))
assert not tm_bad["cleared"] and tm_good["cleared"], f"Trademark clearance mismatch: {tm_bad} {tm_good}"
boot = bootstrap_project(ext_repo, answers_override={"project_mode": "BROWNFIELD", "compliance_tier": "shield", "core_values_mode": "founder_default",
                         "brand_trademark_clearance_verified": True, "covenant_confirmation": "I ACCEPT THE 95/5 COVENANT"}, scaffold_missing_legal_docs=True)
charter_obj = json.loads((ext_repo / "governance" / "AIMS_AND_GDPR_CHARTER.json").read_text(encoding="utf-8"))
assert charter_obj["workspace_root"] == str(ext_repo), f"Unexpected workspace_root: {charter_obj['workspace_root']}"
assert not (ext_repo / "governance" / "CORE-VALUES-MASTER.md").exists(), "Private CORE-VALUES-MASTER.md leaked!"
pub = evaluate_project_publish_readiness(ext_repo, command_line="git push origin main")
assert pub["allowed"] is True and pub["readiness_score_pct"] == 100.0, f"Clean-room publish gate blocked or below 100.0%: {pub}"
os.environ["COMPLIAHEAD_ROOT"] = str(ext_repo)
with redirect_stdout(buf := io.StringIO()):
    rc_status = cli_main.main(["status"])
status_json = json.loads(buf.getvalue())
assert rc_status == 0 and status_json["status"] == "CLEAN", f"CLI status failed: {status_json}"
print(json.dumps({"loaded_bootstrap_from": mod_file, "bootstrapped_mode": boot["core_values_mode"], "publish_allowed": pub["allowed"],
                  "readiness_score_pct": pub["readiness_score_pct"], "cli_status": status_json["status"],
                  "trademark_nomos_blocked": not tm_bad["cleared"], "trademark_zephyr_cleared": tm_good["cleared"]}))
"""

# argv: <mode> <target> [args...]; mode "mcp" runs a module as __main__, mode "entry" calls a `module:attr` console script.
_WHEEL_LAUNCHER_CODE = """
import importlib, importlib.util, os, runpy, site, sys
from pathlib import Path
pkgs = Path(os.environ["CLEAN_SITE_PACKAGES"]).resolve()
forbidden = os.environ["FORBIDDEN_SOURCE_REPO"]
sys.path[:] = [p for p in sys.path if forbidden not in os.path.realpath(p)]
site.addsitedir(str(pkgs))
mode, target, args = sys.argv[1], sys.argv[2], sys.argv[3:]
mod_name, _, attr = target.partition(":")
spec = importlib.util.find_spec(mod_name)
origin = Path(spec.origin).resolve() if spec and spec.origin else None
if origin is None or pkgs not in origin.parents:
    sys.exit(f"LOADED_OUTSIDE_WHEEL:{origin}")
if mode == "mcp":
    runpy.run_module(mod_name, run_name="__main__", alter_sys=True)
else:
    sys.argv = ["compliahead", *args]
    sys.exit(getattr(importlib.import_module(mod_name), attr)())
"""


def source_mcp_tool_names(ws: Path) -> list[str]:
    """Tool names the source tree declares; the wheel-installed server must advertise exactly these, in order."""
    spec = importlib.util.spec_from_file_location("_compliahead_source_mcp_tools", ws / "mcp" / "nomos_mcp_server.py")
    if spec is None or spec.loader is None:
        raise ImportError("SOURCE_MCP_SERVER_UNLOADABLE")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return [str(tool["name"]) for tool in module.MCP_TOOLS_SPEC]


def source_tree_state(ws: Path) -> dict[str, tuple[int, int, int]]:
    """Each path under `ws` but bytecode caches as (st_mode, size, mtime_ns); a new, removed, retyped, chmod-ed or rewritten path differs."""
    return {p.relative_to(ws).as_posix(): (st.st_mode, *((st.st_size, st.st_mtime_ns) if stat.S_ISREG(st.st_mode) else (0, 0)))
            for p in ws.rglob("*") if "__pycache__" not in p.relative_to(ws).parts for st in (p.lstat(),)}


def _parse_replies(stdout: str) -> tuple[list[dict[str, Any]], dict[Any, dict[str, Any]]]:
    replies = [json.loads(line) for line in stdout.splitlines() if line.strip()]
    return replies, {r["id"]: r for r in replies if "error" not in r}


def check_mcp_stdio_output(returncode: int, stdout: str, expected: list[str]) -> tuple[list[str], list[str]]:
    """Fail-closed parse of the replies to `initialize` (id 1) + `tools/list` (id 2). Returns (tool names, errors)."""
    errors = [] if returncode == 0 else [f"MCP_STDIO_RETURNCODE:{returncode}"]
    try:
        replies, by_id = _parse_replies(stdout)
        server_info = by_id[1]["result"]["serverInfo"]
        names = [str(tool["name"]) for tool in by_id[2]["result"]["tools"]]
    except (ValueError, KeyError, TypeError) as exc:
        return [], [*errors, f"MCP_STDIO_REPLY_INVALID:{type(exc).__name__}"]
    if len(replies) != 2 or not server_info:
        errors.append(f"MCP_STDIO_UNEXPECTED_REPLIES:{len(replies)}")
    if not expected or names != expected or not all(n.startswith(MCP_TOOL_PREFIX) for n in names):
        errors.append(f"MCP_TOOLS_MISMATCH:{names}!={expected}")
    return names, errors


def check_mcp_tool_call_output(returncode: int, stdout: str) -> list[str]:
    """Replies to `initialize` (id 1) + `tools/call` (id 3): exactly two, `isError` falsy, and the clean string allowed."""
    errors = [] if returncode == 0 else [f"MCP_CALL_RETURNCODE:{returncode}"]
    try:
        replies, by_id = _parse_replies(stdout)
        result = by_id[3]["result"]
        payload = {} if result.get("isError") else json.loads(result["content"][0]["text"])
    except (ValueError, KeyError, TypeError, IndexError, AttributeError) as exc:
        return [*errors, f"MCP_CALL_REPLY_INVALID:{type(exc).__name__}"]
    if len(replies) != 2 or not by_id.get(1, {}).get("result") or result.get("isError") or not isinstance(payload, dict) or payload.get("allowed") is not True:
        errors.append(f"MCP_CALL_FAILED:{MCP_CALL_TOOL}:{str(result)[:200]}")
    return errors


def check_v1_cli_output(argv: tuple[str, ...], returncode: int, stdout: str) -> list[str]:
    """`--help` must print the subcommand usage; the synthetic TSA self-test must print an `ok` JSON report."""
    if returncode != 0:
        return [f"CLI_RETURNCODE:{argv[0]}:{returncode}"]
    if argv[-1] == "--help":
        return [] if stdout.startswith(f"usage: compliahead {argv[0]}") else [f"CLI_HELP_MISSING:{argv[0]}"]
    try:
        doc = json.loads(stdout)
    except ValueError:
        return [f"CLI_NON_JSON:{argv[0]}"]
    checks = doc.get("checks") if isinstance(doc, dict) else None
    passed = isinstance(checks, dict) and bool(checks) and all(v is True for v in checks.values())
    return [] if passed and doc.get("ok") is True and doc.get("mode") == "SYNTHETIC_SELF_TEST" else [f"CLI_SELF_TEST_FAILED:{argv[0]}"]


def verify_clean_room_wheel_install(clean_pkgs: Path, ext_repo: Path, env: dict[str, str], py_bin: str, source_ws: Path,
                                    baseline: dict[str, tuple[int, int, int]] | None = None) -> dict[str, Any]:
    """Drive the unpacked wheel's MCP stdio server and `compliahead` entry point from `ext_repo`; `baseline` defaults to the state at entry."""
    eps = sorted(clean_pkgs.glob("*.dist-info/entry_points.txt"))
    cfg = configparser.ConfigParser()
    try:
        cfg.read_string(eps[0].read_text(encoding="utf-8") if len(eps) == 1 else "")
    except (configparser.Error, UnicodeDecodeError):
        cfg = configparser.ConfigParser()  # a malformed entry_points.txt reads as missing: fail closed below
    entry = cfg.get("console_scripts", "compliahead", fallback="").strip()
    run_env, before = {**env, "COMPLIAHEAD_ROOT": str(ext_repo)}, source_tree_state(source_ws) if baseline is None else baseline

    def launch(*args: str, stdin: str = "") -> subprocess.CompletedProcess[str]:
        return _run_bounded([py_bin, "-I", "-c", _WHEEL_LAUNCHER_CODE, *args], 60, cwd=str(ext_repo), env=run_env, input=stdin)
    mcp = launch("mcp", MCP_MODULE, stdin=MCP_STDIO_REQUESTS)
    names, mcp_errors = check_mcp_stdio_output(mcp.returncode, mcp.stdout, source_mcp_tool_names(source_ws))
    call = launch("mcp", MCP_MODULE, stdin=MCP_CALL_REQUESTS)
    call_errors = check_mcp_tool_call_output(call.returncode, call.stdout) + ([call.stderr.strip()[-400:]] if call.returncode else [])
    cli_errors = [] if entry else [f"WHEEL_ENTRY_POINT_MISSING:{len(eps)}"]
    for argv in V1_CLI_SMOKE if entry else ():
        proc = launch("entry", entry, *argv)
        cli_errors += check_v1_cli_output(argv, proc.returncode, proc.stdout) + ([proc.stderr.strip()[-400:]] if proc.returncode else [])
    residue = sorted({rel for rel, _ in before.items() ^ source_tree_state(source_ws).items()})  # new, removed or changed paths
    residue_errors = [f"SOURCE_REPO_RESIDUE:{residue}"] if residue else []  # its own key: build, probe and CLI residue is not a tool-call fault
    return {"wheel_install_verified": not (mcp_errors or call_errors or cli_errors or residue), "mcp_stdio_tools_count": 0 if mcp_errors else len(names),
            "mcp_tool_names": names, "mcp_tool_call_ok": not call_errors, "v1_cli_smoke_ok": not cli_errors, "source_residue": residue, "console_script": entry,
            "errors": mcp_errors + ([mcp.stderr.strip()[-400:]] if mcp_errors and mcp.stderr.strip() else []) + call_errors + cli_errors + residue_errors}


def run_clean_room_smoke_test(workspace_root: Path | None = None) -> dict[str, Any]:
    ws, py_bin = Path(workspace_root or ROOT).resolve(), resolve_portable_python()
    with tempfile.TemporaryDirectory(prefix="compliahead_cleanroom_") as tmp_str:
        base, baseline = Path(tmp_str).resolve(), source_tree_state(ws)  # residue is judged over the whole run: build, probe, MCP, CLI
        dist_out, clean_pkgs, clean_home, ext_repo = base / "dist", base / "site_packages", base / "clean_home", base / "external_project"
        for d in (dist_out, clean_pkgs, clean_home, ext_repo / "src"):
            d.mkdir(parents=True, exist_ok=True)
        dist_rep = build_packages(ws, dist_out)
        wheel_path = Path(dist_rep["wheel"]["wheel_path"])
        rec_rep = verify_wheel_record_digests(wheel_path)
        extract_wheel_safely(wheel_path, clean_pkgs)
        assert not (clean_pkgs / "governance" / "CORE-VALUES-MASTER.md").exists()
        (ext_repo / "package.json").write_text(json.dumps({"name": "ZephyrAudit", "version": "1.0.0", "license": "MIT"}, indent=2) + "\n", encoding="utf-8")
        (ext_repo / "src" / "app.py").write_text('"""ZephyrAudit clean-room test module."""\n\ndef compute_score(x: int) -> int:\n    return x * 2\n', encoding="utf-8")
        env = {**dict.fromkeys(("HOME", "USERPROFILE"), str(clean_home)), **dict.fromkeys(("TMPDIR", "TMP", "TEMP"), str(base)),
               "PATH": SAFE_ENV_PATH, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PYTHONSAFEPATH": "1",
               "PYTHONNOUSERSITE": "1", "CLEAN_SITE_PACKAGES": str(clean_pkgs), "CLEAN_EXT_REPO": str(ext_repo), "FORBIDDEN_SOURCE_REPO": str(ws)}
        env.update({k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "COMSPEC") if os.environ.get(k)})
        proc = _run_bounded([py_bin, "-I", "-c", _CLEAN_ROOM_PROBE_CODE], 30, cwd=str(ext_repo), env=env)
        if proc.returncode != 0:
            return {"clean_room_verified": False, "returncode": proc.returncode, "stderr": proc.stderr, "stdout": proc.stdout,
                    "mcp_stdio_tools_count": 0, "mcp_tool_call_ok": False, "v1_cli_smoke_ok": False}
        probe_out = json.loads(proc.stdout.strip().splitlines()[-1])
        launch = lambda *a, cwd, env, stdin="": _run_bounded([py_bin, "-I", "-c", _WHEEL_LAUNCHER_CODE, *a], 60, cwd=str(cwd), env=env, input=stdin)  # noqa: E731
        wave6 = run_wave6_wheel_probes(wheel_path, clean_pkgs, ext_repo, base, env, launch, lambda: source_tree_state(ws), MCP_MODULE,
                                       "".join(json.dumps(m) + "\n" for m in _HANDSHAKE))
        install = verify_clean_room_wheel_install(clean_pkgs, ext_repo, env, py_bin, ws, baseline)  # after the probes: their residue counts too
        return {"clean_room_verified": install["wheel_install_verified"] and not wave6["errors"], "mcp_stdio_tools_count": install["mcp_stdio_tools_count"],
                "mcp_tool_call_ok": install["mcp_tool_call_ok"], "v1_cli_smoke_ok": install["v1_cli_smoke_ok"],
                "wheel_install": install, "wheel_record": rec_rep, "external_dogfood": probe_out, "wave6_probes": wave6,
                "archive_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(dist_out.iterdir())},
                "distributions": {"wheel_sha256": dist_rep["wheel"]["wheel_sha256"], "sdist_sha256": dist_rep["sdist"]["sdist_sha256"], "mcpb_sha256":
                                  dist_rep["mcpb"]["bundle_sha256"], "excluded_private_constitutional_master": dist_rep["excluded_private_constitutional_master"]}}


def cli_run_clean_room_smoke() -> int:
    os.umask(0o077)
    if not (ROOT / "pyproject.toml").is_file():
        return print(json.dumps({"clean_room_verified": False, "error": "SOURCE_CHECKOUT_REQUIRED_FOR_CLEAN_ROOM_VERIFY"}, indent=2, sort_keys=True)) or 2
    rep = run_clean_room_smoke_test(ROOT)
    sys.stdout.write(json.dumps(rep, indent=2, sort_keys=True) + "\n")
    return 0 if rep.get("clean_room_verified") else 1

if __name__ == "__main__":
    raise SystemExit(cli_run_clean_room_smoke())
