"""Exercise the pinned OpenAI bridge and pre-tool hook against a synthetic project."""
from __future__ import annotations

from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from readiness.launch_inventory import ROOT, describe, reproduce

_STATUS = "compliahead_readiness_status"


def _run(script, project, payload, *, runtime=False, args=()):
    # Use the packaged entry point unchanged. In the runtime case the local
    # backend is on the import path, while its active project is a fixture.
    cmd = [sys.executable, "-I", "-B", "-S"]
    if runtime:
        cmd += ["-c", "import runpy,sys;sys.path.insert(0,sys.argv.pop(1));"
                "sys.argv.pop(0);runpy.run_path(sys.argv[0],run_name='__main__')", str(ROOT)]
    return _run_command([*cmd, str(script), *args], project, payload)


def _run_command(cmd, project, payload, *, runtime_env=True):
    env = {key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR") if key in os.environ}
    env.update(dict.fromkeys(("HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP"), str(project.parent)))
    env["PATH"] = os.defpath
    if runtime_env:
        env["COMPLIAHEAD_WORKSPACE_ROOT"] = str(project)
    p = subprocess.run(cmd, input=payload, cwd=project, env=env,
                       timeout=20, capture_output=True, text=True)
    if p.returncode not in (0, 2) or len(p.stdout) > 1_048_576:
        raise ValueError("Unexpected plugin process response")
    return p.returncode, [json.loads(line) for line in p.stdout.splitlines()]


def _bridge(script, project, expected, runtime):
    calls = [("initialize", {}), ("tools/list", {}), ("tools/call", {"name": _STATUS, "arguments": {}})]
    payload = "".join(json.dumps(dict(jsonrpc="2.0", id=i, method=method, params=params)) + "\n"
                      for i, (method, params) in enumerate(calls, 1))
    code, replies = _run(script, project, payload, runtime=runtime)
    if code or [r["id"] for r in replies] != [1, 2, 3] or any(r["jsonrpc"] != "2.0" for r in replies):
        raise ValueError("Unexpected bridge exchange")
    init = replies[0]["result"]
    tools = replies[1]["result"]["tools"]
    names = sorted(tool["name"] for tool in tools)
    if names != (sorted(expected) if runtime else []):
        raise ValueError("Tool registry changed")
    if runtime:
        spec = next(tool for tool in tools if tool["name"] == _STATUS)
        result = replies[2]["result"]
        summary = result["structuredContent"]["policy_review"]
        if (spec["annotations"]["readOnlyHint"] is not True or result["isError"] is not False
                or json.loads(result["content"][0]["text"])["policy_review"] != summary
                or summary.get("media_credits") != {"prepared": 1, "review": 1}
                or "REVIEW_CREDITS" not in {action["code"] for action in summary["actions"]}
                or any(value in str(replies[2]) for value in ("fixture-channel", "fixture-credit", "a" * 64))):
            raise ValueError("Readiness summary mismatch")
    elif replies[2].get("error", {}).get("code") != -32601:
        raise ValueError("Standalone bridge must report unavailable tools")
    return dict(version=init["serverInfo"]["version"], tools=len(tools), readiness=runtime)


def _hook(script, project, command):
    # Send a command as JSON data to the hook. No shell or publisher runs.
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})
    code, replies = _run(script, project, payload, args=("pre-tool",))
    if len(replies) != 1 or replies[0].get("continue") is not (code == 0):
        raise ValueError("Hook decision and process status differ")
    return "continue" if code == 0 else "held"


def check_package(blob: bytes) -> dict:
    """Test only known release/candidate bytes, never arbitrary uploaded scripts."""
    from bootstrap.attribution_library import AttributionLibrary
    from bootstrap.creator_connections import CreatorConnections
    from bootstrap.release_assets import EvidenceStatus, RightsEvidence

    report = describe(blob, ROOT)
    with TemporaryDirectory(prefix="compliahead-contract-") as tmp:
        base = Path(tmp).resolve()
        project = base / "sample"
        project.mkdir()
        scripts = base / "plugin/scripts"
        scripts.mkdir(parents=True)
        with ZipFile(BytesIO(blob)) as archive:
            for name in ("mcp.json", ".mcp.json"):
                server = json.loads(archive.read(name))["mcpServers"]["compliahead-autopilot"]
                if server["command"] != "python3" or server["args"] != ["-I", "./scripts/run_mcp_bridge.py"]:
                    raise ValueError("Bridge command changed")
            for name in ("run_mcp_bridge.py", "hook_runner.py"):
                (scripts / name).write_bytes(archive.read("scripts/" + name))
        bridge = scripts / "run_mcp_bridge.py"
        expected = report["external_runtime"]["tool_definitions"]
        for provider, account, route, digest, status in (
            ("youtube_studio", "fixture-channel", "video", "a" * 64, EvidenceStatus.LICENSED),
            ("website", "https://creator.example", "website", "b" * 64, EvidenceStatus.UNRESOLVED),
        ):
            CreatorConnections(project).select(provider, account, enabled=True)
            AttributionLibrary(project).record(RightsEvidence(status, "fixture", frozenset({route}),
                "fixture-credit", requires_attribution=True, destination=provider, account=account, asset_sha256=digest))
        standalone = _bridge(bridge, project, expected, False)
        hosted = _bridge(bridge, project, expected, True)
        if standalone["version"] != report["version"] or hosted["version"] != report["version"]:
            raise ValueError("Runtime and package versions differ")
        checks = {name: _hook(scripts / "hook_runner.py", project, command) for name, command in
                  (("local", "git status"), ("software", "npm publish"), ("video", "youtube-upload demo.wav"),
                   ("vsce", "vsce publish"), ("ovsx", "npx ovsx publish"), ("package", "vsce package"))}
        return dict(package=report["source_state"], version=report["version"], standalone=standalone,
                    with_local_runtime=hosted, standalone_hook=checks,
                    standalone_checks_passed=checks == dict(local="continue", software="held", video="held",
                                                             vsce="held", ovsx="held", package="continue"))

def exercise_desktop(blob):
    """Test only an exact, locally rebuilt desktop package, without site packages."""
    from bootstrap.attribution_library import AttributionLibrary
    from bootstrap.creator_connections import CreatorConnections
    from bootstrap.release_assets import EvidenceStatus, RightsEvidence
    from readiness.openai_submission import inspect_package, NAME
    from scripts.build_openai_submission import assemble

    report = inspect_package(blob)
    if blob != assemble():
        raise ValueError("Review copy differs from the local build")
    with TemporaryDirectory(prefix="ca-desktop-test-") as folder:
        base = Path(folder).resolve()
        install, project = base / "plugin files", base / "sample project"
        project.mkdir()
        with ZipFile(BytesIO(blob)) as archive:
            archive.extractall(install)
            server = json.loads(archive.read("mcp.json"))["mcpServers"][NAME]
        for provider, account, route, digest, status in (
            ("youtube_studio", "fixture-channel", "video", "a" * 64, EvidenceStatus.LICENSED),
            ("website", "https://creator.example", "website", "b" * 64, EvidenceStatus.UNRESOLVED),
        ):
            CreatorConnections(project).select(provider, account, enabled=True)
            AttributionLibrary(project).record(RightsEvidence(status, "fixture", frozenset({route}),
                "fixture-credit", requires_attribution=True, destination=provider, account=account, asset_sha256=digest))
        args = [s.replace("${PLUGIN_ROOT}", str(install)) for s in server["args"]]
        # The test interpreter is the one executing this build. The manifest's
        # executable and all arguments are also checked by inspect_package.
        calls = [("initialize", {}), ("tools/list", {}), ("tools/call", {"name": _STATUS, "arguments": {}}),
                 ("tools/call", {"name": "compliahead_verify_binder", "arguments": {"binder_path": "missing.zip"}}),
                 ("tools/call", {"name": "unknown", "arguments": {}})]
        payload = "".join(json.dumps(dict(jsonrpc="2.0", id=i, method=k, params=v)) + "\n"
                          for i, (k, v) in enumerate(calls, 1))
        code, replies = _run_command([sys.executable, *args], project, payload, runtime_env=False)
        if (code or [r["id"] for r in replies] != [1, 2, 3, 4, 5]
                or replies[0]["result"]["serverInfo"]["version"] != report["version"]):
            raise ValueError("Unexpected desktop handshake")
        tools = replies[1]["result"]["tools"]
        expected = describe(reproduce(ROOT), ROOT)["external_runtime"]["tool_definitions"]
        if (sorted(t["name"] for t in tools) != sorted(expected)
                or any(type(t["annotations"].get(k)) is not bool for t in tools
                       for k in ("readOnlyHint", "destructiveHint", "openWorldHint"))):
            raise ValueError("Desktop tool registry changed")
        status = replies[2]["result"]
        review = status["structuredContent"]["policy_review"]
        if (status["isError"] is not False or json.loads(status["content"][0]["text"])["policy_review"] != review
                or review["media_credits"] != {"prepared": 1, "review": 1}
                or any(item in str(status) for item in ("fixture-channel", "fixture-credit", "a" * 64))
                or replies[3]["result"]["isError"] is not True or replies[4]["error"]["code"] != -32602):
            raise ValueError("Desktop sample check failed")
        code, disconnected = _run_command([sys.executable, *args], install, payload, runtime_env=False)
        if code or disconnected[2].get("error", {}).get("code") != -32000:
            raise ValueError("A workspace is required")
        if {p.relative_to(install).as_posix(): p.read_bytes() for p in install.rglob("*") if p.is_file()} != _contents(blob):
            raise ValueError("Installation changed during desktop test")
    return dict(report, tools=len(tools), local_readiness=True, local_tests_passed=True)


def _contents(blob):
    with ZipFile(BytesIO(blob)) as archive:
        return {n: archive.read(n) for n in archive.namelist()}
