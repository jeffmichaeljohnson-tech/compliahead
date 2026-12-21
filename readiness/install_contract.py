"""Exercise the four bundled stdio bridges in a temporary, offline Python environment."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from readiness.launch_inventory import ROOT, VERSION
from scripts.build_release_distributions import build_pep427_wheel

HOSTS = ("codex", "cursor", "grok", "windsurf")
STATUS = "compliahead_readiness_status"


def _probe(python, script, project, host, mode):
    requests = (("initialize", {}), ("tools/list", {}),
                ("tools/call", {"name": STATUS, "arguments": {}}))
    frames = "".join(json.dumps(dict(jsonrpc="2.0", method=m, params=p, id=i)) + "\n"
                     for i, (m, p) in enumerate(requests, 1))
    env = dict(PATH=os.defpath, HOME=str(project.parent), TMPDIR=str(project.parent),
               COMPLIAHEAD_WORKSPACE_ROOT=str(project))
    proc = subprocess.run([str(python), "-I", "-B", str(script)], input=frames, text=True,
                          cwd=project, env=env, capture_output=True, timeout=25)
    if mode != "available" and host != "codex":
        codes = {"missing": "NOT_FOUND", "outdated": "VERSION_MISMATCH", "incomplete": "INCOMPLETE",
                 "unknown": "VERSION_UNKNOWN"}
        report = json.loads(proc.stderr)
        if (proc.returncode != 2 or proc.stdout or report["checks_available"] is not False
                or report["error"] != "COMPLIAHEAD_RUNTIME_" + codes[mode]
                or report["required_version"] != VERSION or STATUS not in report["options"][0]):
            raise ValueError("Unexpected installation guidance")
        return 0
    replies = [json.loads(line) for line in proc.stdout.splitlines()]
    if proc.returncode or proc.stderr or [r["id"] for r in replies] != [1, 2, 3]:
        raise ValueError("Unexpected MCP exchange")
    hello, listing, response = replies
    info = hello["result"]
    names = [item["name"] for item in listing["result"]["tools"]]
    if mode != "available":
        if names or mode not in info["instructions"] or STATUS not in info["instructions"] or response["error"]["code"] != -32601:
            raise ValueError("Unexpected standalone tool response")
    else:
        result = response["result"]
        summary = result["structuredContent"]["policy_review"]
        if (info["serverInfo"]["version"] != VERSION or len(names) != 9 or len(set(names)) != 9 or STATUS not in names
                or result["isError"] is not False or summary["runtime"] != dict(status="available", version=VERSION)
                or json.loads(result["content"][0]["text"])["policy_review"] != summary):
            raise ValueError("Runtime readiness response mismatch")
    return len(names)


def check_installations():
    """Only execute local build outputs. Never load a user-supplied package or contact a host."""
    with TemporaryDirectory() as tmp:
        base = Path(tmp).resolve()
        if ROOT in base.parents or ROOT == base:
            raise ValueError("Use an external temporary directory")
        project, venv = base / "sample", base / "env"
        project.mkdir()
        subprocess.run([sys.executable, "-I", "-B", "-m", "venv", "--copies", "--without-pip", str(venv)],
                       capture_output=True, check=True, timeout=120)
        python = next(p for p in (venv / "bin/python3", venv / "Scripts/python.exe") if p.is_file())
        site = next(venv.rglob("site-packages"))
        scripts = {}
        for host in HOSTS:
            rel = Path("platforms") / (host + "_plugin") / "scripts/run_mcp_bridge.py"
            script = base / host / "scripts/run_mcp_bridge.py"
            script.parent.mkdir(parents=True)
            script.write_bytes((ROOT / rel).read_bytes())
            scripts[host] = script

        def run(mode):
            return {host: _probe(python, script, project, host, mode) for host, script in scripts.items()}

        results = {"missing": run("missing")}
        wheel = build_pep427_wheel(ROOT, base)
        with ZipFile(wheel["wheel_path"]) as archive:
            for member in archive.infolist():
                relative = Path(member.filename)
                path = site / relative
                if relative.is_absolute() or ".." in relative.parts or site not in path.resolve().parents or path.exists():
                    raise ValueError("Unexpected wheel path")
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(archive.read(member))
        results["available"] = run("available")
        tokens = site / "governance/brand_tokens.json"
        original = tokens.read_bytes()
        tokens.write_text('{"version":"22.0.0"}', encoding="utf-8")
        results["outdated"] = run("outdated")
        tokens.write_text('{', encoding="utf-8")
        results["unknown"] = run("unknown")
        tokens.write_bytes(original)
        (site / "bootstrap/final_export.py").rename(base / "withheld.py")
        results["incomplete"] = run("incomplete")
        if any(project.iterdir()):
            raise ValueError("Readiness probes wrote into the project")
        return results
