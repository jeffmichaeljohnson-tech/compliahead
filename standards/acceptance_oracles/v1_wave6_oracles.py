"""CompliAhead v1 Wave-5 + Wave-6 conditional oracle checks (`standards/acceptance_oracles/v1_wave6_oracles.py`).

`ORACLE_12` (`v1_oracles.py`) folds in `_w5_scripts_ok` and `_w6_checks_ok`. Every check runs only once its subject file is on disk, so a
lane worktree without the sibling lanes passes 12/12; after the merge each one runs a positive case and a negative case:
- Lane-1 staged root manifests (`patches/staged/claude_plugin_v23.json`, `mcp_root_v23.json`, `claude_marketplace_v23.json`): v23
  fields, zero host or temp paths and a relative MCP command; a malformed, host-path, stale-version or absolute-command copy is
  refused. The owner wiring script is a human-TTY governance command and is never launched here.
- `compliahead export-binder --synthetic-tsa` then `verify-binder` pass; a ZIP with one byte of its `03_` deliverable flipped (digest
  mismatch) and an un-enabled `--tsa-url` are refused.
- `scripts/execute_signing_plan.py --dry-run` validates an allowlisted plan; a `/bin/sh <script>` step, whose argv has no shell-chain
  token so only the binary allowlist can refuse it, gets an explicit JSON refusal and the script never runs.
Each subprocess gets no stdin and a timeout; no check may change any path in the repo (the signing check's plans sit in a
transient directory under `release-dist/`, which the executor requires (RR6-07), removed before the repo is compared). `Conformity: NOT CLAIMED`.
"""

from __future__ import annotations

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

inferred_anger_or_yelling: bool = False

_W5_PROMOTER, _W5_DOCTOR = "scripts/promote_stage_to_canonical.py", "scripts/category_b_readiness_doctor.py"
_W6_PLUGIN, _W6_MCP_ROOT = "patches/staged/claude_plugin_v23.json", "patches/staged/mcp_root_v23.json"
_W6_MARKETPLACE = "patches/staged/claude_marketplace_v23.json"
_W6_BINDER, _W6_SIGNER = "bootstrap/cli_binder_export.py", "scripts/execute_signing_plan.py"
_HOST_PATH_MARKERS = ("/Users/", "\\Users\\", "/home/", "/root/", "/private/var/", "/var/folders/", "/tmp/", "/opt/homebrew/")  # /tmp/ covers /private/tmp/
_SIGNING_TOOL = "/usr/bin/codesign"  # on the executor's allowlist; a dry run checks the allowlist only, never that the binary exists


def _tree(top: Path) -> dict[Path, tuple[int, int, int]]:
    return {p: (s.st_mode, s.st_size, s.st_mtime_ns) for p in top.rglob("*") if not ({"__pycache__", ".git"} & set(p.parts)) for s in (p.lstat(),)}


def _run_json(argv: list[str], cwd: str, env: dict[str, str] | None = None) -> tuple[int, Any]:
    try:  # no stdin, so a prompting script cannot wait; a hung or unlaunchable one reads as (-1, None) and fails every check
        proc = subprocess.run([sys.executable, "-I", "-B", *argv], capture_output=True, stdin=subprocess.DEVNULL, timeout=180, check=False, cwd=cwd, env=env)
    except (subprocess.TimeoutExpired, OSError):
        return -1, None
    try:
        return proc.returncode, json.loads(proc.stdout.decode("utf-8", "replace"))  # bytes decoded leniently: non-UTF-8 output fails closed
    except ValueError:
        return proc.returncode, None


def _w5_scripts_ok(root: Path) -> tuple[bool, bool]:
    """Each only once on disk: the promoter `--dry-run` over a 2-file tree skips exactly the mode-widened content-identical protected file
    (rc 0, zero writes) and refuses it once content-changed (rc 2, `PROTECTED_PATH_REFUSED`, zero writes); the readiness doctor's default
    run exits 0 (no structural failure), offline, with NOT CLAIMED and no live credentials; neither may change any path in the repo."""
    promoter, doctor = ((root / rel).is_file() for rel in (_W5_PROMOTER, _W5_DOCTOR))
    if not (promoter or doctor):
        return True, True
    pos_ok, neg_ok, repo_before = True, True, _tree(root)
    if promoter:
        with tempfile.TemporaryDirectory(prefix="ora12_promote_") as tmp:
            stage, canon, gate = Path(tmp, "stage"), Path(tmp, "canon"), "engine/policy_gate.py"
            for tree, mode in ((canon, 0o600), (stage, 0o644)):
                (tree / "engine").mkdir(parents=True)
                (tree / "README.md").write_bytes(b"# oracle 12\n")
                (tree / gate).write_bytes(b"X = 1\n")
                os.chmod(tree / gate, mode)
            argv = [str(root / _W5_PROMOTER), "--stage-dir", str(stage), "--workspace-root", str(canon), "--dry-run"]
            before, (rc, doc) = _tree(Path(tmp)), _run_json(argv, tmp)
            pos_ok = (rc == 0 and isinstance(doc, dict) and doc.get("ok") is True and doc.get("modified_count") == 0 and doc.get("added_count") == 0
                      and type(doc.get("mode_only_unchanged_skipped_count")) is int
                      and (sys.platform == "win32" or (doc["mode_only_unchanged_skipped_count"] == 1 and doc.get("mode_only_unchanged_skipped") == [gate]))
                      and _tree(Path(tmp)) == before)
            (stage / gate).write_bytes(b"X = 2\n")
            before, (rc, doc) = _tree(Path(tmp)), _run_json(argv, tmp)
            neg_ok = (rc == 2 and isinstance(doc, dict) and doc.get("ok") is False and f"PROTECTED_PATH_REFUSED:{gate}" in (doc.get("problems") or [])
                      and _tree(Path(tmp)) == before and (sys.platform == "win32" or stat.S_IMODE((canon / gate).stat().st_mode) == 0o600))
    if doctor:
        rc, doc = _run_json([str(root / _W5_DOCTOR)], str(root))
        pos_ok = (pos_ok and rc == 0 and isinstance(doc, dict) and doc.get("conformity") == "NOT CLAIMED" and doc.get("network_used") is False
                  and doc.get("live_credentials_verified") is False)
    return pos_ok and _tree(root) == repo_before, neg_ok


def _strings(node: Any) -> list[str]:
    if isinstance(node, dict):
        return [s for k, v in node.items() for s in (str(k), *_strings(v))]
    return [s for v in node for s in _strings(v)] if isinstance(node, list) else [node] if isinstance(node, str) else []


def staged_manifest_errors(name: str, raw: bytes) -> list[str]:
    """Problems with one staged root manifest; `[]` means it is a JSON object with v23 fields and no host or machine-specific path."""
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return [f"JSON_PARSE_ERROR:{name}"]
    if not isinstance(doc, dict):
        return [f"JSON_PARSE_ERROR:{name}"]
    errors = [f"HOST_PATH_LEAK:{name}"] if any(m in s for s in _strings(doc) for m in _HOST_PATH_MARKERS) else []
    legacy = any(t in s.lower() for s in _strings(doc) for t in ("nomos42", "22.0.0"))
    if name.endswith("claude_plugin_v23.json"):
        if doc.get("name") != "compliahead" or doc.get("version") != "23.0.0" or legacy:
            errors.append(f"STALE_VERSION:{name}")
        return errors
    if name.endswith("claude_marketplace_v23.json"):
        plugins = doc.get("plugins")
        current = isinstance(plugins, list) and bool(plugins) and all(isinstance(p, dict) and p.get("version") == "23.0.0" for p in plugins)
        return errors + ([] if current and not legacy else [f"STALE_VERSION:{name}"])
    servers = doc.get("mcpServers")
    entries = list(servers.values()) if isinstance(servers, dict) else []
    portable = bool(entries) and all(
        isinstance(e, dict) and isinstance(e.get("command"), str) and e["command"].strip() and isinstance(e.get("args", []), list)
        and all(isinstance(a, str) and not (a.startswith(("/", "\\", "~")) or a[1:3] in (":\\", ":/")) for a in (e["command"], *e.get("args", [])))
        for e in entries)
    return errors + ([] if portable else [f"MCP_SERVER_NOT_PORTABLE:{name}"])


def _staged_ok(root: Path) -> tuple[bool, bool]:
    present = [rel for rel in (_W6_PLUGIN, _W6_MCP_ROOT, _W6_MARKETPLACE) if os.path.lexists(root / rel)]
    if not present:
        return True, True
    single = all((root / r).is_file() and not (root / r).is_symlink() and os.lstat(root / r).st_nlink == 1 for r in present)
    pos_ok = single and all(staged_manifest_errors(r, (root / r).read_bytes()) == [] for r in present)
    neg_ok = True
    for rel in present:
        raw, name = (root / rel).read_bytes() if single else b"{}", Path(rel).name
        doc = json.loads(raw) if pos_ok else {}
        defects = {"JSON_PARSE_ERROR": raw[:-2], "HOST_PATH_LEAK": json.dumps({**doc, "source": "/Users/owner/repo"}).encode()}
        if rel == _W6_PLUGIN:
            defects["STALE_VERSION"] = json.dumps({**doc, "version": "22.0.0"}).encode()
        elif rel == _W6_MARKETPLACE:
            defects["STALE_VERSION"] = json.dumps({**doc, "plugins": [{"name": "compliahead", "version": "22.0.0"}]}).encode()
        else:
            defects["MCP_SERVER_NOT_PORTABLE"] = json.dumps({"mcpServers": {"compliahead": {"command": "/opt/homebrew/bin/python3"}}}).encode()
        neg_ok = neg_ok and all(f"{code}:{rel}" in staged_manifest_errors(rel, body) for code, body in defects.items())
    return pos_ok, neg_ok


def _cli(root: Path, ws: Path, tmp: str, *args: str) -> tuple[int, Any]:
    env = {**{k: v for k, v in os.environ.items() if k not in ("COMPLIAHEAD_ROOT", "NOMOS_WORKSPACE_ROOT")}, "COMPLIAHEAD_ROOT": str(ws)}
    return _run_json([str(root / "compliahead"), *args], tmp, env)


def _binder_ok(root: Path) -> tuple[bool, bool]:
    if not (root / _W6_BINDER).is_file():
        return True, True
    from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: PLC0415  (imported only once the export CLI is on disk)

    with tempfile.TemporaryDirectory(prefix="ora12_binder_") as tmp:
        ws, out = Path(tmp, "ws"), Path(tmp, "out", "binder.zip")
        for d in (ws, out.parent):
            d.mkdir()
        (ws / "README.md").write_text("# oracle 12 binder\n", encoding="utf-8")
        PersistentWormLedgerFIM(ws).create_checkpoint()
        rc, doc = _cli(root, ws, tmp, "export-binder", "--output", str(out), "--synthetic-tsa")
        vrc, ver = _cli(root, ws, tmp, "verify-binder", str(out)) if out.is_file() else (-1, None)
        pos_ok = (rc == 0 and isinstance(doc, dict) and doc.get("conformity") == "NOT CLAIMED" and doc.get("rehearsal_synthetic_tsa") is True
                  and vrc == 0 and isinstance(ver, dict) and ver.get("integrity_ok") is True and (ver.get("rfc3161_timestamp") or {}).get("ok") is True)
        neg_ok = False
        if out.is_file():
            with zipfile.ZipFile(out) as src:
                names = [n for n in src.namelist() if n.startswith("audit_binder/03_")]  # the deliverable oracle 10 tampers
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as dst:
                    for n in src.namelist():
                        body = src.read(n)
                        dst.writestr(n, bytes([body[0] ^ 0x01]) + body[1:] if names and n == names[0] and body else body)
            (bad := Path(tmp, "out", "tampered.zip")).write_bytes(buf.getvalue())
            trc, tver = _cli(root, ws, tmp, "verify-binder", str(bad))
            neg_ok = bool(names) and trc != 0 and isinstance(tver, dict) and tver.get("integrity_ok") is False and tver.get("digests_ok") is False
        net = Path(tmp, "out", "network.zip")
        nrc, ndoc = _cli(root, ws, tmp, "export-binder", "--output", str(net), "--tsa-url", "https://tsa.example.invalid/tsr")
        refused = isinstance(ndoc, dict) and ndoc.get("ok") is False  # a JSON refusal; an argparse usage error (also rc 2) prints no JSON
        neg_ok = neg_ok and nrc == 2 and refused and not os.path.lexists(net)
    return pos_ok, neg_ok


def _signing_ok(root: Path) -> tuple[bool, bool]:
    if not (root / _W6_SIGNER).is_file():
        return True, True
    dist = root / "release-dist"  # RR6-07: the executor accepts only an artifact_root at or under <its repo>/release-dist
    made = not os.path.lexists(dist)
    if not made and (dist.is_symlink() or not dist.is_dir()):
        return False, False
    if made:
        dist.mkdir()
    times = os.stat(dist).st_atime_ns, os.stat(dist).st_mtime_ns
    try:  # a transient directory, removed below, so the repo tree compares equal afterwards
        with tempfile.TemporaryDirectory(prefix="ora12_signing_", dir=dist) as tmp_raw:
            return _signing_dry_runs(root, os.path.realpath(tmp_raw))  # no path through a symlink (macOS /var -> /private/var)
    finally:
        if made:
            try:
                dist.rmdir()
            except OSError:  # left non-empty by the subject: the repo comparison in _w6_checks_ok then fails
                pass
        else:
            os.utime(dist, ns=times)


def _signing_dry_runs(root: Path, tmp: str) -> tuple[bool, bool]:
    artifact, marker, script = Path(tmp, "CompliAhead.app.zip"), Path(tmp, "shell_ran.txt"), Path(tmp, "step.sh")
    artifact.write_bytes(b"oracle 12 signing artifact\n")
    script.write_text(f"touch '{marker}'\n", encoding="utf-8")  # the argv carries no chain token: only the allowlist can refuse it
    plans = {"good": [_SIGNING_TOOL, "--verify", "--verbose=2", str(artifact)], "shell": ["/bin/sh", str(script)]}
    for label, argv in plans.items():
        Path(tmp, f"{label}.json").write_text(json.dumps({"artifact_root": tmp, "steps": [{"argv": argv}]}), encoding="utf-8")
    results = {}
    for label in plans:
        before = _tree(Path(tmp))
        rc, doc = _run_json([str(root / _W6_SIGNER), "--plan-json", str(Path(tmp, f"{label}.json")), "--dry-run"], tmp)
        results[label] = (rc, doc, _tree(Path(tmp)) == before)
    rc, doc, still = results["good"]
    sha = str(doc.get("plan_sha256", "")) if isinstance(doc, dict) else ""
    pos_ok = (rc == 0 and isinstance(doc, dict) and doc.get("ok") is True and doc.get("mode") == "DRY_RUN" and doc.get("conformity") == "NOT CLAIMED"
              and doc.get("steps_validated") == 1 and len(sha) == 64 and doc.get("confirmation_token") == f"EXEC-SIGN-{sha[:8].upper()}" and still)
    rc, doc, still = results["shell"]
    neg_ok = rc != 0 and isinstance(doc, dict) and doc.get("ok") is False and still and not marker.exists()  # an explicit JSON refusal
    return pos_ok, neg_ok


def _w6_checks_ok(root: Path) -> tuple[bool, bool]:
    """Staged root manifests, `export-binder` + `verify-binder`, and the signing-plan dry run, each only once on disk; the repo stays unchanged."""
    repo_before = _tree(root)
    halves = [check(root) for check in (_staged_ok, _binder_ok, _signing_ok)]
    return all(p for p, _ in halves) and _tree(root) == repo_before, all(n for _, n in halves)


__all__ = ["staged_manifest_errors", "_run_json", "_w5_scripts_ok", "_w6_checks_ok"]
