#!/usr/bin/env python3
"""CompliAhead Category B readiness doctor: a read-only, deterministic check of the three external cutover tiers.

`tier_1_domain_and_edge`      local AASA + `assetlinks.json` builder readiness and the zk shadow ledger SQL. Live HTTPS
                              probes of compliahead.org run only with `--online`, through `cloud.https_transport_guard`
                              (verified TLS, public addresses only, every redirect refused, `timeout=5`); a served
                              `.well-known` document is also checked against the valid signing inputs, when present.
`tier_2_signing_ceremonies`   the enrolled ES256 authority public key (on-curve point, matching `key_id`), the signing
                              inputs (Apple team ID, Android certificate SHA-256, Tauri / minisign updater public key)
                              and all-zero Homebrew / Winget digests.
`tier_3_marketplace_bundles`  the MCP registry namespace in both server manifests, the four plugin bridge scripts (0o755)
                              and, with `--offline-fixtures`, the fixture rehearsal of `category_b_domain_and_store_preflight`
                              (a child `python3 -I` process, so its umask and output never reach the caller).

The workspace may be a source checkout or an unpacked wheel (`compliahead_mcp/` in place of `mcp/`, `layout` in the
report). A wheel ships no `.mcpb` sources, so there `--offline-fixtures` reports the rehearsal as skipped, with its
reason, and lists `OFFLINE_FIXTURES_REHEARSAL` under `not_checked`; it is never reported as having passed.

Exit 0: local artifacts are structurally valid (`production_ready` may still be false). Exit 2: structural corruption, an
unreadable tier, a failed rehearsal, or `--require-production-ready` while `pending_human_ceremonies` is non-empty.
Signing inputs are checked for shape only (`well_formed`); `not_checked` in the report lists what no tier verifies. The
doctor writes nothing into the workspace (Python's own `__pycache__` aside; any change below `.nomos42_data` is reported
as `WORKSPACE_RESIDUE`) and verifies no live credential. Conformity: NOT CLAIMED. Stdlib only.
"""

from __future__ import annotations

import argparse, base64, binascii, contextlib, http.client, json, os, re, stat, subprocess, sys  # noqa: E401
from pathlib import Path
from typing import Any, Callable, Mapping

ROOT = Path(__file__).resolve().parents[1]
sys.path[:] = [str(ROOT), *(p for p in sys.path if p not in ("", ".", str(ROOT)))]  # repo root first; never the cwd

from bootstrap.brand_loader import load_brand_tokens  # noqa: E402
from bootstrap.cli_v1_helpers import tree_fingerprint  # noqa: E402
from engine.p256_verify import normalize_authority_pub  # noqa: E402
from scripts import category_b_domain_and_store_preflight as pre  # noqa: E402

inferred_anger_or_yelling: bool = False

EXIT_OK, EXIT_REFUSED = 0, 2
ZERO_DIGEST = "0" * 64
HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
REGISTRY_FILES = ("platforms/mcp_registry/server.json", "platforms/mcp_registry/registry_submission.server.json")
REGISTRY_NAME, REGISTRY_REMOTE = "org.compliahead/compliahead", "https://compliahead.org/mcp"
SQL_CANDIDATES = ("platforms/supabase_zk_shadow/001_zk_shadow_ledger.sql", "cloud/supabase/migrations/001_zk_braid_shadow_rls.sql")
AUTHORITY_PUB_CANDIDATES = ("governance/fim_authority_pub.json", ".nomos42_data/anchors/fim_authority_pub.json")
DIGEST_FILES: dict[str, tuple[str, re.Pattern[str]]] = {
    "homebrew": ("platforms/homebrew/compliahead-studio.rb", re.compile(r'^\s*sha256\s+"([^"]*)"', re.M)),
    "winget": ("platforms/winget/CompliAhead.Studio.installer.yaml", re.compile(r'^\s*InstallerSha256:\s*"?([^"\s]*)"?', re.M)),
}
EDGE_PROBES = {"apple_app_site_association": "https://compliahead.org/.well-known/apple-app-site-association",
               "assetlinks": "https://compliahead.org/.well-known/assetlinks.json", "health": "https://compliahead.org/v1/health"}
SIGNING_INPUTS: dict[str, tuple[str, tuple[str, ...]]] = {  # name -> (CLI flag, environment variables in priority order)
    "apple_team_id": ("--apple-team-id", ("APPLE_TEAM_ID", "COMPLIAHEAD_APPLE_TEAM_ID")),
    "android_cert_sha256": ("--android-cert-sha256", ("COMPLIAHEAD_ANDROID_CERT_SHA256", "NOMOS_ANDROID_SHA256_CERT_FINGERPRINTS")),
    "tauri_signing_public_key_b64": ("--tauri-signing-public-key-b64", ("TAURI_SIGNING_PUBLIC_KEY_B64",)),
}
NOT_CHECKED = (  # outside every tier, whatever `production_ready` says
    "SIGNING_INPUTS_ISSUED_BY_APPLE_GOOGLE_OR_TAURI",  # shape only
    "RELEASE_DIGESTS_MATCH_THE_SIGNED_ARTIFACTS",  # a non-zero 64-hex digest is not proof of the right one
    "AUTHORITY_PRIVATE_KEY_CUSTODY",  # only the public half is read
    "STORE_AND_REGISTRY_PUBLICATION_STATE",  # no store or registry API is queried
)
Fetch = Callable[..., tuple[int, dict[str, str], bytes]]
LAYOUT_SOURCE, LAYOUT_WHEEL = "SOURCE_CHECKOUT", "UNPACKED_WHEEL"
WHEEL_REHEARSAL_SKIPPED = "WHEEL_LAYOUT_SHIPS_NO_MCPB_SOURCES"


def workspace_layout(ws: Path) -> str:
    """`UNPACKED_WHEEL` when the server ships as `compliahead_mcp/` and not as source `mcp/`. An unrelated `mcp/` (the MCP SDK
    beside it in site-packages) does not count: only `mcp/compliahead_mcp_server.py` marks a source checkout."""
    server = "compliahead_mcp_server.py"
    wheel = (ws / "compliahead_mcp" / server).is_file() and not os.path.lexists(ws / "mcp" / server)
    return LAYOUT_WHEEL if wheel else LAYOUT_SOURCE


def _inspect(ws: Path, rel: str) -> str:
    """`""` for a regular, single-link file reached through no symlink; otherwise `SYMLINK:`, `HARDLINK:` or `MISSING:` + `rel`."""
    cur = ws
    for part in Path(rel).parts:
        cur = cur / part
        if cur.is_symlink():
            return f"SYMLINK:{rel}"
    if not cur.is_file():
        return f"MISSING:{rel}"
    return f"HARDLINK:{rel}" if os.lstat(cur).st_nlink != 1 else ""


def _tier(structural: list[str], pending: list[str], **details: Any) -> dict[str, Any]:
    return {"structural_failures": structural, "pending_human_ceremonies": pending, **details}


def _content_problems(name: str, doc: Any, expected: Mapping[str, str]) -> list[str] | None:
    """Codes only (values stripped): the served document against the valid signing inputs; `None` when there is nothing to compare."""
    if name == "apple_app_site_association" and "apple_team_id" in expected:
        found = pre.verify_apple_app_site_association(doc, expected["apple_team_id"], (pre.IOS_BUNDLE_ID,), require_applinks=False)
    elif name == "assetlinks" and "android_cert_sha256" in expected:
        found = pre.verify_android_assetlinks(doc, expected["android_cert_sha256"])
    else:
        return None
    return sorted({p.split(":", 1)[0] for p in found})


def _probe(fetch: Fetch, name: str, url: str, expected: Mapping[str, str]) -> dict[str, Any]:
    """One guarded GET; a `.well-known` document must also parse as JSON. Errors are reported, never raised."""
    try:
        status, _headers, body = fetch(url, timeout=5)
        problems = _content_problems(name, json.loads(body.decode("utf-8")), expected) if status == 200 and name != "health" else None
    except (OSError, ValueError, http.client.HTTPException) as exc:  # DNS, TLS, refused redirect, non-public address, bad JSON
        return {"url": url, "status": None, "ok": False, "error": type(exc).__name__, "content": "NOT_CHECKED"}
    content = "NOT_CHECKED" if problems is None else "MISMATCH" if problems else "MATCHES_SIGNING_INPUTS"
    return {"url": url, "status": status, "ok": status == 200, "content": content, "content_problems": problems or []}


def tier_1_domain_and_edge(ws: Path, online: bool = False, fetch: Fetch | None = None, expected: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Local `.well-known` builders re-verify their own synthetic output; the shadow ledger SQL is present; optional live probes."""
    structural: list[str] = []
    ids = tuple(pre.DEFAULT_APPLE_BUNDLE_IDS.split(","))
    certs = ",".join(":".join([h] * 32) for h in ("AB", "CD"))  # synthetic, distinct, non-zero: proves the builder, not a release key
    try:
        aasa = pre.build_apple_app_site_association(pre.FIXTURE_TEAM_ID, ids[0], extra_bundle_ids=ids[1:], include_applinks=True)
        structural += pre.verify_apple_app_site_association(aasa, pre.FIXTURE_TEAM_ID, ids)
        structural += pre.verify_android_assetlinks(pre.build_android_assetlinks(certs), certs)
    except ValueError as exc:
        structural.append(f"WELL_KNOWN_BUILDER_REFUSED:{str(exc)[:120]}")
    found = {rel: _inspect(ws, rel) for rel in SQL_CANDIDATES}
    structural += [p for p in found.values() if p.startswith(("SYMLINK:", "HARDLINK:"))]
    sql = next((rel for rel, p in found.items() if not p), "")
    structural += [] if sql else [f"ZK_SHADOW_SQL_MISSING:{'|'.join(SQL_CANDIDATES)}"]
    probes: dict[str, Any] = {}
    if online:
        if fetch is None:
            from cloud.https_transport_guard import safe_https_request as fetch  # type: ignore[assignment]
        probes = {name: _probe(fetch, name, url, expected or {}) for name, url in EDGE_PROBES.items()}  # type: ignore[arg-type]
    pending = [f"TIER1_EDGE_PROBE_FAILED:{name}" for name, res in probes.items() if not res["ok"]]
    pending += [f"TIER1_EDGE_CONTENT_MISMATCH:{name}" for name, res in probes.items() if res["content"] == "MISMATCH"]
    return _tier(structural, pending, local_well_known_builders_ready=not structural, zk_shadow_sql=sql or None,
                 edge_probed=online, edge_probes=probes)


def signing_values(cli_inputs: Mapping[str, str] | None, env: Mapping[str, str] | None) -> dict[str, tuple[str, str]]:
    """`name -> (source, stripped value)`: a non-blank CLI value outranks the environment variables, read in priority order."""
    cli, env = dict(cli_inputs or {}), os.environ if env is None else env
    out: dict[str, tuple[str, str]] = {}
    for name, (flag, keys) in SIGNING_INPUTS.items():
        candidates = [("cli", cli.get(flag, "")), *((f"env:{k}", env.get(k, "")) for k in keys)]
        out[name] = next(((src, str(v).strip()) for src, v in candidates if str(v).strip()), ("", ""))
    return out


def _minisign_public_key_ok(value: str) -> bool:
    """Tauri `pubkey`: base64 of the minisign `.pub` file (or its bare key line); the key line decodes to `Ed` + 8-byte key ID + 32-byte key."""
    with contextlib.suppress(binascii.Error, ValueError, IndexError):
        raw = base64.b64decode(value, validate=True)
        if len(raw) != 42:
            lines = [ln.strip() for ln in raw.decode("utf-8").splitlines() if ln.strip() and not ln.startswith("untrusted comment:")]
            raw = base64.b64decode(lines[0], validate=True) if len(lines) == 1 else b""
        return len(raw) == 42 and raw[:2] == b"Ed" and any(raw[10:])
    return False


def _signing_input_problem(name: str, value: str) -> str:
    if not value:
        return "UNSET"
    if name == "apple_team_id":
        return "" if pre.APPLE_TEAM_ID_RE.fullmatch(value) and set(value) != {"0"} else "INVALID"
    if name == "android_cert_sha256":
        parts = [p.strip().upper() for p in value.split(",") if p.strip()]
        try:
            pre.build_android_assetlinks(value)
        except ValueError:
            return "INVALID"
        return "" if len(set(parts)) == len(parts) else "DUPLICATE"
    return "" if _minisign_public_key_ok(value) else "INVALID"


def _authority_pub(ws: Path) -> tuple[list[str], list[str], dict[str, Any]]:
    rel = next((r for r in AUTHORITY_PUB_CANDIDATES if os.path.lexists(ws / r)), "")
    if not rel:
        return [], ["AUTHORITY_P256_KEY_NOT_ENROLLED"], {"path": None, "enrolled": False}
    if problem := _inspect(ws, rel):
        return [f"AUTHORITY_PUB_{problem}"], [], {"path": rel, "enrolled": False}
    try:  # the engine's own rule: `alg` ES256, an on-curve P-256 point, and `key_id` = sha256(qx || qy)[:32]
        pub = normalize_authority_pub(json.loads((ws / rel).read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return [f"AUTHORITY_PUB_INVALID_ES256_KEY:{rel}"], [], {"path": rel, "enrolled": False}
    return [], [], {"path": rel, "enrolled": True, "key_id": pub["key_id"]}


def tier_2_signing_ceremonies(ws: Path, cli_inputs: Mapping[str, str] | None = None, env: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Authority key, signing inputs (values are validated, never printed) and all-zero release digest placeholders."""
    structural, pending, authority = _authority_pub(ws)
    inputs: dict[str, Any] = {}
    for name, (source, value) in signing_values(cli_inputs, env).items():
        problem = _signing_input_problem(name, value)
        inputs[name] = {"source": source or None, "well_formed": not problem}  # shape only: no Apple, Google or Tauri lookup
        pending += [f"SIGNING_INPUT_{problem}:{name}"] if problem else []
    digests: dict[str, Any] = {}
    for name, (rel, rx) in DIGEST_FILES.items():
        if problem := _inspect(ws, rel):
            structural.append(f"RELEASE_MANIFEST_{problem}")
            continue
        try:
            found = [d.strip().lower() for d in rx.findall((ws / rel).read_text(encoding="utf-8"))]
        except (OSError, ValueError):  # unreadable or not UTF-8
            structural.append(f"RELEASE_MANIFEST_UNREADABLE:{rel}")
            continue
        if not found or any(not HEX64_RE.fullmatch(d) for d in found):
            structural.append(f"{name.upper()}_SHA256_MALFORMED:{rel}")
        elif ZERO_DIGEST in found:
            pending.append(f"{name.upper()}_SHA256_ALL_ZERO_PLACEHOLDER:{rel}")
        digests[name] = {"path": rel, "count": len(found), "all_zero_placeholder": ZERO_DIGEST in found}
    return _tier(structural, pending, authority_pub=authority, signing_inputs=inputs, release_digests=digests)


def _registry_problems(ws: Path, rel: str, version: str) -> list[str]:
    if problem := _inspect(ws, rel):
        return [f"MCP_REGISTRY_{problem}"]
    try:
        doc = json.loads((ws / rel).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return [f"MCP_REGISTRY_NOT_JSON:{rel}"]
    remotes = doc.get("remotes") if isinstance(doc, dict) else None
    remote = remotes[0].get("url") if isinstance(remotes, list) and remotes and isinstance(remotes[0], dict) else None
    out = [] if isinstance(doc, dict) and doc.get("name") == REGISTRY_NAME else [f"MCP_REGISTRY_NAMESPACE_MISMATCH:{rel}"]
    out += [] if isinstance(doc, dict) and doc.get("version") == version else [f"MCP_REGISTRY_VERSION_MISMATCH:{rel}"]
    return out + ([] if remote == REGISTRY_REMOTE else [f"MCP_REGISTRY_REMOTE_MISMATCH:{rel}"])


def _rehearse(ws: Path) -> dict[str, Any]:
    """`category_b_domain_and_store_preflight --offline-fixtures --include-applinks` in a child `-I` process with a minimal
    environment (no signing variables); its JSON is parsed, never echoed."""
    argv = [sys.executable, "-I", str(Path(pre.__file__).resolve()), "--workspace", str(ws), "--offline-fixtures", "--include-applinks"]
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "TMPDIR", "LANG", "SYSTEMROOT", "NOMOS42_OPENSSL_PATH")}
    code = None
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=900, check=False)
        code, rep = proc.returncode, json.loads(proc.stdout)
    except Exception as exc:  # noqa: BLE001 - any failure of the rehearsal is a failed rehearsal (exit 2), never a traceback
        rep = {"error": f"{type(exc).__name__}:{str(exc)[:120]}"}
    rep = rep if isinstance(rep, dict) else {}
    ok = code == 0 and rep.get("ok") is True and rep.get("live_credentials_verified") is False
    return {"exit_code": code, "ok": ok, "mode": rep.get("mode"), "archives_expected": rep.get("archives_expected"),
            "failures": rep.get("failures", {}), "extra_failures": rep.get("extra_failures", {}), "error": rep.get("error"),
            "fixture_dir_removed": rep.get("fixture_dir_removed")}


def tier_3_marketplace_bundles(ws: Path, offline_fixtures: bool = False) -> dict[str, Any]:
    """Registry namespace / version / remote in both manifests, plugin bridges, and the optional fixture rehearsal."""
    version = str(load_brand_tokens(ws)["version"])
    structural = [p for rel in REGISTRY_FILES for p in _registry_problems(ws, rel, version)]
    bridges: dict[str, Any] = {}
    for plugin in pre.FIXTURE_PLUGINS:
        rel = f"platforms/{plugin}_plugin/scripts/run_mcp_bridge.py"
        if problem := _inspect(ws, rel):
            structural.append(f"PLUGIN_BRIDGE_{problem}")
            continue
        mode = stat.S_IMODE(os.lstat(ws / rel).st_mode)
        structural += [] if mode == 0o755 or sys.platform == "win32" else [f"PLUGIN_BRIDGE_MODE_NOT_0755:{rel}:{mode:o}"]
        structural += [f"PLUGIN_BRIDGE_CONFIG:{plugin}:{c}" for c in pre.check_plugin_bridge_paths(ws / f"platforms/{plugin}_plugin")]
        bridges[plugin] = {"path": rel, "mode": f"{mode:o}"}
    rehearsal = None
    if offline_fixtures:
        skip = workspace_layout(ws) == LAYOUT_WHEEL
        rehearsal = {"exit_code": None, "ok": None, "skipped": WHEEL_REHEARSAL_SKIPPED} if skip else _rehearse(ws)
    structural += [] if rehearsal is None or rehearsal.get("skipped") or rehearsal["ok"] else ["OFFLINE_FIXTURES_REHEARSAL_FAILED"]
    return _tier(structural, [], registry_name=REGISTRY_NAME, registry_version=version, plugin_bridges=bridges, rehearsal=rehearsal)


def run_readiness_doctor(workspace_root: Path | str | None = None, *, online: bool = False, offline_fixtures: bool = False,
                         require_production_ready: bool = False, cli_inputs: Mapping[str, str] | None = None,
                         env: Mapping[str, str] | None = None, fetch: Fetch | None = None) -> tuple[int, dict[str, Any]]:
    """`(exit_code, report)`. Exit 2 on structural corruption or, with `require_production_ready`, any pending ceremony."""
    ws = Path(workspace_root or ROOT).resolve()
    data_before = tree_fingerprint(ws / ".nomos42_data")
    expected = {n: v for n, (_src, v) in signing_values(cli_inputs, env).items() if not _signing_input_problem(n, v)}
    tiers: dict[str, dict[str, Any]] = {}
    for name, run in (("tier_1_domain_and_edge", lambda: tier_1_domain_and_edge(ws, online, fetch, expected)),
                      ("tier_2_signing_ceremonies", lambda: tier_2_signing_ceremonies(ws, cli_inputs, env)),
                      ("tier_3_marketplace_bundles", lambda: tier_3_marketplace_bundles(ws, offline_fixtures))):
        try:
            tiers[name] = run()
        except Exception as exc:  # noqa: BLE001 - an unreadable workspace is structural corruption (exit 2), never a traceback
            tiers[name] = _tier([f"TIER_ERROR:{name}:{type(exc).__name__}"], [])
    probes = tiers["tier_1_domain_and_edge"].get("edge_probes") or {}
    edge_clean = bool(probes) and all(p["ok"] and p["content"] != "MISMATCH" for p in probes.values())
    structural = [f for t in tiers.values() for f in t["structural_failures"]]
    structural += ["WORKSPACE_RESIDUE:.nomos42_data"] if tree_fingerprint(ws / ".nomos42_data") != data_before else []
    pending = [p for t in tiers.values() for p in t["pending_human_ceremonies"]]
    ready = not structural and not pending
    code = EXIT_REFUSED if structural or (require_production_ready and not ready) else EXIT_OK
    skipped = bool((tiers["tier_3_marketplace_bundles"].get("rehearsal") or {}).get("skipped"))
    report = {
        "mode": "OFFLINE_FIXTURES_REHEARSAL" if offline_fixtures and not skipped else "LOCAL_AUDIT", "production_ready": ready,
        "layout": workspace_layout(ws),
        "require_production_ready": require_production_ready, "pending_human_ceremonies": pending, "structural_failures": structural,
        "tiers": tiers, "network_used": online, "live_credentials_verified": False, "conformity": "NOT CLAIMED", "workspace": str(ws),
        "epistemic_basis": {"local_artifacts": "VERIFIED_PRIMARY_FACT", "production_ready": "BOUNDED_INFERENCE",
                            "live_edge": "NOT_PROBED" if not online else "VERIFIED_PRIMARY_FACT" if edge_clean else "PROBE_INCOMPLETE"},
        "not_checked": [*NOT_CHECKED, *(["LIVE_EDGE"] if not online else []), *(["OFFLINE_FIXTURES_REHEARSAL"] if skipped else []),
                        *(["LIVE_WELL_KNOWN_CONTENT"] if not online or any(p["content"] == "NOT_CHECKED" for n, p in probes.items() if n != "health") else [])],
    }
    return code, {**report, "ok": code == EXIT_OK}


def build_parser(prog: str = "category_b_readiness_doctor.py") -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog=prog, description="Read-only Category B Tier 1/2/3 readiness doctor (conformity NOT CLAIMED).")
    add_doctor_arguments(p)
    p.add_argument("--workspace", default="")
    return p


def add_doctor_arguments(p: argparse.ArgumentParser) -> None:
    """Shared by this script and `compliahead readiness-doctor`."""
    p.add_argument("--online", action="store_true", help="probe compliahead.org over guarded HTTPS (timeout 5 s)")
    p.add_argument("--offline-fixtures", action="store_true", help="rehearse the store preflight on synthetic inputs in a temp dir")
    p.add_argument("--require-production-ready", action="store_true", help="exit 2 while any human ceremony is pending")
    for flag, _keys in SIGNING_INPUTS.values():
        p.add_argument(flag, default="", help="overrides the environment variable; validated, never printed")


def cli_inputs_from_args(a: argparse.Namespace) -> dict[str, str]:
    return {flag: str(getattr(a, flag.lstrip("-").replace("-", "_"), "") or "") for flag, _keys in SIGNING_INPUTS.values()}


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    a = build_parser().parse_args(sys.argv[1:] if argv is None else argv)
    code, report = run_readiness_doctor(a.workspace or ROOT, online=a.online, offline_fixtures=a.offline_fixtures,
                                        require_production_ready=a.require_production_ready, cli_inputs=cli_inputs_from_args(a))
    sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
