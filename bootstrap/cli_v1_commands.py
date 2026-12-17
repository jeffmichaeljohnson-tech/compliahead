"""
V1 Deterministic JSON Subcommands (`bootstrap/cli_v1_commands.py`).

`register_v1_subcommands` adds `tsa-timestamp`, `trademark-docket`, `statutory-delta`, `updater-manifest`, `optical-qr`,
`zk-companion`, `verify-binder`, `export-binder`, `export-auditor-html` and `readiness-doctor` (`V1_SUBCOMMANDS` maps each name to its
handler). Each prints one sorted-key JSON document and exits 0 on pass, 2 on a validation or verification refusal. Every
path is offline unless `--enable-network` (or `readiness-doctor --online`) is passed; network calls go through
`cloud.https_transport_guard`. Trademark output keeps `legal_conclusion: False`; binder and readiness output keep
conformity NOT CLAIMED. `resolve_noninteractive_authority_signer` is shared with the Studio routes and never reads
the Keychain or prompts on `/dev/tty`.
"""

from __future__ import annotations

import argparse, hashlib, importlib, os, re, stat  # noqa: E401
from pathlib import Path
from typing import Any, Callable

from bootstrap.cli_binder_export import add_export_binder_arguments, export_binder_handler
from bootstrap.cli_v1_helpers import (
    AUDITOR_HTML_NAME, EXIT_PASS, EXIT_REFUSED, MAX_ARTIFACT_BYTES, MAX_INPUT_BYTES, PIN_REL, STATIC_DIR, STATUS_FAIL,
    STATUS_SIGNED, STATUS_UNSIGNED, CliRefusal, _HEX64, _KEY_ID, _SELF_TEST_DIGEST, _b64, _digest, _emit, _json_obj,
    _read_regular, _secret, _tsa_view, binder_verification_status, normalize_cli_authority_pub,
)

inferred_anger_or_yelling: bool = False

Handler = Callable[[argparse.Namespace, Callable[[], Path]], int]
DOCTOR_SIGNING_FLAGS = ("--apple-team-id", "--android-cert-sha256", "--tauri-signing-public-key-b64")  # = doctor `SIGNING_INPUTS` flags


def resolve_noninteractive_authority_signer(workspace_root: Path) -> tuple[tuple[dict[str, str], Callable[[bytes], str]] | None, str]:
    """`((pub, signer), "OK")` when `NOMOS42_AUTHORITY_PRIVKEY_PATH` holds an unencrypted PEM whose public point equals
    the pinned `fim_authority_pub.json`; otherwise `(None, reason)`. Never reads the Keychain, never prompts."""
    asg = importlib.import_module("bootstrap.authority_signer")
    ws = Path(workspace_root).resolve()
    pub = importlib.import_module("engine.ledger_verify").load_authority_pub(ws / PIN_REL)
    if pub is None:
        return None, "NO_PINNED_AUTHORITY"
    if not os.environ.get(asg.ENV_KEY_PATH, "").strip():
        return None, "NO_NONINTERACTIVE_KEY_CONFIGURED"
    try:
        pem = asg._file_load(ws)  # absolute, outside the workspace, regular, 0600, owned by this user
        if b"ENCRYPTED" in pem or b"-----BEGIN" not in pem:  # an encrypted key would make openssl ask on /dev/tty
            return None, "NONINTERACTIVE_KEY_ENCRYPTED_OR_NOT_PEM"
        qx, qy = asg.public_point_from_pem(ws, pem)
    except (OSError, ValueError) as exc:
        return None, f"NONINTERACTIVE_KEY_UNUSABLE:{type(exc).__name__}"
    if (qx, qy) != (str(pub.get("qx", "")).lower(), str(pub.get("qy", "")).lower()):
        return None, "NONINTERACTIVE_KEY_DOES_NOT_MATCH_PIN"
    return (dict(pub), lambda message: asg.sign_with_pem(ws, pem, message)), "OK"


def statutory_delta_status(workspace_root: Path) -> dict[str, Any]:
    """Read-only staging status; creates nothing, so a fresh workspace stays without `.nomos42_data`."""
    mod = importlib.import_module("cloud.statutory_delta_feed")
    ws = Path(workspace_root).resolve()
    stage = ws / mod.STAGING_REL
    for part in (stage.parent, stage):
        if os.path.lexists(part) and not stat.S_ISDIR(os.lstat(part).st_mode):
            raise CliRefusal("STATUTORY_DELTA_STAGING_PATH_NOT_A_DIRECTORY")
    present = os.path.lexists(stage)
    return {"current_sequence": mod.read_current_sequence(ws), "staged_high_water": mod._staged_high_water(stage) if present else 0,
            "staging_dir_present": present, "network_used": False}


def cmd_tsa_timestamp(a: argparse.Namespace, _ws: Callable[[], Path]) -> int:
    tsa = importlib.import_module("arena.jcs_and_tsa")
    if (a.verify_tsr and a.endpoint) or (a.synthetic_self_test and (a.verify_tsr or a.endpoint or a.nonce is not None)):
        raise CliRefusal("TSA_MODE_CONFLICT: use one of --synthetic-self-test, --verify-tsr, or --endpoint")
    if a.synthetic_self_test:
        serial, nonce = (1 << 255) | 0x5EED, (1 << 255) | 0xC0FFEE  # 256-bit values: 33 DER octets with the sign pad
        tsr = tsa.build_synthetic_timestamp_response_der(_SELF_TEST_DIGEST, serial=serial, nonce=nonce)
        good = tsa.verify_rfc3161_timestamp_response_der(tsr, _SELF_TEST_DIGEST, expected_nonce=nonce)
        refused = tsa.build_synthetic_timestamp_response_der(_SELF_TEST_DIGEST, status=2)
        checks = {
            "accepts_256_bit_serial_and_nonce": bool(good["ok"] and good.get("serial_number") == serial and good.get("nonce") == nonce),
            "refuses_wrong_nonce": not tsa.verify_rfc3161_timestamp_response_der(tsr, _SELF_TEST_DIGEST, expected_nonce=nonce + 1)["ok"],
            "refuses_wrong_imprint": not tsa.verify_rfc3161_timestamp_response_der(tsr, bytes(32), expected_nonce=nonce)["ok"],
            "refuses_rejected_pki_status": not tsa.verify_rfc3161_timestamp_response_der(refused, _SELF_TEST_DIGEST)["ok"],
        }
        doc = {"mode": "SYNTHETIC_SELF_TEST", "checks": checks, "tsr_sha256": hashlib.sha256(tsr).hexdigest(), "verification": _tsa_view(good)}
        return _emit(doc, all(checks.values()))
    digest = _digest(a.digest_hex)
    if a.endpoint:
        if not a.enable_network:
            raise CliRefusal("NETWORK_NOT_ENABLED: pass --enable-network to contact the TSA")
        mod = importlib.import_module("cloud.rfc3161_tsa_client")
        client = mod.Rfc3161TsaClient(enabled=True, pinned_endpoints=frozenset(a.pin_endpoint) if a.pin_endpoint else None)
        res = client.timestamp_digest(digest, a.endpoint, nonce=a.nonce)
        return _emit({"mode": "NETWORK", "endpoint": res["endpoint"], "nonce": str(res["nonce"]), "tsr_der_b64": _b64(res["tsr_der"]), "verification": _tsa_view(res["verification"])}, True)
    if a.verify_tsr:
        if a.nonce is None:
            raise CliRefusal("NONCE_REQUIRED_WITH_VERIFY_TSR")
        check = tsa.verify_rfc3161_timestamp_response_der(_read_regular(a.verify_tsr, tsa.MAX_TSR_BYTES), digest, expected_nonce=a.nonce)
        return _emit({"mode": "VERIFY_TSR", "verification": _tsa_view(check)}, check["ok"])
    query = tsa.build_rfc3161_timestamp_query_der(digest, nonce=a.nonce, cert_req=True)
    return _emit({"mode": "BUILD_QUERY", "content_type": "application/timestamp-query", "tsq_der_b64": _b64(query), "tsq_sha256": hashlib.sha256(query).hexdigest()}, True)


def cmd_trademark_docket(a: argparse.Namespace, _ws: Callable[[], Path]) -> int:
    mod = importlib.import_module("cloud.trademark_docket_oracles")
    if bool(a.fixture_file) == bool(a.enable_network):
        raise CliRefusal("DOCKET_SOURCE_REQUIRED: pass exactly one of --fixture-file or --enable-network")
    if not 0 < len(a.candidate.strip()) <= 128:
        raise CliRefusal("DOCKET_CANDIDATE_INVALID")
    transport, body, auth_hdrs = None, b"", None
    if a.fixture_file:
        body = _read_regular(a.fixture_file, mod.MAX_DOCKET_BYTES)
        ctype = "application/xml" if a.fixture_file.lower().endswith(".xml") else "application/json"

        def transport(_url: str, _headers: dict[str, str], _timeout: float) -> tuple[int, dict[str, str], bytes]:
            return 200, {"content-type": ctype}, body
    elif (raw_key := os.environ.get("COMPLIAHEAD_TRADEMARK_API_KEY", "")) and raw_key.strip():
        if "\r" in raw_key or "\n" in raw_key or not (api_key := raw_key.strip()).isprintable():
            raise CliRefusal("DOCKET_API_KEY_INVALID")
        auth_hdrs = {("USPTO-API-KEY" if a.registry.upper() == "USPTO" else "X-IBM-Client-Id"): api_key}

    res = mod.TrademarkDocketOracle(a.registry, enabled=True, auth_headers=auth_hdrs, transport=transport).fetch_docket(a.serial, a.candidate.strip())
    if not res["docket"]["serial_matches_request"]:
        raise CliRefusal(f"DOCKET_SERIAL_MISMATCH:requested={res['docket']['requested_serial']}:got={res['docket']['application_number']}")
    if a.fixture_file:  # the fixture was not read from the registry, so the docket must not cite the registry URL
        res["docket"]["source_url"] = f"fixture:sha256:{hashlib.sha256(body).hexdigest()}"
    doc = {"mode": "FIXTURE_FILE_OFFLINE" if a.fixture_file else "NETWORK", **res, "candidate": a.candidate.strip(),
           "candidate_conflict_count": len(res["candidate_conflicts"]), "epistemic_tier": "BOUNDED_INFERENCE", "legal_conclusion": False}
    return _emit(doc, True)


def cmd_statutory_delta(a: argparse.Namespace, ws_fn: Callable[[], Path]) -> int:
    mod = importlib.import_module("cloud.statutory_delta_feed")
    ws = Path(ws_fn()).resolve()
    if a.status:
        return _emit({"mode": "STATUS", **statutory_delta_status(ws)}, True)
    keys = _json_obj(a.trusted_keys_json, "TRUSTED_KEYS")
    if not all(isinstance(v, dict) for v in keys.values()):
        raise CliRefusal("TRUSTED_KEYS_MUST_MAP_KEY_ID_TO_QX_QY")
    if a.verify_bundle:
        raw = _read_regular(a.verify_bundle, mod.MAX_BUNDLE_BYTES)
        if a.stage:
            return _emit({"mode": "VERIFY_AND_STAGE", **mod.verify_and_stage_bundle(raw, ws, keys)}, True)
        state = statutory_delta_status(ws)
        res = mod.verify_bundle(mod.parse_bundle(raw), keys, max(state["current_sequence"], state["staged_high_water"]))
        return _emit({"mode": "VERIFY_ONLY", **res, "staged": False}, True)
    if not a.enable_network:
        raise CliRefusal("NETWORK_NOT_ENABLED: pass --enable-network to fetch the feed")
    return _emit({"mode": "FETCH_AND_STAGE", **mod.StatutoryDeltaFetcher(a.fetch_url, keys, enabled=True).fetch_and_stage(ws)}, True)


def cmd_updater_manifest(a: argparse.Namespace, ws_fn: Callable[[], Path]) -> int:
    mod, bld = (importlib.import_module(f"apps.desktop_shell.updater_{n}") for n in ("verifier", "manifest_builder"))
    opt = lambda v: Path(v).expanduser() if v else None  # noqa: E731
    if any((a.manifest, a.platform, a.current_version, a.authority_pub) if a.build else (a.key_file, a.version, a.pub_date, a.expires_at, a.notes)):
        raise CliRefusal("UPDATER_FLAGS_MIX_BUILD_AND_VERIFY_MODES")
    if a.build:
        res = bld.build_signed_updater_manifest(
            version=a.version or bld.default_release_version(), pub_date=a.pub_date or bld.default_pub_date(), notes=a.notes, expires_at=a.expires_at,
            artifacts=bld.parse_artifact_specs(a.artifact), workspace_root=Path(ws_fn()).resolve(), key_file=opt(a.key_file),
            pubkey_pem=opt(a.pubkey_pem), output_path=Path(a.build))
        return _emit({"mode": "BUILD", **res}, True)
    if not (a.manifest and a.platform and a.current_version and len(a.artifact) == 1) or bool(a.authority_pub) == bool(a.pubkey_pem):
        raise CliRefusal("VERIFY_NEEDS_MANIFEST_PLATFORM_ONE_ARTIFACT_CURRENT_VERSION_AND_ONE_OF_AUTHORITY_PUB_OR_PUBKEY_PEM")
    pub = bld.load_public_pem(opt(a.pubkey_pem)) if a.pubkey_pem else _json_obj(a.authority_pub, "AUTHORITY_PUB")
    res = mod.verify_update(_read_regular(a.manifest, mod.MAX_MANIFEST_BYTES), a.platform, _read_regular(a.artifact[0], MAX_ARTIFACT_BYTES), a.current_version, pub)
    return _emit({"mode": "VERIFY", **res}, True)


def cmd_optical_qr(a: argparse.Namespace, _ws: Callable[[], Path]) -> int:
    mod = importlib.import_module("apps.verification.optical_receipt_handoff")
    if a.encode_receipt is not None:
        token = mod.encode_optical_companion_token(_json_obj(a.encode_receipt, "RECEIPT"))
        return _emit({"mode": "ENCODE_RECEIPT", "token": token, "token_chars": len(token)}, True)
    if a.decode_token is not None:
        return _emit({"mode": "DECODE_TOKEN", "receipt": mod.decode_optical_companion_token(a.decode_token)}, True)
    return _emit({"mode": "PAIRING_QR", **mod.encode_optical_pairing_challenge_qr(_json_obj(a.pairing_qr, "CHALLENGE"), _secret(a.pairing_secret))}, True)


def cmd_zk_companion(a: argparse.Namespace, _ws: Callable[[], Path]) -> int:
    mod = importlib.import_module("cloud.zk_companion_relay")
    secret = _secret(a.secret)
    if a.seal is not None:
        return _emit({"mode": "SEAL", "envelope": mod.seal_companion_receipt_envelope(_json_obj(a.seal, "RECEIPT"), secret)}, True)
    return _emit({"mode": "OPEN", "receipt": mod.open_companion_receipt_envelope(_json_obj(a.open, "ENVELOPE"), secret)}, True)


def cmd_verify_binder(a: argparse.Namespace, ws_fn: Callable[[], Path]) -> int:
    mod = importlib.import_module("apps.autopilot.binder_verifier")
    key_id = str(a.expected_key_id or "").strip().lower()
    if key_id and not _KEY_ID.fullmatch(key_id):
        raise CliRefusal("EXPECTED_KEY_ID_MUST_BE_32_HEX")
    pub: dict[str, str] | None = None
    if getattr(a, "authority_pub", ""):
        pub, key_id = normalize_cli_authority_pub(a.authority_pub, key_id)
    out = mod.verify_binder_zip(
        _read_regular(a.zip_path, mod.MAX_ZIP_TOTAL_BYTES), Path(ws_fn()).resolve(), expected_key_id=key_id or None, authority_pub=pub
    )
    return _emit({**out, "verification_status": binder_verification_status(out)}, bool(out.get("integrity_ok")))


def build_single_file_auditor_html(static_dir: Path = STATIC_DIR) -> tuple[str, dict[str, str]]:
    """Inline the verifier CSS and JS into its HTML; the CSP allows exactly those two blobs by SHA-256 and no network."""
    html = (static_dir / AUDITOR_HTML_NAME).read_text(encoding="utf-8")
    assets = {tag: (static_dir / name).read_text(encoding="utf-8").replace("\r\n", "\n").replace("\r", "\n")
              for tag, name in (("style", "offline_auditor_verifier.css"), ("script", "offline_auditor_verifier.js"))}
    for tag, text in assets.items():
        if re.search(rf"</{tag}|<!--", text, re.IGNORECASE):
            raise CliRefusal(f"AUDITOR_ASSET_CONTAINS_{tag.upper()}_TERMINATOR")
    hashes = {tag: "sha256-" + _b64(hashlib.sha256(text.encode("utf-8")).digest()) for tag, text in assets.items()}
    edits = (  # CSP first, so asset text can never satisfy an anchor
        ("script-src 'self'", f"script-src '{hashes['script']}'"),
        ("style-src 'self'", f"style-src '{hashes['style']}'"),
        ("img-src 'self' data:", "img-src data:"),
        ('<link rel="stylesheet" href="offline_auditor_verifier.css">', f"<style>{assets['style']}</style>"),
        ('<script src="offline_auditor_verifier.js"></script>', f"<script>{assets['script']}</script>"),
    )
    for old, new in edits:
        if html.count(old) != 1:
            raise CliRefusal("AUDITOR_HTML_TEMPLATE_SHAPE_UNEXPECTED")
        html = html.replace(old, new)
    if "connect-src 'none'" not in html:
        raise CliRefusal("AUDITOR_HTML_CONNECT_SRC_NOT_NONE")
    return html, hashes


def cmd_export_auditor_html(a: argparse.Namespace, _ws: Callable[[], Path]) -> int:
    from bootstrap.fs_atomic_writer import write_regular_file_atomic

    html, hashes = build_single_file_auditor_html()
    out = Path(a.output).expanduser()
    target = out.parent.resolve() / out.name
    if target.suffix.lower() not in (".html", ".htm"):
        raise CliRefusal("OUTPUT_MUST_END_IN_HTML")
    write_regular_file_atomic(target, html)
    data = html.encode("utf-8")
    return _emit({"mode": "EXPORT", "output": str(target), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(), "csp_hashes": hashes,
                  "sibling_assets_required": False, "conformity": "Conformity: NOT CLAIMED until human attestation"}, True)


def cmd_readiness_doctor(a: argparse.Namespace, ws_fn: Callable[[], Path]) -> int:
    """Delegates to `scripts.category_b_readiness_doctor`: exit 0 structurally valid, 2 corrupt or not production-ready on request."""
    mod = importlib.import_module("scripts.category_b_readiness_doctor")
    code, report = mod.run_readiness_doctor(Path(ws_fn()).resolve(), online=a.online, offline_fixtures=a.offline_fixtures,
                                            require_production_ready=a.require_production_ready, cli_inputs=mod.cli_inputs_from_args(a))
    return _emit(report, code == mod.EXIT_OK)


V1_SUBCOMMANDS: dict[str, Handler] = {
    "tsa-timestamp": cmd_tsa_timestamp, "trademark-docket": cmd_trademark_docket, "statutory-delta": cmd_statutory_delta,
    "updater-manifest": cmd_updater_manifest, "optical-qr": cmd_optical_qr, "zk-companion": cmd_zk_companion,
    "verify-binder": cmd_verify_binder, "export-binder": export_binder_handler, "export-auditor-html": cmd_export_auditor_html,
    "readiness-doctor": cmd_readiness_doctor,  # must stay the last key
}


def _bind(fn: Handler, ws_fn: Callable[[], Path]) -> Callable[[argparse.Namespace], int]:
    def run(a: argparse.Namespace) -> int:
        try:
            return fn(a, ws_fn)
        except (ValueError, RuntimeError, OSError) as exc:  # CliRefusal and every cloud/updater/signer error type
            return _emit({"command": str(getattr(a, "cmd", "")), "refusal": str(exc) or type(exc).__name__}, False)
    return run


def register_v1_subcommands(sub: Any, resolve_ws_fn: Callable[[], Path]) -> None:
    """Attach the ten v1 JSON subcommands (`V1_SUBCOMMANDS`) to the root parser's subparsers."""
    p = sub.add_parser("tsa-timestamp", help="RFC 3161 query, offline .tsr verification, self-test, or opt-in TSA call")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--synthetic-self-test", action="store_true")
    mode.add_argument("--digest-hex")
    p.add_argument("--verify-tsr")
    p.add_argument("--nonce", type=int)
    p.add_argument("--endpoint")
    p.add_argument("--pin-endpoint", action="append", default=[])
    p.add_argument("--enable-network", action="store_true")
    p.set_defaults(func=_bind(cmd_tsa_timestamp, resolve_ws_fn))

    p = sub.add_parser("trademark-docket", help="screen a candidate against one USPTO/EUIPO docket (legal_conclusion: false)")
    p.add_argument("--candidate", required=True)
    p.add_argument("--registry", required=True, type=str.upper, choices=("USPTO", "EUIPO"))
    p.add_argument("--serial", required=True)
    p.add_argument("--fixture-file")
    p.add_argument("--enable-network", action="store_true")
    p.set_defaults(func=_bind(cmd_trademark_docket, resolve_ws_fn))

    p = sub.add_parser("statutory-delta", help="statutory delta status, offline bundle verification, or opt-in fetch")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--status", action="store_true")
    mode.add_argument("--verify-bundle")
    mode.add_argument("--fetch-url")
    p.add_argument("--trusted-keys-json")
    p.add_argument("--stage", action="store_true")
    p.add_argument("--enable-network", action="store_true")
    p.set_defaults(func=_bind(cmd_statutory_delta, resolve_ws_fn))

    p = sub.add_parser("updater-manifest", help="verify a signed updater manifest entry against downloaded bytes, or --build a signed latest.json")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--verify", action="store_true")
    mode.add_argument("--build", metavar="OUTPUT_JSON")
    for flag in ("--manifest", "--platform", "--current-version", "--authority-pub", "--pubkey-pem", "--key-file", "--version", "--pub-date", "--expires-at"):
        p.add_argument(flag)
    p.add_argument("--notes", default="")
    p.add_argument("--artifact", action="append", default=[], help="verify: downloaded file; build: <target>=<file>@<https_url> (repeatable)")
    p.set_defaults(func=_bind(cmd_updater_manifest, resolve_ws_fn))

    p = sub.add_parser("optical-qr", help="encode/decode CA1 receipt tokens or render a CA1P pairing QR")
    mode = p.add_mutually_exclusive_group(required=True)
    for flag in ("--encode-receipt", "--decode-token", "--pairing-qr"):
        mode.add_argument(flag)
    p.add_argument("--pairing-secret", default="")
    p.set_defaults(func=_bind(cmd_optical_qr, resolve_ws_fn))

    p = sub.add_parser("zk-companion", help="seal or open an envelope-encrypted companion receipt")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--seal")
    mode.add_argument("--open")
    p.add_argument("--secret", required=True, help="base64url pairing secret, or - to read it from stdin")
    p.set_defaults(func=_bind(cmd_zk_companion, resolve_ws_fn))

    p = sub.add_parser("verify-binder", help="verify an auditor pack ZIP (integrity only; conformity NOT CLAIMED)")
    p.add_argument("zip_path")
    p.add_argument("--authority-pub", default="")
    p.add_argument("--expected-key-id", default="")
    p.set_defaults(func=_bind(cmd_verify_binder, resolve_ws_fn))

    p = sub.add_parser("export-binder", help="write the auditor pack ZIP, optionally signed and RFC 3161 timestamped (conformity NOT CLAIMED)")
    add_export_binder_arguments(p)
    p.set_defaults(func=_bind(export_binder_handler, resolve_ws_fn))

    p = sub.add_parser("export-auditor-html", help="write the single-file offline auditor verifier HTML")
    p.add_argument("--output", required=True)
    p.set_defaults(func=_bind(cmd_export_auditor_html, resolve_ws_fn))

    p = sub.add_parser("readiness-doctor", help="read-only Category B tier 1/2/3 readiness: production_ready and pending human ceremonies")
    p.add_argument("--online", action="store_true", help="probe compliahead.org over guarded HTTPS (timeout 5 s)")
    p.add_argument("--offline-fixtures", action="store_true", help="rehearse the store preflight on synthetic inputs in a temporary directory")
    p.add_argument("--require-production-ready", action="store_true", help="exit 2 while any human ceremony is pending")
    for flag in DOCTOR_SIGNING_FLAGS:
        p.add_argument(flag, default="", help="overrides the environment variable; validated, never printed")
    p.set_defaults(func=_bind(cmd_readiness_doctor, resolve_ws_fn))


__all__ = [
    "EXIT_PASS", "EXIT_REFUSED", "MAX_INPUT_BYTES", "PIN_REL", "STATIC_DIR", "STATUS_FAIL", "STATUS_SIGNED", "STATUS_UNSIGNED",
    "V1_SUBCOMMANDS", "CliRefusal", "binder_verification_status", "build_single_file_auditor_html", "normalize_cli_authority_pub",
    "register_v1_subcommands", "resolve_noninteractive_authority_signer", "statutory_delta_status",
]
