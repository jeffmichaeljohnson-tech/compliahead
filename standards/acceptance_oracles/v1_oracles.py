"""CompliAhead v1 Dual Positive + Negative Behavioral Acceptance Oracles (`standards/acceptance_oracles/v1_oracles.py`).

`ORACLE_08`..`ORACLE_12` extend `oracle_runner.py` (`SYN-F74-07`) over the v1 Wave-2 surfaces; each returns `(positive_ok, negative_ok,
label)`, runs in its own `TemporaryDirectory()` and never writes `.nomos42_data` into the caller's workspace. P-256 keys come from the
pinned `openssl` in `bootstrap.authority_signer`; `.tsr` checks are structural only (`cms_signature_verified` stays False).
`ORACLE_09`/`ORACLE_12` also read the repo lock, brand tokens, the Atlas, its Hub `index.html` + `atlas_hub.css`, and, only once on disk,
each Wave-3 artifact; the Wave-5 scripts and Wave-6 checks live in `v1_wave6_oracles.py` (each must leave the repo unchanged).
`Conformity: NOT CLAIMED`.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import plistlib
import re
import struct
import subprocess  # noqa: F401  (suites patch `v1_oracles.subprocess.run`; the shared module object reaches `v1_wave6_oracles`)
import tempfile
import zipfile
import zlib
from pathlib import Path
from typing import Any, Callable

from apps.autopilot import binder_templates
from apps.autopilot.binder_organizer import AutopilotOrganizer
from apps.autopilot.binder_verifier import verify_binder_zip
from apps.desktop_shell.updater_verifier import UpdaterVerificationError, build_latest_json, verify_update
from apps.verification.optical_receipt_handoff import (
    decode_optical_companion_token,
    decode_optical_pairing_payload,
    encode_optical_companion_token,
    encode_optical_pairing_challenge_qr,
)
from arena.jcs_and_tsa import (
    build_rfc3161_timestamp_query_der,
    build_synthetic_timestamp_response_der,
    canonicalize_rfc8785_strict,
    verify_rfc3161_timestamp_response_der,
)
from bootstrap.authority_signer import generate_private_pem, public_point_from_pem, sign_with_pem
from cloud.statutory_delta_feed import StatutoryDeltaError, signing_message, verify_and_stage_bundle
from cloud.trademark_docket_oracles import DocketOracleError, normalize_docket, parse_docket_payload
from cloud.zk_companion_relay import CompanionEnvelopeReplayCache, open_companion_receipt_envelope, seal_companion_receipt_envelope
from engine.integrity_ledger import PersistentWormLedgerFIM
from engine.p256_verify import p256_key_id
from standards.acceptance_oracles.v1_wave6_oracles import _W5_DOCTOR, _W5_PROMOTER, _run_json, _w5_scripts_ok, _w6_checks_ok  # noqa: F401

inferred_anger_or_yelling: bool = False

OracleResult = tuple[bool, bool, str]
_DIGEST = hashlib.sha256(b"compliahead-v1-oracle-manifest").digest()
_UPDATE_URL = "https://releases.compliahead.org/23.1.0/CompliAhead.app.tar.gz"
_USPTO_XML = (b'<?xml version="1.0" encoding="UTF-8"?><ns2:Transaction xmlns:ns2="urn:us:gov:doc:uspto:trademark"><ns2:Trademark>'
              b"<ns2:ApplicationNumberText>97123456</ns2:ApplicationNumberText><ns2:MarkVerbalElementText>COMPLIAHEAD</ns2:MarkVerbalElementText>"
              b"<ns2:MarkCurrentStatusExternalDescriptionText>LIVE</ns2:MarkCurrentStatusExternalDescriptionText><ns2:EntityName>Example Holdings LLC</ns2:EntityName>"
              b"<ns2:ClassNumber>009</ns2:ClassNumber><ns2:ClassNumber>042</ns2:ClassNumber></ns2:Trademark></ns2:Transaction>")
_XXE_XML = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a SYSTEM "file:///etc/passwd">]><x>&a;</x>'
_REPO = Path(__file__).resolve().parents[2]
_ATLAS_PAIR = ("apps/architecture_atlas/index.html", "apps/architecture_atlas/CompliAhead_Architecture_and_Roadmap_Atlas.html")
_HUB_CSS = "apps/architecture_atlas/atlas_hub.css"
_HUB_NEEDLES = ("connect-src 'none'", "atlas_hub.css", "CompliAhead_Architecture_and_Roadmap_Atlas.html",
                "CompliAhead_Route_and_Architecture_Decision_Studio.html", "Conformity: NOT CLAIMED")
_HUB_CSP_RE, _INLINE_SCRIPT_RE = re.compile(r'<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]*)"', re.I), re.compile(r"<script(?![^>]*\bsrc=)", re.I)


def _utf8(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return ""  # a non-UTF-8 file reads as empty, so every content check on it fails closed


def _hub_ok(raw: bytes) -> bool:
    """One CSP meta (connect-src 'none', script-src 'self', no 'unsafe-*'), the atlas_hub.css link, every needle, zero inline style/script."""
    text = _utf8(raw)
    low, csp = text.lower(), _HUB_CSP_RE.findall(text)
    csp_ok = len(csp) == 1 and "connect-src 'none'" in csp[0] and "script-src 'self'" in csp[0] and "'unsafe-" not in csp[0].lower()
    return ("<html" in low and csp_ok and '<link rel="stylesheet" href="atlas_hub.css">' in text and all(n in text for n in _HUB_NEEDLES)
            and "<style" not in low and "style=" not in low and not _INLINE_SCRIPT_RE.search(text))


def _lock_and_brand_ok(lock_raw: bytes, brand_raw: bytes) -> bool:
    try:
        return sorted(r["req_id"] for r in json.loads(lock_raw)["requirements"]) == [f"REQ-{i:02d}" for i in range(1, 56)] and json.loads(brand_raw)["version"] == "23.16.2"
    except (ValueError, KeyError, TypeError):
        return False


def _png32(raw: bytes) -> bool:
    return raw[:8] == b"\x89PNG\r\n\x1a\n" and raw[12:16] == b"IHDR" and struct.unpack(">II", raw[16:24]) == (32, 32)


def _privacy_plist(raw: bytes) -> bool:
    try:
        doc = plistlib.loads(raw)  # XML/binary property list only; no object deserialization
    except Exception:  # noqa: BLE001
        return False
    return isinstance(doc, dict) and any(str(k).startswith("NSPrivacy") for k in doc)


# Byte-level predicates (no decoding, so a non-UTF-8 sibling fails closed instead of raising); each runs only once its file exists.
_WAVE3_CHECKS: tuple[tuple[str, Callable[[bytes], bool]], ...] = (
    ("mcp/compliahead_mcp_server.py", lambda raw: b"compliahead_" in raw), ("patches/apply_win32_protected_locks.py", lambda raw: b"win32" in raw),
    ("scripts/apply_win32_protected_locks.py", lambda raw: b"win32" in raw), ("platforms/browser_extension/icons/icon32.png", _png32),
    ("apps/verification/wearos/src/main/res/xml/network_security_config.xml", lambda raw: b'<base-config cleartextTrafficPermitted="false"' in raw),
    ("apps/verification/ios_companion/PrivacyInfo.xcprivacy", _privacy_plist), ("apps/verification/watchos/PrivacyInfo.xcprivacy", _privacy_plist),
)


def _wave3_artifacts_ok(root: Path) -> bool:
    """The Hub is a distinct HTML page (never a copy of the Atlas); its stylesheet, suites and Wave-3 siblings are checked once present."""
    index, atlas, css = (root / rel for rel in (*_ATLAS_PAIR, _HUB_CSS))
    css_check = [(css, lambda raw: bool(_utf8(raw).strip()))] if os.path.lexists(css) else []
    suites = sorted((root / "tests").glob("test_v1_wave3_lane*.py"))
    files = [(index, _hub_ok), (atlas, bool), *css_check, *((fp, bool) for fp in suites), *((root / r, c) for r, c in _WAVE3_CHECKS if os.path.lexists(root / r))]
    if not all(fp.is_file() and not fp.is_symlink() and os.lstat(fp).st_nlink == 1 for fp, _ in files):
        return False
    return index.read_bytes() != atlas.read_bytes() and all(check(fp.read_bytes()) for fp, check in files)


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _raises(fn: Callable[[], Any], exc_type: type[BaseException], needle: str) -> bool:
    """True only when `fn` raises `exc_type` whose message contains `needle`; success or another error is False."""
    try:
        fn()
    except exc_type as exc:
        return needle in str(exc)
    except Exception:  # noqa: BLE001
        return False
    return False


def _p256_keypair(ws: Path) -> tuple[bytes, dict[str, str]]:
    pem = generate_private_pem(ws)
    qx, qy = public_point_from_pem(ws, pem)
    return pem, {"alg": "ES256", "qx": qx, "qy": qy, "key_id": p256_key_id(qx, qy), "store": "external"}


def _receipt(challenge_b64url: str) -> dict[str, Any]:
    return {"challenge_b64url": challenge_b64url, "credential_id": "oracle-cred", "ticket_id": "", "diff_sha256": "ab" * 32,
            "selected_code": 22, "dwell_ms": 2000, "signature_b64url": "s" * 96}


def oracle_08_zero_lan_optical_and_zk_envelope() -> OracleResult:
    with tempfile.TemporaryDirectory(prefix="ora08_"):
        challenge = {"challenge_b64url": "Q" * 43, "confirm_candidates": [11, 22, 33], "semantic_target": "PUBLISH_RELEASE", "ticket_id": ""}
        view = encode_optical_pairing_challenge_qr(challenge, secret := _b64url(b"\x07" * 16))
        pairing = decode_optical_pairing_payload(view["optical_payload"])
        qr_ok = (view["optical_payload"].startswith("CA1P.") and "confirm_code" not in view["optical_payload"]
                 and set(pairing) == {"c", "n", "s", "t", "k"} and pairing["n"] == [11, 22, 33] and view["optical_payload_bytes"] <= 134)
        receipt = _receipt(challenge["challenge_b64url"])
        token = encode_optical_companion_token(receipt)
        token_ok = token.startswith("CA1.") and decode_optical_companion_token(token) == receipt
        cache, envelope = CompanionEnvelopeReplayCache(), seal_companion_receipt_envelope(receipt, pairing["k"])
        env_ok = "ab" * 32 not in json.dumps(envelope) and open_companion_receipt_envelope(envelope, secret, replay_cache=cache) == receipt
        pos_ok = qr_ok and token_ok and env_ok
        replay_refused = _raises(lambda: open_companion_receipt_envelope(envelope, secret, replay_cache=cache), ValueError, "ENVELOPE_REPLAYED")
        tag = _b64url_decode(envelope["tag_b64url"])
        flipped = {**envelope, "tag_b64url": _b64url(bytes([tag[0] ^ 0x01]) + tag[1:])}  # one flipped bit
        tag_refused = _raises(lambda: open_companion_receipt_envelope(flipped, secret, replay_cache=CompanionEnvelopeReplayCache()), ValueError, "ENVELOPE_AUTH_TAG_MISMATCH")
        leak_refused = _raises(lambda: encode_optical_pairing_challenge_qr({**challenge, "confirm_code": 22}, secret), ValueError, "CONFIRM_CODE_MUST_NOT_REACH_THE_COMPANION")
        neg_ok = replay_refused and tag_refused and leak_refused
    return pos_ok, neg_ok, "CA1./CA1P. ISO 18004 optical handoff + E2EE companion envelope; replay, 1-bit tag and confirm_code leak refused"


def oracle_09_rfc3161_der_timestamp_verifier() -> OracleResult:
    with tempfile.TemporaryDirectory(prefix="ora09_"):
        tsq, good = build_rfc3161_timestamp_query_der(_DIGEST), build_synthetic_timestamp_response_der(_DIGEST, nonce=77, serial=5)
        res = verify_rfc3161_timestamp_response_der(good, _DIGEST, expected_nonce=77)
        pos_ok = (len(tsq) == 59 and tsq[0] == 0x30 and _DIGEST in tsq and res["ok"] is True and res["cms_signature_verified"] is False
                  and res["serial_number"] == 5
                  and _lock_and_brand_ok((_REPO / "governance/REQUIREMENTS_LOCK.json").read_bytes(), (_REPO / "governance/brand_tokens.json").read_bytes()))
        pos = good.index(_DIGEST) + 3
        tampered = good[:pos] + bytes([good[pos] ^ 0x01]) + good[pos + 1 :]
        imprint, nonce, trailing = (verify_rfc3161_timestamp_response_der(raw, _DIGEST, expected_nonce=n) for raw, n in ((tampered, 77), (good, 78), (good + b"\x00", 77)))
        neg_ok = (not imprint["ok"] and imprint["reason"].startswith("TSTINFO_MESSAGE_IMPRINT_MISMATCH") and not nonce["ok"]
                  and nonce["reason"].startswith("TSTINFO_NONCE_MISMATCH") and not trailing["ok"] and trailing["reason"].startswith("TSR_NOT_A_SINGLE_SEQUENCE"))
        reqs = json.loads((_REPO / "governance/REQUIREMENTS_LOCK.json").read_bytes())["requirements"]
        short, full = (json.dumps({"requirements": reqs[:n]}).encode("utf-8") for n in (54, 55))
        neg_ok = neg_ok and not _lock_and_brand_ok(short, b'{"version": "23.16.2"}') and not _lock_and_brand_ok(full, b'{"version": "23.1.0"}')
    return pos_ok, neg_ok, "59-byte DER TimeStampReq + synthetic .tsr + 55-REQ lock / 23.16.2 brand; imprint, nonce, trailing byte, 54-REQ lock and 23.1.0 brand refused"


def _rewrite_zip(zip_bytes: bytes, changes: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as src, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst:
        for name in src.namelist():
            dst.writestr(name, changes.get(name, src.read(name)))
    return out.getvalue()


def _with_hidden_local_record(zip_bytes: bytes, name: str, body: bytes) -> bytes:
    """Insert a stored local record that no central directory entry references, just before the central directory."""
    cd_off = struct.unpack_from("<I", zip_bytes, len(zip_bytes) - 6)[0]
    header = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 0, 0, 0, zlib.crc32(body), len(body), len(body), len(name), 0)
    record = header + name.encode("utf-8") + body
    return zip_bytes[:cd_off] + record + zip_bytes[cd_off:-6] + struct.pack("<IH", cd_off + len(record), 0)


def oracle_10_stage2_signed_binder_verifier() -> OracleResult:
    with tempfile.TemporaryDirectory(prefix="ora10_ws_") as ws_str, tempfile.TemporaryDirectory(prefix="ora10_auditor_") as auditor_str:
        ws, auditor = Path(ws_str), Path(auditor_str)
        (ws / "README.md").write_text("# oracle 10\n", encoding="utf-8")
        PersistentWormLedgerFIM(ws).create_checkpoint()
        org = AutopilotOrganizer(ws)
        summary, (pem, pub) = org.build_full_audit_binder(), _p256_keypair(ws)
        signed = binder_templates.package_auditor_zip(org.binder_dir, org.fixes_dir, summary, authority_signer=(pub, lambda msg: sign_with_pem(ws, pem, msg)),
                                                      tsa_token_der=build_synthetic_timestamp_response_der)
        out = verify_binder_zip(signed, auditor, expected_key_id=pub["key_id"])
        pos_ok = (out["integrity_ok"] is True and out["manifest_authenticated"] is True and out["conformity_claimed"] is False
                  and "NOT CLAIMED" in out["conformity"] and out.get("rfc3161_timestamp", {}).get("ok") is True
                  and not (auditor / ".nomos42_data").exists() and not any(auditor.iterdir()))
        deliverable = next(n for n in zipfile.ZipFile(io.BytesIO(signed)).namelist() if n.startswith("audit_binder/03_"))
        original = zipfile.ZipFile(io.BytesIO(signed)).read(deliverable)
        one_byte = bytes([original[0] ^ 0x01]) + original[1:]
        tampered = verify_binder_zip(_rewrite_zip(signed, {deliverable: one_byte}), auditor)
        wrong_key = verify_binder_zip(signed, auditor, expected_key_id="0" * 32)
        hidden = verify_binder_zip(_with_hidden_local_record(signed, deliverable, b'{"note":"hidden"}'), auditor)
        neg_ok = (tampered["integrity_ok"] is False and tampered["digests_ok"] is False and wrong_key["integrity_ok"] is False
                  and wrong_key["manifest_authenticated"] is False and hidden["integrity_ok"] is False
                  and hidden.get("error") == "ZIP_LOCAL_RECORDS_NOT_CONTIGUOUS" and not any(auditor.iterdir()))
    return pos_ok, neg_ok, "P-256 signed + .tsr-stamped binder ZIP on a zero-SQLite auditor dir; deliverable byte, wrong key id and hidden entry refused"


def _delta_bundle(ws: Path, pem: bytes, key_id: str, seq: int) -> dict[str, Any]:
    doc: dict[str, Any] = {"format": "COMPLIAHEAD-STATUTORY-DELTA-V1", "bundle_sequence": seq, "issued_at": "2026-10-31T00:00:00Z",
                           "signer_key_id": key_id, "deltas": [{"id": f"EU-AI-ACT-{seq}", "change": "guidance update"}]}
    doc["signature"] = sign_with_pem(ws, pem, signing_message(doc))
    return doc


def oracle_11_statutory_delta_p256_rollback_guard() -> OracleResult:
    with tempfile.TemporaryDirectory(prefix="ora11_") as ws_str:
        ws = Path(ws_str)
        pem, pub = _p256_keypair(ws)
        trusted = {pub["key_id"]: {"qx": pub["qx"], "qy": pub["qy"]}}

        def stage(doc: dict[str, Any]) -> dict[str, Any]:
            return verify_and_stage_bundle(json.dumps(doc).encode("utf-8"), ws, trusted)
        first, third = stage(_delta_bundle(ws, pem, pub["key_id"], 1)), stage(_delta_bundle(ws, pem, pub["key_id"], 3))
        staged_raw = (staged := ws / third["staged_path"]).read_bytes()
        pos_ok = (first["bundle_sequence"] == 1 and third["bundle_sequence"] == 3 and third["verified"] is True
                  and staged_raw == canonicalize_rfc8785_strict(json.loads(staged_raw)).encode("utf-8"))
        (staged.parent / "CURRENT_SEQUENCE.json").unlink()
        rollback = _delta_bundle(ws, pem, pub["key_id"], 2)
        rollback_refused = _raises(lambda: stage(rollback), StatutoryDeltaError, "ROLLBACK_REJECTED:2<=3")
        tampered = _delta_bundle(ws, pem, pub["key_id"], 4)
        tampered["deltas"][0]["change"] = "altered after signing"
        tamper_refused = _raises(lambda: stage(tampered), StatutoryDeltaError, "SIGNATURE_INVALID")
        neg_ok = rollback_refused and tamper_refused and not (staged.parent / "delta_000000000004.json").exists()
    return pos_ok, neg_ok, "RFC 8785 JCS P-256 statutory delta seq 1 & 3 staged; seq 2 rollback (sequence file unlinked) and tampered payload refused"


def oracle_12_signed_updater_and_docket_normalizer() -> OracleResult:
    with tempfile.TemporaryDirectory(prefix="ora12_") as ws_str:
        pem, pub = _p256_keypair(ws := Path(ws_str))
        blob = b"compliahead-studio-23.1.0.app.tar.gz bytes"
        manifest = build_latest_json("23.1.0", "2026-10-31T00:00:00Z", "notes", {"darwin-aarch64": (_UPDATE_URL, blob)}, lambda m: sign_with_pem(ws, pem, m))
        upd = verify_update(manifest, "darwin-aarch64", blob, "23.0.0", pub)
        docket = normalize_docket("USPTO", parse_docket_payload(_USPTO_XML, "application/xml"), "CompliAhead", "https://tsdrapi.uspto.gov/ts/cd/casestatus/sn97123456/info")
        conflicts = docket["candidate_conflicts"]
        (w5_pos, w5_neg), (w6_pos, w6_neg) = _w5_scripts_ok(_REPO), _w6_checks_ok(_REPO)
        pos_ok = (upd["status"] == "UPDATE_VERIFIED" and (upd["from_version"], upd["to_version"]) == ("23.0.0", "23.1.0")
                  and docket["docket"]["nice_classes"] == ["9", "42"] and len(conflicts) == 1 and conflicts[0]["legal_conclusion"] is False
                  and conflicts[0]["epistemic_tier"] == "BOUNDED_INFERENCE" and _wave3_artifacts_ok(_REPO) and w5_pos and w6_pos)
        downgrade_refused = _raises(lambda: verify_update(manifest, "darwin-aarch64", blob, "23.1.0", pub), UpdaterVerificationError, "DOWNGRADE")
        doc = json.loads(manifest)
        doc["platforms"]["darwin-aarch64"]["url"] = "http" + _UPDATE_URL[len("https") :]
        plaintext_refused = _raises(lambda: verify_update(json.dumps(doc), "darwin-aarch64", blob, "23.0.0", pub), UpdaterVerificationError, "UPDATER_URL_NOT_HTTPS")
        xxe_refused = _raises(lambda: parse_docket_payload(_XXE_XML, "application/xml"), DocketOracleError, "DOCKET_XML_DTD_REFUSED")
        icon16 = (_REPO / "platforms/browser_extension/icons/icon16.png").read_bytes()
        styled_hub = (_REPO / _ATLAS_PAIR[0]).read_bytes().replace(b"<body", b'<body style="x"', 1)  # one inline-style defect
        asset_refused = not _png32(icon16) and not _privacy_plist(b"<plist><dict><key>Other</key><true/></dict></plist>") and not _hub_ok(styled_hub)
        neg_ok = downgrade_refused and plaintext_refused and xxe_refused and asset_refused and w5_neg and w6_neg
    return pos_ok, neg_ok, ("P-256 latest.json 23.0.0 -> 23.1.0 + USPTO docket + Atlas Hub, Wave-3 assets, Wave-5 scripts & Wave-6 checks once present; downgrade, non-HTTPS URL, "
                            "DOCTYPE, 16px icon32, non-NSPrivacy manifest, inline-styled Hub, content-changed protected promotion, host-path staged "
                            "manifest, tampered binder, un-enabled --tsa-url and /bin/sh signing step refused")


V1_ORACLE_RUNNERS: tuple[tuple[str, Callable[[], OracleResult]], ...] = (
    ("ORACLE_08_ZERO_LAN_OPTICAL_AND_ZK_ENVELOPE", oracle_08_zero_lan_optical_and_zk_envelope),
    ("ORACLE_09_RFC3161_DER_TIMESTAMP_VERIFIER", oracle_09_rfc3161_der_timestamp_verifier),
    ("ORACLE_10_STAGE2_SIGNED_BINDER_VERIFIER", oracle_10_stage2_signed_binder_verifier),
    ("ORACLE_11_STATUTORY_DELTA_P256_ROLLBACK_GUARD", oracle_11_statutory_delta_p256_rollback_guard),
    ("ORACLE_12_SIGNED_UPDATER_AND_DOCKET_NORMALIZER", oracle_12_signed_updater_and_docket_normalizer),
)

__all__ = ["V1_ORACLE_RUNNERS", *(fn.__name__ for _, fn in V1_ORACLE_RUNNERS)]  # derived, so it cannot drift from the runner table
