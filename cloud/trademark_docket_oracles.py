"""
Opt-In Rate-Governed USPTO TSDR & EUIPO Trademark Docket Connectors (`cloud/trademark_docket_oracles.py`).

Disabled unless constructed with `enabled=True`. Requests go over `https://` only, to hosts under
`tsdrapi.uspto.gov` or `euipo.europa.eu` that also pass `cloud.https_transport_guard` (dial-time public-address
pinning, no redirects, no env proxy), under the `F36` `TokenBucketRateGovernor`, through an injectable
`transport` callable (offline tests inject one). Docket JSON or XML is normalized into candidate-conflict records
shaped like `shields.brand_clearance` findings (`code`, `severity`, `surface`, `candidate`, `conflicted_mark`).

Scope: the default URL templates and the field names read from replies are best-effort mappings that have not been
checked against live registry responses from this module; callers may override both. A candidate conflict is a
similarity signal for human review, never a legal conclusion (`legal_conclusion: False`).
"""

from __future__ import annotations

import http.client
import json
import time
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any, Callable

from cloud.https_transport_guard import HttpsTransportSecurityError, safe_https_request, validate_public_https_url
from cloud.vendor_compliance_api_ingestor import TokenBucketRateGovernor
from shields.phonetics import american_soundex, jaro_winkler_similarity, metaphone_code

inferred_anger_or_yelling: bool = False

USPTO_HOST_SUFFIX = "tsdrapi.uspto.gov"
EUIPO_HOST_SUFFIX = "euipo.europa.eu"
DEFAULT_USPTO_URL_TEMPLATE = "https://tsdrapi.uspto.gov/ts/cd/casestatus/sn{serial}/info.xml"
DEFAULT_EUIPO_URL_TEMPLATE = "https://api.euipo.europa.eu/trademark-search/trademarks/{serial}"
MAX_DOCKET_BYTES = 2 * 1024 * 1024
CONFLICT_JW_THRESHOLD = 0.85

Transport = Callable[[str, dict[str, str], float], tuple[int, dict[str, str], bytes]]

_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "mark": ("MarkVerbalElementText", "markVerbalElementText", "verbalElement", "wordMark", "markText", "mark"),
    "number": ("ApplicationNumberText", "applicationNumber", "serialNumber", "applicationNumberText"),
    "status": ("MarkCurrentStatusExternalDescriptionText", "status", "markStatus", "statusDescription"),
    "owner": ("EntityName", "OrganizationStandardName", "applicantName", "ownerName", "name"),
    "classes": ("ClassNumber", "NiceClassNumber", "niceClasses", "classNumber"),
}


class DocketOracleError(RuntimeError):
    """Raised when disabled, refused by the governor, sent to a non-HTTPS/unlisted host, or given an unsafe reply."""


def _host_allowed(url: str, suffix: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
        host, port = (parsed.hostname or "").casefold(), parsed.port
    except ValueError:
        return False
    if parsed.scheme != "https" or parsed.username or parsed.password or port not in (None, 443) or "\\" in url or "%" in parsed.netloc:
        return False
    return host == suffix or host.endswith("." + suffix)


def _guard_url(url: str) -> str:
    """`cloud.https_transport_guard` policy (`allow_query=True`), reported as `DocketOracleError`."""
    try:
        return validate_public_https_url(url, allow_query=True)
    except HttpsTransportSecurityError as exc:
        raise DocketOracleError(f"DOCKET_URL_REFUSED:{exc}") from exc


def default_https_get(url: str, headers: dict[str, str], timeout: float) -> tuple[int, dict[str, str], bytes]:
    """GET through the guarded opener: dial-time public-address pinning, TLS >= 1.2, no env proxy, no redirects, bounded read."""
    if urllib.parse.urlparse(url).scheme != "https":
        raise DocketOracleError("DOCKET_URL_NOT_HTTPS")
    try:
        return safe_https_request(_guard_url(url), headers=headers, timeout=timeout, max_bytes=MAX_DOCKET_BYTES, allow_query=True)
    except HttpsTransportSecurityError as exc:
        raise DocketOracleError(f"DOCKET_TRANSPORT_REFUSED:{exc}") from exc


def _walk_json(node: Any, out: dict[str, list[str]]) -> None:
    if isinstance(node, dict):
        for key, val in node.items():
            for field, aliases in _FIELD_ALIASES.items():
                if key in aliases:
                    vals = val if isinstance(val, list) else [val]
                    out[field].extend(str(v) for v in vals if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip())
            _walk_json(val, out)
    elif isinstance(node, list):
        for item in node[:2000]:
            _walk_json(item, out)


def parse_docket_payload(body: bytes, content_type: str = "") -> dict[str, list[str]]:
    """Extract mark, number, status, owner and class values from a JSON or XML docket reply (DTD/entities refused)."""
    if len(body) > MAX_DOCKET_BYTES:
        raise DocketOracleError("DOCKET_REPLY_TOO_LARGE")
    out: dict[str, list[str]] = {k: [] for k in _FIELD_ALIASES}
    try:
        text = body.decode("utf-8", errors="strict").lstrip("\ufeff").strip()
    except UnicodeDecodeError as exc:
        raise DocketOracleError("DOCKET_REPLY_NOT_UTF8") from exc
    if "json" in content_type.lower() or text[:1] in ("{", "["):
        try:
            _walk_json(json.loads(text), out)
        except (ValueError, RecursionError) as exc:
            raise DocketOracleError("DOCKET_JSON_UNPARSEABLE") from exc
        return out
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise DocketOracleError("DOCKET_XML_DTD_REFUSED")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise DocketOracleError("DOCKET_XML_UNPARSEABLE") from exc
    for el in root.iter():
        local = el.tag.rsplit("}", 1)[-1] if isinstance(el.tag, str) else ""
        for field, aliases in _FIELD_ALIASES.items():
            if local in aliases and el.text and el.text.strip():
                out[field].append(el.text.strip())
    return out


def similarity_signals(candidate: str, mark: str) -> dict[str, Any]:
    a, b = candidate.casefold().strip(), mark.casefold().strip()
    jw = jaro_winkler_similarity(a, b)
    return {
        "exact_casefold_match": a == b,
        "jaro_winkler": round(jw, 4),
        "soundex_match": american_soundex(a) == american_soundex(b),
        "metaphone_match": bool(metaphone_code(a)) and metaphone_code(a) == metaphone_code(b),
    }


def normalize_docket(registry: str, fields: dict[str, list[str]], candidate: str, source_url: str) -> dict[str, Any]:
    """Return `{docket, candidate_conflicts}`; conflicts use the `shields.brand_clearance` finding shape."""
    first = {k: (v[0] if v else "") for k, v in fields.items()}
    raw_classes = (c.strip() for c in fields.get("classes", []))
    classes = sorted({c.lstrip("0") or "0" for c in raw_classes if c.isascii() and c.isdigit()}, key=int)
    docket = {"registry": registry, "application_number": first["number"], "mark": first["mark"], "status": first["status"], "owner": first["owner"], "nice_classes": classes, "source_url": source_url}
    conflicts: list[dict[str, Any]] = []
    for mark in dict.fromkeys(fields.get("mark", [])):
        sig = similarity_signals(candidate, mark)
        if sig["exact_casefold_match"] or sig["jaro_winkler"] >= CONFLICT_JW_THRESHOLD or (sig["soundex_match"] and sig["metaphone_match"]):
            conflicts.append({
                "code": "F10_REGISTRY_DOCKET_CANDIDATE_CONFLICT",
                "severity": "HIGH" if sig["exact_casefold_match"] else "REVIEW",
                "surface": f"registry:{registry}:{first['number'] or 'unknown'}",
                "candidate": candidate,
                "conflicted_mark": mark,
                "registry_status": first["status"],
                "registry_owner": first["owner"],
                "nice_classes": classes,
                "similarity": sig,
                "epistemic_tier": "BOUNDED_INFERENCE",
                "legal_conclusion": False,
            })
    return {"docket": docket, "candidate_conflicts": conflicts}


def _serial_key(raw: str) -> str:
    """Compare application numbers on letters and digits only, case-folded, leading zeros dropped."""
    return "".join(ch for ch in str(raw) if ch.isascii() and ch.isalnum()).upper().lstrip("0")


class TrademarkDocketOracle:
    """One registry connector (USPTO TSDR or EUIPO). Disabled by default; every request passes the F36 governor."""

    def __init__(
        self,
        registry: str,
        *,
        enabled: bool = False,
        url_template: str | None = None,
        auth_headers: dict[str, str] | None = None,
        governor: TokenBucketRateGovernor | None = None,
        transport: Transport | None = None,
        clock: Callable[[], float] | None = None,
        timeout_sec: float = 15.0,
    ) -> None:
        reg = registry.upper()
        if reg not in ("USPTO", "EUIPO"):
            raise DocketOracleError("DOCKET_REGISTRY_UNSUPPORTED")
        self.registry = reg
        self.host_suffix = USPTO_HOST_SUFFIX if reg == "USPTO" else EUIPO_HOST_SUFFIX
        self.url_template = url_template or (DEFAULT_USPTO_URL_TEMPLATE if reg == "USPTO" else DEFAULT_EUIPO_URL_TEMPLATE)
        if not _host_allowed(self.url_template.replace("{serial}", "0"), self.host_suffix):
            raise DocketOracleError("DOCKET_URL_TEMPLATE_NOT_HTTPS_OR_NOT_ALLOWLISTED")
        _guard_url(self.url_template.replace("{serial}", "0"))
        self.enabled = bool(enabled)
        self.auth_headers = dict(auth_headers or {})
        self.governor = governor or TokenBucketRateGovernor(capacity=4.0, refill_per_sec=0.5)
        self.transport = transport or default_https_get
        self.clock = clock or time.monotonic
        self.timeout_sec = float(timeout_sec)

    def fetch_docket(self, serial: str, candidate: str) -> dict[str, Any]:
        if not self.enabled:
            raise DocketOracleError("DOCKET_ORACLE_DISABLED: construct with enabled=True to opt in")
        clean = str(serial)
        if not (clean.isascii() and clean.isalnum() and 1 <= len(clean) <= 32):
            raise DocketOracleError("DOCKET_SERIAL_INVALID")
        url = self.url_template.replace("{serial}", clean)
        if not _host_allowed(url, self.host_suffix):
            raise DocketOracleError("DOCKET_URL_NOT_HTTPS_OR_NOT_ALLOWLISTED")
        _guard_url(url)
        gate = self.governor.try_acquire(self.clock())
        if not gate.get("allowed"):
            raise DocketOracleError(f"{gate.get('reason')}:retry_in_sec={gate.get('retry_in_sec')}")
        try:
            status, headers, body = self.transport(url, {"Accept": "application/json, application/xml", **self.auth_headers}, self.timeout_sec)
        except (OSError, http.client.HTTPException) as exc:
            raise DocketOracleError(f"DOCKET_TRANSPORT_FAILED:{type(exc).__name__}") from exc
        if status != 200:
            raise DocketOracleError(f"DOCKET_HTTP_STATUS:{status}")
        res = normalize_docket(self.registry, parse_docket_payload(body, str(headers.get("content-type", ""))), candidate, url)
        got = _serial_key(res["docket"]["application_number"])
        if not got:  # an unrecognised payload must not read as "screened, 0 conflicts"
            raise DocketOracleError("DOCKET_APPLICATION_NUMBER_MISSING")
        res["docket"].update(requested_serial=clean, serial_matches_request=got == _serial_key(clean))
        return res


def screen_candidate_against_dockets(oracles: list[TrademarkDocketOracle], candidate: str, serials: dict[str, list[str]]) -> dict[str, Any]:
    """Run each oracle over its serial list; errors are recorded per request rather than raised."""
    dockets: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for oracle in oracles:
        for serial in serials.get(oracle.registry, []):
            try:
                res = oracle.fetch_docket(serial, candidate)
            except DocketOracleError as exc:
                errors.append({"registry": oracle.registry, "serial": str(serial), "error": str(exc)})
                continue
            dockets.append(res["docket"])
            conflicts.extend(res["candidate_conflicts"])
    return {"candidate": candidate, "dockets": dockets, "candidate_conflicts": conflicts, "errors": errors, "legal_conclusion": False}


__all__ = [
    "DEFAULT_EUIPO_URL_TEMPLATE",
    "DEFAULT_USPTO_URL_TEMPLATE",
    "DocketOracleError",
    "TrademarkDocketOracle",
    "normalize_docket",
    "parse_docket_payload",
    "screen_candidate_against_dockets",
    "similarity_signals",
]
