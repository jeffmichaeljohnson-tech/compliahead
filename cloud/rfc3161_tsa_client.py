"""
Opt-In RFC 3161 Time-Stamp Authority Client (`cloud/rfc3161_tsa_client.py`).

Disabled unless constructed with `enabled=True`. Sends a DER `TimeStampReq` (built by
`arena.jcs_and_tsa.build_rfc3161_timestamp_query_der`) over `https://` only, to a pinned TSA allowlist, under the
`F36` `TokenBucketRateGovernor`. Endpoints must also pass `cloud.https_transport_guard` (public DNS name, port 443,
no IP literal or local-only name); the default transport resolves and vets the address at dial time. Every response is checked with `verify_rfc3161_timestamp_response_der` (imprint,
nonce, PKIStatus, CMS/TSTInfo structure) before it is returned. That check is structural: the TSA's CMS signature
and certificate chain are not verified here. Default endpoint reachability over HTTPS has not been tested from this
module; callers may pin their own endpoints. Network I/O goes through an injectable `transport` callable.
"""

from __future__ import annotations

import http.client
import secrets
import time
import urllib.parse
from typing import Any, Callable

from arena.jcs_and_tsa import build_rfc3161_timestamp_query_der, verify_rfc3161_timestamp_response_der
from cloud.https_transport_guard import HttpsTransportSecurityError, safe_https_request, validate_public_https_url
from cloud.vendor_compliance_api_ingestor import TokenBucketRateGovernor

inferred_anger_or_yelling: bool = False

DEFAULT_PINNED_TSA_ENDPOINTS: frozenset[str] = frozenset({"https://freetsa.org/tsr"})
TSQ_CONTENT_TYPE = "application/timestamp-query"
TSR_CONTENT_TYPE = "application/timestamp-reply"
MAX_RESPONSE_BYTES = 65536
DEFAULT_TIMEOUT_SEC = 15.0

Transport = Callable[[str, bytes, dict[str, str], float], tuple[int, dict[str, str], bytes]]


class TsaClientError(RuntimeError):
    """Raised when the client is disabled, the endpoint is not pinned, the governor refuses, or a reply fails checks."""


def _guard(url: str, code: str) -> str:
    """`cloud.https_transport_guard` policy, reported as `TsaClientError` (`<code>:<guard reason>`)."""
    if urllib.parse.urlparse(str(url)).scheme != "https":
        raise TsaClientError(code.replace("REFUSED", "NOT_HTTPS"))
    try:
        return validate_public_https_url(url)
    except HttpsTransportSecurityError as exc:
        raise TsaClientError(f"{code}:{exc}") from exc


def validate_https_endpoint(url: str, pinned: frozenset[str]) -> str:
    """Return `url` only if it passes the public-HTTPS guard and is an exact pinned endpoint."""
    _guard(url, "TSA_ENDPOINT_REFUSED")
    if url not in pinned:
        raise TsaClientError("TSA_ENDPOINT_NOT_PINNED")
    return url


def default_https_transport(url: str, body: bytes, headers: dict[str, str], timeout: float) -> tuple[int, dict[str, str], bytes]:
    """POST through the guarded opener: dial-time public-address pinning, TLS >= 1.2, no env proxy, no redirects, bounded read."""
    try:
        return safe_https_request(_guard(url, "TSA_ENDPOINT_REFUSED"), method="POST", body=body, headers=headers, timeout=timeout, max_bytes=MAX_RESPONSE_BYTES)
    except HttpsTransportSecurityError as exc:
        raise TsaClientError(f"TSA_TRANSPORT_REFUSED:{exc}") from exc


class Rfc3161TsaClient:
    """Rate-governed, allowlist-pinned, fail-closed RFC 3161 client. Disabled by default."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        pinned_endpoints: frozenset[str] | None = None,
        governor: TokenBucketRateGovernor | None = None,
        transport: Transport | None = None,
        clock: Callable[[], float] | None = None,
        timeout_sec: float = DEFAULT_TIMEOUT_SEC,
    ) -> None:
        self.enabled = bool(enabled)
        self.pinned = frozenset(pinned_endpoints) if pinned_endpoints is not None else DEFAULT_PINNED_TSA_ENDPOINTS
        for url in self.pinned:
            _guard(url, "TSA_PINNED_ENDPOINT_REFUSED")
        self.governor = governor or TokenBucketRateGovernor(capacity=3.0, refill_per_sec=0.2)
        self.transport = transport or default_https_transport
        self.clock = clock or time.monotonic
        self.timeout_sec = float(timeout_sec)

    def timestamp_digest(self, sha256_digest: bytes, endpoint: str, *, nonce: int | None = None) -> dict[str, Any]:
        """Request and verify a timestamp over `sha256_digest`. Returns the DER reply plus the structural result."""
        if not self.enabled:
            raise TsaClientError("TSA_CLIENT_DISABLED: construct with enabled=True to opt in")
        url = validate_https_endpoint(endpoint, self.pinned)
        try:  # validate input before spending a rate-limit token
            use_nonce = secrets.randbits(63) if nonce is None else int(nonce)
            query = build_rfc3161_timestamp_query_der(sha256_digest, nonce=use_nonce, cert_req=True)
        except (TypeError, ValueError) as exc:
            raise TsaClientError(f"TSA_QUERY_INVALID:{exc}") from exc
        gate = self.governor.try_acquire(self.clock())
        if not gate.get("allowed"):
            raise TsaClientError(f"{gate.get('reason')}:retry_in_sec={gate.get('retry_in_sec')}")
        try:
            status, headers, body = self.transport(url, query, {"Content-Type": TSQ_CONTENT_TYPE, "Accept": TSR_CONTENT_TYPE}, self.timeout_sec)
        except (OSError, http.client.HTTPException) as exc:
            raise TsaClientError(f"TSA_TRANSPORT_FAILED:{type(exc).__name__}") from exc
        if status != 200:
            raise TsaClientError(f"TSA_HTTP_STATUS:{status}")
        if len(body) > MAX_RESPONSE_BYTES:
            raise TsaClientError("TSA_RESPONSE_TOO_LARGE")
        ctype = str(headers.get("content-type", "")).split(";", 1)[0].strip().lower()
        if ctype != TSR_CONTENT_TYPE:
            raise TsaClientError(f"TSA_CONTENT_TYPE_UNEXPECTED:{ctype}")
        check = verify_rfc3161_timestamp_response_der(body, bytes(sha256_digest), expected_nonce=use_nonce)
        if not check["ok"]:
            raise TsaClientError(f"TSA_RESPONSE_REJECTED:{check['reason']}")
        return {"endpoint": url, "nonce": use_nonce, "tsr_der": body, "verification": check}

    def binder_token_callable(self, endpoint: str) -> Callable[[bytes], bytes]:
        """Adapter for `package_auditor_zip(..., tsa_token_der=client.binder_token_callable(url))`."""
        return lambda digest: self.timestamp_digest(digest, endpoint)["tsr_der"]


__all__ = [
    "DEFAULT_PINNED_TSA_ENDPOINTS",
    "Rfc3161TsaClient",
    "TsaClientError",
    "default_https_transport",
    "validate_https_endpoint",
]
