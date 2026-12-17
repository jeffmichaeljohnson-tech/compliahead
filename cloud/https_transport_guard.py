"""
Public-Internet HTTPS Transport Guard (`cloud/https_transport_guard.py`).

Shared outbound policy for the opt-in `cloud/*` clients (RFC 3161 TSA, trademark dockets, statutory delta feed,
companion relay). `validate_public_https_url` is offline and syntactic: `https` only, port 443, a multi-label DNS
name, no credentials, fragment, IP literal (dotted, hex, octal or integer) or local-only name. Address checks happen at
dial time: `PinnedPublicHTTPSConnection.connect()` resolves the host, refuses the request if ANY returned address is
not public unicast, then dials that vetted address directly and runs TLS (>= 1.2, certificate and hostname checks)
against the original host name, so a second DNS answer cannot redirect the socket (rebinding). Openers built here use
no environment proxy, refuse every redirect, and register no `http:`, `file:`, `ftp:` or `data:` handler.
Injected test transports bypass the dialer, so offline tests never query DNS.
"""

from __future__ import annotations

import http.client, ipaddress, re, socket, ssl, urllib.error, urllib.parse, urllib.request  # noqa: E401
from typing import Any, Callable

inferred_anger_or_yelling: bool = False

MAX_URL_CHARS = 2048
Resolver = Callable[..., list[tuple[Any, ...]]]
_LABEL_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain", ".home.arpa", ".lan", ".intranet", ".corp", ".private")
_LOCAL_HOSTS = frozenset({"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback", "metadata.google.internal"})
_EXTRA_BLOCKED = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "240.0.0.0/4", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "fec0::/10",
))


class HttpsTransportSecurityError(ValueError):
    """Raised when a URL, a resolved address, a redirect, or a proxy tunnel falls outside the public-HTTPS policy."""


def is_public_unicast_ip(raw_ip: str) -> bool:
    """True only for a globally routable unicast address; mapped, 6to4, Teredo and NAT64 forms are refused outright."""
    try:
        ip = ipaddress.ip_address(str(raw_ip).strip("[]"))
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and (ip.ipv4_mapped is not None or ip.sixtofour is not None or ip.teredo is not None or int(ip) >> 32 == 0):
        return False
    if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified or not ip.is_global:
        return False
    return not any(ip in net for net in _EXTRA_BLOCKED if net.version == ip.version)


def _looks_like_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    last = host.rsplit(".", 1)[-1]
    return not last[:1].isalpha() or last.startswith("0x")  # 2130706433, 0x7f.1, 127.0.0.01: no real TLD starts so


def validate_public_https_url(url: str, *, allow_query: bool = False) -> str:
    """Return `url` unchanged when it is a syntactically public `https://` URL; raise `HttpsTransportSecurityError` otherwise."""
    if not isinstance(url, str) or not url or len(url) > MAX_URL_CHARS or not url.isascii():
        raise HttpsTransportSecurityError("HTTPS_URL_INVALID")
    if any(ch.isspace() or ord(ch) < 0x21 or ord(ch) == 0x7F for ch in url) or "\\" in url:
        raise HttpsTransportSecurityError("HTTPS_URL_CONTROL_OR_BACKSLASH")
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise HttpsTransportSecurityError("HTTPS_URL_UNPARSEABLE") from exc
    if parts.scheme != "https":
        raise HttpsTransportSecurityError("HTTPS_URL_NOT_HTTPS")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise HttpsTransportSecurityError("HTTPS_URL_CREDENTIALS_REFUSED")
    if parts.fragment or "#" in url:
        raise HttpsTransportSecurityError("HTTPS_URL_FRAGMENT_REFUSED")
    if not allow_query and (parts.query or "?" in url):
        raise HttpsTransportSecurityError("HTTPS_URL_QUERY_REFUSED")
    if port not in (None, 443):
        raise HttpsTransportSecurityError("HTTPS_URL_PORT_NOT_443")
    host = (parts.hostname or "").lower()
    if not host or "%" in parts.netloc or "[" in parts.netloc or _looks_like_ip_literal(host):
        raise HttpsTransportSecurityError("HTTPS_URL_HOST_IP_LITERAL_OR_EMPTY")
    labels = host.split(".")
    if len(labels) < 2 or len(host) > 253 or not all(_LABEL_RE.fullmatch(lbl) for lbl in labels):
        raise HttpsTransportSecurityError("HTTPS_URL_HOST_NOT_MULTI_LABEL_DNS_NAME")
    if host in _LOCAL_HOSTS or host.endswith(_LOCAL_SUFFIXES):
        raise HttpsTransportSecurityError("HTTPS_URL_HOST_LOCAL_ONLY")
    return url


def resolve_public_ips(host: str, port: int = 443, resolver: Resolver = socket.getaddrinfo) -> list[str]:
    """Resolve `host`; fail closed when resolution fails, returns nothing, or ANY A/AAAA record is not public unicast."""
    try:
        infos = resolver(host, port, 0, socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise HttpsTransportSecurityError(f"HTTPS_DNS_RESOLUTION_FAILED:{type(exc).__name__}") from exc
    ips: list[str] = []
    for info in infos:
        if info[0] not in (socket.AF_INET, socket.AF_INET6):
            raise HttpsTransportSecurityError("HTTPS_DNS_ADDRESS_FAMILY_REFUSED")
        ip = str(info[4][0])
        if not is_public_unicast_ip(ip):
            raise HttpsTransportSecurityError(f"HTTPS_DNS_NON_PUBLIC_ADDRESS:{ip}")
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise HttpsTransportSecurityError("HTTPS_DNS_NO_ADDRESSES")
    return ips


def tls_client_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class StrictNoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse 301/302/303/307/308 instead of following them."""

    def _refuse(self, req: Any, fp: Any, code: int, msg: str, headers: Any) -> None:
        if fp is not None:
            fp.close()
        raise HttpsTransportSecurityError(f"HTTPS_REDIRECT_REFUSED:{code}")

    http_error_301 = http_error_302 = http_error_303 = http_error_307 = http_error_308 = _refuse

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:  # noqa: D401
        raise HttpsTransportSecurityError(f"HTTPS_REDIRECT_REFUSED:{code}")


class PinnedPublicHTTPSConnection(http.client.HTTPSConnection):
    """Resolve and vet inside `connect()`, dial the vetted address, and verify TLS against the original host name."""

    resolver: Resolver = staticmethod(socket.getaddrinfo)  # type: ignore[assignment]

    def connect(self) -> None:
        if self._tunnel_host:
            raise HttpsTransportSecurityError("HTTPS_PROXY_TUNNEL_REFUSED")
        if self.port != 443:
            raise HttpsTransportSecurityError("HTTPS_URL_PORT_NOT_443")
        ips = resolve_public_ips(self.host, self.port, resolver=self.resolver)
        sock = socket.create_connection((ips[0], self.port), self.timeout, self.source_address)
        try:
            if not is_public_unicast_ip(sock.getpeername()[0]):
                raise HttpsTransportSecurityError("HTTPS_PEER_ADDRESS_NOT_PUBLIC")
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


class PinnedPublicHTTPSHandler(urllib.request.HTTPSHandler):
    """`HTTPSHandler` whose connections go through `PinnedPublicHTTPSConnection` with a TLS >= 1.2 context."""

    def __init__(self, context: ssl.SSLContext | None = None, resolver: Resolver = socket.getaddrinfo) -> None:
        super().__init__(context=context or tls_client_context())
        self._resolver = resolver

    def https_open(self, req: Any) -> Any:
        validate_public_https_url(req.full_url, allow_query=True)

        def factory(host: str, **kwargs: Any) -> PinnedPublicHTTPSConnection:
            conn = PinnedPublicHTTPSConnection(host, **kwargs)
            conn.resolver = self._resolver
            return conn

        return self.do_open(factory, req, context=self._context)


def build_safe_https_opener(*, context: ssl.SSLContext | None = None, resolver: Resolver = socket.getaddrinfo) -> urllib.request.OpenerDirector:
    """Opener with `ProxyHandler({})` (no env proxy), no redirects, and only the pinned public HTTPS handler."""
    opener = urllib.request.OpenerDirector()
    for handler in (urllib.request.ProxyHandler({}), urllib.request.UnknownHandler(), PinnedPublicHTTPSHandler(context=context, resolver=resolver),
                    StrictNoRedirectHandler(), urllib.request.HTTPDefaultErrorHandler(), urllib.request.HTTPErrorProcessor()):
        opener.add_handler(handler)
    return opener


def safe_https_request(url: str, *, method: str = "GET", body: bytes | None = None, headers: dict[str, str] | None = None, timeout: float = 15.0,
                       max_bytes: int = 65536, allow_query: bool = False, opener: urllib.request.OpenerDirector | None = None) -> tuple[int, dict[str, str], bytes]:
    """One request through the guarded opener; returns `(status, lower-cased headers, body[:max_bytes + 1])`."""
    validate_public_https_url(url, allow_query=allow_query)
    req = urllib.request.Request(url, data=body, method=method, headers=dict(headers or {}))
    try:
        with (opener or build_safe_https_opener()).open(req, timeout=timeout) as res:
            return int(res.status), {k.lower(): v for k, v in res.headers.items()}, res.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        with exc:
            return int(exc.code), {k.lower(): v for k, v in (exc.headers or {}).items()}, exc.read(max_bytes + 1)


__all__ = [
    "HttpsTransportSecurityError", "PinnedPublicHTTPSConnection", "PinnedPublicHTTPSHandler", "StrictNoRedirectHandler", "build_safe_https_opener",
    "is_public_unicast_ip", "resolve_public_ips", "safe_https_request", "tls_client_context", "validate_public_https_url",
]
