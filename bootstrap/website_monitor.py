"""Creator-operated, fixed HTTPS notice manifest API. No arbitrary page fetching."""
from __future__ import annotations

import hmac
import http.client
import ipaddress
import json
import socket
import ssl
from urllib.parse import urlsplit

from bootstrap.website_products import local_hashes, matches, valid_manifest

ENDPOINT = "/.well-known/compliahead.json"
__all__ = ["ENDPOINT", "ManifestResponse", "canonical_site", "fetch_manifest", "local_hashes", "matches"]


class ManifestResponse(dict):
    """Validated notice digests returned by the enrolled HTTPS transport."""


def canonical_site(origin):
    from bootstrap.creator_connections import identifier
    if type(origin) is not str or not origin.startswith("https://") or identifier("website", origin)[1] != origin:
        raise ValueError("Choose a saved HTTPS site")
    name = urlsplit(origin).hostname
    if name.endswith((".internal", ".local", ".localhost", ".arpa", ".onion", ".home", ".lan")):
        raise ValueError("Public origins only")
    return name


def _address(host):
    # Reject mixed results and connect only to the address we examined. TLS
    # still authenticates the original hostname, including its certificate.
    addresses = socket.getaddrinfo(host + ".", 443, type=socket.SOCK_STREAM)
    if not addresses or len(addresses) > 64:
        raise ValueError("Unavailable address")
    for family, _, _, _, address in addresses:
        ip = ipaddress.ip_address(address[0])
        if (family not in (socket.AF_INET, socket.AF_INET6) or not ip.is_global or ip.is_multicast
                or ip.is_reserved or ip.is_unspecified or ip.is_link_local or ip.is_loopback
                or ip.version == 6 and (ip.ipv4_mapped or ip.sixtofour or ip.teredo or ip.scope_id
                                         or ip in ipaddress.ip_network("64:ff9b::/96"))):
            raise ValueError("Public addresses only")
    return addresses[0]


class _SiteConnection(http.client.HTTPSConnection):
    def connect(self):
        family, socktype, proto, _, address = _address(self.host)
        with socket.socket(family, socktype, proto) as stream:
            stream.settimeout(self.timeout)
            stream.connect(address)
            self.sock = self._context.wrap_socket(stream, server_hostname=self.host)


def _unique(items):
    if len(dict(items)) != len(items):
        raise ValueError("Repeated fields")
    return dict(items)


def fetch_manifest(origin, site_id):
    """Receive only digest metadata from an explicitly enrolled creator API."""
    host = canonical_site(origin)
    client = _SiteConnection(host, timeout=8, context=ssl.create_default_context())
    try:
        client.request("GET", ENDPOINT, headers={"Accept": "application/json", "User-Agent": "CompliAhead/1"})
        response = client.getresponse()
        if (response.status != 200 or response.getheader("Content-Type", "").split(";")[0].strip().lower()
                != "application/json" or response.getheader("Content-Encoding", "identity") != "identity"):
            raise ValueError("Invalid site response")
        raw = response.read(4097)
        if len(raw) > 4096:
            raise ValueError("Manifest too large")
        try:
            data = json.loads(raw.decode(), object_pairs_hook=_unique)
        except RecursionError:
            raise ValueError("Invalid site response") from None
        if not valid_manifest(data) or not hmac.compare_digest(site_id, data["site_id"]):
            raise ValueError("Manifest does not match enrollment")
        return ManifestResponse({k: v for k, v in data.items() if k not in ("version", "site_id")})
    finally:
        client.close()
