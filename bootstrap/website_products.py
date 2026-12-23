"""Group first-party notice digests by local site route without publishing paths."""
from __future__ import annotations

import hashlib
from pathlib import PurePosixPath
import re

from bootstrap.policy_monitor import policy_location

_FIELDS = {"terms_sha256", "privacy_sha256"}
# A compact v2 manifest must fit the existing 4096-byte response budget.
MAX_PRODUCTS = 16


def _route(path):
    """Recognize static roots, Next app/pages and common monorepo containers."""
    parts = list(path.parts[:-1])
    if path.stem.lower() in ("page", "index", "+page"):
        parts = parts[:-1]
    prefix = []
    if len(parts) >= 2 and parts[0] in ("apps", "sites", "packages"):
        prefix, parts = parts[:2], parts[2:]
    for base in (["src", "app"], ["src", "pages"], ["app"], ["pages"], ["public"], ["static"]):
        if parts[:len(base)] == base:
            parts = parts[len(base):]
            break
    if parts and parts[-1] in ("legal", "policies"):
        parts.pop()
    return "/".join(prefix + parts)


def groups(documents):
    result = {}
    for name, digest in sorted(documents.items()):
        location = policy_location(name)
        if not location or location[1] or location[0] not in ("terms", "privacy"):
            continue
        path = PurePosixPath(name)
        if (path.is_absolute() or ".." in path.parts or str(path) != name or "\\" in name
                or not name.isprintable() or not _hex(digest, 64)):
            raise ValueError("Invalid local notice")
        files = result.setdefault(_route(path), {})
        files.setdefault(location[0] + "_sha256", {})[name] = digest
    return result


def _id(route):
    return hashlib.sha256(("CompliAhead website route v2\0/" + route).encode()).hexdigest()


def _hex(value, length):
    return type(value) is str and len(value) == length and bool(re.fullmatch("[0-9a-f]+", value))


def valid_products(products):
    return (type(products) is dict and 1 <= len(products) <= MAX_PRODUCTS
            and all(_hex(key, 64) and type(pair) is dict and 0 < len(pair) <= 2
                    and pair.keys() <= _FIELDS and all(_hex(v, 64) for v in pair.values())
                    for key, pair in products.items()))


def valid_manifest(data):
    if (type(data) is not dict or type(data.get("version")) is not int
            or not _hex(data.get("site_id"), 32)):
        return False
    if data["version"] == 1:
        return (data.keys() == {"version", "site_id"} | _FIELDS
                and all(_hex(data[k], 64) for k in _FIELDS))
    return (data["version"] == 2 and data.keys() == {"version", "site_id", "products"}
            and valid_products(data["products"]))


def _unique_pair(files):
    result = {}
    for kind, records in files.items():
        values = set(records.values())
        if len(values) != 1:
            return None
        result[kind] = next(iter(values))
    return result


def local_hashes(documents):
    scoped = groups(documents)
    if not scoped or len(scoped) > MAX_PRODUCTS:
        return None
    if scoped.keys() == {""}:
        pair = _unique_pair(scoped[""])
        return pair if pair and pair.keys() == _FIELDS else None
    products = {}
    for route, files in scoped.items():
        pair = _unique_pair(files)
        if pair is None:
            return None
        products[_id(route)] = pair
    return {"products": products}


def manifest(site_id, hashes):
    if not hashes:
        raise ValueError("Resolve the website notices first")
    data = dict(version=2 if "products" in hashes else 1, site_id=site_id, **hashes)
    if not valid_manifest(data):
        raise ValueError("Invalid website manifest")
    return data


def matches(site, digests):
    """The existing release check is origin-wide. An incomplete product cannot clear it."""
    current = local_hashes(digests)
    if not current:
        return False
    if "products" in current:
        return (current["products"] == site.get("products")
                and all(row.keys() == _FIELDS for row in current["products"].values()))
    return "products" not in site and all(site.get(k) == current[k] for k in _FIELDS)


def describe(documents, evidence=None):
    """Return local labels and per-notice comparisons, never provider response text."""
    scoped = groups(documents)
    rows = []
    for route, files in sorted(scoped.items()):
        compared = None
        if evidence:
            compared = evidence.get("products", {}).get(_id(route), {})
            if not route and "products" not in evidence:
                compared = evidence
        notices = {}
        for field in sorted(_FIELDS):
            records = files.get(field, {})
            values = set(records.values())
            if not values:
                status = "missing"
            elif len(values) != 1:
                status = "ambiguous"
            elif compared is None:
                status = "local"
            else:
                status = "current" if compared.get(field) in values else "changed"
            notices[field.removesuffix("_sha256")] = dict(status=status, paths=sorted(records))
        rows.append(dict(route=route, **notices))
    return rows
