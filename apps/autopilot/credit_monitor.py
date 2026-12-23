"""Local credit previews and scoped media discovery. No provider requests."""
from __future__ import annotations

from collections import OrderedDict, defaultdict
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import threading
import time

from bootstrap.permission_reuse import effective_index
from bootstrap.creator_connections import CreatorConnections, ROUTES, catalog
from bootstrap.media_credits import prepare_credits
from bootstrap.release_assets import EvidenceIndex

_LABELS = {row["id"]: row["label"] for row in catalog()}
_CACHE = OrderedDict()
_LOCK = threading.Lock()


def project_media(root, *, persist=False):
    """Associate hints on a fresh scoped inventory. A document never grants permission."""
    from apps.autopilot.media_discovery import discover
    from apps.autopilot.media_documents import associate
    result = discover(root, resume=persist)
    if not result["items"]:
        return result
    linked = associate(root, result["items"], persist=persist, awaiting=result.get("awaiting", ()))
    if linked["status"] not in ("ready", "partial"):
        return dict(status="unavailable", items=[], skipped=0)
    if linked["status"] == "partial":
        result["status"] = "partial"
        result["skipped"] += linked["skipped"]
        if linked.get("pending"):
            result["pending"] = result.get("pending", 0) + linked["pending"]
    # Another copy of the same bytes must not hide a contradictory document.
    disputed = {item["digest"] for item in result["items"]
                if any(d["basis"] in ("review", "stale", "conflict")
                       for d in linked["matches"].get(item["path"], []))}
    # Deferred copies can share a digest, and unread documents may refer to any file.
    incomplete = result["status"] == "partial"
    for item in result["items"]:
        docs = linked["matches"].get(item["path"], [])
        item["documents"] = docs
        item["document_review"] = incomplete or item["digest"] in disputed
        for doc in docs:
            if doc.get("metadata"):
                item["metadata"] = doc["metadata"]
                item["sidecar"] = True
    return result


def _inputs(root, connections=None):
    connections = connections or CreatorConnections(root)
    if connections.root != root:
        raise ValueError("Project changed")
    selections = connections.selections()
    keys = sorted(k for k in selections if ROUTES[k[0]] in {"website", "video"})
    index = effective_index(connections) if keys else EvidenceIndex(())
    key = sha256(json.dumps([sorted(selections.items()), [r.fingerprint() for r in index.records]]).encode()).digest()
    return keys, index, len(selections) - len(keys), key


def _prepare(keys, index, unsupported, selected, now):
    rows = []
    by_asset, by_account = defaultdict(list), defaultdict(dict)
    for record in index.records:
        by_asset[record.asset_sha256].append(record)
        by_account[record.destination, record.account][record.asset_sha256] = None
    for provider, account in keys:
        route = ROUTES[provider]
        digests = selected or tuple(by_account[provider, account])
        if not digests:
            continue
        row = dict(provider=provider, label=_LABELS[provider], account=account, count=len(digests))
        if len(digests) > 32:
            rows.append(dict(row, status="review", unresolved=len(digests), credits=[],
                             reasons=["selection_too_large"], expires=None))
            continue
        relevant = EvidenceIndex(tuple(r for d in digests for r in by_asset[d]
                                       if r.destination in (None, provider) and r.account in (None, account)
                                       and (not r.uses or route in r.uses)))
        draft = prepare_credits(relevant, digests, destination=provider, account=account, route=route, now=now)
        expiry = min((r.expires_at for r in relevant.records if r.expires_at), default=None)
        rows.append(dict(row, status=draft.status, unresolved=draft.unresolved, credits=list(draft.credits),
                         reasons=list(draft.reasons), expires=int(expiry.timestamp()) if expiry else None))
    return dict(mode="selection" if selected else "library", rows=rows, unsupported=unsupported)


def snapshot(root, digests=None, *, connections=None):
    """Revalidate evidence and selections on every read. Only the library view is cached."""
    root = Path(root).absolute()
    if digests is not None and (type(digests) is not tuple or not 1 <= len(digests) <= 32 or
            any(type(d) is not str or not re.fullmatch("[a-f0-9]{64}", d) for d in digests)
            or len(set(digests)) != len(digests)):
        raise ValueError("Select distinct media fingerprints")
    keys, index, unsupported, key = _inputs(root, connections)
    stamp = time.time()
    if digests is None:
        with _LOCK:
            saved = _CACHE.get(root)
            if saved and saved[0] == key and saved[1] <= stamp < saved[2]:
                return deepcopy(saved[3])
    result = _prepare(keys, index, unsupported, digests, datetime.fromtimestamp(stamp, timezone.utc))
    if digests is None:
        deadline = min([stamp + 300] + [r.expires_at.timestamp() for r in index.records
                                        if r.expires_at is not None and r.expires_at.timestamp() > stamp])
        with _LOCK:
            _CACHE.pop(root, None)
            if result["rows"]:
                _CACHE[root] = key, stamp, deadline, deepcopy(result)
            while len(_CACHE) > 4:
                _CACHE.popitem(last=False)
    return result


def summary(root):
    """Agent views contain only counts. A credit preview is independent of a publishing grant."""
    rows = snapshot(root)["rows"]
    return dict(prepared=sum(r["status"] == "prepared" for r in rows),
                review=sum(r["status"] == "review" for r in rows))


def refresh(root):
    try:
        snapshot(root)
    except (OSError, ValueError, TypeError, RecursionError):
        # A failed refresh must not leave a usable prior preview. Live requests
        # and the final delivery path still check the underlying records.
        with _LOCK:
            _CACHE.pop(Path(root).absolute(), None)
