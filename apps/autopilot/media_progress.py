"""Bounded local media checks. A saved summary never authorizes a file or a release."""
from collections import Counter, defaultdict, OrderedDict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import threading
import time

from apps.autopilot import credit_monitor as credits, media_cache as cache, media_discovery as media
from apps.autopilot import media_corrections, correction_history
from bootstrap.creator_connections import ROUTES
from bootstrap.fs_file_lock import FileLockTimeout
from bootstrap.media_credits import prepare_credits
from bootstrap.release_assets import EvidenceIndex

NAME = "media-summary.json"
_COUNTS = ("files", "pending", "prepared", "review")
_NEXT = OrderedDict()
_LOCK = threading.Lock()
_ERRORS = (OSError, TypeError, ValueError, RecursionError, OverflowError)


def _version(folder, name=NAME):
    if isinstance(folder, Path):
        from bootstrap.windows_workspace import private_version
        return private_version(folder, name)
    try:
        info = os.stat(name, dir_fd=folder, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError("Private summary required")
    return media._version(info)


def _read(folder):
    version = _version(folder)
    if version is None:
        return None
    raw = media._read_private(folder, NAME, version, 1024 * 1024)
    result = json.loads(raw, object_pairs_hook=media._unique)
    if type(result) is not dict:
        raise ValueError("Damaged summary")
    checksum = result.pop("checksum", None)
    if checksum != cache.marker(sorted(result.items())).hex():
        raise ValueError("Damaged summary")
    media_corrections.validate(result.get("history", {}))
    if (set(result) - {"history"} != {*_COUNTS, "checked", "state", "scope", "inputs", "expiry", "revision"}
            or result["state"] not in ("checked", "indexing", "incomplete", "unavailable")
            or any(type(result[k]) is not int or not 0 <= result[k] <= 100000 for k in _COUNTS)
            or max(result["prepared"], result["review"]) > result["files"]
            or result["files"] > media.MAX_ITEMS
            or any(type(result[k]) is not int or result[k] < 0 for k in ("checked", "expiry"))
            or any(type(result[k]) is not str or len(result[k]) != 64
                   or any(c not in "0123456789abcdef" for c in result[k]) for k in ("scope", "inputs", "revision"))
            or (result["state"] != "checked" and (result["prepared"] or result["review"]))
            or (result["state"] == "checked" and result["pending"])):
        raise ValueError("Invalid media summary")
    return result


def _save(root, ws, grant, folder, result, name=NAME):
    prior = _version(folder, name)
    saved = dict(result, checksum=cache.marker(sorted(result.items())).hex())
    payload = json.dumps(saved, sort_keys=True).encode()
    if isinstance(folder, Path):
        from bootstrap.windows_workspace import save
        save(folder, name, payload, prior, lambda: media._check(root, ws, grant))
        return
    temp = ".summary-" + secrets.token_hex(12)
    fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=folder)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(payload)
            out.flush()
            os.fsync(out.fileno())
            version = media._version(os.fstat(out.fileno()))
        media._check(root, ws, grant)
        with media._directory(ws, cache._FOLDER) as current:
            if (not os.path.samestat(os.fstat(current), os.fstat(folder))
                    or _version(folder, name) != prior or media._stat(folder, temp) != version):
                raise ValueError("Project changed")
            os.replace(temp, name, src_dir_fd=folder, dst_dir_fd=folder)
            temp = None
    finally:
        if temp:
            os.unlink(temp, dir_fd=folder)


def _assess(scan, keys, index, stamp):
    items = scan["items"]
    pending = scan.get("pending", 0)
    result = dict(files=len(items), pending=pending, prepared=0, review=0, expiry=0)
    if scan["status"] != "ready":
        state = ("indexing" if pending else "incomplete") if scan["status"] == "partial" else "unavailable"
        return dict(result, state=state)
    # Inspect only recorded uses of present files, never every possible file/account pair.
    counts = Counter(item["digest"] for item in items)
    disputed = {item["digest"] for item in items if item["document_review"]}
    prepared = set()
    now = datetime.fromtimestamp(stamp, timezone.utc)
    selected = set(keys)
    by_digest = defaultdict(list)
    for record in index.records:
        if record.asset_sha256 in counts:
            by_digest[record.asset_sha256].append(record)
    for digest, records in by_digest.items():
        if digest in disputed:
            continue
        subset = EvidenceIndex(tuple(records))
        for provider, account in selected.intersection((r.destination, r.account) for r in records):
            route = ROUTES[provider]
            draft = prepare_credits(subset, (digest,), destination=provider, account=account, route=route, now=now)
            if draft.status == "prepared":
                prepared.add(digest)
                expiry = subset.match(digest, route, destination=provider, account=account).expires_at
                if expiry:
                    deadline = int(expiry.timestamp())
                    result["expiry"] = min(result["expiry"] or deadline, deadline)
            elif set(draft.reasons) - {"unresolved"}:
                disputed.add(digest)
    return dict(result, state="checked", prepared=sum(counts[k] for k in prepared),
                review=sum(counts[k] for k in disputed))


def _advance(root, ws, grant, folder, scope):
    keys, index, _, fingerprint = credits._inputs(root)
    scan = credits.project_media(root, persist=True)
    stamp = time.time()
    result = _assess(scan, keys, index, stamp)
    if credits._inputs(root)[3] != fingerprint:
        raise ValueError("Media permissions changed")
    # A new timestamp alone must not interrupt an editor, even on a long-running pass.
    entries = [(r["path"], r["digest"], r.get("documents", [])) for r in scan["items"]]
    revision = cache.marker([scope, fingerprint.hex(), entries]).hex()
    result.update(checked=int(stamp), scope=scope, inputs=fingerprint.hex(), revision=revision)
    try:
        old = _read(folder)
    except ValueError:
        old = None
    eligible = set()
    media_corrections.update(root, scan, index, old, result, stamp, eligible)
    if credits._inputs(root)[3] != fingerprint:
        raise ValueError("Selection changed during preparation")
    correction_history.reconcile(root, ws, grant, folder, result, eligible)
    if not old or not 0 <= stamp - old["checked"] < 60 or dict(old, checked=result["checked"]) != result:
        _save(root, ws, grant, folder, result)
    media._check(root, ws, grant)
    return result


def advance(root):
    """Coalesce worker cycles. A restart rechecks files using the existing private scan hints."""
    root = Path(root).absolute()
    try:
        with media._workspace(root) as ws:
            grant = media._grant(ws)
            if not grant[0]:
                return "inactive"
            scope = cache._prefix(ws, grant).hex()
            with _LOCK:
                if time.monotonic() < _NEXT.get(scope, 0):
                    return "waiting"
            with media._directory(ws, cache._FOLDER) as folder:
                with correction_history.locked(folder, timeout=0):
                    result = _advance(root, ws, grant, folder, scope)
                    delay = 3 if result["state"] == "indexing" else 30
                    if result["expiry"]:
                        delay = min(delay, max(0, result["expiry"] - time.time()))
                    with _LOCK:
                        _NEXT[scope] = time.monotonic() + delay
                        _NEXT.move_to_end(scope)
                        while len(_NEXT) > 4:
                            _NEXT.popitem(last=False)
                    return result["state"]
    except FileLockTimeout:
        return "busy"
    except _ERRORS:
        return "unavailable"


def snapshot(root, source=None):
    """Read a historical count summary only. Never initiate a media scan or contact a provider."""
    root = Path(root).absolute()
    try:
        with media._workspace(root) as ws:
            grant = media._grant(ws)
            if not grant[0]:
                return dict(state="inactive")
            with media._directory(ws, cache._FOLDER) as folder:
                result = _read(folder)
                choices = correction_history.read(folder)
            if not result or result["scope"] != cache._prefix(ws, grant).hex():
                return dict(state="waiting")
            now = time.time()
            if not 0 <= now - result["checked"] < 125:
                return dict(state="stale")
            if ((result["expiry"] and now >= result["expiry"])
                    or credits._inputs(root)[3].hex() != result["inputs"]):
                return dict(state="waiting")
            media._check(root, ws, grant)
            return {key: result[key] for key in (*_COUNTS, "state", "checked", "revision")} | media_corrections.summary(result, choices, source)
    except _ERRORS:
        return dict(state="unavailable")
