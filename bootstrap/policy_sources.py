"""Read authorized copies delivered by a creator's local sync or export integration."""
from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import stat
import time

from bootstrap import regulatory_updates as rules
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors
from bootstrap.jurisdiction_rules import STATE_NAMES
from bootstrap.policy_monitor import POLICY_LIMIT, policy_location, policy_snapshot
from bootstrap.recon_signatures import IGNORED_SCAN_DIRS

MAX_SOURCES = 24
_LINK_FIELDS = {"action", "revision", "kind", "target", "path", "authorized"}
_KINDS = {"terms", "privacy", "regulation"}
_FIELDS = {"kind", "target", "path", "baseline", "sha256", "topics"}
_HOST_FIELDS = _FIELDS | {"sequence", "expires"}
_TYPES = {".txt", ".md", ".html", ".htm"}


def valid_path(value):
    if (type(value) is not str or not 1 <= len(value) <= 512 or not value.isprintable()
            or any(mark in value for mark in "\\:?#%") or Path(value).suffix.lower() not in _TYPES):
        return False
    if any(not part or part != part.strip() or part.startswith((".", "~"))
           or part.casefold() in IGNORED_SCAN_DIRS | {"governance", "engine", "hooks"}
           for part in value.split("/")):
        return False
    # Named notices are already monitored by the project scanner. A third-party
    # reference must never count as the project's own public notice.
    return policy_location(value) is None


def _valid_target(kind, target):
    if type(kind) is not str or kind not in _KINDS or type(target) is not str:
        return False
    if kind == "regulation":
        return target == "US" or target in STATE_NAMES
    from bootstrap.creator_connections import ROUTES
    return target in ROUTES and target != "other"


def _host_label(target, kind):
    return f"Connector copy · {target} · {kind}"


def _valid_location(row):
    if row.keys() == _FIELDS:
        return valid_path(row["path"])
    return (row.keys() == _HOST_FIELDS and row["path"] == _host_label(row["target"], row["kind"])
            and type(row["sequence"]) is int and 0 < row["sequence"] < 2**63
            and type(row["expires"]) is int and 0 < row["expires"] < 2**53)


def validate_sources(rows, topics):
    if type(rows) is not list or len(rows) > MAX_SOURCES:
        raise ValueError("Invalid source list")
    paths = set()
    for row in rows:
        if (type(row) is not dict or not _valid_location(row)
                or row["path"].casefold() in paths or not _valid_target(row["kind"], row["target"])
                or type(row["topics"]) is not list or len(row["topics"]) > len(topics)
                or any(type(t) is not str or t not in topics for t in row["topics"])
                or len(set(row["topics"])) != len(row["topics"])):
            raise ValueError("Invalid source metadata")
        for digest in (row["baseline"], row["sha256"]):
            if digest is not None and (type(digest) is not str or not re.fullmatch("[0-9a-f]{64}", digest)):
                raise ValueError("Invalid snapshot")
        paths.add(row["path"].casefold())


def _allowed(scope, path):
    return scope["mode"] == "all_files" or (scope["mode"] == "workspace_only" and
            any(path.startswith(folder.rstrip("/") + "/") for folder in scope["selected_folders"]))


def _read_posix(root, path):
    flags = os.O_RDONLY | os.O_NOFOLLOW
    with ExitStack() as stack:
        parent = os.open(root, flags | os.O_DIRECTORY)
        stack.callback(os.close, parent)
        parts = path.split("/")
        for part in parts[:-1]:
            parent = os.open(part, flags | os.O_DIRECTORY, dir_fd=parent)
            stack.callback(os.close, parent)
        fd = os.open(parts[-1], flags | os.O_NONBLOCK, dir_fd=parent)
        stack.callback(os.close, fd)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= POLICY_LIMIT:
            raise ValueError("Unsupported source")
        raw = stack.enter_context(os.fdopen(fd, "rb", closefd=False)).read(POLICY_LIMIT + 1)
        after = os.fstat(fd)
        if (len(raw) != info.st_size or b"\0" in raw or after.st_ctime_ns != info.st_ctime_ns
                or after.st_mtime_ns != info.st_mtime_ns or not os.path.samestat(after, (root / path).lstat())):
            raise ValueError("Source changed")
        return raw


def _read(root, path):
    """Read an authorized copy under pinned folders on each platform."""
    verify_no_symlink_ancestors(root)
    if not valid_path(path):
        raise ValueError("Invalid policy source")
    if os.name == "nt":
        from bootstrap.windows_workspace import read_relative
        raw = read_relative(root, path, POLICY_LIMIT)
    else:
        raw = _read_posix(root, path)
    text = raw.decode("utf-8-sig")
    if not text.strip() or b"\0" in raw:
        raise ValueError("Empty or invalid source")
    return raw, text


def observe(root, scope, rows):
    results = []
    for row in rows:
        if "sequence" in row:
            results.append(row.copy())
            continue
        entry = dict(row, sha256=None, topics=[])
        if _allowed(scope, row["path"]):
            try:
                raw, text = _read(root, row["path"])
                snapshot = policy_snapshot(row["path"], (row["kind"], row["target"]), raw, text)
                if snapshot["has_text"]:
                    entry.update(sha256=snapshot["sha256"], topics=snapshot["topics"])
            except (ValueError, OSError, AssertionError):
                pass
        results.append(entry)
    return results


def link(root, scope, state, payload):
    if (set(payload) != _LINK_FIELDS or payload["authorized"] is not True
            or not valid_path(payload["path"]) or not _valid_target(payload["kind"], payload["target"])):
        raise ValueError("Invalid source request")
    path = payload["path"]
    if not _allowed(scope, path):
        raise PermissionError("Outside selected folders")
    if payload["kind"] == "regulation" and payload["target"] not in {
            region["id"] for region in rules.selected_regions(state["states"])}:
        raise ValueError("Select the region first")
    rows = state.get("sources", [])
    if len(rows) >= MAX_SOURCES or any(item["path"].casefold() == path.casefold() for item in rows):
        raise ValueError("Duplicate source or limit reached")
    row = dict(path=path, kind=payload["kind"], target=payload["target"], baseline=None)
    item, = observe(root, scope, [row])
    if not item["sha256"]:
        raise ValueError("Source unavailable")
    return [*rows, item]


def status(row):
    if not row["sha256"] or ("expires" in row and row["expires"] <= time.time()):
        return "unavailable"
    if not row["baseline"]:
        return "new"
    return "changed" if row["baseline"] != row["sha256"] else "unchanged"


def summarize(rows, scope):
    return [dict(row, status=status(row)) for row in rows if "sequence" in row or _allowed(scope, row["path"])]


def relevant(rows, destination):
    return [r for r in rows if (rules.applies(r["target"], destination) if r["kind"] == "regulation"
                               else not destination or r["target"] == destination)]


def reason(root, scope, state, destination):
    entries = relevant(state.get("sources", []), destination)
    latest = observe(root, scope, entries)
    if any(status(row) == "unavailable" for row in latest):
        return "CHECK_SOURCE_UNAVAILABLE"
    if any(status(row) != "unchanged" for row in latest):
        return "CHECK_SOURCE_VERSION"
    if any(rules.applies(item["jurisdiction"], destination) for item in rules.changes(state)):
        return "CHECK_GUIDANCE_VERSION"
    return ""


def watch_signature(root, scope, state):
    """Stat linked copies even after the worker's ordinary project file limit."""
    parts = [rules.versions(state["states"])]
    for row in state.get("sources", []):
        if "sequence" in row:
            parts.append((row["path"], row["sequence"], status(row)))
            continue
        if not _allowed(scope, row["path"]):
            continue
        path = root / row["path"]
        try:
            verify_no_symlink_ancestors(path, boundary=root)
            info = path.lstat()
            parts.append((row["path"], info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns))
        except OSError:
            parts.append((row["path"], None))
    return hashlib.sha256(repr(parts).encode()).hexdigest()


@dataclass(frozen=True)
class ConnectorCopy:
    """A trusted host supplies an authorized copy, or None when access is withdrawn.

    The host checks the external account grant and consent. This object carries
    no credentials. No browser or MCP route may construct one from request data.
    Sequence numbers increase per workspace, target and document kind.
    """
    workspace: Path
    kind: str
    target: str
    sequence: int
    expires: int
    authorized: bool


def receive(rows, regions, root, delivery, body):
    """Reduce host-supplied bytes to bounded metadata. Never write the raw copy."""
    from bootstrap.policy_monitor import StaleReview
    if (type(delivery) is not ConnectorCopy or delivery.workspace != root or not root.is_absolute()
            or not _valid_target(delivery.kind, delivery.target)
            or type(delivery.sequence) is not int or not 0 < delivery.sequence < 2**63
            or type(delivery.expires) is not int or not 0 < delivery.expires < 2**53
            or type(delivery.authorized) is not bool):
        raise PermissionError("Invalid connector identity or source")
    label = _host_label(delivery.target, delivery.kind)
    previous = next((row for row in rows if row["path"] == label), None)
    if previous and delivery.sequence <= previous["sequence"]:
        raise StaleReview("A newer or equal edition was already received")
    if not previous and (not delivery.authorized or len(rows) >= MAX_SOURCES or
                         (delivery.kind == "regulation" and delivery.target not in regions)):
        raise PermissionError("Source unavailable for this review")
    row = dict(path=label, kind=delivery.kind, target=delivery.target, sequence=delivery.sequence,
               expires=delivery.expires, baseline=previous and previous["baseline"], sha256=None, topics=[])
    if (delivery.authorized and delivery.expires > time.time() and type(body) is bytes
            and 0 < len(body) <= POLICY_LIMIT and b"\0" not in body):
        try:
            item = policy_snapshot(label, (delivery.kind, delivery.target), body, body.decode("utf-8-sig"))
            if item["has_text"]:
                row.update(sha256=item["sha256"], topics=item["topics"])
        except (AssertionError, ValueError):
            # An unusable new edition must not leave an older copy current.
            pass
    return [row if item["path"] == label else item for item in rows] if previous else [*rows, row]
