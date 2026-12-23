"""Local evidence for a specific destination. No claim of authenticated origin."""
from dataclasses import dataclass
import json
import os
import stat

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors

from bootstrap.attribution_library import AttributionLibrary
from bootstrap.creator_connections import CreatorConnections, ROUTES
from bootstrap.creator_standards import draft_check
from bootstrap.media_credits import prepare_credits
from bootstrap.media_replacements import _kind
from bootstrap.release_assets import EvidenceStatus

# This is an explicit statement stored in the existing creator reference field.
# Legacy ownership declarations and license notices do not assert creation method.
ORIGINAL = "I created and own this original without generated media."


def generation_hint(sample):
    """A source label calls for review. It cannot authenticate the media."""
    return any(name in sample for name in
               (b"trainedalgorithmicmedia", b"compositesynthetic", b"syntheticalgorithmicmedia"))


def _unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("Duplicate provenance key")
    return data


def sidecar_signals(media_path, boundary, keys):
    marked = generated = False
    candidates = (
        media_path.with_name(media_path.name + ".c2pa.json"),
        media_path.with_suffix(".c2pa.json"),
    )
    for sidecar in candidates:
        if boundary is not None:
            verify_no_symlink_ancestors(sidecar, boundary=boundary)
        try:
            info = sidecar.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 1_048_576:
            raise ValueError("Check provenance document")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(sidecar, flags), "rb") as f:
            if not os.path.samestat(info, os.fstat(f.fileno())):
                raise ValueError("Changed provenance document")
            raw = f.read(1_048_577)
            if len(raw) != info.st_size or not os.path.samestat(info, sidecar.lstat()):
                raise ValueError("Changed provenance document")
        parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        if type(parsed) is not dict or not any(parsed.get(k) for k in keys):
            raise ValueError("Unrecognized provenance document")
        marked = True
        generated |= generation_hint(json.dumps(parsed).lower().encode())
    return marked, generated


def declared_original(record):
    return (record.status == EvidenceStatus.OWNERSHIP_DECLARED and record.origin == "creator"
            and record.reference == ORIGINAL and record.expires_at is None)


@dataclass(frozen=True)
class Selection:
    """Built by Studio or by the host from the actual chosen export, never browser paths."""
    provider: str
    account: str
    records: tuple[tuple[str, str], ...]

    @classmethod
    def for_assets(cls, provider, account, digests, evidence):
        return cls(provider, account, tuple((digest, record.fingerprint())
                                            for digest, record in zip(digests, evidence, strict=True)))


def _consistent(item, evidence):
    meta = item["metadata"]
    return (not item["document_review"] and _kind(item) and meta["status"] in ("none", "hints")
            and not meta["license"] and not meta["rights"]
            and (not meta["credit"] or meta["credit"].strip() == (evidence.attribution or "").strip()))


def check_selection(root, destination, selection):
    """Re-read current project records. An empty selection is invalid, including for commands."""
    from apps.autopilot.credit_monitor import project_media
    from bootstrap.repo_recon import media_signals

    if type(selection) is not Selection or destination != selection.provider:
        raise ValueError("Review the current destination")
    route = ROUTES[destination]
    key = destination, selection.account
    connections = CreatorConnections(root)
    revision = connections.selections().get(key)
    records = selection.records
    if (not revision or route not in ("video", "website") or type(records) is not tuple
            or not 1 <= len(records) <= 32 or len(dict(records)) != len(records)):
        raise ValueError("Review distinct files for the saved account")
    standard = draft_check(root, "")
    inventory = project_media(root)
    if inventory["status"] != "ready":
        raise ValueError("Refresh project media")
    library = AttributionLibrary(root)
    index = library.index()
    target = dict(destination=destination, account=selection.account)
    holds = set()
    for digest, fingerprint in records:
        copies = [item for item in inventory["items"] if item["digest"] == digest]
        if not copies:
            raise ValueError("Media no longer in scope")
        evidence = index.match(digest, route, **target)
        if evidence.status == EvidenceStatus.CONFLICT or any(item["document_review"] for item in copies):
            holds.add("conflict")
            continue
        if evidence.fingerprint() != fingerprint:
            raise ValueError("Permission changed")
        if declared_original(evidence) and not all(_consistent(item, evidence) for item in copies):
            holds.add("conflict")
            continue
        # A marker describes only its own file. Never borrow a sidecar from another copy.
        for item in copies:
            path = root / item["path"]
            marked, generated = media_signals(path, boundary=root)
            if generated and declared_original(evidence):
                holds.add("conflict")
                continue
            if marked:
                continue
            if standard["level"] == "strict":
                holds.add("marker")
            elif (not declared_original(evidence) or evidence.uses != frozenset({route})
                  or prepare_credits(index, (digest,), route=route, **target).status != "prepared"):
                holds.add("original")
    if (connections.selections().get(key) != revision or draft_check(root, "") != standard
            or library.index() != index):
        raise ValueError("Evidence changed during review")
    if "conflict" in holds:
        return "GATE_4_MEDIA_CONFLICT"
    if "marker" in holds:
        return "GATE_4_UNSIGNED_SYNTHETIC_MEDIA"
    return "GATE_4_ORIGINAL_REQUIRED" if holds else ""
