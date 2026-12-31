"""Local same-format suggestions. Only the host can designate interchangeable assets for release."""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path

from bootstrap.creator_connections import ROUTES
from bootstrap.media_credits import prepare_credits
from bootstrap.permission_reuse import effective_index
from bootstrap.release_assets import Asset, EvidenceIndex, prepare_release


_PERMISSIONS = {"unresolved", "evidence_expired", "evidence_required", "attribution_required"}


@dataclass(frozen=True)
class MediaRef:
    path: str
    digest: str

    def read(self, root):
        from apps.autopilot.media_discovery import read_asset
        return Asset(Path(self.path).name, read_asset(root, self.path, self.digest))


def media_source(root, draft, original: MediaRef, interchangeable: tuple[MediaRef, ...] = ()):
    """Build a fresh ConnectedRelease source from an approved set of free, equivalent originals.

    The host chooses the set for this use. Studio suggestions do not enter the set.
    Removing the alternates restores the original choice without changing any files.
    """
    from bootstrap.connected_release import SourceAsset
    if (type(original) is not MediaRef or type(interchangeable) is not tuple or len(interchangeable) > 8
            or any(type(item) is not MediaRef for item in interchangeable)):
        raise ValueError("Choose up to eight interchangeable files")

    def load():
        primary = original.read(root)
        if draft.content != primary.data:
            raise ValueError("Original changed")
        alternatives = []
        total = len(primary.data)
        for ref in interchangeable:
            asset = ref.read(root)
            total += len(asset.data)
            if total > 256 * 1024 * 1024:
                raise ValueError("Choose fewer files")
            alternatives.append(SourceAsset(asset))
        return draft, SourceAsset(primary), tuple(alternatives)
    return load


def _revision(*parts):
    return sha256(json.dumps(parts, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _kind(item):
    meta = item["metadata"]
    ext = Path(item["path"]).suffix.lower()
    expected = {".jpg": "jpeg", ".jpeg": "jpeg", ".png": "png", ".wav": "wav",
                ".mp3": "mp3", ".mp4": "mp4", ".mov": "mov", ".webp": "webp"}.get(ext)
    if meta["status"] != "review" and expected and meta["format"] == expected:
        return expected
    return None


def proposals(items, index, provider, account, selection, *, now=None):
    """Match each input independently. Never suggest a duplicate of the same bytes."""
    route = ROUTES[provider]
    by_digest = {}
    for evidence in index.records:
        by_digest.setdefault(evidence.asset_sha256, []).append(evidence)
    candidates, result = {}, []
    for item in items:
        digest = item["digest"]
        subset = EvidenceIndex(tuple(by_digest.get(digest, ())))
        draft = prepare_credits(subset, (digest,), destination=provider, account=account, route=route, now=now)
        evidence = subset.match(digest, route, destination=provider, account=account)
        version = _revision(provider, account, selection, item["path"], digest, evidence.fingerprint(),
                            item.get("documents", ()), item["metadata"])
        row = dict(item, status=draft.status, credits=list(draft.credits), reasons=list(draft.reasons),
                   revision=version, replacement=None)
        if item.get("document_review"):
            row.update(status="review", credits=[], reasons=["document_review"])
        kind = _kind(item)
        if kind and row["status"] == "prepared":
            candidates.setdefault(kind, []).append(row)
        result.append(row)
    # Only one digest can be excluded. The first two distinct choices per folder
    # and format suffice, even if many copies of the same file sort first.
    choices = {}
    for kind, matches in candidates.items():
        for match in sorted(matches, key=lambda r: r["path"]):
            for folder in (None, Path(match["path"]).parent):
                pair = choices.setdefault((kind, folder), [])
                if not pair or len(pair) == 1 and pair[0]["digest"] != match["digest"]:
                    pair.append(match)
    for row in result:
        if row["status"] != "review" or not set(row["reasons"]) <= _PERMISSIONS:
            continue
        kind = _kind(row)
        folder = Path(row["path"]).parent
        choice = next((r for group in ((kind, folder), (kind, None))
                       for r in choices.get(group, ()) if r["digest"] != row["digest"]), None)
        if choice:
            row["replacement"] = dict(path=choice["path"], credits=choice["credits"],
                                      revision=_revision(row["revision"], choice["revision"]))
    return result


def package_copy(connections, provider, account, rows, revision):
    """Reopen both originals, rebuild the exact proposal, and package a local copy only."""
    original = next((r for r in rows if r["replacement"] and r["replacement"]["revision"] == revision), None)
    if not original:
        raise ValueError("Refresh media")
    alt = next(r for r in rows if r["path"] == original["replacement"]["path"])
    inputs = [MediaRef(r["path"], r["digest"]).read(connections.root) for r in (original, alt)]
    index = effective_index(connections)
    selected = connections.selections()[provider, account]
    fresh = proposals([original, alt], index, provider, account, selected)[0]
    if fresh["replacement"] != original["replacement"]:
        raise ValueError("Permission changed")
    route = ROUTES[provider]
    primary, other = (index.lookup(asset, route, destination=provider, account=account) for asset in inputs)
    package = prepare_release(primary, route, (other,), destination=provider, account=account)
    if not package.substituted or connections.selections().get((provider, account)) != selected:
        raise ValueError("Refresh media")
    return package.data
