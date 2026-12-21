"""Find local document candidates for an inventory. No document establishes permission."""

from __future__ import annotations

from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import unicodedata

from apps.autopilot import media_discovery as media, media_index
from shields.redaction_primitives import TOKEN_CANDIDATE_RE, is_high_entropy_secret, scrub_pii_string

MAX_DOCUMENTS = 4096
MAX_BYTES = 256 * 1024
MAX_TOTAL = 4 * 1024 * 1024
MAX_TAGS = 65_536
MAX_MATCHES = 8
MAX_LINK_TEXT = 4 * 1024 * 1024
MAX_COMPARISONS = 65_536
_KIND = re.compile(r"(?:^|[._ -])(licen[cs]e|permission|receipt)s?(?:[._ -]|$)", re.I)
_TAG = re.compile(r"(?:(?:asset|media)[_ -]?)?sha[-_ ]?256", re.I)
_LINE = re.compile(r"(?:(?:asset|media)[_ -]?)?sha[-_ ]?256\b(.*)", re.I)
_PRIVATE = re.compile(r"password|passwd|api[_ -]?key|secret|token|credential|bearer|ya29\.", re.I)


def _safe_name(name):
    name = unicodedata.normalize("NFKC", name)
    return (not _PRIVATE.search(name) and not scrub_pii_string(name)[1] and
            not any(is_high_entropy_secret(v) for v in TOKEN_CANDIDATE_RE.findall(name)))


def _document(parts):
    """Read only named documents. Opaque PDF companions are filename hints only."""
    file = Path(parts[-1])
    ext = file.suffix.lower()
    if ext == ".xmp":
        return "xmp", file.stem
    if ext not in (".txt", ".md", ".json", ".pdf"):
        return None
    marker = _KIND.search(file.stem)
    group = _KIND.fullmatch(parts[-2]) if len(parts) >= 2 else None
    if not (marker or group):
        return None
    kind = (marker or group).group(1).lower().replace("licence", "license")
    suffix = re.search(r"[._ -](?:licen[cs]e|permission|receipt)$", file.stem, re.I)
    return kind, file.stem[:suffix.start()] if suffix else file.stem


def _digests(raw, suffix):
    """Accept explicitly tagged SHA-256 values. Never return document text."""
    text = raw.decode("utf-8-sig")
    if suffix == ".json":
        values = json.loads(text, object_pairs_hook=media._unique)
        if type(values) is not dict:
            raise ValueError("Expected an object")
        tags = [v for k, v in values.items() if _TAG.fullmatch(k)]
    else:
        if "\x00" in text:
            raise ValueError("Expected plain text")
        tags = []
        for line in text.splitlines():
            match = _LINE.fullmatch(line.strip())
            if match:
                tags.append(match[1].strip().lstrip(":=").strip())
    if any(type(v) is not str or not re.fullmatch("[a-fA-F0-9]{64}", v) for v in tags):
        raise ValueError("Ambiguous fingerprint")
    return {v.lower() for v in tags}


def _xmp_hints(raw):
    """Keep only validated fields. Reconcile with current media on every pass."""
    from bootstrap.media_metadata import _collect
    from bootstrap.media_xmp import xmp_fields
    fields = []

    def records():
        for pair in xmp_fields(raw):
            fields.append(pair)
            yield pair

    if _collect("xmp", records())["status"] != "review":
        return tuple(fields)
    return None


def _merge(metadata, hints):
    from bootstrap.media_metadata import _collect
    if hints is None or metadata["status"] not in ("none", "hints"):
        return {"status": "review"}
    embedded = tuple((k, metadata[k]) for k in ("credit", "rights", "license") if metadata[k])
    return _collect(metadata["format"], embedded + hints)


def _inspect(raw, suffix):
    if suffix == ".xmp":
        return frozenset(), _xmp_hints(raw)
    try:
        return frozenset(_digests(raw, suffix)), None
    except (ValueError, RecursionError):
        return None, None


def _candidates(ws, grant, versions, previous, budget):
    from apps.autopilot.media_cache import prioritize
    docs, names = [], defaultdict(set)
    cache = {}
    remaining_tags = MAX_TAGS
    skipped = 0
    incomplete = False
    for entry in prioritize(ws, media._walk(ws, grant), budget.known, _document, MAX_DOCUMENTS):
        if entry is None:
            skipped += 1
            incomplete = True
            continue
        parent, parts = entry
        name, path = parts[-1], "/".join(parts)
        if name.lower().endswith(media._EXTENSIONS):
            for local in (name, Path(name).stem):
                names[parts[:-1], local.casefold()].add(path)
            continue
        description = _document(parts)
        if not description:
            continue
        if len(docs) + len(budget.returning) >= MAX_DOCUMENTS or not all(map(_safe_name, parts)):
            skipped += 1
            continue
        kind, local = description
        suffix = Path(name).suffix.lower()
        try:
            version = media._stat(parent, name)
            if not version[2]:
                raise ValueError("Empty companion")
            key = path, version
            if suffix == ".pdf":
                tags, sidecar = frozenset(), None
            else:
                if version[2] > min(MAX_BYTES, MAX_TOTAL):
                    raise ValueError("Document exceeds bounds")
                if key in previous:
                    tags, sidecar = previous[key]
                elif budget.reserve(key):
                    media._check_location(ws, grant, parent, parts[:-1])
                    tags, sidecar = _inspect(media._read(parent, name, version, MAX_BYTES), suffix)
                else:
                    continue
            if tags and len(tags) > remaining_tags:
                tags = None
            else:
                remaining_tags -= len(tags or ())
                cache[key] = tags, sidecar
                budget.completed(key)
            if tags is None:
                skipped += 1
            versions[path] = version
        except (ValueError, OSError):
            skipped += 1
            continue
        revision = sha256(json.dumps(version, separators=(",", ":")).encode()).hexdigest()
        docs.append((path, kind, (parts[:-1], local.casefold()), tags, sidecar, revision))
    return sorted(docs), names, skipped + budget.pending, incomplete, cache


def _match(docs, names, selected, incomplete):
    by_digest = defaultdict(set)
    for path, (digest, _, _) in selected.items():
        by_digest[digest].add(path)
    results = defaultdict(list)
    skipped = 0
    overflowed = set()
    remaining = MAX_LINK_TEXT
    comparisons = MAX_COMPARISONS
    for path, kind, local, tags, sidecar, revision in docs:
        adjacent = names.get(local, set())
        # Thousands of copies sharing a digest must not multiply the join without bound.
        cost = len(adjacent) + sum(len(by_digest.get(v, ())) for v in tags or ())
        if cost > comparisons:
            skipped += 1
            continue
        comparisons -= cost
        named = adjacent & selected.keys()
        exact = {target for v in tags or () for target in by_digest.get(v, ())}
        for target in sorted(named | exact):
            if len(results[target]) >= MAX_MATCHES or len(path) > remaining:
                skipped += 1
                overflowed.add(target)
                continue
            remaining -= len(path)
            if tags is None:
                basis = "review"
            elif len(tags) > 1:
                basis = "conflict"
            elif tags and target not in exact:
                basis = "stale"
            elif tags and adjacent and not exact.intersection(adjacent):
                basis = "conflict"
            elif tags:
                basis = "sha256"
            else:
                basis = "filename" if len(adjacent) == 1 and not incomplete else "review"
            link = dict(path=path, kind=kind, basis=basis, revision=revision)
            if kind == "xmp" and basis == "filename":
                merged = _merge(selected[target][2], sidecar)
                if merged["status"] == "review":
                    link["basis"] = "review"
                else:
                    link["metadata"] = merged
            results[target].append(link)
    for target, links in results.items():
        sidecars = [link for link in links if link["kind"] == "xmp"]
        if len(sidecars) > 1 or target in overflowed:
            for link in sidecars:
                link.pop("metadata", None)
                link["basis"] = "conflict" if len(sidecars) > 1 else "review"
    return dict(results), skipped


def associate(root, items, *, persist=False, awaiting=()):
    """Join an existing discover() result to local hints. Return no stale paths on error."""
    try:
        root = Path(root).absolute()
        with media._workspace(root) as ws:
            grant = media._grant(ws)
            if not grant[0]:
                media_index.forget(root)
                return dict(status="inactive", skipped=0, matches={})
            if not items:
                return dict(status="ready", skipped=0, matches={})
            with media_index.project(root, grant) as index:
                if persist and set(awaiting) != {path for path, _ in index.awaiting}:
                    raise PermissionError("Media list changed during refresh")
                selected = media._current_media(index.media, items)
                versions = {path: version for path, (_, version, _) in selected.items()}
                media._assert_current(ws, versions.items())
                if persist:
                    index.resume(ws)
                budget = media_index.Budget(MAX_TOTAL, index.document_errors, known=index.known or frozenset())
                docs, names, skipped, incomplete, cache = _candidates(ws, grant, versions, index.documents, budget)
                matches, overflow = _match(docs, names, selected, incomplete)
                skipped += overflow
                media._assert_current(ws, versions.items())
                media._check(root, ws, grant)
                index.documents = cache
                index.document_errors = budget.retry_later()
                if persist:
                    index.checkpoint(root, ws, budget.returning)
                    media._assert_current(ws, versions.items())
                    media._assert_current(ws, index.awaiting)
                    media._check(root, ws, grant)
                    if (not index.awaiting and not budget.returning
                            and len(index.media) < media.MAX_ITEMS and len(index.documents) < MAX_DOCUMENTS):
                        index.known = frozenset()
            result = dict(status="partial" if skipped else "ready", skipped=skipped, matches=matches)
            if budget.pending:
                result["pending"] = budget.pending
            return result
    except (OSError, KeyError, TypeError, ValueError, RecursionError):
        if isinstance(root, Path) and root.is_absolute():
            media_index.forget(root)
        return dict(status="unavailable", skipped=0, matches={})
