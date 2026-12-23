"""Store local policy review metadata and compare document digests."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime
import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import stat
from uuid import uuid4

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors
from bootstrap.fs_file_lock import lock_fd
from bootstrap.jurisdiction_rules import validate as validate_review_selection


_POLICY_NAMES = {
    "terms": "terms", "terms-of-service": "terms", "terms-of-use": "terms", "tos": "terms",
    "terms-and-conditions": "terms",
    "privacy": "privacy", "privacy-policy": "privacy", "privacy-notice": "privacy",
    "subprocessors": "subprocessors",
}
_POLICY_EXTENSIONS = {".md", ".mdx", ".txt", ".html", ".htm", ".jsx", ".tsx", ".js", ".vue", ".svelte", ".astro"}
POLICY_LIMIT = 1_048_576


def policy_location(rel_posix: str) -> tuple[str, str] | None:
    """Distinguish project notices from authorized local copies in policies/platforms/<id>/."""
    path = Path(rel_posix.lower())
    name = path.stem.replace("_", "-")
    if name in ("page", "index", "+page"):
        name = path.parent.name.replace("_", "-")
    kind = _POLICY_NAMES.get(name)
    if not kind or (path.suffix not in _POLICY_EXTENSIONS and not (kind == "subprocessors" and path.suffix == ".json")):
        return None
    parts = path.parts
    for i, part in enumerate(parts[:-1]):
        if part == "policies" and parts[i+1] == "platforms":
            provider = parts[i+2] if len(parts) > i+3 else ""
            return kind, provider if re.fullmatch(r"[a-z0-9_-]{1,64}", provider) else "unidentified"
    return kind, ""


class _NoticeText(HTMLParser):
    """Extract text for review cues only. Never follow links or run document content."""

    def __init__(self):
        super().__init__()
        self.parts = []
        self.ignored = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "template", "head"):
            self.ignored += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style", "template", "head"):
            self.ignored = max(0, self.ignored - 1)

    def handle_data(self, data):
        if not self.ignored:
            self.parts.append(data)


def _document_version(info):
    return (info.st_dev, info.st_ino, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read_policy_document(path: Path, root: Path, info: os.stat_result) -> tuple[bytes, str]:
    verify_no_symlink_ancestors(path, boundary=root)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > POLICY_LIMIT:
        raise ValueError("Unsupported document")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(info, opened) or opened.st_nlink != 1 or opened.st_size != info.st_size:
            raise ValueError("Document changed")
        raw = stream.read(POLICY_LIMIT + 1)
        after = os.fstat(stream.fileno())
    # Compare each clock with itself. Windows can report different timestamps
    # through a file descriptor and through the directory entry.
    if (not raw or len(raw) > POLICY_LIMIT or len(raw) != info.st_size or b"\0" in raw
            or _document_version(after) != _document_version(opened)
            or _document_version(path.lstat()) != _document_version(info)):
        raise ValueError("Incomplete document")
    text = raw.decode("utf-8-sig")
    if not text.strip():
        raise ValueError("Empty document")
    return raw, text


def policy_snapshot(rel: str, location: tuple[str, str], raw: bytes, text: str) -> dict:
    # Import here because the publishing command parser also uses this scanner.
    from bootstrap.publish_gate_evidence import _AI_DISCLOSURE_RE, DATA_DISCLOSURE_TERMS

    parser = _NoticeText()
    parser.feed(text)
    parser.close()
    visible = " ".join(" ".join(parser.parts).casefold().split())
    cues = {
        "effective_date": ("effective date", "effective as of", "takes effect"),
        "data_categories": ("categories of information", "information we collect", "categories of personal"),
        "opt_out_signal": ("global privacy control", "universal opt-out", "universal opt out"),
        "attribution": ("attribution", "give credit", "credit the"),
        "distribution": ("distribution", "redistribution", "distribute"),
        "commercial_use": ("commercial use", "commercial purposes"),
    }
    return {"path": rel, "kind": location[0], "provider": location[1],
            "sha256": hashlib.sha256(raw).hexdigest(),
            "has_text": len(visible) >= 20,
            "ai_mentioned": bool(_AI_DISCLOSURE_RE.search(visible)),
            "data_mentioned": any(term in visible for term in DATA_DISCLOSURE_TERMS),
            "topics": sorted(key for key, words in cues.items() if any(word in visible for word in words))}


_DIRECTORY = "policy-review"
_STATE_FILE = "state.json"
_MAX_BYTES = 2 * 1024 * 1024
_MAX_DOCUMENTS = 2048
_STATE_KEYS = {"revision", "scope", "states", "facts", "baseline", "latest", "checked_at", "incomplete"}
_TOPICS = {"effective_date", "data_categories", "opt_out_signal", "attribution", "distribution", "commercial_use"}
_DIGEST = re.compile(r"[0-9a-f]{64}")
_REVISION = re.compile(r"[0-9a-f]{32}")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)")


class StaleReview(ValueError):
    """The caller's revision no longer identifies the current review."""


def _unique_keys(pairs: list[tuple[str, object]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate policy review keys")
    return result


def _valid_digest_map(mapping: object) -> bool:
    return (
        type(mapping) is dict
        and len(mapping) <= _MAX_DOCUMENTS
        and all(
            type(path) is str
            and 0 < len(path) <= 1024
            and path.isprintable()
            and "\\" not in path
            and not any(part in ("", ".", "..") or ":" in part for part in path.split("/"))
            and policy_location(path) is not None
            and type(digest) is str
            and _DIGEST.fullmatch(digest)
            for path, digest in mapping.items()
        )
    )


def _valid_topics(values: object) -> bool:
    return (
        type(values) is list
        and len(values) <= len(_TOPICS)
        and all(type(value) is str and value in _TOPICS for value in values)
        and len(set(values)) == len(values)
    )


def _validate(state: dict) -> None:
    if type(state) is not dict or not _STATE_KEYS <= state.keys() <= _STATE_KEYS | {"topics", "sources", "rules"}:
        raise ValueError("Invalid policy review fields")
    if "sources" in state or "rules" in state:
        from bootstrap.policy_sources import validate_sources
        from bootstrap.regulatory_updates import validate_versions
        validate_sources(state.get("sources"), _TOPICS)
        validate_versions(state.get("rules"))
    if type(state["revision"]) is not str or not _REVISION.fullmatch(state["revision"]):
        raise ValueError("Invalid policy review revision")
    if type(state["scope"]) is not str or not _DIGEST.fullmatch(state["scope"]):
        raise ValueError("Invalid policy review scope")
    validate_review_selection(state["states"], state["facts"], stored=True)
    if not _valid_digest_map(state["baseline"]) or not _valid_digest_map(state["latest"]):
        raise ValueError("Invalid policy review document map")
    if "topics" in state:
        topics = state["topics"]
        if type(topics) is not dict or not topics.keys() <= state["latest"].keys() or not all(
            _valid_topics(values) for values in topics.values()
        ):
            raise ValueError("Invalid policy review topics")
    checked_at = state["checked_at"]
    if checked_at is not None:
        if type(checked_at) is not str or not _TIMESTAMP.fullmatch(checked_at):
            raise ValueError("Invalid policy review timestamp")
        try:
            datetime.fromisoformat(checked_at.replace("Z", "+00:00"))
        except ValueError:
            raise ValueError("Invalid policy review timestamp") from None
    if type(state["incomplete"]) is not bool:
        raise ValueError("Invalid policy review completion flag")


@contextmanager
def _directory(path: str | Path, *, parent: int | Path | None = None, excluded_mode: int = 0):
    if isinstance(parent, Path):
        from bootstrap import windows_storage
        with windows_storage.directory(parent / path) as directory:
            yield directory
        return
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        if excluded_mode:
            info = os.fstat(fd)
            if info.st_uid != os.geteuid() or info.st_mode & excluded_mode:
                raise PermissionError("Policy review requires owner-controlled directories")
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _file(directory: int | Path, name: str, flags: int):
    if isinstance(directory, Path):
        from bootstrap.windows_access import regular
        with regular(directory / name, flags) as fd:
            yield fd
        return
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=directory)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_uid != os.geteuid() or info.st_mode & 0o077
        ):
            raise PermissionError("Policy review requires owner-only regular files")
        yield fd
    finally:
        os.close(fd)


class PolicyMonitor:
    def __init__(self, root: Path) -> None:
        self._root = Path(os.path.abspath(root))

    @contextmanager
    def _locked_state(self, *, shared: bool, create: bool = False):
        if os.name == "nt":
            from bootstrap import windows_storage
            with windows_storage.metadata(self._root, create=create) as metadata:
                with windows_storage.locked(metadata / "policy-review.lock",
                                            metadata / _DIRECTORY, create=create) as present:
                    yield metadata, self._read(metadata) if present else None
            return
        if os.name != "posix":
            raise OSError("Unsupported policy storage platform")
        verify_no_symlink_ancestors(self._root)
        with _directory(self._root) as root:
            if create:
                try:
                    os.mkdir(".nomos42_data", mode=0o700, dir_fd=root)
                except FileExistsError:
                    pass
                else:
                    os.fsync(root)
            with _directory(".nomos42_data", parent=root, excluded_mode=0o022) as metadata:
                # This lock covers first creation without making a read create files.
                with lock_fd(metadata, shared=shared):
                    yield metadata, self._read(metadata)

    @staticmethod
    def _read(metadata: int | Path) -> dict | None:
        try:
            with _directory(_DIRECTORY, parent=metadata, excluded_mode=0o077) as directory:
                try:
                    with _file(directory, _STATE_FILE, os.O_RDONLY) as fd:
                        with os.fdopen(fd, "rb", closefd=False) as stream:
                            payload = stream.read(_MAX_BYTES + 1)
                except FileNotFoundError:
                    raise ValueError("Policy review state is missing") from None
        except FileNotFoundError:
            if isinstance(metadata, Path):
                raise ValueError("Policy review directory disappeared during read") from None
            return None
        if len(payload) > _MAX_BYTES:
            raise ValueError("Policy review state exceeds its storage limit")
        try:
            state = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_keys)
        except (RecursionError, ValueError):
            raise ValueError("Unreadable policy review state") from None
        _validate(state)
        return state

    def read(self) -> dict | None:
        try:
            with self._locked_state(shared=True) as (_, current):
                return current
        except FileNotFoundError as error:
            if error.filename == ".nomos42_data":
                return None
            raise

    def write(self, state: dict, expected_revision: str | None) -> dict:
        if type(state) is not dict:
            raise ValueError("Invalid policy review state")
        result = {**state, "revision": uuid4().hex}
        _validate(result)
        payload = json.dumps(result, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(payload) > _MAX_BYTES:
            raise ValueError("Policy review state exceeds its storage limit")
        try:
            with self._locked_state(shared=False, create=expected_revision is None) as (metadata, current):
                if expected_revision != (current["revision"] if current is not None else None):
                    raise StaleReview("Policy review has changed")
                if isinstance(metadata, Path):
                    from bootstrap import windows_storage
                    with windows_storage.directory(metadata / _DIRECTORY, initial=current is None) as directory:
                        windows_storage.replace(directory, _STATE_FILE, payload)
                    return result
                if current is None:
                    os.mkdir(_DIRECTORY, mode=0o700, dir_fd=metadata)
                try:
                    with _directory(_DIRECTORY, parent=metadata, excluded_mode=0o077) as directory:
                        self._replace(directory, payload)
                except Exception:
                    if current is None:
                        try:
                            os.rmdir(_DIRECTORY, dir_fd=metadata)
                        except OSError:
                            pass
                    raise
                if current is None:
                    os.fsync(metadata)
        except FileNotFoundError as error:
            if error.filename == ".nomos42_data" and expected_revision is not None:
                raise StaleReview("Policy review has changed") from None
            raise
        return result

    @staticmethod
    def _replace(directory: int, payload: bytes) -> None:
        name = f".state.{uuid4().hex}.tmp"
        created = False
        try:
            with _file(directory, name, os.O_WRONLY | os.O_CREAT | os.O_EXCL) as fd:
                created = True
                with os.fdopen(fd, "wb", closefd=False) as stream:
                    stream.write(payload)
                    stream.flush()
                os.fsync(fd)
            os.replace(name, _STATE_FILE, src_dir_fd=directory, dst_dir_fd=directory)
            created = False
            os.fsync(directory)
        finally:
            if created:
                os.unlink(name, dir_fd=directory)


def compare_documents(baseline: dict, documents: list[dict]) -> list[dict]:
    """Mark present documents and report previously reviewed paths that are absent."""
    comparison = []
    present = set()
    for document in documents:
        path = document["path"]
        present.add(path)
        event = "new"
        if path in baseline:
            event = "unchanged" if baseline[path] == document["sha256"] else "changed"
        comparison.append({**document, "event": event})
    for path in sorted(baseline.keys() - present):
        location = policy_location(path)
        if location is None:
            raise ValueError("Invalid policy review document path")
        kind, provider = location
        comparison.append({
            "path": path, "kind": kind, "provider": provider, "sha256": baseline[path],
            "event": "removed", "topics": [], "has_text": False, "ai_mentioned": False, "data_mentioned": False,
        })
    return comparison
