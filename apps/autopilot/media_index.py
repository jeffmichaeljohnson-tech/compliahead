"""Process-local, scoped cache of media fingerprints and document hints.

Each refresh enumerates the selection again. A pass replaces the prior map,
so changed, missing and unreadable entries never carry over by pathname alone.
"""
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass, field
from threading import Lock

MAX_PROJECTS = 4
MAX_NEW_FILES = 256
_projects = OrderedDict()
_lock = Lock()


@dataclass
class Budget:
    remaining: int
    prior_failures: set
    reads: int = 0
    pending: int = 0
    failures: set = field(default_factory=set)
    known: frozenset = frozenset()
    returning: set = field(default_factory=set)

    def reserve(self, key):
        """Defer retries until other files have had a turn, even on a read error."""
        if key in self.prior_failures:
            self.failures.add(key)
            raise PermissionError("Previous read incomplete")
        _, version = key
        size = version[2]
        if self.reads >= MAX_NEW_FILES or size > self.remaining:
            self.pending += 1
            if self.known:
                from apps.autopilot.media_cache import marker
                if marker(key) in self.known:
                    self.returning.add(key)
            return False
        self.reads += 1
        self.remaining -= size
        self.failures.add(key)
        return True

    def completed(self, key):
        self.failures.discard(key)

    def retry_later(self):
        return self.failures if self.pending else set()


@dataclass
class _Project:
    grant: tuple
    media: dict = field(default_factory=dict)
    documents: dict = field(default_factory=dict)
    media_errors: set = field(default_factory=set)
    document_errors: set = field(default_factory=set)
    known: frozenset | None = None
    saved: frozenset | None = None
    awaiting: set = field(default_factory=set)
    lock: Lock = field(default_factory=Lock)

    def resume(self, ws):
        if self.known is None:
            from apps.autopilot.media_cache import load
            self.known = self.saved = load(ws, self.grant)

    def checkpoint(self, root, ws, returning):
        from apps.autopilot.media_cache import marker, save
        groups = self.media, self.awaiting, self.documents, returning
        entries = frozenset(marker(key) for keys in groups for key in keys)
        if entries != self.saved and save(root, ws, self.grant, entries):
            self.saved = entries


def forget(root):
    with _lock:
        _projects.pop(root, None)


@contextmanager
def project(root, grant):
    """Serialize refreshes per project. Invalidation discards both maps together."""
    with _lock:
        current = _projects.get(root)
        if current is None or current.grant != grant:
            current = _projects[root] = _Project(grant)
        _projects.move_to_end(root)
        while len(_projects) > MAX_PROJECTS:
            _projects.popitem(last=False)
    with current.lock:
        yield current
        with _lock:
            if _projects.get(root) is not current:
                raise PermissionError("Refresh the project selection")
