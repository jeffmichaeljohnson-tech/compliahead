"""Combine authorized local account readers for the Studio account_source argument.

Construct ConnectorSources(video, store, project=project, actor=actor) in the
trusted host. Each reader supplies only consented Access records from local
state, is thread-safe, and declares local_only=True, a unique stable
monitor_host_id, monitor_project and monitor_actor. A reader with no accounts
returns an empty iterable. A reader without a current answer must raise.

Pass the result as account_source to create_command_center_http_server.
Readers keep their own credentials. No browser setting can add a reader.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import json
from typing import TYPE_CHECKING

from bootstrap.monitor_preferences import identity

if TYPE_CHECKING:
    from bootstrap.creator_connections import Access, AccountSource


def _digest(*fields):
    return hashlib.sha256(json.dumps(fields, separators=(",", ":")).encode()).hexdigest()


def _reader_id(reader, project, actor):
    if (not callable(reader) or isinstance(reader, ConnectorSources)
            or getattr(reader, "local_only", False) is not True):
        raise ValueError("Choose independent local account readers")
    context = identity(reader)
    if context is None or context[1:] != (project, actor):
        raise ValueError("Account readers must share the selected project and actor")
    return context[0]


@dataclass(frozen=True, slots=True, init=False, eq=False, repr=False)
class ConnectorSources:
    """An all-or-nothing host snapshot. Retain no account results or permissions."""

    monitor_project: str
    monitor_actor: str
    monitor_host_id: str
    _readers: tuple[tuple[str, AccountSource], ...]

    def __init__(self, *readers: AccountSource, project: str, actor: str):
        if not 1 <= len(readers) <= 32 or type(project) is not str or type(actor) is not str:
            raise ValueError("Choose 1 to 32 local readers for one project and actor")
        pairs = tuple((_reader_id(reader, project, actor), reader) for reader in readers)
        names = sorted(name for name, _ in pairs)
        if len(set(names)) != len(names):
            raise ValueError("Each local reader needs its own stable identity")
        object.__setattr__(self, "monitor_project", project)
        object.__setattr__(self, "monitor_actor", actor)
        object.__setattr__(self, "monitor_host_id", _digest("local-readers-v1", names, project, actor))
        object.__setattr__(self, "_readers", pairs)

    @property
    def count(self) -> int:
        return len(self._readers)

    @property
    def simulated(self) -> bool:
        """Keep a group containing any test reader separate from publishing."""
        return any(getattr(reader, "simulated", False) is True for _, reader in self._readers)

    @property
    def local_only(self) -> bool:
        try:
            return all(_reader_id(reader, self.monitor_project, self.monitor_actor) == name
                       for name, reader in self._readers)
        except Exception:
            return False

    def __call__(self) -> tuple[Access, ...]:
        from bootstrap.creator_connections import Access

        try:
            if not self.local_only:
                raise ValueError
            results = {}
            for name, reader in self._readers:
                if _reader_id(reader, self.monitor_project, self.monitor_actor) != name:
                    raise ValueError
                entries = reader()
                if isinstance(entries, (str, bytes, dict)):
                    raise ValueError
                for entry in entries:
                    if (len(results) >= 512 or type(entry) is not Access
                            or entry.actor != self.monitor_actor or entry.project != self.monitor_project):
                        raise ValueError
                    key = entry.provider, entry.account
                    # Expired and withdrawn records must participate in duplicate
                    # detection. Studio displays them only for saved destinations.
                    if key in results:
                        raise ValueError
                    revision = _digest(self.monitor_host_id, name, entry.revision)
                    results[key] = replace(entry, revision=revision)
            if not self.local_only:
                raise ValueError
            return tuple(results.values())
        except Exception:
            # Do not forward provider errors or partial results across the host boundary.
            raise ValueError("Local account reports are incomplete or inconsistent") from None
