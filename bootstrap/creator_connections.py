"""Workspace destinations. Only the host can supply an authorized account snapshot."""
from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass, replace
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import stat
import threading
import time
from typing import Callable, Iterable
from urllib.parse import urlsplit
import uuid

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic
from bootstrap.connection_health import ConnectionHealth
from bootstrap.connection_discovery import AccountChoices
from bootstrap.connector_sources import ConnectorSources
from bootstrap.destination_monitor import DestinationMonitor
from bootstrap.fs_file_lock import exclusive_file_lock, workspace_rlock
from bootstrap.release_decision import DestinationGrant, Release
from bootstrap.youtube_monitor import ChannelResponse, YouTubeSignIn as _YouTubeSignIn
from platforms import SUPPORTED_AGENT_ECOSYSTEMS, SUPPORTED_MARKETPLACES, SUPPORTED_PARTNER_OEMS

# A catalog entry is a place to keep track of an account. Only a route with a
# matching host grant can be used for a connected release.
_NAMES = {
    "website": "Website", "youtube_studio": "YouTube", "tiktok_direct_post": "TikTok",
    "instagram": "Instagram", "facebook": "Facebook", "linkedin": "LinkedIn",
    "x": "X", "threads": "Threads", "pinterest": "Pinterest", "bluesky": "Bluesky",
    "openai_gpt_and_agents_sdk": "OpenAI / ChatGPT", "github_actions": "GitHub Actions",
    "shopify_app": "Shopify", "huggingface_hub": "Hugging Face Hub",
}
for _key in (*SUPPORTED_MARKETPLACES, *SUPPORTED_AGENT_ECOSYSTEMS, *SUPPORTED_PARTNER_OEMS, "other"):
    _NAMES.setdefault(_key, _key.replace("_", " ").title())

ROUTES = {key: "reference" for key in _NAMES}
ROUTES.update(website="website", youtube_studio="video", tiktok_direct_post="video",
              facebook="video", linkedin="video", threads="video", pinterest="video")
_CREDENTIAL = re.compile(r"^(?:sk-|gh[pousr]_|xox[baprs]-|eyJ[A-Za-z0-9_-]+\.|AKIA|ya29\.)", re.I)


def catalog() -> list[dict]:
    return [dict(id=key, label=name, route=ROUTES[key]) for key, name in _NAMES.items()]


def identifier(provider: str, account: str) -> tuple[str, str]:
    if type(provider) is not str or provider not in ROUTES or type(account) is not str:
        raise ValueError("Invalid provider or account")
    account = account.strip()
    if not account or len(account) > 253 or not account.isascii() or not account.isprintable():
        raise ValueError("Invalid account")
    if provider == "website":
        parsed = urlsplit(account if "://" in account else "https://" + account)
        host = parsed.hostname or ""
        if (parsed.scheme != "https" or parsed.netloc.lower() != host or parsed.path not in ("", "/")
                or "?" in account or "#" in account or "." not in host or len(host) > 253
                or not host.rsplit(".", 1)[1].isalpha()
                or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                       for part in host.split("."))):
            raise ValueError("Enter an HTTPS site origin")
        return provider, "https://" + host
    if _CREDENTIAL.match(account) or not re.fullmatch(r"@?[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}", account):
        raise ValueError("Enter the account identifier only")
    return provider, account


@dataclass(frozen=True)
class Access:
    """The authenticated host supplies only selected, consented, workspace-local identities."""
    provider: str
    account: str
    project: str
    actor: str
    revision: str
    expires: int
    permission: str = "read"
    audiences: frozenset[str] = frozenset()
    visibilities: frozenset[str] = frozenset()

    def __post_init__(self):
        if (identifier(self.provider, self.account) != (self.provider, self.account)
                or type(self.expires) is not int or self.permission not in ("read", "publish", "revoked")
                or not all(type(v) is str and v.strip() for v in (self.actor, self.project, self.revision))
                or any(type(s) is not frozenset or not all(type(v) is str and v.strip() for v in s)
                       for s in (self.audiences, self.visibilities))
                or not self.visibilities <= {"private", "public", "unlisted"}
                or self.permission == "publish" and (not self.audiences or not self.visibilities
                                                     or ROUTES[self.provider] == "reference")):
            raise ValueError("Invalid host account")


AccountSource = Callable[[], Iterable[Access]]


def youtube_channels(list_channels: Callable, *, project: str, actor: str,
                     revision: str, expires: int) -> tuple[Access, ...]:
    """Use an already authorized YouTube channels().list callable with read access.

    The caller owns the OAuth session. No credentials or channel descriptions
    are returned. A channel listing can never establish publishing permission.
    """
    if type(expires) is not int or expires <= time.time():
        raise PermissionError("Session expired")
    ids = _channel_ids(lambda args: list_channels(**args).execute())
    return tuple(Access("youtube_studio", channel, project, actor, revision, expires) for channel in ids)


def _channel_ids(fetch: Callable[[dict], dict]) -> tuple[str, ...]:
    rows, seen = [], set()
    args = dict(part="id", mine=True, maxResults=50, fields="items(id),nextPageToken")
    for _ in range(10):
        response = fetch(args)
        if type(response) is not dict or type(response.get("items")) is not list or len(response["items"]) > 50:
            raise ValueError("Incomplete channel list")
        for item in response["items"]:
            if type(item) is not dict or type(item.get("id")) is not str:
                raise ValueError("Missing channel ID")
            channel = identifier("youtube_studio", item["id"])[1]
            if channel in rows:
                raise ValueError("Ambiguous channel ID")
            rows.append(channel)
        page = response.get("nextPageToken")
        if page is None:
            return tuple(rows)
        if type(page) is not str or not page or page in seen or len(page) > 1024:
            break
        seen.add(page)
        args["pageToken"] = page
    raise ValueError("Incomplete channel list")


class CreatorConnections:
    """Store local selections separately from short-lived host permissions."""

    def __init__(self, root: Path, source: AccountSource | None = None, *, reuse_source=None):
        self.root = Path(root).absolute()
        self.source = source
        self.reuse_source = reuse_source
        self.path = self.root / ".nomos42_data" / "creator" / "destinations.json"
        self._health = ConnectionHealth()
        self._snapshot_lock = threading.Lock()
        self.choices = AccountChoices()
        self.background = DestinationMonitor(self, ROUTES)

    def selections(self) -> dict[tuple[str, str], str]:
        verify_no_symlink_ancestors(self.path)
        try:
            info = self.path.lstat()
        except FileNotFoundError:
            return {}
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 262144:
            raise ValueError("Invalid destination store")
        with os.fdopen(os.open(self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)), "rb") as file:
            if not os.path.samestat(info, os.fstat(file.fileno())):
                raise ValueError("Destination store changed")
            rows = json.loads(file.read(262145))
        if type(rows) is not list or len(rows) > 512:
            raise ValueError("Invalid destination list")
        result = {}
        for row in rows:
            if type(row) is not list or len(row) != 3 or type(row[2]) is not str:
                raise ValueError("Invalid destination entry")
            key = identifier(*row[:2])
            if list(key) != row[:2] or key in result or not re.fullmatch("[0-9a-f]{32}", row[2]):
                raise ValueError("Invalid destination revision")
            result[key] = row[2]
        return result

    def select(self, provider: str, account: str, *, enabled: bool) -> None:
        key = identifier(provider, account)
        if type(enabled) is not bool:
            raise ValueError("Explicit choice required")
        def selected(current):
            if enabled and key not in current:
                current[key] = uuid.uuid4().hex
            elif not enabled:
                current.pop(key, None)
        self._change_selections(selected)

    def _change_selections(self, change):
        """Serialize a validated selection change and replace the entire set once."""
        lock = self.path.with_suffix(".lock")
        with workspace_rlock(self.root, "creator-connections"), ExitStack() as stack:
            verify_no_symlink_ancestors(lock)
            if os.name == "nt":
                from bootstrap.windows_storage import creator_directory
                stack.enter_context(creator_directory(self.root, create=True))
            else:
                lock.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            verify_no_symlink_ancestors(lock)
            with exclusive_file_lock(lock) as fd:
                if os.fstat(fd).st_nlink != 1:
                    raise ValueError("Invalid lock")
                current = self.selections()
                previous = current.copy()
                change(current)
                if len(current) > 512:
                    raise ValueError("Destination limit reached")
                if current == previous:
                    return
                rows = [[*k, v] for k, v in sorted(current.items())]
                write_regular_file_atomic(self.path, json.dumps(rows), root_boundary=self.root)

    @staticmethod
    def host_entries(source: AccountSource | None) -> dict[tuple[str, str], Access]:
        result = {}
        if source is not None:
            simulated = getattr(source, "simulated", False) is True
            entries = source()
            if isinstance(entries, (str, bytes, dict)):
                raise ValueError("Expected account records")
            for i, entry in enumerate(entries):
                if i >= 512 or type(entry) is not Access:
                    raise ValueError("Invalid host response")
                key = (entry.provider, entry.account)
                if key in result:
                    raise ValueError("Ambiguous host account")
                if simulated and entry.permission == "publish":
                    entry = replace(entry, permission="read", audiences=frozenset(), visibilities=frozenset())
                result[key] = entry
            if simulated != (getattr(source, "simulated", False) is True):
                raise ValueError("Account source changed")
        return result

    def _live(self) -> dict[tuple[str, str], Access]:
        source = self.source
        result = self.host_entries(source)
        if self.source is not source:
            raise ValueError("Account source changed")
        now = time.time()
        return {key: entry for key, entry in result.items() if entry.expires > now and entry.permission != "revoked"}

    def snapshot(self, *, health_only=False) -> dict:
        with self._snapshot_lock:
            return self._snapshot(health_only)

    def _snapshot(self, health_only):
        saved = self.selections()
        source = self.source
        state = "available" if source is not None else "local_only"
        try:
            entries = self.host_entries(source) if saved or not health_only else {}
            if self.source is not source:
                raise ValueError("Account source changed")
        except Exception:
            entries, state = {}, "unavailable"
        if self.selections() != saved:
            raise ValueError("Refresh selection")
        now = time.time()
        live = {k: v for k, v in entries.items() if v.expires > now and v.permission != "revoked"}
        health = self._health.compare(saved, entries, state, now)
        rows = []
        for key in sorted(set(saved) if health_only else set(live) | set(saved)):
            if key not in saved:
                status = "discovered"
            elif key not in live:
                status = "saved"
            else:
                status = "available" if live[key].permission == "publish" else "read_only"
            rows.append(dict(provider=key[0], account=key[1], saved=key in saved, status=status, **health.get(key, {})))
            if status == "discovered":
                rows[-1].update(choice=self.choices.option(live[key]), access=live[key].permission)
        result = dict(accounts=rows, discovery=state, checked_at=int(now))
        if state == "available" and getattr(source, "simulated", False) is True:
            result["simulated"] = True
        if type(source) is ConnectorSources and self.source is source:
            result["connector_count"] = source.count
        if not health_only:
            result["providers"] = catalog()
        return result

    def grant(self, release: Release, actor: str) -> DestinationGrant | None:
        """Resolve a fresh permission. Never promote a saved selection to a grant."""
        key = (release.destination, release.account)
        local = self.selections().get(key)
        if not local or ROUTES[key[0]] != release.route:
            return None
        entry = self._live().get(key)
        if (entry is None or entry.permission != "publish" or entry.actor != actor
                or entry.project != release.project or release.audience not in entry.audiences
                or release.visibility not in entry.visibilities or self.selections().get(key) != local):
            return None
        revision = hashlib.sha256(json.dumps([local, entry.revision]).encode()).hexdigest()
        return DestinationGrant(release.destination, release.project, actor, release.route, release.account,
                                release.audience, release.visibility, "publish", revision, entry.expires)


def _google_json(host: str, path: str, *, body: bytes | None = None, headers: dict) -> dict:
    """Fixed HTTPS origins, bounded responses and no redirects or proxy forwarding."""
    if host not in ("oauth2.googleapis.com", "youtube.googleapis.com"):
        raise ValueError("Unexpected provider")
    client = http.client.HTTPSConnection(host, timeout=10)
    try:
        client.request("POST" if body is not None else "GET", path, body=body, headers=headers)
        reply = client.getresponse()
        if reply.status != 200:
            raise ValueError("Provider declined request")
        raw = reply.read(65537)
        if len(raw) > 65536:
            raise ValueError("Unexpected response size")
        result = json.loads(raw)
        if type(result) is not dict:
            raise ValueError("Unexpected provider response")
        return ChannelResponse(result) if host == "youtube.googleapis.com" else result
    finally:
        client.close()


class YouTubeSignIn(_YouTubeSignIn):
    def __init__(self, port: int, client_id: str):
        def request(*args, **kwargs):
            return _google_json(*args, **kwargs)

        super().__init__(port, client_id, request=request, channel_ids=_channel_ids)
