"""Desktop YouTube channel discovery with opt-in session refresh."""
from __future__ import annotations

import base64
import hashlib
import os
import re
import secrets
import threading
import time
from urllib.parse import urlencode

_SCOPE = "https://www.googleapis.com/auth/youtube.readonly"
_REFRESH_INTERVAL = 15 * 60
_MANUAL_INTERVAL = 30
# Update this and the Studio prompt together when the YouTube notice changes.
NOTICE_REVISION = "youtube-2026-12-21"


class ChannelResponse(dict):
    """A parsed channel response from the built-in HTTPS transport."""


class YouTubeSignIn:
    def __init__(self, port: int, client_id: str, *, request, channel_ids):
        if (type(port) is not int or not 1 <= port <= 65535 or
                not re.fullmatch(r"[a-zA-Z0-9-]+\.apps\.googleusercontent\.com", client_id)):
            raise ValueError("Invalid desktop client configuration")
        self.client_id = client_id
        self.host = f"127.0.0.1:{port}"
        self.redirect = f"http://{self.host}/youtube-return"
        self.lock = threading.Lock()
        self._request = request
        self._channel_ids = channel_ids
        self._generation = 0
        self._reset()

    def _reset(self, *, monitor=False):
        self._generation += 1
        self._session_revision = secrets.token_hex(16)
        self._pending = None
        self._monitor = monitor
        self._channels = ()
        self._live_response = False
        self._valid_until = 0
        self._expires = None
        self._status = "idle"
        self._token = None
        self._last_refresh = 0
        self._checked_at = None
        self._refreshing = False

    def begin(self, *, monitor=False, privacy_accepted=False, notice_revision=None) -> str:
        # Acceptance applies to this sign-in only. Never infer it from prior sessions.
        if privacy_accepted is not True or type(notice_revision) is not str or notice_revision != NOTICE_REVISION:
            raise PermissionError("Review and agree to the current privacy notice before signing in.")
        if type(monitor) is not bool:
            raise ValueError("Explicit monitoring choice required")
        verifier = secrets.token_urlsafe(48)
        state = secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        with self.lock:
            self._reset(monitor=monitor)
            self._pending = (state, verifier, time.monotonic() + 300)
            self._status = "pending"
        return "https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(dict(
            client_id=self.client_id, redirect_uri=self.redirect, response_type="code", access_type="online",
            scope=_SCOPE, code_challenge=challenge, code_challenge_method="S256", state=state,
        ))

    def clear(self):
        with self.lock:
            self._reset()

    def _expire(self, now):
        if self._pending and now >= self._pending[2]:
            self._pending, self._status = None, "failed"
        if self._valid_until and now >= self._valid_until:
            self._token, self._channels, self._status = None, (), "expired"

    def _list_channels(self, generation, token, valid_until):
        origins = []

        def fetch(args):
            with self.lock:
                if generation != self._generation or time.monotonic() >= valid_until:
                    raise ValueError("Session ended")
            result = self._request(
                "youtube.googleapis.com", "/youtube/v3/channels?" + urlencode({**args, "mine": "true"}),
                headers={"Authorization": "Bearer " + token},
            )
            origins.append(type(result) is ChannelResponse)
            return dict(result) if type(result) is ChannelResponse else result

        ids = self._channel_ids(fetch)
        return ids, bool(origins) and all(origins) and getattr(self, "simulated", False) is not True

    def _finish_failed(self, generation):
        with self.lock:
            if generation == self._generation:
                self._status = "failed"
        return False

    def finish(self, host: str, query: dict) -> bool:
        states = query.get("state", [])
        with self.lock:
            if (host != self.host or not self._pending or len(states) != 1 or not states[0].isascii()
                    or not secrets.compare_digest(states[0], self._pending[0])):
                return False
            _, verifier, deadline = self._pending
            self._pending = None
            generation = self._generation
        codes = query.get("code", [])
        if time.monotonic() >= deadline or "error" in query or len(codes) != 1 or not 0 < len(codes[0]) <= 4096:
            return self._finish_failed(generation)
        try:
            fields = dict(code=codes[0], redirect_uri=self.redirect, client_id=self.client_id,
                          grant_type="authorization_code", code_verifier=verifier)
            if os.environ.get("COMPLIAHEAD_YOUTUBE_CLIENT_SECRET"):
                fields["client_secret"] = os.environ["COMPLIAHEAD_YOUTUBE_CLIENT_SECRET"]
            reply = self._request("oauth2.googleapis.com", "/token", body=urlencode(fields).encode(),
                                  headers={"Content-Type": "application/x-www-form-urlencoded"})
            lifetime = reply.get("expires_in")
            token = reply.get("access_token")
            if (reply.get("token_type") != "Bearer" or reply.get("scope") != _SCOPE
                    or type(lifetime) is not int or lifetime < 1 or type(token) is not str
                    or not token or not token.isascii() or not token.isprintable()):
                return self._finish_failed(generation)
            lifetime = min(lifetime, 3600)
            valid_until = time.monotonic() + lifetime
            expires = int(time.time() + lifetime)
            ids, live = self._list_channels(generation, token, valid_until)
        except Exception:
            return self._finish_failed(generation)
        with self.lock:
            now = time.monotonic()
            if generation != self._generation:
                return False
            if now >= valid_until:
                self._status = "expired"
                return False
            self._channels, self._valid_until = ids, valid_until
            self._live_response = live
            self._status = "listed" if ids else "empty"
            if self._monitor:
                self._token = token
                self._expires = expires
                self._last_refresh = now
                self._checked_at = int(time.time())
            return True

    def _monitor_status(self):
        status = "off"
        if self._monitor:
            status = {
                "pending": "pending",
                "listed": "active",
                "empty": "active",
                "expired": "expired",
                "failed": "unavailable",
            }[self._status]
        return dict(status=status, count=len(self._channels) if self._monitor else 0,
                    checked_at=self._checked_at, expires=self._expires)

    def monitor_status(self) -> dict:
        with self.lock:
            self._expire(time.monotonic())
            return self._monitor_status()

    def coverage(self, selected):
        """Describe an already monitored read session without exposing channel IDs."""
        with self.lock:
            self._expire(time.monotonic())
            result = self._monitor_status()
            if result["status"] == "active":
                actual = self._live_response and getattr(self, "simulated", False) is not True
                result.update(status="live" if actual else "simulated",
                              matched=len(set(selected).intersection(self._channels)))
            return result

    def refresh_monitor(self, *, force=False) -> dict:
        return self._refresh(force=force, selected=None)

    def workflow_context(self):
        """Bind an explicit grouped check to the same opted-in Studio session."""
        with self.lock:
            self._expire(time.monotonic())
            return self._session_revision, bool(self._monitor and self._token)

    def check_access(self, selected: frozenset[str], *, expected_session=None) -> dict:
        """Report only a fresh attempt for this call, never a previous success."""
        return self._refresh(force=True, selected=selected, expected_session=expected_session)

    def _refresh(self, *, force, selected, expected_session=None):
        with self.lock:
            if expected_session is not None and expected_session != self._session_revision:
                return dict(source="unavailable", status="unavailable")
            now = time.monotonic()
            self._expire(now)
            interval = _MANUAL_INTERVAL if force else _REFRESH_INTERVAL
            if self._token is None or self._refreshing or now < self._last_refresh + interval:
                if selected is not None:
                    status = self._monitor_status()["status"]
                    if self._token is not None:
                        status = "busy" if self._refreshing else "cooldown"
                    return dict(source="unavailable", status=status)
                return self._monitor_status()
            generation, token, valid_until = self._generation, self._token, self._valid_until
            self._refreshing = True
            self._last_refresh = now
        try:
            ids, live = self._list_channels(generation, token, valid_until)
        except Exception:
            ids = None
        with self.lock:
            self._expire(time.monotonic())
            if generation == self._generation:
                self._refreshing = False
                if self._token is not None:
                    self._channels = ids if ids is not None else ()
                    self._live_response = ids is not None and live
                    self._status = "failed" if ids is None else ("listed" if ids else "empty")
                    self._checked_at = int(time.time())
                    if selected is not None and ids is not None:
                        matches = len(selected.intersection(ids))
                        status = "empty" if not ids else "missing" if matches < len(selected) else "responded"
                        return dict(source="youtube_api" if live else "simulated", status=status,
                                    count=len(ids), selected=len(selected), matched=matches)
            if selected is not None:
                return dict(source="unavailable", status="unavailable")
            return self._monitor_status()

    def merge(self, snapshot: dict) -> None:
        with self.lock:
            self._expire(time.monotonic())
            snapshot["youtube"] = self._status
            known = {row["account"]: row for row in snapshot["accounts"] if row["provider"] == "youtube_studio"}
            for channel in self._channels:
                if channel not in known:
                    snapshot["accounts"].append(dict(provider="youtube_studio", account=channel,
                                                     status="discovered", saved=False))
                elif known[channel]["status"] == "saved":
                    known[channel]["status"] = "read_only"
