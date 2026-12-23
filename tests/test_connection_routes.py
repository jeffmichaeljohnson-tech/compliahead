"""Studio contract with a temporary workspace and synthetic provider host."""
import json
from hashlib import sha256
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.command_center.server import CommandCenterStudio
from bootstrap.attribution_library import AttributionLibrary
from bootstrap.creator_connections import Access
from bootstrap.release_assets import EvidenceStatus, RightsEvidence
from bootstrap.youtube_monitor import NOTICE_REVISION


class StudioConnectionsTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.channel = dict(provider="youtube_studio", account="sample-channel")
        self.source = Mock(return_value=[Access(**self.channel, project="sample", actor="test",
                                                revision="r1", expires=int(time.time()) + 300)])
        self.studio = CommandCenterStudio(self.root, account_source=self.source)
        self.headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                        "X-CompliAhead-CSRF": self.studio.csrf_token}
        self.digest = sha256(b"sample").hexdigest()
        self.record = dict(**self.channel, action="record", digest=self.digest,
                           status="ownership_declared", reference="", attribution="")

    def request(self, body=None, expected=200, **headers):
        method = "GET" if body is None else "POST"
        raw = b"" if body is None else json.dumps(body).encode()
        code, _, data = self.studio.dispatch_request(method, "/api/connections", self.headers | headers, raw)
        self.assertEqual(code, expected, data[:160])
        return json.loads(data)

    def test_github_requires_explicit_local_request_and_repository(self):
        body = dict(action="github_check", repository="sample/demo", authorized=True)
        with patch("apps.command_center.connection_routes._github_cli") as finder:
            self.request(body, 403, **{"X-CompliAhead-CSRF": ""})
            self.request(body, 403, **{"Sec-Fetch-Site": "cross-site"})
            self.request(body | {"authorized": 1}, 400)
            self.request(body | {"permission": "write"}, 400)
            for invalid in ("", "../path", "x/..", "x/a/b", "https://example.test", "x/y?q", "x/%2e", "--x/y", None):
                self.request(body | {"repository": invalid}, 400)
            finder.assert_not_called()
            finder.return_value = None
            self.assertEqual(self.request(body), {"status": "cli_missing"})

    def test_github_confirmed_read_is_ephemeral_and_distinguishes_public(self):
        import subprocess
        body = dict(action="github_check", repository="Sample/demo", authorized=True)
        for private in (True, False):
            with patch("apps.command_center.connection_routes._github_cli", return_value=self.root / "gh"), \
                    patch("apps.command_center.connection_routes.subprocess.run") as run:
                run.side_effect = [subprocess.CompletedProcess([], 0, json.dumps(value).encode())
                                   for value in (123, dict(full_name="sample/demo", private=private), True)]
                result = self.request(body)
                self.assertEqual(set(result), {"status", "checked_at"})
                self.assertEqual(result["status"], "private_read" if private else "public_read")
                self.assertEqual(run.call_count, 3)
                for call, endpoint in zip(run.call_args_list,
                        ("user", "repos/Sample/demo", "repos/Sample/demo/branches?per_page=1")):
                    self.assertEqual(call.args[0][1:7], ["api", "--hostname", "github.com", "--method", "GET", endpoint])
                    self.assertFalse({"GH_TOKEN", "GITHUB_TOKEN", "GH_DEBUG", "GH_HOST"} & call.kwargs["env"].keys())
                    self.assertEqual(call.kwargs["stderr"], subprocess.DEVNULL)
            self.assertFalse(self.studio.connections.selections())

    def test_github_unconfirmed_does_not_disclose_diagnostics(self):
        from subprocess import TimeoutExpired
        body = dict(action="github_check", repository="sample/demo", authorized=True)
        info = dict(full_name="sample/demo", private=True)
        for responses, status in (
            ([None], "sign_in_unconfirmed"), ([True], "sign_in_unconfirmed"),
            ([1, None], "repository_unconfirmed"),
            ([1, info | dict(full_name="sample/other")], "repository_unconfirmed"),
            ([1, info, None], "read_unconfirmed"), ([1, info, "true"], "read_unconfirmed"),
            ([1, info, TimeoutExpired("detail", 8)], "unavailable"),
        ):
            with patch("apps.command_center.connection_routes._github_cli", return_value=self.root / "gh"), \
                    patch("apps.command_center.connection_routes._github_read", side_effect=responses):
                self.assertEqual(self.request(body), {"status": status})

    def test_discover_select_refresh_disconnect_and_reload(self):
        self.assertEqual(self.request()["accounts"][0]["status"], "discovered")
        added = self.request(dict(action="add", **self.channel))
        self.assertEqual(added["accounts"][0]["status"], "read_only")
        self.source.side_effect = TimeoutError("internal details")
        state = self.request()
        self.assertNotIn("internal details", str(state))
        self.assertEqual(state["discovery"], "unavailable")
        self.assertEqual(state["accounts"][0]["status"], "saved")
        self.studio = CommandCenterStudio(self.root)
        self.headers["X-CompliAhead-CSRF"] = self.studio.csrf_token
        self.assertTrue(self.request()["accounts"][0]["saved"])
        self.assertEqual(self.request(dict(action="disconnect", **self.channel))["accounts"], [])

    def test_background_checks_are_local_authorized_and_stoppable(self):
        self.source.local_only = True
        state = self.request(dict(action="add", **self.channel))["background"]
        self.assertTrue(state["available"])
        action = dict(action="background_start", revision=state["revision"], authorized=True)
        self.request(action, 403, **{"X-CompliAhead-CSRF": ""})
        self.request(action | {"authorized": 1}, 400)
        self.request(action | {"extra": True}, 400)
        self.assertTrue(self.request(action)["background"]["enabled"])
        self.source.reset_mock()
        self.assertFalse(self.request(dict(action="background_stop"))["background"]["enabled"])
        self.source.assert_not_called()
        self.request(action, 400)

    def test_quiet_permission_refresh_is_read_only_and_minimal(self):
        path = "/api/connections?view=health"
        self.request(dict(action="add", **self.channel))
        self.request(self.record)
        self.source.return_value.append(Access("linkedin", "another", "sample", "test", "r2",
                                               int(time.time()) + 300))
        code, headers, raw = self.studio.dispatch_request("GET", path, self.headers, b"")
        self.assertEqual(code, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        state = json.loads(raw)
        self.assertNotIn("providers", state)
        self.assertNotIn("evidence", state)
        self.assertNotIn(b"another", raw)
        self.assertEqual(len(state["accounts"]), 1)
        self.assertEqual(state["accounts"][0]["health"], "read_only")
        self.assertEqual(self.studio.dispatch_request("GET", path,
                         self.headers | {"Sec-Fetch-Site": "cross-site"}, b"")[0], 403)
        self.source.side_effect = TimeoutError("private host details")
        code, _, raw = self.studio.dispatch_request("GET", path, self.headers, b"")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["accounts"][0]["health"], "unavailable")
        self.assertNotIn(b"private host details", raw)

    def test_local_browser_cannot_assign_permissions_or_modify_trusted_records(self):
        action = dict(action="add", **self.channel)
        self.request(action, 403, **{"X-CompliAhead-CSRF": ""})
        self.request(None, 403, **{"Sec-Fetch-Site": "cross-site"})
        self.request(action | {"permission": "publish"}, 400)
        self.request(self.record, 400)
        self.assertFalse(self.studio.connections.selections())
        self.request(action)
        for change in (dict(origin="trusted"), dict(status="conflict"), dict(data="bytes"), dict(digest="bad"),
                       dict(status="licensed"), dict(expires_at=False), dict(expires_at="2000-01-01")):
            self.request(self.record | change, 400)
        trusted = RightsEvidence(EvidenceStatus.CONFLICT, "review", account=self.channel["account"],
                                 destination=self.channel["provider"], asset_sha256=self.digest)
        library = AttributionLibrary(self.root)
        library.record(trusted)
        self.request(dict(action="withdraw", id=trusted.fingerprint()), 400)
        self.request(self.record)
        self.assertIn(trusted, library.index().records)

    def test_credit_text_and_withdrawal(self):
        self.request(dict(action="add", **self.channel))
        text = "Sample audio\nExact wording & special characters"
        request = self.record | dict(status="licensed", reference="sample agreement", attribution=text)
        for _ in range(2):
            saved = self.request(request)["evidence"]
            self.assertEqual(len(saved), 1)
            self.assertEqual(saved[0]["attribution"], text)
            self.assertEqual(saved[0]["status"], "unresolved")
        record = self.request(self.record)["evidence"]
        self.assertEqual(len(record), 2)
        remaining = self.request(dict(action="withdraw", id=saved[0]["id"]))["evidence"]
        self.assertEqual(remaining[0]["status"], "ownership_declared")
        self.request(dict(action="withdraw", id=saved[0]["id"]), 400)
        self.assertEqual(len(self.request()["evidence"]), 1)

    def test_read_only_youtube_flow_requires_single_use_state_and_keeps_no_credentials(self):
        from urllib.parse import parse_qs, urlencode, urlsplit
        import secrets
        from unittest.mock import patch
        from bootstrap.creator_connections import YouTubeSignIn
        self.source.return_value = ()
        self.request({"action": "youtube_start"}, 400)
        self.studio.youtube = YouTubeSignIn(8430, "test.apps.googleusercontent.com")
        start = dict(action="youtube_start", privacy_accepted=True, notice_revision=NOTICE_REVISION)
        self.request(start, 403, **{"X-CompliAhead-CSRF": ""})
        self.request({"action": "youtube_start"}, 403)
        self.request(start | dict(monitor=True), 400)
        self.request(start | dict(privacy_accepted=1), 403)
        self.request(start | dict(notice_revision="old"), 403)
        self.assertEqual(self.request()["youtube"], "idle")
        url = self.request(start)["url"]
        args = parse_qs(urlsplit(url).query)
        self.assertFalse({"notice_revision", "privacy_accepted"}.intersection(args))
        self.assertEqual(args["scope"], ["https://www.googleapis.com/auth/youtube.readonly"])
        self.assertEqual(args["code_challenge_method"], ["S256"])
        self.assertEqual(args["redirect_uri"], ["http://127.0.0.1:8430/youtube-return"])
        self.assertNotIn("code_verifier", args)
        self.assertNotIn("client_secret", args)

        def callback(state, host="127.0.0.1:8430"):
            path = "/youtube-return?" + urlencode(dict(state=state, code=secrets.token_urlsafe()))
            headers = {"Host": host, "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate"}
            code, response_headers, body = self.studio.dispatch_request("GET", path, headers)
            self.assertEqual(code, 303)
            self.assertEqual(response_headers["Referrer-Policy"], "no-referrer")
            self.assertEqual(response_headers["Location"], "/studio?tab=readiness#creator-connections")
            self.assertFalse(body)

        state = args["state"][0]
        with patch("bootstrap.creator_connections._google_json") as api:
            callback(secrets.token_urlsafe())
            callback(state, "localhost:8430")
            api.assert_not_called()
            api.side_effect = [dict(access_token=secrets.token_urlsafe(), scope=args["scope"][0],
                                    token_type="Bearer", expires_in=300), {"items": [{"id": "sample-channel"}]}]
            callback(state)
            callback(state)
            self.assertEqual(api.call_count, 2)
            self.assertEqual(api.call_args.args[0], "youtube.googleapis.com")
            self.assertIn("mine=true", api.call_args.args[1])
            self.assertNotIn("access_token", api.call_args.args[1])
            self.assertEqual(self.request()["youtube"], "listed")
            self.assertFalse(self.studio.connections.selections())
            row = self.request(dict(action="add", **self.channel))["accounts"][0]
            self.assertEqual(row["status"], "read_only")
            self.assertEqual(self.request(dict(action="youtube_clear"))["accounts"][0]["status"], "saved")
            self.request({"action": "youtube_start"}, 403)
            self.assertEqual(self.request()["youtube"], "idle")
            self.assertFalse(any("access_token" in f.read_text() for f in self.root.rglob("*") if f.is_file()))

    def test_sign_in_cancellation_timeout_and_wrong_scope(self):
        from urllib.parse import parse_qs, urlsplit
        import secrets
        from unittest.mock import patch
        from bootstrap.creator_connections import YouTubeSignIn
        auth = YouTubeSignIn(8430, "test.apps.googleusercontent.com")

        def query():
            url = auth.begin(privacy_accepted=True, notice_revision=NOTICE_REVISION)
            state = parse_qs(urlsplit(url).query)["state"]
            return dict(state=state, code=[secrets.token_urlsafe()])

        with patch("bootstrap.creator_connections._google_json") as api:
            invalid = query()
            auth.clear()
            self.assertFalse(auth.finish(auth.host, invalid))
            self.assertFalse(auth.finish(auth.host, dict(query(), error=["denied"])))
            invalid = query()
            with patch("bootstrap.creator_connections.time.monotonic", return_value=float("inf")):
                self.assertFalse(auth.finish(auth.host, invalid))
            api.assert_not_called()
            api.return_value = dict(access_token=secrets.token_urlsafe(), token_type="Bearer",
                                    expires_in=300, scope="unrelated")
            self.assertFalse(auth.finish(auth.host, query()))
            self.assertEqual(api.call_count, 1)
