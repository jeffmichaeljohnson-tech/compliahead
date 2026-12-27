"""
Command Center Studio HTTP Transport (`apps/command_center/http_transport.py`).

Loopback-only threaded HTTP server wiring, static asset allowlist with explicit MIME types,
duplicate security header rejection, and the `compliahead studio` CLI launcher. Domain logic
lives in `apps/command_center/server.py` (`CommandCenterStudio`), which re-exports
`create_command_center_http_server` and `cli_launch_command_center`.
"""

from __future__ import annotations

import argparse
import json
import os
import select
import stat
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import TYPE_CHECKING

from apps.verification.loopback_http_guard import (
    BoundedThreadingHTTPServer,
    DUP_GUARDED_HEADERS,
    parse_bounded_content_length,
)

if TYPE_CHECKING:
    from apps.command_center.server import CommandCenterStudio
    from bootstrap.creator_connections import AccountSource

inferred_anger_or_yelling: bool = False

CSP_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; media-src 'self' blob:; connect-src 'self'; object-src 'none'; frame-ancestors 'self'; "
    "base-uri 'self'; form-action 'self'"
)
MAX_BODY_BYTES = 262_144
AUDITOR_MAX_BODY_BYTES = 8 * 1024 * 1024
LARGE_BODY_ROUTES = frozenset({"/api/auditor/verify-binder", "/api/sandbox/c2pa-media"})
_JS = "application/javascript; charset=utf-8"
_CSS = "text/css; charset=utf-8"
_HTML = "text/html; charset=utf-8"
STATIC_ROUTES: dict[str, tuple[str, str]] = {
    "/": ("os_layer.html", _HTML),
    "/index.html": ("index.html", _HTML),
    "/studio": ("index.html", _HTML),
    "/onboarding": ("index.html", _HTML),
    "/os-layer": ("os_layer.html", _HTML),
    "/widget/mcp-app": ("widget.html", _HTML),
    "/auditor": ("auditor.html", _HTML),
    "/surfaces": ("surfaces.html", _HTML),
    "/sandbox/c2pa-media": ("c2pa_sandbox.html", _HTML),
    "/static/cameraless.js": ("../../verification/mobile_pwa/cameraless.js", _JS),
    "/static/auditor.js": ("auditor.js", _JS),
    "/static/surfaces.js": ("surfaces.js", _JS),
    "/static/c2pa_sandbox.js": ("c2pa_sandbox.js", _JS),
    "/static/os_layer.css": ("os_layer.css", _CSS),
    "/static/os_layer.js": ("os_layer.js", _JS),
    "/static/compliance_launch.css": ("compliance_launch.css", _CSS),
    "/static/compliance_launch.js": ("compliance_launch.js", _JS),
    "/static/organizer_detail.js": ("organizer_detail.js", _JS),
    "/static/studio_wiring.js": ("studio_wiring.js", _JS),
    "/static/styles.css": ("styles.css", _CSS),
    "/static/sensor_sdk.js": ("sensor_sdk.js", _JS),
    "/static/app.js": ("app.js", _JS),
    "/static/connections.js": ("connections.js", _JS),
    "/static/credit_review.js": ("credit_review.js", _JS),
    "/static/credit_review.css": ("credit_review.css", _CSS),
    "/static/media_library.js": ("media_library.js", _JS),
    "/static/media_library.css": ("media_library.css", _CSS),
    "/static/launch_review.js": ("launch_review.js", _JS),
    "/static/launch_assistance.js": ("launch_assistance.js", _JS),
    "/static/launch_bundle.js": ("launch_bundle.js", _JS),
    "/static/media_changes.js": ("media_changes.js", _JS),
    "/static/media_progress.js": ("media_progress.js", _JS),
    "/static/media_corrections.js": ("media_corrections.js", _JS),
    "/static/creator_standards.js": ("creator_standards.js", _JS),
    "/static/processing_modes.js": ("processing_modes.js", _JS),
    "/static/platform_coverage.js": ("platform_coverage.js", _JS),
    "/static/policy_obligations.js": ("policy_obligations.js", _JS),
    "/static/jurisdiction_coverage.js": ("jurisdiction_coverage.js", _JS),
    "/static/launch_coordinator.js": ("launch_coordinator.js", _JS),
    "/static/audit_packet.js": ("audit_packet.js", _JS),
    "/static/creator_controls.css": ("creator_controls.css", _CSS),
    "/static/launch_review.css": ("launch_review.css", _CSS),
    "/static/connections.css": ("connections.css", _CSS),
    "/static/policy_review.js": ("policy_review.js", _JS),
    "/static/live_monitor.js": ("live_monitor.js", _JS),
    "/static/runtime_status.js": ("runtime_status.js", _JS),
    "/static/runtime_status.css": ("runtime_status.css", _CSS),
    "/static/setup_guide.css": ("setup_guide.css", _CSS),
    "/static/setup_guide.js": ("setup_guide.js", _JS),
    "/static/creator_setup.js": ("creator_setup.js", _JS),
    "/static/creator_setup.css": ("creator_setup.css", _CSS),
    "/static/creator_overview.js": ("creator_overview.js", _JS),
    "/static/creator_workflow.js": ("creator_workflow.js", _JS),
    "/static/creator_pilot.js": ("creator_pilot.js", _JS),
    "/static/creator_overview.css": ("creator_overview.css", _CSS),
    "/static/live_monitor.css": ("live_monitor.css", _CSS),
    "/static/review_actions.js": ("review_actions.js", _JS),
    "/static/review_actions.css": ("review_actions.css", _CSS),
    "/static/policy_sources.js": ("policy_sources.js", _JS),
    "/static/policy_sources.css": ("policy_sources.css", _CSS),
    "/static/policy_review.css": ("policy_review.css", _CSS),
    "/static/onboarding.js": ("onboarding.js", _JS),
    "/static/CompliAhead_Stage2_Offline_Auditor_Verifier.html": ("CompliAhead_Stage2_Offline_Auditor_Verifier.html", _HTML),
    "/static/offline_auditor_verifier.css": ("offline_auditor_verifier.css", _CSS),
    "/static/offline_auditor_verifier.js": ("offline_auditor_verifier.js", _JS),
    "/static/brand-tokens.css": ("brand-tokens.css", _CSS),
    "/static/compliahead-icon-transparent.svg": ("compliahead-icon-transparent.svg", "image/svg+xml"),
    "/static/compliahead-icon-monochrome-white.svg": ("compliahead-icon-monochrome-white.svg", "image/svg+xml"),
    "/static/compliahead-icon-monochrome-dark.svg": ("compliahead-icon-monochrome-dark.svg", "image/svg+xml"),
    "/favicon.ico": ("favicon.ico", "image/x-icon"),
    "/favicon-16.png": ("favicon-16.png", "image/png"),
    "/favicon-32.png": ("favicon-32.png", "image/png"),
    "/apple-touch-icon.png": ("apple-touch-icon-180.png", "image/png"),
    "/apple-touch-icon-180.png": ("apple-touch-icon-180.png", "image/png"),
    "/icon-192.png": ("icon-192.png", "image/png"),
    "/icon-512.png": ("icon-512.png", "image/png"),
    "/site.webmanifest": ("site.webmanifest", "application/manifest+json; charset=utf-8"),
}
_GUARDED_HEADERS = DUP_GUARDED_HEADERS


def create_command_center_http_server(
    host: str = "127.0.0.1", port: int = 8432, workspace_root: str | Path | None = None, bind_and_activate: bool = True,
    *, account_source: AccountSource | None = None, reuse_source=None,
    standard_host=None, processing_host=None,
) -> tuple[HTTPServer, "CommandCenterStudio"]:
    """Create loopback Threaded HTTPServer bound to CommandCenterStudio."""
    from apps.command_center.inchat_cards import normalize_webauthn_rp_id
    from apps.command_center.server import CommandCenterStudio

    studio = CommandCenterStudio(
        workspace_root=workspace_root, rp_id=normalize_webauthn_rp_id(host), origin=f"http://localhost:{port}",
        account_source=account_source, reuse_source=reuse_source,
        standard_host=standard_host, processing_host=processing_host,
    )

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return None

        def _handle(self, method: str) -> None:
            dup_hdrs = [h for h in _GUARDED_HEADERS if len(self.headers.get_all(h) or []) > 1]
            if self.headers.get_all("Transfer-Encoding"):
                code, out_hdrs, out_body = studio._safe_json({"error": "TRANSFER_ENCODING_NOT_SUPPORTED"}, 400)
            elif dup_hdrs:
                code, out_hdrs, out_body = studio._safe_json({"error": "DUPLICATE_SECURITY_HEADER_REJECTED"}, 400)
            else:
                hdrs = {k: v for k, v in self.headers.items()}
                limit = AUDITOR_MAX_BODY_BYTES if self.path.split("?", 1)[0] in LARGE_BODY_ROUTES else MAX_BODY_BYTES
                cl, cl_err = parse_bounded_content_length(self.headers, limit)
                if cl_err is not None:
                    err_code = 413 if cl_err.startswith("PAYLOAD_TOO_LARGE") else 400
                    code, out_hdrs, out_body = studio._safe_json({"error": cl_err}, err_code)
                else:
                    body = self.rfile.read(cl) if method == "POST" and cl > 0 else b""
                    code, out_hdrs, out_body = studio.dispatch_request(method, self.path, hdrs, body)
            if code >= 400:
                self.close_connection = True
            self.send_response(code)
            for hk, hv in out_hdrs.items():
                self.send_header(hk, hv)
            self.send_header("Content-Length", str(len(out_body)))
            self.end_headers()
            self.wfile.write(out_body)

        def do_GET(self) -> None:  # noqa: N802
            self._handle("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._handle("POST")

    class StudioServer(BoundedThreadingHTTPServer):
        def serve_forever(self, poll_interval=0.5):
            from apps.autopilot.live_monitor import studio_loop
            stopped = threading.Event()
            worker = threading.Thread(target=studio_loop, args=(studio, stopped), daemon=True,
                                      name="compliahead-studio-monitor")
            worker.start()
            try:
                super().serve_forever(poll_interval)
            finally:
                stopped.set()
                studio.connections.background.stop(forget=False)
                if studio.youtube is not None:
                    studio.youtube.clear()

    server = StudioServer((host, int(port)), _Handler, bind_and_activate=bind_and_activate)
    client_id = os.environ.get("COMPLIAHEAD_YOUTUBE_CLIENT_ID")
    if client_id and bind_and_activate and server.server_address[0] == "127.0.0.1":
        from bootstrap.creator_connections import YouTubeSignIn
        try:
            studio.youtube = YouTubeSignIn(server.server_address[1], client_id)
        except ValueError:
            server.server_close()
            raise
    return server, studio


def _piped_stdin_fd() -> int | None:
    """Return stdin fd only when stdin is a pipe (never a tty, `/dev/null`, regular file, or StringIO)."""
    try:
        if sys.stdin is None or sys.stdin.isatty():
            return None
        fd = sys.stdin.fileno()
        return fd if stat.S_ISFIFO(os.fstat(fd).st_mode) else None
    except (AttributeError, ValueError, OSError):
        return None


def _start_parent_pipe_watcher(srv: HTTPServer, stop_event: threading.Event) -> None:
    """Shut down `srv` when a piped stdin reaches EOF or parent PID becomes 1 (orphan reparenting)."""
    fd = _piped_stdin_fd()
    if fd is None:
        return

    def _watch() -> None:
        while not stop_event.is_set():
            if hasattr(os, "getppid") and os.getppid() == 1:
                break
            if os.name == "nt":
                try:
                    if not os.read(fd, 64):
                        break
                except OSError:
                    break
            else:
                try:
                    readable, _, _ = select.select([fd], [], [], 0.5)
                except (OSError, ValueError):
                    break
                if readable:
                    try:
                        if not os.read(fd, 64):
                            break
                    except OSError:
                        break
        if not stop_event.is_set():
            srv.shutdown()

    threading.Thread(target=_watch, name="compliahead-parent-eof-watch", daemon=True).start()


def _start_path(workspace: Path) -> str:
    """Open setup for a new project without changing the existing dashboard URL."""
    try:
        from apps.autopilot.workspace_scope import load_saved_autopilot_settings
        from bootstrap.runtime_status import project_scope
        if project_scope(workspace, load_saved_autopilot_settings(workspace)) != "unset":
            return "/"
    except (ImportError, OSError, ValueError, KeyError, TypeError, RecursionError):
        pass
    return "/onboarding"


def cli_launch_command_center(argv: list[str] | None = None) -> int:
    """CLI launcher for Command Center Studio (process-level umask is applied only here)."""
    from apps.command_center.inchat_cards import normalize_webauthn_rp_id
    from apps.command_center.server import CommandCenterStudio
    from bootstrap.cli_main import resolve_cli_workspace_root

    os.umask(0o077)
    parser = argparse.ArgumentParser(description="CompliAhead Command Center Studio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8432)
    parser.add_argument("--workspace", default="")
    parser.add_argument("--open-browser", action="store_true")
    parser.add_argument("--once-json", action="store_true")
    args = parser.parse_args(argv)

    ws_root = Path(args.workspace).resolve() if args.workspace else resolve_cli_workspace_root()
    rp_id, origin_url = normalize_webauthn_rp_id(args.host), f"http://localhost:{args.port}"
    if args.once_json:
        studio = CommandCenterStudio(workspace_root=ws_root, rp_id=rp_id, origin=origin_url)
        _, _, meta_b = studio.dispatch_request("GET", "/api/bootstrap-meta", {"Host": f"localhost:{args.port}"})
        _, _, read_b = studio.dispatch_request("GET", "/api/readiness-live", {"Host": f"localhost:{args.port}"})
        sys.stdout.write(
            json.dumps({"status": "HEALTHY", "bootstrap_meta": json.loads(meta_b), "readiness_live": json.loads(read_b)}, indent=2) + "\n"
        )
        return 0

    srv, studio = create_command_center_http_server(host=args.host, port=args.port, workspace_root=ws_root, bind_and_activate=True)
    target_url = f"http://localhost:{args.port}{_start_path(ws_root)}"
    sys.stdout.write(json.dumps({"status": "LISTENING", "url": target_url, "launch_nonce": studio.launch_nonce}) + "\n")
    sys.stdout.flush()
    if args.open_browser:
        webbrowser.open(target_url)
    stop_event = threading.Event()
    _start_parent_pipe_watcher(srv, stop_event)
    try:
        srv.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        return 0
    finally:
        stop_event.set()
        srv.server_close()
    return 0


__all__ = [
    "AUDITOR_MAX_BODY_BYTES",
    "CSP_POLICY",
    "LARGE_BODY_ROUTES",
    "MAX_BODY_BYTES",
    "STATIC_ROUTES",
    "cli_launch_command_center",
    "create_command_center_http_server",
]
