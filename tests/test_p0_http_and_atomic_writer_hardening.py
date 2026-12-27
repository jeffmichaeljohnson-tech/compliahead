"""Regression tests for Pillar 1 HTTP framing, non-ASCII auth headers, and atomic file primitives."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.verification.loopback_http_guard import (  # noqa: E402
    LoopbackHttpSecurityGuard,
    check_json_nesting_depth,
    constant_time_str_equal,
    parse_bounded_content_length,
)
from bootstrap.fs_atomic_writer import _win32_atomic_replace, read_regular_file_bytes  # noqa: E402

inferred_anger_or_yelling: bool = False


class TestP0HttpAndAtomicWriterHardening(unittest.TestCase):
    def test_non_ascii_csrf_and_bearer_headers_do_not_raise_type_error(self) -> None:
        v_csrf = LoopbackHttpSecurityGuard.validate_request(
            "POST",
            {"Host": "localhost:8430", "X-CompliAhead-CSRF": "caf\xe9"},
            expected_csrf_token="secret-csrf",
            csrf_header_name="x-compliahead-csrf",
        )
        self.assertEqual(v_csrf.status_code, 403)
        self.assertEqual(v_csrf.message, "CSRF_TOKEN_MISMATCH")

        v_bearer = LoopbackHttpSecurityGuard.validate_request(
            "GET",
            {"Host": "localhost:8430", "Authorization": "Bearer caf\xe9"},
            expected_bearer_token="secret-bearer",
        )
        self.assertEqual(v_bearer.status_code, 401)
        self.assertEqual(v_bearer.message, "UNAUTHORIZED_BEARER_TOKEN")
        self.assertTrue(constant_time_str_equal("caf\xe9", "caf\xe9"))
        self.assertFalse(constant_time_str_equal("caf\xe9", "cafe"))

    def test_oversized_content_length_digits_rejected_without_value_error(self) -> None:
        huge = "9" * 5000
        v = LoopbackHttpSecurityGuard.validate_request(
            "POST",
            {"Host": "localhost:8430", "Content-Length": huge},
            max_body_bytes=1024,
        )
        self.assertEqual(v.status_code, 400)
        self.assertEqual(v.message, "INVALID_CONTENT_LENGTH_HEADER")

        cl, err = parse_bounded_content_length({"Content-Length": huge}, 1024)
        self.assertEqual((cl, err), (0, "INVALID_CONTENT_LENGTH"))

        cl_ok, err_ok = parse_bounded_content_length({"Content-Length": "42"}, 1024)
        self.assertEqual((cl_ok, err_ok), (42, None))

        cl_neg, err_neg = parse_bounded_content_length({"Content-Length": "-1"}, 1024)
        self.assertEqual((cl_neg, err_neg), (0, "NEGATIVE_CONTENT_LENGTH"))

    def test_check_json_nesting_depth_is_iterative(self) -> None:
        deep: list = []
        cur = deep
        for _ in range(70):
            nxt: list = []
            cur.append(nxt)
            cur = nxt
        self.assertFalse(check_json_nesting_depth(deep, max_depth=64))
        self.assertTrue(check_json_nesting_depth({"a": [{"b": 1}]}, max_depth=64))

    def test_write_regular_file_atomic_retries_transient_win32_sharing_violation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td).resolve()
            tmp = ws / "state.json.tmp"
            target = ws / "state.json"
            tmp.write_bytes(b'{"ok": true}\n')
            real_replace = os.replace
            calls = {"n": 0}

            def flaky_replace(src: Path, dst: Path) -> None:
                calls["n"] += 1
                if calls["n"] == 1:
                    err = PermissionError("sharing violation")
                    err.winerror = 32  # type: ignore[attr-defined]
                    raise err
                real_replace(src, dst)

            with (
                mock.patch("bootstrap.fs_atomic_writer.os.replace", side_effect=flaky_replace),
                mock.patch("bootstrap.fs_atomic_writer.time.sleep", return_value=None),
            ):
                _win32_atomic_replace(tmp, target, ws)

            self.assertEqual(calls["n"], 2)
            self.assertEqual(read_regular_file_bytes(target, max_bytes=64, boundary=ws), b'{"ok": true}\n')

    def test_rest_gateway_rejects_oversized_content_length_without_reading_body(self) -> None:
        import http.client
        import secrets
        import threading
        from platforms.agent_ecosystems.rest_openapi_gateway import DualModeOpenApiMcpGateway

        with tempfile.TemporaryDirectory() as td:
            tok = secrets.token_urlsafe(16)
            gw = DualModeOpenApiMcpGateway(workspace_root=Path(td).resolve(), bearer_token=tok)
            srv = gw.create_loopback_http_server(port=0)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                for method, path, hdrs, want in (
                    ("POST", "/v1/scan", {"Content-Length": "5000000"}, 413),
                    ("GET", "/v1/health", {"Content-Length": "5000000"}, 400),
                    ("POST", "/v1/verify-binder", {"Host": "evil.test", "Authorization": f"Bearer {tok}", "Content-Length": "300000"}, 403),
                ):
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                    try:
                        conn.putrequest(method, path, skip_host=("Host" in hdrs))
                        for hk, hv in hdrs.items():
                            conn.putheader(hk, hv)
                        conn.endheaders()
                        resp = conn.getresponse()
                        body = resp.read()
                    finally:
                        conn.close()
                    self.assertEqual(resp.status, want, (method, path, body))
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=2)

    def test_read_regular_file_bytes_enforces_size_and_symlink_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td).resolve()
            big = ws / "big.txt"
            big.write_bytes(b"x" * 100)
            with self.assertRaises(ValueError):
                read_regular_file_bytes(big, max_bytes=64, boundary=ws)

            if os.name != "nt":
                sym = ws / "link.txt"
                sym.symlink_to(big)
                with self.assertRaises(PermissionError):
                    read_regular_file_bytes(sym, max_bytes=200, boundary=ws)


if __name__ == "__main__":
    unittest.main()
