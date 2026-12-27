"""Telegram Mini-App static & `/v1/telegram-*` HTTP bridge for `remote_mcp_apps_server.py`.

Lazy-imports `rest_openapi_gateway` to avoid circular imports when `mcp.nomos_mcp_server` initializes.
"""

from __future__ import annotations

import os
import stat
import threading
from typing import Any

inferred_anger_or_yelling: bool = False
_TG_LOCK = threading.RLock()


def _gw_mod() -> Any:
    from platforms.agent_ecosystems import rest_openapi_gateway as mod
    return mod


def _allowed_telegram_ids_from_env() -> tuple[int, ...]:
    raw = os.environ.get("COMPLIAHEAD_TELEGRAM_ALLOWED_USER_IDS", "")
    ids: list[int] = []
    for part in raw.split(","):
        tok = part.strip()
        if tok.isdigit():
            ids.append(int(tok))
    return tuple(ids)


def get_or_create_telegram_gateway(gw: Any) -> Any:
    """Lazily attach a `DualModeOpenApiMcpGateway` sharing `gw.workspace_root`, `gw.master_token`, and `gw.ledger`."""
    with _TG_LOCK:
        tg = getattr(gw, "_telegram_gw", None)
        if tg is None:
            tg = _gw_mod().DualModeOpenApiMcpGateway(
                workspace_root=gw.workspace_root,
                bearer_token=gw.master_token,
                allowed_telegram_user_ids=_allowed_telegram_ids_from_env(),
            )
            tg.ledger = gw.ledger
            gw._telegram_gw = tg
        return tg


def _read_regular_static(filename: str) -> bytes | None:
    path = _gw_mod()._STATIC_DIR / filename
    try:
        st = path.lstat()
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size > 131_072:
        return None
    return path.read_bytes()


def handle_telegram_get(handler: Any, gw: Any, route: str, path_with_query: str) -> bool:
    """Serve Telegram Mini-App static assets and `GET /v1/telegram-ticket`. Returns True if handled."""
    if route in ("/telegram_mini_app.html", "/telegram_mini_app.css", "/telegram_mini_app.js"):
        mod = _gw_mod()
        fname, ctype = mod._MINI_APP_STATIC[route]
        data = _read_regular_static(fname)
        if data is None:
            handler._send_json(404, {"error": f"ASSET_NOT_FOUND:{route}"})
        else:
            handler._send_data(200, ctype, data, csp=mod._MINI_APP_CSP)
        return True
    if route == "/v1/telegram-ticket":
        tg = get_or_create_telegram_gateway(gw)
        code, obj = tg.dispatch_rest_request(
            "GET",
            path_with_query,
            auth_header=handler._auth_header(),
            telegram_init_data=str(handler.headers.get("X-Telegram-Init-Data", "") or ""),
        )
        handler._send_json(code, obj)
        return True
    return False


def handle_telegram_post(handler: Any, gw: Any, route: str, raw_body: bytes) -> bool:
    """Serve `POST /v1/telegram-approve`. Returns True if handled."""
    if route != "/v1/telegram-approve":
        return False
    tg = get_or_create_telegram_gateway(gw)
    csrf = str(handler.headers.get("X-CompliAhead-CSRF", "") or handler.headers.get("X-Nomos-CSRF", "") or "")
    code, obj = tg.dispatch_rest_request(
        "POST",
        route,
        auth_header=handler._auth_header(),
        csrf_header=csrf,
        body_bytes=raw_body,
        telegram_init_data=str(handler.headers.get("X-Telegram-Init-Data", "") or ""),
        content_type=str(handler.headers.get("Content-Type", "") or ""),
    )
    handler._send_json(code, obj)
    return True
