"""Explicit local editor actions through Studio's guarded runtime POST route."""
from __future__ import annotations

import re

from bootstrap.editor_setup import apply_setup, suggestions


def editor_response(studio, payload):
    def respond(body, status):
        code, headers, data = studio._safe_json(body, status)
        return code, {**headers, "Cache-Control": "no-store"}, data

    if payload == {"action": "editors"}:
        return respond({"editors": suggestions(studio.workspace_root)}, 200)
    if (set(payload) != {"action", "editor", "revision", "confirmed"} or payload["confirmed"] is not True
            or payload["editor"] not in ("codex", "cursor") or payload["action"] not in ("connect", "disconnect")
            or type(payload["revision"]) is not str or not re.fullmatch("[a-f0-9]{64}", payload["revision"])):
        return respond({"error": "Review the suggested editor settings before making changes."}, 400)
    try:
        result = apply_setup(studio.workspace_root, payload["editor"], payload["action"], payload["revision"])
    except (ValueError, OSError, RuntimeError):
        return respond({"error": "Refresh editor setup or use manual settings."}, 409)
    return respond(result, 200)
