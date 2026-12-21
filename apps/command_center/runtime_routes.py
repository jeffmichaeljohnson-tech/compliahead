"""Local runtime observations and explicit editor setup requests."""


def runtime_response(studio, payload=None):
    try:
        from bootstrap.runtime_setup import installation_steps, connection_settings
        if payload is None:
            from bootstrap.runtime_status import runtime_report
            result = dict(runtime_report(studio.workspace_root), setup=installation_steps())
        elif payload == {"action": "guide"}:
            from bootstrap.setup_guide import guide
            result = guide(studio.workspace_root, studio.connections)
        elif payload == {"action": "overview"}:
            from bootstrap.creator_overview import overview
            from apps.autopilot.media_progress import snapshot
            root = studio.workspace_root
            result = dict(overview(studio), media_progress=snapshot(root, studio.connections.source))
            if root != studio.workspace_root:
                raise ValueError("Project changed")
        elif payload.get("action") == "check_sources" and set(payload) == {"action", "revision"}:
            from bootstrap.creator_workflow import check_sources, SelectionChanged
            try:
                result = check_sources(studio, payload["revision"])
            except SelectionChanged:
                return studio._safe_json({"error": "Refresh project checks before retrying."}, 409)
        elif payload.get("action") in ("editors", "connect", "disconnect"):
            from apps.command_center.setup_routes import editor_response
            return editor_response(studio, payload)
        elif set(payload) == {"editor"}:
            try:
                result = dict(entry=connection_settings(studio.workspace_root, payload["editor"]))
            except ValueError:
                return studio._safe_json({"error": "Check the editor, project path and runtime installation."}, 400)
        else:
            return studio._safe_json({"error": "Select one supported editor."}, 400)
    except (ImportError, OSError, TypeError, ValueError, KeyError, RecursionError):
        return studio._safe_json({"error": "Runtime check unavailable. Reconnect Studio and retry."}, 503)
    code, headers, body = studio._safe_json(result)
    return code, {**headers, "Cache-Control": "no-store"}, body
