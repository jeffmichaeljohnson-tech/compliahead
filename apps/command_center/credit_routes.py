"""Local, read-only media credit previews for existing destinations."""
from apps.autopilot.credit_monitor import snapshot


def credit_response(studio, data=None):
    if data is not None and (type(data) is not dict or set(data) != {"digests"} or type(data["digests"]) is not list):
        return studio._safe_json({"error": "Expected media fingerprints only."}, 400)
    try:
        result = snapshot(studio.workspace_root, tuple(data["digests"]) if data is not None else None,
                          connections=studio.connections)
        return studio._safe_json(result)
    except (ValueError, TypeError, RecursionError):
        return studio._safe_json({"error": "Check the selected fingerprints and local credit records."},
                                 400 if data is not None else 503)
    except OSError:
        return studio._safe_json({"error": "Credit records unavailable."}, 503)
