"""Studio access to local API checks. Return bounded messages without provider payloads."""
from apps.autopilot.live_monitor import snapshot, update
from bootstrap.policy_monitor import StaleReview


def monitor_response(studio, data=None):
    try:
        root = studio.workspace_root
        result = snapshot(root, studio.youtube) if data is None else update(root, data, studio.youtube)
        return studio._safe_json(result)
    except StaleReview:
        return studio._safe_json({"error": "Refresh monitoring status."}, 409)
    except PermissionError:
        return studio._safe_json({"error": "Check the authorization and saved selection."}, 403)
    except (ValueError, TypeError, RecursionError):
        return studio._safe_json({"error": "Check settings and allow 30 seconds between checks."},
                                 400 if data is not None else 503)
    except OSError:
        return studio._safe_json({"error": "Could not read or update monitoring."}, 503)
