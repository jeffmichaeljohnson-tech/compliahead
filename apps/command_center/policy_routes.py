"""Local Studio policy profile and review actions."""
from bootstrap.policy_monitor import StaleReview
from bootstrap.policy_review import snapshot, update
from bootstrap.creator_connections import catalog


def policy_response(studio, data: dict | None = None):
    try:
        root = studio.workspace_root
        result = snapshot(root) if data is None else update(root, data)
        result["providers"] = [row for row in catalog() if row["id"] != "other"]
        return studio._safe_json(result)
    except StaleReview:
        return studio._safe_json({"error": "Documents or settings changed. Reload status before continuing."}, 409)
    except PermissionError:
        return studio._safe_json({"error": "Check your project folder selection and local file access."}, 403)
    except (ValueError, TypeError, RecursionError):
        if isinstance(data, dict) and data.get("action") == "link":
            return studio._safe_json({"error": "Check the provider, permission and local path. Use a distinct file "
                                      "with at least 20 visible characters, up to 1 MiB. Named notices such as "
                                      "terms.md and privacy.md are already scanned."}, 400)
        return studio._safe_json({"error": "Check the review settings and local records."}, 400 if data is not None else 503)
    except OSError:
        return studio._safe_json({"error": "Local policy review is unavailable. Check project access."}, 503)
