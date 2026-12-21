"""CSRF-checked Studio actions. Service objects come only from the local host."""
import json

from bootstrap import creator_standards, processing_modes, platform_coverage
from bootstrap import jurisdiction_coverage, policy_obligations


def _unique(pairs):
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ValueError("Duplicate field")
    return values


def _view(root, connections, standards, processing):
    readers = {
        "standards": lambda: creator_standards.snapshot(root, standards),
        "processing": lambda: processing_modes.snapshot(root, processing),
        "platforms": lambda: platform_coverage.snapshot(connections),
        "obligations": lambda: policy_obligations.snapshot(root),
        "jurisdictions": lambda: jurisdiction_coverage.snapshot(root),
    }
    result = {}
    for key, reader in readers.items():
        try:
            result[key] = reader()
        except Exception:
            # Hide provider errors and keep unrelated controls available.
            result[key] = None
    return result


def creator_response(studio, raw):
    def reply(value, code=200):
        code, headers, body = studio._safe_json(value, code)
        return code, {**headers, "Cache-Control": "no-store"}, body

    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        return reply({"error":"Invalid settings request."}, 400)
    if type(data) is not dict or type(data.get("action")) is not str:
        return reply({"error":"Select an action."}, 400)
    root, registry = studio.workspace_root, studio.connections
    standards, processing = studio.standard_host, studio.processing_host
    action = data["action"]
    try:
        if root != registry.root:
            raise ValueError("Changed project")
        if data == {"action": "overview"}:
            result = _view(root, registry, standards, processing)
        elif action in ("set_standard", "personal_exception"):
            creator_standards.update(root, data, standards)
            result = dict(updated=True)
        elif action in ("set_processing", "run_processing"):
            processing_modes.update(root, data, processing)
            result = dict(updated=True)
        elif action == "add_destinations":
            result = platform_coverage.add(registry, data)
        else:
            return reply({"error":"Unknown settings request."}, 400)
        if (studio.workspace_root != root or studio.connections is not registry
                or studio.standard_host is not standards or studio.processing_host is not processing):
            raise ValueError("Context changed")
        return reply(result)
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError, PermissionError):
        return reply({"error":"Refresh settings and check the current selection or access."}, 409)
    except Exception:
        return reply({"error":"Settings unavailable. Check the project and the configured host."}, 503)
