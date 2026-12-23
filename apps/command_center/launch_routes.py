"""Local review without publishing, running commands or saving draft text."""
from bootstrap.launch_review import choices, review_launch
from bootstrap import audit_packet, launch_coordinator
from bootstrap.launch_assistance import ARCHIVE, summarize
from bootstrap.launch_bundle import FILENAME, apply_choice
from apps.autopilot.draft_updates import additions, preview_updates


def launch_response(studio, data=None):
    fields = {"accounts", "files", "software", "draft", "text_only"}
    optional = ("export", "preview", "package", "coordinate")
    if data is not None and (type(data) is not dict or set(data) not in [fields, *(fields | {v} for v in optional)]
                             or "export" in data and type(data["export"]) is not dict
                             or "package" in data and type(data["package"]) is not dict
                             or "coordinate" in data and type(data["coordinate"]) is not dict
                             or "preview" in data and data["preview"] is not True):
        return studio._safe_json({"error": "Select launch inputs only."}, 400)
    try:
        selected = studio.connections
        params = {k: data[k] for k in fields} if data else {}
        if data is None:
            result = choices(selected)
        elif "preview" in data:
            result = preview_updates(selected, **params)
        elif "coordinate" in data:
            result = launch_coordinator.download(studio, params, data["coordinate"])
        elif "package" in data:
            if (type(data["accounts"]) is not list or len(data["accounts"]) != 1
                    or data["software"] != [] or data["text_only"] is not False):
                raise ValueError("Choose one media destination")
            def review(plans):
                if studio.connections is not selected or studio.workspace_root != selected.root:
                    raise ValueError("Project changed")
                review_launch(selected, bundle_plans=plans, **params)
                if studio.connections is not selected or studio.workspace_root != selected.root:
                    raise ValueError("Project changed")
            result = apply_choice(selected, data["package"], review)
        elif "export" in data:
            result = review_launch(selected, **data)
            row, = review_launch(selected, suggest_alternatives=True, **params)["rows"]
            name, _ = result
            fresh = (row.get("alternative", {}).get("revision") if name == ARCHIVE
                     else row.get("formats", {}).get(name))
            if fresh != data["export"]["revision"]:
                raise ValueError("Launch changed")
        else:
            result = launch_coordinator.review(studio, params)
        if studio.connections is not selected or studio.workspace_root != selected.root:
            raise ValueError("Project changed")
        if data and ("export" in data or "coordinate" in data or data.get("package", {}).get("action") == "download"):
            name, body = result
            archives = (ARCHIVE, FILENAME, launch_coordinator.FILENAME, audit_packet.FILENAME)
            if name not in ("ATTRIBUTION.html", "ATTRIBUTION.txt", "VIDEO-CAPTION.txt", *archives):
                raise ValueError("Invalid credit format")
            return 200, {**studio._security_headers(), "Cache-Control": "no-store",
                         "Content-Type": "application/zip" if name in archives else "application/octet-stream",
                         "X-Content-Type-Options": "nosniff",
                         "Content-Disposition": f'attachment; filename="{name}"'}, body
        if data is not None and "preview" not in data and "package" not in data:
            suffixes = {r["id"]: r["append"] for r in additions(result, data["draft"])}
            for row in result["rows"]:
                if row["id"] in suffixes:
                    row["append"] = suffixes[row["id"]]
            result["assistance"] = summarize(result["rows"])
        code, headers, body = studio._safe_json(result)
        return code, {**headers, "Cache-Control": "no-store"}, body
    except (TypeError, ValueError, KeyError, RecursionError):
        return studio._safe_json({"error": "Check the launch selection and refresh."}, 400)
    except OSError:
        return studio._safe_json({"error": "Project checks unavailable."}, 503)
