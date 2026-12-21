"""Scoped project media for local Studio. No provider sign-in or publication."""
from apps.autopilot.credit_monitor import project_media
from apps.autopilot import media_corrections
from bootstrap.correction_drafts import FILENAME
from bootstrap.correction_preferences import ACTIONS
from apps.autopilot.media_discovery import read_asset
from apps.command_center.connection_routes import _record, InputError
from bootstrap.attribution_library import AttributionLibrary
from bootstrap.creator_connections import ROUTES, catalog
from bootstrap.media_replacements import package_copy, proposals
from bootstrap.permission_reuse import effective_index


def media_response(studio, data=None):
    connections = studio.connections
    try:
        selections = connections.selections()
        labels = {row["id"]: row["label"] for row in catalog()}
        accounts = [dict(provider=p, account=a, label=labels[p]) for p, a in sorted(selections)
                    if ROUTES[p] in ("website", "video")]
        if data is None:
            key = (accounts[0]["provider"], accounts[0]["account"]) if accounts else None
        else:
            action = data.get("action")
            fields = {"provider", "account", "action"}
            if action in ("download", "correction", *ACTIONS):
                fields.add("revision")
            if action == "prefer":
                fields.add("choice")
            if action == "record":
                fields.update(("revision", "status", "reference", "attribution"))
            key = data.get("provider"), data.get("account")
            if (action not in ("preview", "download", "record", "correction", *ACTIONS) or set(data) != fields
                    or not all(type(v) is str for v in data.values())
                    or key not in selections or ROUTES[key[0]] not in ("website", "video")):
                return studio._safe_json({"error": "Select a saved destination."}, 400)
        result = project_media(studio.workspace_root, persist=data is None or data["action"] == "preview")
        if result["status"] == "unavailable":
            raise PermissionError
        if key:
            index = effective_index(connections)
            result["items"] = proposals(result["items"], index, *key, selections[key])
            if connections.selections() != selections:
                raise ValueError("Selection changed")
            if result["status"] == "ready" and (data is None or data["action"] in ("preview","correction")):
                receipts = media_corrections.preview(connections, key, selections[key], result["items"],
                                                       accounts, selections)
                if receipts:
                    result["correction_history"] = receipts
            if data and data["action"] in ACTIONS:
                if result["status"] != "ready":
                    raise ValueError("Wait for a complete scan")
                media_corrections.preview(connections, key, selections[key], result["items"],
                                          change=data, studio=studio)
                return studio._safe_json({"updated": True})
            if data and data["action"] == "record":
                item = next((r for r in result["items"] if r["revision"] == data["revision"]), None)
                if not item or item["status"] != "review" or item["document_review"]:
                    raise ValueError("Refresh media")
                read_asset(studio.workspace_root, item["path"], item["digest"])
                if connections.selections() != selections:
                    raise ValueError("Selection changed")
                payload = dict(data, digest=item["digest"])
                del payload["revision"]
                _record(connections, AttributionLibrary(studio.workspace_root), payload)
                return studio._safe_json({"recorded": True})
            if data and data["action"] in ("download","correction"):
                if data["action"] == "correction":
                    content = media_corrections.download(studio, connections, key, selections[key],
                                                         data["revision"], result["items"])
                    filename = FILENAME
                else:
                    content = package_copy(connections, *key, result["items"], data["revision"])
                    filename = "replacement-draft.zip"
                return 200, {**studio._security_headers(), "Content-Type": "application/zip",
                             "Cache-Control": "no-store",
                             "Content-Disposition": f'attachment; filename="{filename}"'}, content
        awaiting = result.pop("awaiting", ())
        if awaiting:
            result["items"].extend(dict(path=path, awaiting_check=True, status="review", document_review=True)
                                   for path in awaiting)
            result["items"].sort(key=lambda item: item["path"])
        return studio._safe_json(dict(result, accounts=accounts, selected=key))
    except InputError as error:
        return studio._safe_json({"error": str(error)}, 400)
    except (KeyError, ValueError, TypeError, RecursionError, OverflowError):
        return studio._safe_json({"error": "Refresh the project media and permissions."}, 409)
    except OSError:
        return studio._safe_json({"error": "Project media unavailable. Check folder access."}, 503)
