"""Prepare independent, reversible local drafts from the existing launch gates."""
from io import BytesIO
from zipfile import ZipFile, ZipInfo

from bootstrap import audit_packet, launch_bundle
from bootstrap.launch_review import SOFTWARE, _id, review_launch

FILENAME = "launch-drafts.zip"


def _snapshot(studio, connections, params):
    root = connections.root
    if studio.connections is not connections or studio.workspace_root != root:
        raise ValueError("Project changed")
    plans, observations = {}, {}
    result = review_launch(connections, **params, suggest_alternatives=True,
                           bundle_plans=plans, observations=observations)
    if studio.connections is not connections or studio.workspace_root != root:
        raise ValueError("Project or creator changed")
    namespace = observations["workspace"]
    selections, copies = {}, []
    for position, row in enumerate(result["rows"], start=1):
        key = row["id"]
        selections[key] = _id(namespace, key)
        if key in SOFTWARE:
            observations["accounts"][key] = dict(route="software")
            continue
        if key in plans:
            kind = "replacement" if plans[key].public["swaps"] else (
                "credited" if row["status"] == "held" else "original")
        elif row["status"] == "checked" and params["text_only"] and params["draft"].strip():
            kind = "text"
            observations["accounts"][key]["text_revision"] = _id(namespace, key, params["draft"])
        else:
            continue
        route = observations["accounts"][key]["route"]
        member = f"{position:02d}-{route}" + (".txt" if kind == "text" else ".zip")
        copies.append(dict(id=key, kind=kind, member=member))
    revision = _id(namespace, params, result, observations, copies)
    standard = observations["standard"]
    result["coordination"] = dict(revision=revision, drafts=copies,
                                  hints=standard["hints"] if standard else [])
    return result, observations, plans, selections


def review(studio, params):
    return _snapshot(studio, studio.connections, params)[0]


def _drafts(root, params, available, plans, included):
    """Issue no command or public action. Each archive has its own checked credit files."""
    if (type(included) is not list or not 1 <= len(included) <= len(available)
            or not all(type(key) is str for key in included)
            or included != [entry["id"] for entry in available if entry["id"] in included]):
        raise ValueError("Choose current drafts only")
    buf = BytesIO()
    with ZipFile(buf, "w") as out:
        for entry in available:
            key = entry["id"]
            if key not in included:
                continue
            body = params["draft"].encode() if entry["kind"] == "text" else plans[key].archive(root)
            if buf.tell() + len(body) > launch_bundle.MAX_BYTES:
                raise ValueError("Download the individual destinations instead")
            out.writestr(ZipInfo(entry["member"]), body)
            del body
    # Closing the ZIP adds the directory and end record after the last member.
    if buf.tell() > launch_bundle.MAX_BYTES:
        raise ValueError("Download the individual destinations instead")
    return buf.getvalue()


def download(studio, params, request):
    """Ignore all client-supplied decisions and compare fresh results on both sides of assembly."""
    action = request.get("action")
    fields = {"action", "revision"} | ({"outputs"} if action == "drafts" else set())
    if action not in ("drafts", "audit") or set(request) != fields:
        raise ValueError("Select a local archive")
    connections = studio.connections

    def current():
        snapshot = _snapshot(studio, connections, params)
        if snapshot[0]["coordination"]["revision"] != request["revision"]:
            raise ValueError("Review the current launch")
        return snapshot

    result, observations, plans, selections = current()
    if action == "drafts":
        name = FILENAME
        body = _drafts(connections.root, params, result["coordination"]["drafts"], plans, request["outputs"])
    else:
        name = audit_packet.FILENAME
        body = audit_packet.archive(request["revision"], result, observations, plans, selections)
    current()
    return name, body
