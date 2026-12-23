"""Acceptance checks shared by source tests and both offline installation kits."""
from hashlib import sha256
from io import BytesIO
import json
from zipfile import ZipFile

from readiness import creator_bundle
from readiness.creator_launch import _call, _require


def _archive(studio, selection, request):
    headers = {"Host":"localhost:8432", "Origin":"http://localhost:8432",
               "Content-Type":"application/json", "X-CompliAhead-CSRF":studio.csrf_token}
    payload = dict(selection, coordinate=request)
    code, hdr, body = studio.dispatch_request("POST", "/api/launch-review", headers, json.dumps(payload).encode())
    _require(code == 200 and hdr["Content-Type"] == "application/zip"
             and hdr["Cache-Control"] == "no-store", "coordinated response")
    return ZipFile(BytesIO(body))


def inspect_receipt(archive, revision):
    _require(set(archive.namelist()) == {"review.json", "README.txt", "SHA256SUMS"}, "receipt entries")
    manifest = json.loads(archive.read("review.json"))
    _require(manifest["review_sha256"] == revision and manifest["preview_only"] is True
             and manifest["publishing_authorized"] is False and manifest["published"] is False,
             "receipt scope")
    hashes = archive.read("SHA256SUMS").decode().splitlines()
    _require(sorted(hashes) == sorted(sha256(archive.read(f)).hexdigest()+"  "+f
                                      for f in ("review.json","README.txt")), "receipt hashes")
    return manifest["outputs"]


def exercise(studio, files, selection):
    controls = _call(studio, "creator-controls", action="overview")
    _require(controls["standards"]["level"] == "balanced" and controls["processing"]["mode"] == "local"
             and controls["obligations"]["status"] != "unavailable"
             and controls["jurisdictions"]["summary"]["states"] == 50, "creator checks")
    saved = [r for r in controls["platforms"]["coverage"] if r["saved"]]
    _require(sorted(row["route"] for row in saved) == ["video","website"], "destination coverage")
    params = selection(studio, "Website", files[0].name)
    params["files"].extend(selection(studio, "Website", files[1].name)["files"])
    params["accounts"].extend(selection(studio, "YouTube", files[0].name)["accounts"])
    preview = _call(studio, "launch-review", **params)
    plan = preview["coordination"]
    available, = plan["drafts"]
    _require(available["id"] == params["accounts"][0] and preview["rows"][1]["status"] == "held",
             "independent launch")
    request = dict(action="drafts",revision=plan["revision"],outputs=[available["id"]])
    with _archive(studio, params, request) as archive:
        _require(archive.namelist() == [available["member"]], "draft selection")
        creator_bundle.inspect_copy(archive.read(available["member"]), files)
    with _archive(studio, params, dict(action="audit",revision=plan["revision"])) as archive:
        outputs = inspect_receipt(archive, plan["revision"])
        _require([r["kind"] for r in outputs] == ["website", "video"]
                 and "draft" in outputs[0] and "draft" not in outputs[1], "receipt outputs")
    return dict(standard="balanced", processing="local", drafts=1, reviewed=2, published=False)
