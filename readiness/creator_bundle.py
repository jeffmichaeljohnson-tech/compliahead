"""Inspect the two-file website draft inside the offline launch rehearsal."""
from io import BytesIO
import json
from zipfile import ZipFile

from readiness import creator_launch as demo


def inspect_copy(body, files):
    with ZipFile(BytesIO(body)) as archive:
        proof = json.loads(archive.read("CHECKS.json"))
        if (proof["destination"] != "website" or proof["publishing_authorized"] is not False
                or proof["local_draft"] is not True or len(proof["assets"]) != len(files)):
            raise ValueError("Expected a local website draft")
        for file, entry in zip(files, proof["assets"], strict=True):
            if entry["sha256"] != file.digest or archive.read(entry["member"]) != file.data:
                raise ValueError("Media changed")
        if (archive.read("DESCRIPTION.txt").decode() != demo.DRAFT
                or archive.read("ATTRIBUTION.txt").decode() != demo.CREDIT + "\n\n" + demo.ALTERNATE_CREDIT
                or b"&amp;" not in archive.read("ATTRIBUTION.html")):
            raise ValueError("Unexpected destination text")


def exercise(studio, files, selection):
    site = selection(studio, "Website", files[0].name)
    video = selection(studio, "YouTube", files[0].name)
    site["files"].extend(selection(studio, "Website", files[1].name)["files"])
    data = dict(site, accounts=site["accounts"] + video["accounts"])
    website, channel = demo._call(studio, "launch-review", **data)["rows"]
    demo._require(channel["status"] == "held" and not channel.get("bundle"), "independent channel")
    bundle = website["bundle"]
    demo._require(bundle["count"] == 2 and not bundle["swaps"], "website media")
    request = dict(site, package=dict(action="download", revision=bundle["revision"]))
    headers = {"Host":"localhost:8432", "Origin":"http://localhost:8432",
               "Content-Type":"application/json", "X-CompliAhead-CSRF":studio.csrf_token}
    code, hdr, content = studio.dispatch_request("POST", "/api/launch-review", headers, json.dumps(request).encode())
    demo._require(code == 200 and hdr["Content-Type"] == "application/zip", "package response")
    inspect_copy(content, files)
    return dict(media=2, website="prepared", video="held", published=False)
