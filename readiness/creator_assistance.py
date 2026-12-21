"""Offline check of the local alternative, corrected credit and original decisions."""
from io import BytesIO
from zipfile import ZipFile

from bootstrap.launch_assistance import ARCHIVE
from readiness import creator_launch as demo


def verify_copy(body, candidate):
    with ZipFile(BytesIO(body)) as archive:
        if (archive.namelist() != [candidate.name, "ATTRIBUTION.txt"]
                or archive.read(candidate.name) != candidate.data
                or archive.read("ATTRIBUTION.txt") != demo.CREDIT.encode()):
            raise ValueError("Unexpected local alternative")


def exercise(studio, original, candidate, selection, download):
    video = selection(studio, "YouTube", original.name)
    website = selection(studio, "Website", original.name)
    inputs = dict(video, accounts=video["accounts"] + website["accounts"], software=["npm"])
    result = demo._call(studio, "launch-review", **inputs)
    held, corrected, software = result["rows"]
    option = held["alternative"]
    demo._require(result["preview_only"] and result["checked"] == 1 and software["status"] == "checked"
                  and held["status"] == "held" and option["path"] == candidate.name
                  and option["original"] == original.name and option["credits"] == [demo.CREDIT]
                  and corrected["append"] == "\n\n" + demo.ALTERNATE_CREDIT
                  and result["assistance"] == dict(alternatives=1, corrected=1, existing=0,
                      decisions=[dict(topic="permissions", outputs=video["accounts"])]), "launch assistance")
    code, headers, body = download(studio, video, ARCHIVE, option["revision"])
    demo._require(code == 200 and headers["Content-Type"] == "application/zip", "local alternative")
    verify_copy(body, candidate)
    changed = dict(video, draft=video["draft"] + " edited")
    demo._require(download(studio, changed, ARCHIVE, option["revision"])[0] == 400, "changed draft")
    return dict(alternatives=1, corrected=1, decisions=1, original_held=True, stale_download_refused=True)
