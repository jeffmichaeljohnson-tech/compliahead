"""Local audit notes for a specific preview. Keep project material out of the packet."""
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
import json
import re
from zipfile import ZipFile, ZipInfo

FILENAME = "launch-audit.zip"


def _digest(value):
    if type(value) is not str or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError("Missing review fingerprint")
    return value


def _receipt(position, row, selection, observation, plan):
    """Copy only known fields. Never serialize a review, a policy or a plan directly."""
    route = observation.get("route", "reference")
    if route not in ("website", "video", "software", "reference"):
        raise ValueError("Unknown destination kind")
    policy = observation.get("policy")
    item = dict(output=position, kind=route, selection_sha256=_digest(selection),
                local_checks_passed=row["status"] == "checked",
                review_items=len(row["reasons"]), host_checks=len(row["checks"]),
                policy_sha256=_digest(policy) if policy else None,
                permission_records=[_digest(value) for value in observation.get("records", ())])
    if "markers" in observation:
        flags = observation["markers"]
        if (not flags or len(flags) != len(item["permission_records"])
                or any(type(flag) is not bool for flag in flags)):
            raise ValueError("Incomplete provenance observation")
        originals = observation.get("originals", 0)
        if type(originals) is not int or not 0 <= originals <= len(flags):
            raise ValueError("Invalid declaration count")
        item.update(ownership_declared=len(flags), originals_declared=originals,
                    provenance_markers_detected=sum(flags), origin_verified=False)
    if plan:
        item["draft"] = dict(revision=_digest(plan.public["revision"]),
                             credits=len(plan.public["credits"]), substitutions=len(plan.public["swaps"]),
                             assets=[dict(content_sha256=_digest(r["sha256"]),
                                          permission_sha256=_digest(r["record_sha256"]))
                                     for r in plan.evidence["assets"]])
    elif "text_revision" in observation:
        item["draft"] = dict(revision=_digest(observation["text_revision"]),
                             credits=0, substitutions=0, assets=[])
    return item


def archive(revision, result, observations, plans, selections):
    """Build a dated manifest and a checksum for local comparison, never a release grant."""
    standard = observations["standard"]
    manifest = dict(version=1, checked_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    review_sha256=_digest(revision), scope_sha256=_digest(observations["scope"]),
                    standard_sha256=sha256(standard["revision"].encode()).hexdigest() if standard else None,
                    preview_only=True, published=False, publishing_authorized=False, outputs=[])
    for position, row in enumerate(result["rows"], start=1):
        key = row["id"]
        item = _receipt(position, row, selections[key], observations["accounts"].get(key, {}), plans.get(key))
        manifest["outputs"].append(item)
    files = {
        "review.json": json.dumps(manifest, indent=2, sort_keys=True).encode(),
        "README.txt": (
            "Local launch review\n\n"
            "Numbers correspond to the selected outputs in Studio, including held originals.\n"
            "A prepared draft can differ from its original. Software checks never execute commands.\n"
            "A missing policy fingerprint means a version was unavailable or not configured.\n"
            "Declaration and marker counts, when present, do not verify origin, creation method or rights.\n"
            "Each fingerprint describes only the observation made at review time. Review again before delivery.\n"
            "Checksums support comparison. This unsigned packet does not certify compliance or authorize publication.\n"
        ).encode(),
    }
    files["SHA256SUMS"] = "".join(f"{sha256(body).hexdigest()}  {name}\n"
                                 for name, body in files.items()).encode()
    buf = BytesIO()
    with ZipFile(buf, "w") as out:
        for name, body in files.items():
            out.writestr(ZipInfo(name), body)
    return buf.getvalue()
