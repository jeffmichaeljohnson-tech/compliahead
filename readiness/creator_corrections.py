"""Exercise local correction planning over the installed demo files with in-memory records."""
from dataclasses import replace

from apps.autopilot.credit_monitor import project_media
from bootstrap import correction_drafts as drafts
from bootstrap.media_replacements import proposals
from bootstrap.release_assets import EvidenceIndex, EvidenceStatus, RightsEvidence
from readiness import creator_launch as demo


def exercise(studio):
    scan = project_media(studio.workspace_root)
    demo._require(scan["status"] == "ready" and len(scan["items"]) == 2, "correction inputs")
    items = scan["items"]
    key, selection, scope = demo.VIDEO, "rehearsal", "a" * 64
    first, second = (RightsEvidence(EvidenceStatus.LICENSED, "Example", frozenset({"video"}),
                                    "Example credit", requires_attribution=True, destination=key[0],
                                    account=key[1], asset_sha256=item["digest"]) for item in items)

    def check(records, old):
        index = EvidenceIndex(records)
        history, held = drafts.prepare(items, index, {key: selection}, old, scope)
        demo._require(not held, "correction review")
        rows = proposals(items, index, *key, selection)
        drafts.attach(rows, history[drafts.destination_id(key, selection)], scope)
        demo._require("correction" not in rows[1], "independent item")
        return history, rows[0].get("correction")

    initial, start = check((first, second), {})
    updated, credit = check((replace(first, attribution="Updated example"), second), initial)
    swapped, substitute = check((second,), updated)
    final, end = check((first, second), swapped)
    demo._require(not start and credit and credit["kind"] == "credit"
                  and credit["credits"] == ["Updated example"], "updated credit")
    demo._require(substitute and substitute["kind"] == "substitute"
                  and substitute["path"] == items[1]["path"], "replacement")
    demo._require(not end and initial == final, "restored permission")
    return dict(credit="prepared", substitute="prepared", restored=True)
