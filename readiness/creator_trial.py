"""Measure the credit edits in the offline launch using the actual Studio preview routes."""
from readiness.creator_launch import _call


def compare_credits(studio, samples):
    """Compare a one-insertion manual correction with the same automatic copy per output."""
    manual_edits = prepared = held = 0
    for selection, wording in samples:
        result = _call(studio, "launch-review", **selection)
        row, = result["rows"]
        if (not wording or row["id"] != selection["accounts"][0] or row["status"] != "held"
                or row["reasons"] != ["MISSING_CREDITS"] or wording in selection["draft"]):
            raise ValueError("Expected one missing credit")
        manual = selection["draft"] + "\n\n" + wording
        manual_edits += 1
        preview = _call(studio, "launch-review", preview=True, **selection)
        item, = preview["updates"]
        if (preview["preview_only"] is not True or item["id"] != row["id"]
                or selection["draft"] + item["append"] != manual):
            raise ValueError("Prepared copy differs from the manual correction")
        corrected = dict(selection, draft=manual)
        after, = _call(studio, "launch-review", **corrected)["rows"]
        if (after["id"] != row["id"] or after["status"] != "checked" or after["attribution"] != "present"
                or after["missing"] or after["reasons"]):
            held += 1
        else:
            prepared += 1
        repeated = _call(studio, "launch-review", **corrected, preview=True)
        if repeated["preview_only"] is not True or repeated["updates"] != []:
            raise ValueError("Repeated credit suggestion")
    if not manual_edits or held:
        raise ValueError("Expected corrected local copies")
    return dict(manual_insertions=manual_edits, matching_copies=prepared,
                repeat_suggestions=0, remaining_holds=held)
