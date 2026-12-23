"""Exercise the installed picker and project gate in the temporary launch rehearsal."""
from readiness import creator_launch as demo


def verify(before, after, selected, held, restored):
    ids = [entry["id"] for entry in after["files"]]
    demo._require(before["media"]["status"] == after["media"]["status"] == "ready"
                  and before["media"] != after["media"] == held["media"]
                  and restored["media"] == before["media"], "inventory update")
    demo._require(len(ids) == len(before["files"]) + 1 and selected in ids
                  and any(entry["id"] == selected for entry in before["files"]), "unchanged selection")
    row, = held["rows"]
    checked, = restored["rows"]
    demo._require(row["status"] == "held" and "GATE_2_WORM_FIM_DRIFT" in row["reasons"]
                  and not row.get("bundle") and not row.get("formats")
                  and checked["status"] == "checked" and checked["bundle"]["count"] == 1,
                  "temporary file review")
    return dict(added="held", restored=True, selection_kept=True)


def exercise(studio, selection):
    before = demo._call(studio, "launch-review")
    sample = demo._audio("additional-sample.wav", 37)
    path = studio.workspace_root / sample.name
    with path.open("xb") as output:
        output.write(sample.data)
    try:
        after = demo._call(studio, "launch-review")
        held = demo._call(studio, "launch-review", **selection)
    finally:
        if path.read_bytes() == sample.data:
            path.unlink()
    restored = demo._call(studio, "launch-review", **selection)
    return verify(before, after, selection["files"][0], held, restored)
