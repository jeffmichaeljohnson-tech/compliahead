"""Exercise the same local scan and summary used by the background worker."""
from apps.autopilot import media_progress
from readiness import creator_launch as demo


def exercise(studio):
    root = studio.workspace_root
    demo._require(media_progress.advance(root) == "checked", "background pass")
    report = demo._call(studio, "runtime-status", action="overview")["media_progress"]
    demo._require(report == media_progress.snapshot(root) and report["state"] == "checked"
                  and report["files"] == report["prepared"] == 2 and report["pending"] == 0,
                  "background overview")
    repeated = media_progress.advance(root)
    demo._require(repeated == "waiting", "background interval")
    return dict(files=report["files"], matched=report["prepared"], repeated=repeated)
