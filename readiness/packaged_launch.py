"""One temporary creator business rehearsal for the installed CompliAhead kit.

Run with the kit's Python using -I -B -m readiness.packaged_launch. All media,
accounts, evidence and recipients are synthetic. No npm process or provider
client is used. The package archive is an in-memory example of a local output.
"""
from __future__ import annotations

from dataclasses import replace
from io import BytesIO
import json
import os
import tarfile

from bootstrap.release_decision import command_review
from readiness import creator_launch as demo
from readiness.creator_launch import _require


def _download(studio, selection, filename, revision, *, session=None):
    headers = {"Host": "localhost:8432", "Origin": "http://localhost:8432",
               "Content-Type": "application/json", "X-CompliAhead-CSRF": (session or studio).csrf_token}
    payload = dict(selection, export=dict(filename=filename, revision=revision))
    return studio.dispatch_request("POST", "/api/launch-review", headers, json.dumps(payload).encode())


def _selection(studio, account, filename):
    options = demo._call(studio, "launch-review")
    media, = [item["id"] for item in options["files"] if item["label"] == filename]
    target, = [item["id"] for item in options["accounts"] if item["label"].startswith(account)]
    return dict(draft=demo.DRAFT, files=[media], accounts=[target], software=[], text_only=False)


def _check_credit(studio, account, filename, outputs):
    selection = _selection(studio, account, filename)
    review = demo._call(studio, "launch-review", **selection)
    row, = review["rows"]
    _require(review["preview_only"] is True and row["status"] == "held"
             and row["reasons"] == ["MISSING_CREDITS"] and set(row["formats"]) == set(outputs),
             "proposed credit formats")
    for name, expected in outputs.items():
        revision = row["formats"][name]
        code, headers, body = _download(studio, selection, name, revision)
        _require(code == 200 and headers["Content-Disposition"] == f'attachment; filename="{name}"'
                 and headers["Cache-Control"] == "no-store"
                 and headers["Content-Type"] == "application/octet-stream"
                 and body == expected.encode(), "credit file")
        changed = dict(selection, draft=demo.DRAFT + " revised")
        code, headers, body = _download(studio, changed, name, revision)
        _require(code == 400 and "Content-Disposition" not in headers and expected.encode() not in body,
                 "changed draft")
    final = dict(selection, draft=demo.DRAFT + "\n\n" + outputs["ATTRIBUTION.txt"])
    checked, = demo._call(studio, "launch-review", **final)["rows"]
    _require(checked["status"] == "checked" and checked["attribution"] == "present"
             and not checked["missing"], "corrected credit")
    # A second export from the corrected draft must not duplicate a credit.
    for name, expected in outputs.items():
        code, _, body = _download(studio, final, name, checked["formats"][name])
        _require(code == 200 and body == expected.encode(), "repeated credit file")


def _update(plan, operation="update"):
    def source():
        draft, primary, others = plan.source()
        return replace(draft, operation=operation), primary, others
    return replace(plan, source=source)


def _deliver_update(host, plans, access, asset):
    """A withdrawn video grant must not prevent a separately eligible website update."""
    edits = tuple(_update(plan) for plan in plans)
    reviewed = host.preflight(edits)
    _require(all(row.decision.status == "eligible" and not row.delivery.substituted for row in reviewed),
             "original restored before independent selection")
    captures = []

    def receive(destination):
        def capture(data):
            captures.append((destination, data))
            return True
        return capture

    saved = access.pop(demo.VIDEO)
    try:
        video, site = host.deliver_selected(edits, reviewed, {key: receive(key) for key in (demo.VIDEO, demo.SITE)})
    finally:
        access[demo.VIDEO] = saved
    _require(video.decision.status == "held" and video.decision.reasons == ("DESTINATION_PERMISSION_REQUIRED",)
             and site.decision.status == "accepted" and len(captures) == 1 and captures[0][0] == demo.SITE,
             "independent update")
    release = reviewed[1].delivery.release
    _require(release.operation == "update" and release.schedule == "now", "website edit")
    demo._inspect(captures[0][1], asset, release, destination=demo.SITE)
    return video.decision.status, site.decision.status


def _restart(root, policy, site):
    """Reopen the same synthetic project. Only the website still has host access."""
    demo.media_index.forget(root)
    studio = demo.CommandCenterStudio(root, origin="http://localhost:8432", account_source=lambda: (site,))
    host = demo.ConnectedRelease(studio.connections, policy)
    return studio, host


def _resume(studio, host, plans, access, asset):
    """Interrupt before a new credit edit and again after a local receipt."""
    name = "ATTRIBUTION.txt"
    prior_selections = studio.connections.selections()
    selection = _selection(studio, "Website", asset.name)
    row, = demo._call(studio, "launch-review", **selection)["rows"]
    revision = row["formats"][name]
    code, _, body = _download(studio, selection, name, revision)
    _require(code == 200 and body == demo.CREDIT.encode(), "initial website credit")
    edits = tuple(_update(plan, "credit-edit") for plan in plans)
    previous = host.preflight(edits)
    _require(all(item.decision.status == "eligible" for item in previous), "pre-interruption review")

    # The synthetic issuer revises the website wording before Studio reopens.
    original, = [r for r in host.library.index().records
                 if (r.destination, r.account) == demo.SITE and r.asset_sha256 == asset.digest]
    credit = "Sound by Sample & Co."
    host.library.withdraw(original)
    host.library.record(replace(original, attribution=credit))
    site = replace(access[demo.SITE], revision="fresh-website")
    current, reopened = _restart(host.root, host.policy, site)
    saved = current.connections.selections()
    _require(set(saved) == {demo.SITE, demo.VIDEO} and saved == prior_selections
             and _selection(current, "Website", asset.name) == selection, "saved launch context")
    row, = demo._call(current, "launch-review", **selection)["rows"]
    updated = row["formats"][name]
    _require(updated != revision and row["missing"] == [credit], "revised evidence")
    for session, version, expected in ((studio, updated, 403), (current, revision, 400)):
        code, headers, _ = _download(current, selection, name, version, session=session)
        _require(code == expected and "Content-Disposition" not in headers, "interrupted export")
    code, _, body = _download(current, selection, name, updated)
    _require(code == 200 and body == credit.encode(), "fresh website credit")

    captures = []

    def receive(data):
        captures.append(data)
        return True

    senders = {demo.SITE: receive, demo.VIDEO: receive}
    stale = reopened.deliver_selected(edits, previous, senders)
    _require(not captures and all(r.decision.status == "held" for r in stale)
             and stale[0].decision.reasons == ("DESTINATION_PERMISSION_REQUIRED",), "previous permissions")
    fresh = reopened.preflight(edits)
    video, website = reopened.deliver_selected(edits, fresh, senders)
    _require(video.decision.status == "held" and video.decision.reasons == ("DESTINATION_PERMISSION_REQUIRED",)
             and website.decision.status == "accepted" and len(captures) == 1, "resumed destinations")
    demo._inspect(captures[0], asset, fresh[1].delivery.release, destination=demo.SITE, credit=credit)

    _, again = _restart(host.root, host.policy, site)
    _, retry = again.deliver_selected(edits, again.preflight(edits), {demo.SITE: receive})
    _require(retry.decision.status == "held" and retry.decision.reasons == ("ALREADY_RESERVED",)
             and len(captures) == 1, "restart reservation")
    return dict(saved_context="restored", stale_session="held", stale_credit="held",
                revoked_video=video.decision.status, website=website.decision.status,
                duplicate=retry.decision.status, refreshed_credit="verified")


def _software_check(studio):
    result = demo._call(studio, "launch-review", accounts=[], files=[], draft="", software=["npm"], text_only=False)
    row, = result["rows"]
    decision = command_review(studio.workspace_root, "npm publish")
    _require(result["preview_only"] is True and row["id"] == "npm"
             and decision.get("is_publishing_command") is True and decision["status"].lower() == row["status"]
             and decision["allowed"] is (row["status"] == "checked")
             and [reason.partition(":")[0] for reason in decision["blocking_reasons"]] == row["reasons"],
             "software command review")
    return row


def _archive(manifest):
    """Build a sample local package from reviewed bytes only."""
    output = BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        member = tarfile.TarInfo("package/package.json")
        member.size = len(manifest)
        archive.addfile(member, BytesIO(manifest))
    return output.getvalue()


def _inspect_software(data, expected):
    with tarfile.open(fileobj=BytesIO(data), mode="r:gz") as archive:
        files = archive.getmembers()
        _require(len(files) == 1 and files[0].name == "package/package.json"
                 and files[0].isfile() and files[0].size == len(expected), "package members")
        with archive.extractfile(files[0]) as source:
            _require(source.read() == expected, "package manifest")
        return archive.getnames()


def _software(studio):
    path = studio.workspace_root / "package.json"
    manifest = path.read_bytes()
    _require(json.loads(manifest) == {"name": demo.PROJECT, "version": "1.0.0"}, "initial package")
    first = _software_check(studio)
    _require(first["status"] == "checked" and not first["reasons"], "initial software review")
    # Exercise the real project gate against a subsequent edit to the synthetic manifest.
    try:
        path.write_bytes(manifest.replace(b"1.0.0", b"1.0.1"))
        changed = _software_check(studio)
        _require(changed["status"] == "held" and "GATE_2_WORM_FIM_DRIFT" in changed["reasons"], "software edit")
    finally:
        path.write_bytes(manifest)
    ready = _software_check(studio)
    _require(ready["status"] == "checked" and not ready["reasons"] and path.read_bytes() == manifest,
             "restored package")
    entries = _inspect_software(_archive(manifest), manifest)
    return ready["status"], changed["status"], entries


def run_launch():
    """Return concise outcomes only. No project path, private data or host input is accepted."""
    from readiness.creator_trial import compare_credits
    from readiness.creator_endurance import schedule_week
    from readiness.creator_assistance import exercise
    from readiness import creator_bundle, creator_changes, creator_progress, creator_corrections, creator_acceptance
    with demo._scenario() as (result, studio, host, plans, access, asset, alternate):
        package = creator_bundle.exercise(studio, (asset, alternate), _selection)
        acceptance = creator_acceptance.exercise(studio, (asset, alternate), _selection)
        selected = _selection(studio, "YouTube", asset.name)
        selected["draft"] += "\n\n" + demo.CREDIT
        changes = creator_changes.exercise(studio, selected)
        progress = creator_progress.exercise(studio)
        corrections = creator_corrections.exercise(studio)
        assisted = exercise(studio, alternate, asset, _selection, _download)
        trial = compare_credits(studio, [
            (_selection(studio, "YouTube", asset.name), demo.CREDIT),
            (_selection(studio, "Website", alternate.name), demo.ALTERNATE_CREDIT),
        ])
        _check_credit(studio, "YouTube", asset.name, {
            "ATTRIBUTION.txt": demo.CREDIT, "VIDEO-CAPTION.txt": demo.DRAFT + "\n\n" + demo.CREDIT})
        _check_credit(studio, "Website", alternate.name, {
            "ATTRIBUTION.txt": demo.ALTERNATE_CREDIT,
            "ATTRIBUTION.html": '<pre class="media-credit"><span>Alternate by Sample &amp; Co.</span></pre>'})
        video, website = _deliver_update(host, plans, access, asset)
        software, changed, entries = _software(studio)
        resume = _resume(studio, host, plans, access, asset)
        _require(all((host.root / item.name).read_bytes() == item.data for item in (asset, alternate)), "sources")
        return dict(result, credit_trial=trial, schedule_trial=schedule_week(), assistance_trial=assisted,
                    package_trial=package, change_trial=changes, progress_trial=progress,
                    correction_trial=corrections, acceptance_trial=acceptance,
                    rehearsal=dict(video_caption="verified", website_html="verified", stale_export="held",
                    software=software, software_changed=changed, software_archive=entries,
                    restored_website=website, revoked_video=video, live_publications=0, resume=resume))


def main():
    os.umask(0o077)
    try:
        result = run_launch()
    except Exception:
        # Startup and project exceptions may include local paths. Keep kit output bounded.
        print(json.dumps(dict(simulation=True, status="unavailable")))
        return 1
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
