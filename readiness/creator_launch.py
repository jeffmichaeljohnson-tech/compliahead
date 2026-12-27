"""Offline creator launch. Run with /opt/homebrew/bin/python3 -I -B readiness/creator_launch.py.

All parties, permissions and assets are synthetic. Only the host account source,
host rules and recipient are simulated. Studio and the delivery path run locally.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import replace
from html import escape
from io import BytesIO
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import time
import wave
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
# The installed-package check copies this file alone. Never add the parent
# of that temporary directory to the interpreter's isolated search path.
ROOT = HERE.parent if HERE.name == "readiness" and (HERE.parent / "pyproject.toml").is_file() else None
if ROOT is not None and str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.autopilot import media_index
from apps.command_center.server import CommandCenterStudio
from bootstrap.connected_release import ConnectedRelease, SourceAsset
from bootstrap.creator_connections import Access
from bootstrap.launch_preflight import DestinationPlan
from bootstrap.media_replacements import MediaRef, media_source
from bootstrap.project_installer import bootstrap_project
from bootstrap.release_assets import Asset, ATTRIBUTION_FILENAME, EvidenceStatus, RightsEvidence
from bootstrap.release_decision import Release, Review, Rule

inferred_anger_or_yelling: bool = False

VIDEO = ("youtube_studio", "demo")
SITE = ("website", "https://launch.example")
CREDIT = "Music by Sample Studio"
ALTERNATE_CREDIT = "Alternate by Sample & Co."
REFERENCE = "Fixture audio agreement"
DRAFT = "Opening day"
PROJECT = "sample-launch"


def _require(ok, stage):
    if not ok:
        raise ValueError(f"Unexpected launch result during {stage}")


def _audio(name="launch.wav", amplitude=20):
    buffer = BytesIO()
    with wave.open(buffer, "wb") as audio:
        audio.setparams((1, 1, 8000, 0, "NONE", ""))
        audio.writeframes(bytes((128, 128 + amplitude, 128, 128 - amplitude)) * 40)
    return Asset(name, buffer.getvalue())


def _call(studio, route, **data):
    headers = {"Host": "localhost:8432", "Origin": "http://localhost:8432"}
    if data:
        headers.update({"X-CompliAhead-CSRF": studio.csrf_token, "Content-Type": "application/json"})
    code, _, body = studio.dispatch_request("POST" if data else "GET", "/api/" + route, headers,
                                          json.dumps(data).encode() if data else b"")
    _require(code == 200, route)
    return json.loads(body)


def _onboard(studio):
    setup = _call(studio, "autopilot/onboard-install", scale="solo", surface="media_voice",
                  cpu_mode="balanced", watch_scope="all_files", always_on=False, cloud_scopes=[],
                  core_values_mode="statutory_floor_only", auto_stage_fixes=False)
    _require(setup["organizer"]["status"] == "SCAN_COMPLETE" and not setup["service"]["installed"]
             and not setup["worker"]["worker_running"] and not setup["service"]["cloud_scopes"], "onboarding")
    for provider, account in (VIDEO, SITE):
        _call(studio, "connections", action="add", provider=provider, account=account)
    return setup["status"]


def _record_audio(studio, host, asset, plans):
    key = dict(provider=VIDEO[0], account=VIDEO[1])
    def current_item():
        items = _call(studio, "project-media", action="preview", **key)["items"]
        item, = [r for r in items if r["path"] == asset.name]
        return item

    item = current_item()
    _require(item["digest"] == asset.digest and item["documents"][0]["basis"] == "sha256", "discovery")
    _call(studio, "project-media", action="record", **key, revision=item["revision"],
          status="licensed", reference=REFERENCE, attribution=CREDIT)
    pending = current_item()
    _require(pending["status"] == "review", "pending evidence")
    unconfirmed, _ = host.preflight(plans)
    _require(unconfirmed.decision.status == "held" and unconfirmed.decision.reasons == ("unresolved",),
             "unconfirmed license")
    # A separate fixture supplies the issuer's terms, independent of form data.
    evidence = RightsEvidence(EvidenceStatus.LICENSED, REFERENCE, frozenset({"video"}), CREDIT,
                              requires_attribution=True, destination=VIDEO[0], account=VIDEO[1],
                              asset_sha256=asset.digest)
    host.library.record(evidence)
    rows = _call(studio, "media-credits", digests=[asset.digest])["rows"]
    row, = [row for row in rows if row["provider"] == VIDEO[0]]
    _require(row["status"] == "prepared" and row["credits"] == [CREDIT], "credit preparation")
    return pending["status"], row["status"]


def _preview(studio, text):
    choices = _call(studio, "launch-review")
    file, = [row for row in choices["files"] if row["label"] == "launch.wav"]
    video, = [row["id"] for row in choices["accounts"] if row["label"].startswith("YouTube")]
    website, = [row["id"] for row in choices["accounts"] if row["label"].startswith("Website")]
    result = _call(studio, "launch-review", draft=text, accounts=[video, website], files=[file["id"]],
                   software=["npm"], text_only=False)
    _require(result["preview_only"] is True and len(result["rows"]) == 3, "launch preview")
    return result["rows"]


def _plan(root, asset, key, route):
    def source():
        current = Asset(asset.name, (root / asset.name).read_bytes())
        draft = Release(PROJECT, "opening", route, key[1], "general", "public", DRAFT, "now", current.data, key[0])
        return draft, SourceAsset(current), ()

    return DestinationPlan(*key, source)


def _inspect(body, asset, reviewed, *, destination=VIDEO, credit=CREDIT):
    _require(body == reviewed.envelope(), "reviewed bytes")
    header, data = body.split(b"\n", 1)
    fields = json.loads(header)
    route = "website" if destination == SITE else "video"
    _require((fields["destination"], fields["account"]) == destination and fields["route"] == route and
             fields["project"] == PROJECT and fields["visibility"] == "public" and fields["audience"] == "general" and
             fields["description"] == DRAFT + "\n\n" + credit, "destination and description")
    expected = {asset.name: asset.data, ATTRIBUTION_FILENAME: credit.encode()}
    if destination == SITE:
        expected["ATTRIBUTION.html"] = f'<pre class="media-credit"><span>{escape(credit)}</span></pre>'.encode()
    with ZipFile(BytesIO(data)) as archive:
        _require(archive.namelist() == list(expected) and
                 all(archive.read(name) == value for name, value in expected.items()),
                 "final archive")
        return archive.namelist()


def _handoff(host, plans, access, asset, studio):
    received, website = [], []

    def capture(items):
        def receive(data):
            items.append(data)
            return True
        return receive

    def send(reviewed):
        video, site = host.deliver_selected(plans, reviewed, {VIDEO: capture(received), SITE: capture(website)})
        _require(not website and site.decision.status == "held" and site.decision.reasons == ("unresolved",),
                 "website hold")
        return video.decision

    reviewed = host.preflight(plans)
    _require(reviewed[0].decision.status == "eligible", "initial video review")
    permission = access.pop(VIDEO)
    revoked = send(reviewed)
    _require(revoked.status == "held" and revoked.reasons == ("DESTINATION_PERMISSION_REQUIRED",)
             and not received, "withdrawal")
    access[VIDEO] = replace(permission, revision="renewed")
    stale = send(reviewed)
    _require(stale.status == "held" and stale.reasons == ("SELECTION_CHANGED",) and not received, "changed grant")
    renewed = host.preflight(plans)
    video, site, software = _preview(studio, renewed[0].delivery.release.description)
    _require(video["attribution"] == "present" and video["status"] == software["status"] == "checked"
             and site["status"] == "held", "corrected preview")
    delivered = send(renewed)
    _require(delivered.status == "accepted" and len(received) == 1, "local capture")
    entries = _inspect(received[0], asset, renewed[0].delivery.release)
    duplicate = send(renewed)
    _require(duplicate.status == "held" and duplicate.reasons == ("ALREADY_RESERVED",)
             and len(received) == 1, "duplicate")
    return dict(video=delivered.status, website=site["status"], software_preview=software["status"],
                attribution=video["attribution"], archive=entries, local_captures=len(received),
                withdrawn=revoked.reasons[0], renewed_before_review=stale.reasons[0], duplicate=duplicate.reasons[0])


def _substitution(host, plans, original, alternate):
    root = host.root
    evidence = RightsEvidence(EvidenceStatus.LICENSED, "Fixture alternate agreement", frozenset({"website"}),
                              ALTERNATE_CREDIT, requires_attribution=True, destination=SITE[0],
                              account=SITE[1], asset_sha256=alternate.digest)
    host.library.record(evidence)
    # A file with its own permission does not automatically become interchangeable.
    _require(host.preflight(plans)[1].decision.reasons == ("unresolved",), "unselected alternate")
    primary = MediaRef(original.name, original.digest)
    equivalent = MediaRef(alternate.name, alternate.digest)
    draft, _, _ = plans[1].source()

    def selected(operation):
        source = media_source(root, replace(draft, operation=operation), primary, (equivalent,))
        return plans[0], DestinationPlan(*SITE, source)

    choices = selected("opening")
    reviewed = host.preflight(choices)
    _require(all(r.decision.status == "eligible" for r in reviewed)
             and not reviewed[0].delivery.substituted and reviewed[1].delivery.substituted, "automatic alternate")
    captures = []

    def capture(data):
        captures.append(data)
        return True

    video, site = host.deliver_selected(choices, reviewed, {SITE: capture})
    _require(video.decision.reasons == ("NOT_SELECTED",) and site.decision.status == "accepted"
             and len(captures) == 1, "website only")
    entries = _inspect(captures[0], alternate, reviewed[1].delivery.release,
                       destination=SITE, credit=ALTERNATE_CREDIT)

    # A separate, unreserved edit lets us distinguish changed evidence from a duplicate handoff.
    edit = selected("update")
    before = host.preflight(edit)
    _require(before[1].decision.status == "eligible" and before[1].delivery.substituted, "alternate edit")
    host.library.record(replace(evidence, reference="Fixture website agreement",
                                asset_sha256=original.digest, attribution=CREDIT))
    stale = host.deliver_selected(edit, before, {SITE: capture})[1].decision
    _require(stale.status == "held" and stale.reasons != ("ALREADY_RESERVED",)
             and len(captures) == 1, "changed selection")
    current = host.preflight(edit)[1]
    _require(current.decision.status == "eligible" and not current.delivery.substituted, "restored original")
    release = current.delivery.release
    restored = _inspect(release.envelope(), original, release, destination=SITE)
    unchanged = all((root / item.name).read_bytes() == item.data for item in (original, alternate))
    _require(unchanged, "unchanged sources")
    return dict(website=site.decision.status, video=video.decision.reasons[0], archive=entries,
                stale=stale.status, restored=restored[0], local_captures=len(captures), originals_unchanged=unchanged)


@contextmanager
def _scenario():
    """Keep the same synthetic project alive for additional in-memory output checks."""
    with TemporaryDirectory(prefix="creator-launch-") as temp:
        root = Path(temp).resolve()
        if ROOT is not None and (ROOT == root or ROOT in root.parents):
            raise ValueError("Use a temporary directory outside the checkout")
        asset = _audio()
        alternate = _audio("alternate.wav", 10)
        (root / alternate.name).write_bytes(alternate.data)
        original = root / asset.name
        original.write_bytes(asset.data)
        (root / "launch.receipt.json").write_text(json.dumps({"asset_sha256": asset.digest}), encoding="utf-8")
        (root / "package.json").write_text('{"name":"sample-launch","version":"1.0.0"}', encoding="utf-8")
        bootstrap_project(root, answers_override=dict(
            project_mode="GREENFIELD", actor_role="creator", compliance_tier="shield",
            regulatory_tracks=["iso_42001_42005_42006"], regional_industry_packs=["general_software"],
            publishing_surfaces=["social_video_platforms", "npm_pypi_registry"], commercial_publishing=True,
            core_values_mode="statutory_floor_only", covenant_confirmation="I ACCEPT"))
        expiry = int(time.time()) + 600
        access = {key: Access(*key, PROJECT, "creator", "original", expiry, "publish",
                              frozenset({"general"}), frozenset({"public"})) for key in (VIDEO, SITE)}

        def policy(release):
            allowed = release.project == PROJECT and release.visibility == "public" and release.audience == "general"
            return Review("creator", "solo_owner", "sample-policy", release.fingerprint(), expiry,
                          (Rule("DEMO_AUDIENCE", "personal", allowed),))

        studio = CommandCenterStudio(root, origin="http://localhost:8432", account_source=lambda: tuple(access.values()))
        host = ConnectedRelease(studio.connections, policy)
        try:
            setup = _onboard(studio)
            plans = (_plan(root, asset, VIDEO, "video"), _plan(root, asset, SITE, "website"))
            pending, confirmed = _record_audio(studio, host, asset, plans)
            video, site, software = _preview(studio, DRAFT)
            _require(video["missing"] == [CREDIT] and video["reasons"] == ["MISSING_CREDITS"] and
                     site["reasons"] == ["unresolved"] and software["status"] == "checked", "first preview")
            result = _handoff(host, plans, access, asset, studio)
            _require(original.read_bytes() == asset.data, "original media")
            substitution = _substitution(host, plans, asset, alternate)
            summary = dict(simulation=True, onboarding=setup, pending=pending, confirmed=confirmed,
                           initial_video=video["status"], substitution=substitution, **result)
            yield summary, studio, host, plans, access, asset, alternate
        finally:
            media_index.forget(root)


def run_launch():
    """Create a separate temporary project per run and return only synthetic outcomes."""
    with _scenario() as scenario:
        return scenario[0]


def main():
    os.umask(0o077)
    print(json.dumps(run_launch(), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
