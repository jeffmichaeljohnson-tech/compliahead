"""Build destination-specific local drafts from freshly reviewed selections only."""
from dataclasses import dataclass
from io import BytesIO
import json
from pathlib import Path
from zipfile import ZipFile, ZipInfo

from apps.autopilot.media_discovery import read_asset
from bootstrap.creator_connections import ROUTES
from bootstrap.export_attribution import render_outputs
from bootstrap.launch_assistance import _PERMISSIONS
from bootstrap.launch_preferences import Preferences, binding
from bootstrap.media_credits import prepare_credits
from bootstrap.media_replacements import _kind, _revision
from bootstrap.policy_review import release_context
from bootstrap.release_assets import EvidenceIndex

FILENAME = "launch-draft.zip"
MAX_BYTES = 256 * 1024 * 1024


@dataclass
class Plan:
    public: dict
    context: str
    prior: list
    selected: list
    media: list
    texts: dict
    evidence: dict

    def archive(self, root):
        buf = BytesIO()
        total = 0
        with ZipFile(buf, "w") as archive:
            for item, entry in zip(self.media, self.evidence["assets"], strict=True):
                data = read_asset(root, item["path"], item["digest"])
                total += len(data)
                if total > MAX_BYTES:
                    raise ValueError("Choose smaller files")
                archive.writestr(ZipInfo(entry["member"]), data)
            for name, content in self.texts.items():
                archive.writestr(ZipInfo(name), content.encode("utf-8"))
            archive.writestr(ZipInfo("CHECKS.json"), json.dumps(self.evidence, sort_keys=True, indent=2))
        return buf.getvalue()


def plan(connections, inventory, index, provider, account, key, files, draft, scope, reasons):
    """Match distinct replacements as a set. A partial set never creates a ZIP."""
    if set(reasons) - (_PERMISSIONS | {"MISSING_CREDITS", "GATE_4_ORIGINAL_REQUIRED"}):
        return None
    route = ROUTES[provider]
    policy, checks = release_context(connections.root, provider, route, account=account, handoff=True)
    if checks:
        return None
    selected = [inventory[k] for k in files]
    used = {item["digest"] for item in selected}
    if len(used) != len(files):
        return None
    records = {}
    for record in index.records:
        records.setdefault(record.asset_sha256, []).append(record)
    match = dict(destination=provider, account=account)
    def inspect(item):
        digest = item["digest"]
        subset = EvidenceIndex(tuple(records.get(digest, ())))
        evidence = subset.match(digest, route, **match)
        credit = prepare_credits(subset, (digest,), route=route, **match)
        return evidence, credit.status == "prepared"

    originals = [inspect(item) for item in selected]
    context = binding(connections, key, files, scope, policy, [e.fingerprint() for e, _ in originals])
    missing = {i for i, (_, ready) in enumerate(originals) if not ready}
    if "GATE_4_ORIGINAL_REQUIRED" in reasons and not missing:
        return None
    prior = Preferences(connections.root).load(context) if missing else []
    candidates = {}
    kinds = {_kind(selected[i]) for i in missing}
    if None in kinds:
        return None
    if missing:
        for file_id, item in inventory.items():
            if (item["document_review"] or item["digest"] in used or item["digest"] not in records
                    or _kind(item) not in kinds):
                continue
            evidence, ready = inspect(item)
            if ready:
                candidates[_revision(file_id, evidence.fingerprint())] = (item, evidence)
    picks = list(files)
    resolved = [e for e, _ in originals]
    # Prefer exact previously chosen mappings, even if a new filename sorts first.
    for i in sorted(missing):
        choices = [k for k, (item, _) in candidates.items() if item["digest"] not in used
                   and _kind(item) == _kind(selected[i])]
        if not choices:
            return None
        folder = Path(selected[i]["path"]).parent
        pick = min(choices, key=lambda k: (len(prior) != len(files) or prior[i] != k,
                   Path(candidates[k][0]["path"]).parent != folder, candidates[k][0]["path"]))
        picks[i] = pick
        selected[i], resolved[i] = candidates[pick]
        used.add(selected[i]["digest"])
    if missing:
        from bootstrap.launch_review import _project
        from bootstrap.media_provenance import Selection
        selection = Selection.for_assets(provider, account, (item["digest"] for item in selected), resolved)
        if _project(connections.root, provider, selection):
            return None
    credits = prepare_credits(index, tuple(item["digest"] for item in selected), route=route, **match)
    if credits.status != "prepared":
        return None
    texts = render_outputs(route, draft, credits)
    texts.setdefault("DESCRIPTION.txt" if route == "website" else "VIDEO-CAPTION.txt", draft)
    swaps, entries = [], []
    for i, (item, evidence) in enumerate(zip(selected, resolved, strict=True)):
        original = inventory[files[i]]
        if i in missing:
            swaps.append(dict(original=original["path"], replacement=item["path"]))
        suffix = Path(item["path"]).suffix.lower()
        entries.append(dict(member=f"media/{i+1:02d}{suffix}", sha256=item["digest"],
                            original_sha256=original["digest"], substituted=i in missing,
                            basis=evidence.status.value, record_sha256=evidence.fingerprint(),
                            expires=evidence.expires_at.isoformat() if evidence.expires_at else None,
                            credit=evidence.attribution or ""))
    proof = dict(version=1, local_draft=True, publishing_authorized=False, destination=provider,
                 selection=key, route=route, policy_revision=policy or None, assets=entries)
    revision = _revision(FILENAME, context, picks, proof, texts, prior)
    public = dict(revision=revision, count=len(files), swaps=swaps, remembered=bool(swaps and prior == picks),
                  credits=list(credits.credits))
    return Plan(public, context, prior, picks, selected, texts, proof)


def apply_choice(connections, payload, review):
    """Ignore client paths and rebuild both before and after reading media."""
    action = payload.get("action")
    if set(payload) != {"action", "revision"} or action not in ("download", "remember", "forget"):
        raise ValueError("Invalid package request")
    def current():
        plans = {}
        review(plans)
        if len(plans) != 1:
            raise ValueError("No complete package")
        proposal = next(iter(plans.values()))
        if proposal.public["revision"] != payload["revision"]:
            raise ValueError("Review the current package")
        return proposal
    item = current()
    if action == "download":
        body = item.archive(connections.root)
        current()
        return FILENAME, body
    if not item.public["swaps"] or item.public["remembered"] != (action == "forget"):
        raise ValueError("Refresh the proposed substitutions")
    Preferences(connections.root).change(item.context, item.prior, item.selected if action == "remember" else [])
    return dict(remembered=action == "remember", preview_only=True)
