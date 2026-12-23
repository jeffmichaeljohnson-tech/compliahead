"""Read-only launch previews. Only the existing delivery adapter can invoke senders."""
from __future__ import annotations

from hashlib import sha256
import json
import re

from apps.autopilot.credit_monitor import project_media
from apps.autopilot.workspace_scope import load_saved_autopilot_settings
from bootstrap.creator_connections import ROUTES, catalog
from bootstrap.creator_standards import draft_check
from bootstrap.draft_attribution import check_draft
from bootstrap.launch_assistance import ARCHIVE, alternative
from bootstrap.media_credits import prepare_credits
from bootstrap.media_changes import snapshot
from bootstrap.media_provenance import Selection, declared_original
from bootstrap.monitor_preferences import identity
from bootstrap.permission_reuse import effective_index
from bootstrap import launch_bundle
from bootstrap.publish_gate import evaluate_project_publish_readiness
from bootstrap.release_decision import command_review
from bootstrap.release_assets import EvidenceStatus
from bootstrap.repo_recon import has_media_provenance

SOFTWARE = {
    "git": ("Git push", "git push"),
    "github": ("GitHub release", "gh release create"),
    "npm": ("npm package", "npm publish"),
    "pypi": ("Python package", "twine upload"),
    "cargo": ("Rust crate", "cargo publish"),
    "docker": ("Container image", "docker push"),
}
_LABELS = {item["id"]: item["label"] for item in catalog()}


def _id(*parts):
    return sha256(json.dumps(parts, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _accounts(connections):
    return {_id(provider, account, version): (provider, account)
            for (provider, account), version in sorted(connections.selections().items())}


def _workspace(connections):
    info = connections.root.stat()
    return _id("launch-v1", str(connections.root), info.st_dev, info.st_ino, identity(connections.source))


def _media(root):
    scan = project_media(root)
    return scan["status"], {_id(r["path"], r["digest"], r.get("documents", [])): r for r in scan["items"]}


def choices(connections):
    accounts = _accounts(connections)
    status, files = _media(connections.root)
    return dict(status=status, media=snapshot(status, files),
                files=[dict(id=key, label=item["path"]) for key, item in files.items()],
                accounts=[dict(id=key, label=_LABELS[p] + " · " + a, supported=ROUTES[p] != "reference")
                          for key, (p, a) in accounts.items()],
                software=[dict(id=key, label=val[0]) for key, val in SOFTWARE.items()])


def _codes(result):
    """Return only reason identifiers. Never include file content, paths or ticket details."""
    reasons = result["blocking_reasons"]
    if (type(reasons) is not list or type(result["allowed"]) is not bool
            or result["allowed"] == bool(reasons)):
        raise ValueError("Incomplete project check")
    codes = []
    for reason in reasons:
        code = reason.partition(":")[0]
        codes.append(code if re.fullmatch(r"[A-Z][A-Z0-9_]{1,80}", code) else "PROJECT_REVIEW")
    return codes


def _project(root, provider, selection=None):
    try:
        return _codes(evaluate_project_publish_readiness(root, destination=provider, media_selection=selection))
    except Exception:
        return ["CHECK_UNAVAILABLE"]


def release_context(root, provider, route, *, account):
    """Use the same current-document check as the bundle's final handoff."""
    return launch_bundle.release_context(root, provider, route, account=account, handoff=True)


def _row(key, label, reasons, *, attribution="not_applicable", missing=(), checks=()):
    return dict(id=key, label=label, status="held" if reasons else "checked", reasons=list(dict.fromkeys(reasons)),
                attribution=attribution, missing=list(missing), checks=list(checks))


def _selection(values, limit):
    return (type(values) is list and len(values) <= limit
            and all(type(v) is str and len(v) <= 64 for v in values) and len(set(values)) == len(values))


def review_launch(connections, *, accounts, files, software, draft, text_only, export=None,
                  suggest_alternatives=False, bundle_plans=None, observations=None):
    """Review an explicit set of outputs. No command, path or sender comes from the client."""
    if (not _selection(accounts, 32) or not _selection(files, 32) or not _selection(software, len(SOFTWARE))
            or not (accounts or software) or not set(software) <= SOFTWARE.keys()
            or type(text_only) is not bool or (accounts and bool(files) == text_only)
            or (not accounts and (files or text_only or draft))
            or any(not re.fullmatch("[a-f0-9]{64}", key) for key in accounts + files)
            or type(draft) is not str or len(draft) > 32768 or "\x00" in draft):
        raise ValueError("Select destinations and the media in this draft")
    if export is not None and (len(accounts) != 1 or software or text_only or type(export) is not dict
                               or set(export) != {"filename", "revision"}
                               or any(type(field) is not str for field in export.values())):
        raise ValueError("Select one reviewed account and credit format")
    draft.encode("utf-8")
    download = None
    root = connections.root
    workspace = _workspace(connections)
    scope = load_saved_autopilot_settings(root)
    whole = scope["configured"] and scope["watch_scope"] == "all_files"
    standard = draft_check(root, draft) if accounts and whole else None
    if observations is not None:
        observations.update(workspace=workspace, scope=_id(scope), standard=standard, accounts={})
    targets = _accounts(connections) if accounts else {}
    marker_flags = None
    rows = []
    file_reasons, digests, media = [], (), None
    if files:
        try:
            status, inventory = _media(root)
            media = snapshot(status, inventory)
            if status != "ready":
                file_reasons.append("MEDIA_INCOMPLETE")
            selected = [inventory[f] for f in files]
            digests = tuple(dict.fromkeys(r["digest"] for r in selected))
            if any(r["document_review"] for r in selected):
                file_reasons.append("DOCUMENT_REVIEW")
        except Exception:
            file_reasons = ["MEDIA_CHANGED"]
    try:
        index = effective_index(connections) if digests and not file_reasons else None
    except Exception:
        file_reasons = ["EVIDENCE_UNAVAILABLE"]
    for key in accounts:
        if key not in targets:
            rows.append(_row(key, "Saved account", ["ACCOUNT_CHANGED"]))
            continue
        provider, account = targets[key]
        label = _LABELS[provider] + " · " + account
        route = ROUTES[provider]
        if route not in ("website", "video"):
            rows.append(_row(key, label, ["REFERENCE_ONLY"]))
            continue
        evidence, selection = [], None
        reasons = list(file_reasons)
        if index is not None:
            try:
                evidence = [index.match(d, route, destination=provider, account=account) for d in digests]
                selection = Selection.for_assets(provider, account, digests, evidence)
            except Exception:
                reasons.append("EVIDENCE_UNAVAILABLE")
        reasons.extend(_project(root, provider, selection) if whole else ["SCOPE_REQUIRED"])
        checks = ()
        policy = None
        if whole:
            reasons.extend(standard["reasons"])
            try:
                policy, checks = release_context(root, provider, route, account=account)
                if checks:
                    reasons.append("HOST_CHECKS")
            except Exception:
                reasons.append("POLICY_REVIEW")
        credit, missing = ("none" if text_only else "review"), ()
        formats = {}
        option = None
        bundle = None
        records = []
        working = None
        if selection is not None:
            try:
                records = [item.fingerprint() for item in evidence]
                binding = _id(workspace, scope, policy, standard, records)
                proposal = prepare_credits(index, digests, destination=provider, account=account, route=route)
                check = check_draft(draft, proposal)
                credit, missing = check.status, check.missing
                # Only prepare a screen preview. Never remove a release reason, create
                # an export revision or infer media origin from a file extension.
                if (observations is not None and whole and credit != "review"
                        and len(digests) == len(files)
                        and all(e.status == EvidenceStatus.OWNERSHIP_DECLARED for e in evidence)):
                    if marker_flags is None:
                        marker_flags = tuple(has_media_provenance(root / item["path"], boundary=root)
                                             for item in selected)
                    corrected = check.corrected(draft)
                    if len(corrected) <= 262144 and check_draft(corrected, proposal).status in ("none", "present"):
                        working = dict(selected=len(files), markers_detected=sum(marker_flags),
                                       originals_declared=sum(map(declared_original, evidence)),
                                       append=corrected[len(draft):])
                if credit == "review":
                    reasons.extend(check.reasons)
                if missing:
                    reasons.append("MISSING_CREDITS")
                if credit in ("present", "missing") and not set(reasons) - {"MISSING_CREDITS"}:
                    from bootstrap.export_attribution import render_outputs
                    if missing and check_draft(check.corrected(draft), proposal).status != "present":
                        raise ValueError("Credit correction could not be verified")
                    for name, text in render_outputs(route, draft, proposal).items():
                        revision = _id(key, files, draft, name, text, binding)
                        formats[name] = revision
                        if export == dict(filename=name, revision=revision):
                            download = name, text.encode("utf-8")
                if credit == "review" and (suggest_alternatives or export and export["filename"] == ARCHIVE):
                    def fingerprint(*parts):
                        return _id(*parts, binding) if parts[0] == ARCHIVE else _id(*parts)
                    option, download = alternative(connections, inventory, index, provider, account,
                                                   key, files, draft, reasons, export, fingerprint)
                if bundle_plans is not None:
                    bundle = launch_bundle.plan(connections, inventory, index, provider, account,
                                                key, files, draft, scope, reasons)
                    if bundle:
                        if (bundle.evidence["policy_revision"] or "") != policy:
                            raise ValueError("Policy changed")
                        bundle.public["revision"] = _id(bundle.public["revision"], binding)
            except Exception:
                reasons.append("EVIDENCE_UNAVAILABLE")
                working = None
                formats.clear()
                download = None
                option = None
                bundle = None
        if observations is not None:
            observations["accounts"][key] = dict(route=route, policy=policy, records=records)
        rows.append(dict(_row(key, label, reasons, attribution=credit, missing=missing, checks=checks), formats=formats))
        if working is not None:
            observations["accounts"][key]["markers"] = marker_flags
            observations["accounts"][key]["originals"] = working["originals_declared"]
            rows[-1]["working_copy"] = working
        if option is not None:
            rows[-1]["alternative"] = option
        if bundle is not None:
            rows[-1]["bundle"] = bundle.public
            bundle_plans[key] = bundle
    for surface in software:
        label, command = SOFTWARE[surface]
        try:
            if not whole:
                reasons = ["SCOPE_REQUIRED"]
            else:
                result = command_review(root, command)
                if result.get("status") not in ("CHECKED", "HELD") or result.get("is_publishing_command") is not True:
                    raise ValueError("Unknown software action")
                reasons = _codes(result)
                if result["allowed"] != (result["status"] == "CHECKED"):
                    raise ValueError("Inconsistent software check")
        except Exception:
            reasons = ["CHECK_UNAVAILABLE"]
        rows.append(_row(surface, label, reasons))
    if (workspace != _workspace(connections) or (accounts and targets != _accounts(connections))
            or scope != load_saved_autopilot_settings(root)):
        raise ValueError("Settings changed during review")
    if standard is not None and draft_check(root, draft) != standard:
        raise ValueError("Creator standard changed during review")
    if export is not None:
        if download is None:
            raise ValueError("Refresh the credit preview")
        return download
    result = dict(rows=rows, checked=sum(r["status"] == "checked" for r in rows), preview_only=True)
    if files:
        result["media"] = media or snapshot("unavailable", {})
    return result
