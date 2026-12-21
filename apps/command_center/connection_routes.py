"""Local destination settings. A browser can save selections and supply credit text."""
from __future__ import annotations

from datetime import datetime, timezone
import re

from bootstrap.attribution_library import AttributionLibrary
from bootstrap.connector_check import connector_check
from bootstrap.creator_connections import ROUTES, identifier
from bootstrap.release_assets import EvidenceStatus, RightsEvidence


class InputError(ValueError):
    pass


def _record(connections, library: AttributionLibrary, data: dict) -> None:
    required = {"action", "provider", "account", "digest", "status", "reference", "attribution"}
    if set(data) not in (required, required | {"expires_at"}):
        raise InputError("Choose a file, a destination and a permission type.")
    provider, account = identifier(data["provider"], data["account"])
    if (provider, account) not in connections.selections():
        raise InputError("Save the destination first.")
    digest = data["digest"]
    if type(digest) is not str or not re.fullmatch("[0-9a-f]{64}", digest):
        raise InputError("Select the file again to calculate its fingerprint.")
    reference, credit = data["reference"], data["attribution"]
    if type(reference) is not str or type(credit) is not str or len(reference) > 500 or len(credit) > 2000:
        raise InputError("Check the reference and credit lengths.")
    if re.search(r"(?i)\b(?:bearer\s+|sk-[\w-]{16}|ghp_\w{16}|ya29\.|access_token=|-----BEGIN .*PRIVATE KEY)",
                 reference + "\n" + credit):
        raise InputError("Keep credentials out of the credit and reference.")
    expiry = None
    if data.get("expires_at") is not None:
        raw = data["expires_at"]
        if type(raw) is not str or len(raw) > 64:
            raise InputError("Check the expiration date.")
        expiry = datetime.fromisoformat(raw)
        if expiry.utcoffset() is None or expiry <= datetime.now(timezone.utc):
            raise InputError("Enter a future date with a time zone.")
    if data["status"] == "ownership_declared" and expiry is None:
        status = EvidenceStatus.OWNERSHIP_DECLARED
        reference = reference.strip() or "Creator declaration"
    elif data["status"] == "licensed" and reference.strip() and credit.strip():
        # Keeping the wording on file does not establish permission to use the asset.
        status = EvidenceStatus.UNRESOLVED
    else:
        raise InputError("For licensed work, supply the reference and the exact credit.")
    library.record(RightsEvidence(status=status, reference=reference, uses=frozenset({ROUTES[provider]}),
                                  attribution=credit or None, requires_attribution=bool(credit.strip()),
                                  account=account, expires_at=expiry, asset_sha256=digest,
                                  destination=provider, origin="creator"))


def _update(connections, library: AttributionLibrary, data: dict) -> None:
    action = data.get("action")
    if action in ("add", "disconnect") and set(data) == {"action", "provider", "account"}:
        connections.select(data["provider"], data["account"], enabled=action == "add")
    elif action == "add_choice" and set(data) == {"action", "choice"}:
        try:
            connections.choices.add(connections, data["choice"])
        except ValueError:
            raise InputError("That account changed. Refresh available accounts and choose again.") from None
    elif action == "record":
        _record(connections, library, data)
    elif action == "withdraw" and set(data) == {"action", "id"}:
        for item in library.index().records:
            if item.origin == "creator" and item.fingerprint() == data["id"]:
                library.withdraw(item)
                return
        raise InputError("Refresh the list and choose a current creator record.")
    else:
        raise InputError("Unknown action or unexpected fields.")


def connection_response(studio, data: dict | None = None, *, health_only=False):
    registry = studio.connections
    library = AttributionLibrary(studio.workspace_root)
    try:
        if health_only and data is not None:
            raise InputError("Use a read-only permission check.")
        if data is not None and data.get("action") == "connector_check":
            if (set(data) != {"action", "target", "authorized"} or data["authorized"] is not True
                    or data["target"] not in ("local", "youtube")):
                raise InputError("Choose a read-only connector check.")
            code, headers, body = studio._safe_json(connector_check(studio, data["target"]))
            return code, {**headers, "Cache-Control": "no-store"}, body
        if data == {"action": "background_stop"}:
            registry.background.stop()
            return studio._safe_json({"background": registry.background.view()})
        if data is not None and data.get("action") == "background_start":
            fields = {"action", "authorized", "revision"}
            if set(data) not in (fields, fields | {"remember"}):
                raise InputError("Choose the saved destinations again.")
            try:
                registry.background.start(authorized=data["authorized"], revision=data["revision"],
                                          remember=data.get("remember", False))
            except ValueError:
                if data.get("remember") is True:
                    raise InputError("Refresh and confirm host access to every saved video account and website, "
                                     "or clear Remember to check this session only.") from None
                raise InputError("Refresh destinations before starting background checks.") from None
            return studio._safe_json({"background": registry.background.view()})
        if studio.youtube is not None and data is not None and data.get("action") == "youtube_start":
            if set(data) - {"action", "privacy_accepted", "notice_revision"}:
                raise InputError("Unexpected sign-in fields.")
            try:
                url = studio.youtube.begin(privacy_accepted=data.get("privacy_accepted"),
                                           notice_revision=data.get("notice_revision"))
            except PermissionError:
                return studio._safe_json({"error": "Review the current privacy notice before signing in."}, 403)
            return studio._safe_json({"url": url})
        if studio.youtube is not None and data == {"action": "youtube_clear"}:
            studio.youtube.clear()
        elif data is not None:
            _update(registry, library, data)
        out = registry.snapshot(health_only=True) if health_only else registry.snapshot()
        out["background"] = registry.background.view()
        if studio.youtube is not None:
            studio.youtube.merge(out)
            for row in out["accounts"]:
                if row["status"] == "read_only" and row.get("health") in ("local_only", "missing"):
                    row["health"] = "read_only"
        if health_only:
            out["accounts"] = [row for row in out["accounts"] if row["saved"]]
            code, headers, body = studio._safe_json(out)
            return code, {**headers, "Cache-Control": "no-store"}, body
        out["evidence"] = [
            dict(id=item.fingerprint(), provider=item.destination, account=item.account,
                 digest=item.asset_sha256, status=item.status.value, reference=item.reference,
                 attribution=item.attribution or "", expires_at=item.expires_at.isoformat() if item.expires_at else None,
                 removable=item.origin == "creator")
            for item in library.index().records if item.destination and item.account
        ]
        return studio._safe_json(out)
    except InputError as exc:
        return studio._safe_json({"error": str(exc)}, 400)
    except (ValueError, TypeError, OverflowError, RecursionError):
        return studio._safe_json({"error": "Check the account identifier, website origin or credit details."
                                  if data is not None else "Local records could not be read."},
                                 400 if data is not None else 503)
    except OSError:
        return studio._safe_json({"error": "Local records are unavailable. Check workspace access."}, 503)
