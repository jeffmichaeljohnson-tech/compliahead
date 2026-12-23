"""Private creator choices for existing local drafts. Never a permission source."""
import os
import re
import secrets

from bootstrap.correction_drafts import asset_id
from bootstrap.media_replacements import _kind, _revision
from bootstrap.monitor_preferences import identity

ACTIONS = ("pause", "resume", "prefer", "automatic")
MAX_CHOICES = 512
MAX_EXPORTS = 64


def owner(scope, use, source):
    if os.name == "nt":
        from bootstrap.windows_access import current_user_sid
        account = current_user_sid()
    else:
        account = os.getuid()
    return _revision("creator-corrections-v1", scope, use, account, identity(source))


def token(value):
    return type(value) is str and bool(re.fullmatch("[0-9a-f]{64}", value))


def validate(data):
    if (type(data) is not dict or set(data) != {"choices", "exports"}
            or type(data["choices"]) is not dict or len(data["choices"]) > MAX_CHOICES
            or type(data["exports"]) is not list or len(data["exports"]) > MAX_EXPORTS):
        raise ValueError("Invalid correction settings")
    for slot, value in data["choices"].items():
        if (not token(slot) or type(value) is not list or len(value) != 5
                or not all(token(v) for v in (value[0], value[1], value[4]))
                or any(v != "" and not token(v) for v in value[2:4])):
            raise ValueError("Invalid saved choice")
    for entry in data["exports"]:
        if (type(entry) is not list or len(entry) != 5 or not all(map(token, entry[:3]))
                or entry[3] not in ("credit", "substitute")
                or type(entry[4]) is not int or not 0 <= entry[4] <= 253402300799):
            raise ValueError("Invalid export history")


def eligible(row):
    return _kind(row) if row["status"] == "prepared" and not row.get("document_review") else None


def suitable(original, target):
    return (target and eligible(target) and eligible(target) == _kind(original)
            and target["digest"] != original["digest"])


def paused_count(plans, data, actor):
    if not data["choices"]:
        return 0
    return sum(1 for item, plan in plans.items() if plan[2]
               and (entry := data["choices"].get(_revision(actor, item))) and entry[3] == plan[2])


def personalize(rows, data, actor):
    """Use only proposals from the fresh selection. Paths never come from saved data."""
    by_revision = {r["revision"]: r for r in rows}
    for row in rows:
        plan = row.get("correction")
        if not plan:
            continue
        slot = _revision(actor, asset_id(row))
        prior = data["choices"].get(slot)
        selected, paused, nonce = prior[2:] if prior else ("", "", "")
        target = by_revision.get(selected)
        if plan["kind"] == "substitute" and suitable(row, target):
            plan.update(path=target["path"], credits=target["credits"], preferred=selected)
        plan["paused"] = paused == plan["revision"]
        plan["revision"] = _revision(slot, plan["revision"], nonce, plan.get("preferred", ""))


def change(data, actor, use, rows, request, baseline, stamp):
    """Apply one exact revision under the project lock, including completed ZIP assembly."""
    row, = [r for r in rows if r.get("correction", {}).get("revision") == request["revision"]]
    plan = row["correction"]
    action = request["action"]
    item = asset_id(row)
    slot = _revision(actor, item)
    selected = plan.get("preferred", "")
    if plan["paused"] != (action == "resume"):
        raise ValueError("Refresh correction")
    if action == "correction":
        data["exports"].append([actor, item, plan["revision"], plan["kind"], stamp])
        data["exports"] = data["exports"][-MAX_EXPORTS:]
        return
    if action == "prefer" and plan["kind"] == "substitute":
        chosen, = [r for r in rows if r["revision"] == request["choice"]]
        if not suitable(row, chosen):
            raise ValueError("Choose a currently usable file of the same format")
        selected = chosen["revision"]
    elif action == "automatic" and selected:
        selected = ""
    elif action not in ("pause", "resume"):
        raise ValueError("Invalid choice")
    if slot not in data["choices"] and len(data["choices"]) >= MAX_CHOICES:
        raise ValueError("Choice limit reached")
    paused = baseline[item][2] if action == "pause" else ""
    data["choices"][slot] = [use, item, selected, paused, secrets.token_hex(32)]


def retire(data, history, eligible_refs):
    """Only a completed scan may retire a decision. ZIP receipts have independent retention."""
    for slot, entry in list(data["choices"].items()):
        use, item, selected, paused, _ = entry
        current = history.get(use, {}).get(item)
        if not current or not current[2]:
            del data["choices"][slot]
        elif selected and (current[1] != "substitute" or (use, selected) not in eligible_refs):
            del data["choices"][slot]
        elif paused and paused != current[2]:
            entry[3] = ""


def receipts(data, actor, rows):
    names = {asset_id(r): r["path"] for r in rows}
    return [dict(kind=kind, prepared=stamp, path=names.get(item)) for who, item, _, kind, stamp
            in reversed(data["exports"]) if actor == who]
