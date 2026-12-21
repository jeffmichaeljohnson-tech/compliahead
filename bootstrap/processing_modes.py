"""Creator choice of where to evaluate saved review results. Gate decisions stay local."""
from dataclasses import dataclass
import os
from pathlib import Path
import re
import secrets
import time

from bootstrap.creator_standards import fingerprint, locked, read_private, save_private
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors

MODES = ("local", "hybrid", "cloud")


@dataclass(frozen=True)
class Permission:
    """A trusted integration confirms current consent independently of Studio.

    permission(root) must read local state only. Its revision changes on reconnection,
    revocation or changes to destination, authorized data, project or signed-in actor.
    compute(grant, request) must time-limit the job, check grant at dispatch,
    and pass only request to the processor without persistence or retry.
    """
    provider: str
    actor: str
    project: str
    scope: str
    revision: str
    expires: int
    modes: tuple[str, ...]


def scope(root):
    from apps.autopilot.background_status import scope_id
    from apps.autopilot.workspace_scope import load_saved_autopilot_settings
    path = Path(root).absolute()
    verify_no_symlink_ancestors(path)
    state = load_saved_autopilot_settings(path)
    if not state["configured"] or state["watch_scope"] != "all_files" and not state["selected_folders"]:
        return ""
    selected = scope_id(path, state["watch_scope"], state["selected_folders"])
    return fingerprint("review-processing", selected, os.getuid() if hasattr(os, "getuid") else str(Path.home()))


def _permission(root, host, selected):
    if host is None or not selected:
        return None
    try:
        grant = host.permission(root)
        if (type(grant) is Permission and callable(host.compute)
                and type(grant.provider) is str and re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9 _-]{0,63}", grant.provider)
                and all(type(x) is str and x.strip() == x and 1 <= len(x) <= 256
                        for x in (grant.actor, grant.project, grant.revision, grant.scope))
                and type(grant.expires) is int and grant.expires > int(time.time())
                and type(grant.modes) is tuple and 1 <= len(grant.modes) <= 2
                and len(set(grant.modes)) == len(grant.modes)
                and all(type(mode) is str and mode in MODES[1:] for mode in grant.modes)
                and grant.scope == selected):
            return grant
    except Exception:
        # A missing grant must never cause a transfer or prevent reverting to local.
        return None
    return None


def _choice(root):
    data = read_private(root, "processing")
    if data is None:
        return dict(mode="local", target="", revision=fingerprint("local", str(Path(root).absolute())))
    if (set(data) != {"mode","target","revision"} or data["mode"] not in MODES
            or type(data["target"]) is not str or
            (data["target"] != "" if data["mode"] == "local" else
             not re.fullmatch("[a-f0-9]{64}", data["target"]))):
        raise ValueError("Invalid processing choice")
    return data


def resolve(root, host):
    state = _choice(root)
    selected = scope(root)
    grant = _permission(root, host, selected)
    target = fingerprint(vars(grant)) if grant else ""
    mode = state["mode"]
    available = ["local", *(grant.modes if grant else ())]
    ready = mode == "local" or (mode in available and state["target"] == target)
    revision = fingerprint(state, target, selected)
    return dict(mode=mode, available=available, status="ready" if ready else "unavailable",
                provider=grant.provider if grant else None, revision=revision), grant


def snapshot(root, host=None):
    from apps.autopilot.processing_worker import recent
    data, _ = resolve(root, host)
    data["last"] = recent(root, data["revision"]) if data["status"] == "ready" else None
    return data


def update(root, payload, host=None):
    from apps.autopilot.processing_worker import run
    action = payload.get("action")
    if action == "run_processing" and set(payload) == {"action", "revision"}:
        if type(payload["revision"]) is not str or not payload["revision"]:
            raise ValueError("Refresh processing settings")
        run(root, host, expected=payload["revision"])
    elif action == "set_processing" and set(payload) == {"action","revision","mode","authorized"}:
        with locked(root, "processing"):
            current, grant = resolve(root, host)
            mode = payload["mode"]
            if (current["revision"] != payload["revision"] or mode not in current["available"]
                    or payload["authorized"] is not (mode != "local")):
                raise ValueError("Check processing choice and permission")
            target = fingerprint(vars(grant)) if mode != "local" else ""
            save_private(root, "processing", dict(mode=mode, revision=secrets.token_hex(32), target=target))
    else:
        raise ValueError("Invalid processing action")
    return snapshot(root, host)
