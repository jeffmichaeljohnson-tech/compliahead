"""Local creator preferences add checks to the existing project and host policy."""
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time

from bootstrap.compliance_modes import resolve_locked_governance_tier
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic
from bootstrap.fs_file_lock import exclusive_file_lock, lock_fd
from bootstrap.release_decision import Delivery, PersonalException, Rule, assess


LEVELS = ("flexible", "balanced", "strict")
RULE = "CREATOR_DESCRIPTION_REQUIRED"


def fingerprint(*parts):
    return sha256(json.dumps(parts, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("Duplicate preference")
    return data


def _private(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or os.name == "posix" and (info.st_mode & 0o077 or info.st_uid != os.geteuid())):
        raise PermissionError("Expected a private regular file")


def _path(root, name):
    if name not in ("standard", "processing"):
        raise ValueError("Unknown preference")
    path = Path(root).absolute() / ".nomos42_data" / "creator" / (name + ".json")
    verify_no_symlink_ancestors(path)
    return path


@contextmanager
def _preference_file(root, path):
    if os.name == "nt":
        from bootstrap.windows_storage import creator_directory, native
        with creator_directory(root, create=False) as folder:
            with native.regular(folder / path.name, os.O_RDONLY) as fd:
                with os.fdopen(fd, "rb", closefd=False) as f:
                    yield f
        return
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as f:
        yield f


def read_private(root, name):
    path = _path(root, name)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    _private(info)
    with _preference_file(root, path) as f:
        _private(os.fstat(f.fileno()))
        if not os.path.samestat(info, os.fstat(f.fileno())) or not 0 < info.st_size <= 8192:
            raise ValueError("Preference changed")
        raw = f.read(8193)
        if len(raw) != info.st_size or not os.path.samestat(info, path.lstat()):
            raise ValueError("Preference changed")
    data = json.loads(raw, object_pairs_hook=_unique)
    if (type(data) is not dict or type(data.get("revision")) is not str
            or not re.fullmatch("[a-f0-9]{64}", data["revision"])):
        raise ValueError("Invalid preference")
    return data


@contextmanager
def locked(root, name):
    path = _path(root, name)
    lock = path.with_suffix(".lock")
    if os.name == "nt":
        from bootstrap.windows_storage import creator_directory, native
        with creator_directory(root, create=True) as folder:
            with native.regular(folder / lock.name, os.O_CREAT | os.O_RDWR) as fd:
                with lock_fd(fd, timeout_sec=1):
                    yield
        return
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    verify_no_symlink_ancestors(lock)
    if os.path.lexists(lock):
        _private(lock.lstat())
    with exclusive_file_lock(lock, timeout_sec=1) as fd:
        _private(os.fstat(fd))
        if not os.path.samestat(lock.lstat(), os.fstat(fd)):
            raise ValueError("Preference changed")
        yield


def save_private(root, name, data):
    path = _path(root, name)
    payload = json.dumps(data, sort_keys=True)
    if os.name == "nt":
        from bootstrap.windows_storage import creator_directory, replace as replace_state
        with creator_directory(root, create=False) as folder:
            replace_state(folder, path.name, payload.encode("utf-8"))
        return
    write_regular_file_atomic(path, payload, root_boundary=Path(root).absolute())


def _initial(root):
    path = Path(root).absolute()
    info = path.stat()
    return fingerprint("default", str(path), info.st_dev, info.st_ino)


def _state(root):
    state = read_private(root, "standard")
    if state is None:
        return dict(level="balanced", line="", revision=_initial(root))
    if (set(state) != {"revision", "level", "line"} or state["level"] not in LEVELS
            or type(state["line"]) is not str or state["line"] and not re.fullmatch("[0-9a-f]{64}", state["line"])):
        raise ValueError("Unknown creator standard")
    return state


def draft_check(root, description):
    if type(description) is not str:
        raise ValueError("Check description")
    state = _state(root)
    expected = state.pop("line")
    empty = not description.strip() or bool(expected and all(
        fingerprint(text.strip()) != expected for text in description.splitlines()))
    return dict(state, reasons=[RULE] if empty and state["level"] == "strict" else [],
                hints=[RULE] if empty and state["level"] == "balanced" else [])


def apply(root, review, description):
    """Bind both delivery preparation and the last handoff check to the chosen standard."""
    result = draft_check(root, description)
    if result["level"] == "balanced" and result["revision"] == _initial(root):
        return review
    if (type(review.rules) is not tuple or not review.rules
            or type(review.policy_revision) is not str or not review.policy_revision.strip()):
        return review
    revision = fingerprint("standard", result["revision"], result["level"], review.policy_revision)
    rules = review.rules
    if result["level"] == "strict":
        rules = (*rules, Rule(RULE, "personal", not result["reasons"]))
    return replace(review, policy_revision=revision, rules=rules)


def _pending(root, host, state, now):
    """The host must supply a current review bound to its own project and signed-in actor."""
    if host is None or state["level"] != "strict":
        return None
    current = host.pending(root)
    if current is None:
        return None
    if type(current) is not Delivery:
        raise ValueError("Expected a trusted review")
    action, review = current.release, current.review
    if (review.role != "solo_owner" or review.actor != host.actor or action.project != host.project
            or not callable(getattr(host, "accept", None))):
        return None
    result = assess(action, review, now)
    if (result.status != "held" or result.reasons != (RULE,) or result != current.decision
            or Rule(RULE, "personal", False) not in review.rules
            or Rule("PROJECT_GATE", "required", True) not in review.rules):
        return None
    minutes = (result.valid_until - now) // 60
    if minutes < 1:
        return None
    revision = fingerprint(state["revision"], result.digest, review.actor, review.policy_revision,
                           result.grant_revision)
    return current, dict(label=f"{action.route.title()} · {result.digest[:12]}", revision=revision,
                         max_minutes=minutes)


def snapshot(root, host=None):
    state = _state(root)
    pending = _pending(root, host, state, int(time.time()))
    state["has_line"] = bool(state.pop("line"))
    return dict(state, locked_tier=resolve_locked_governance_tier(Path(root))[0],
                exception=pending[1] if pending else None)


def update(root, payload, host=None):
    action = payload.get("action")
    with locked(root, "standard"):
        state = _state(root)
        if action == "set_standard":
            if (set(payload) - {"line"} != {"action","revision","level"} or payload["level"] not in LEVELS
                    or payload["revision"] != state["revision"]):
                raise ValueError("Refresh creator standards")
            line = state["line"]
            if "line" in payload:
                text = payload["line"]
                if (type(text) is not str or len(text) > 240 or not text.isprintable()
                        or text.strip() != text):
                    raise ValueError("Enter one short line")
                line = fingerprint(text) if text else ""
            if state["level"] != payload["level"] or state["line"] != line:
                save_private(root, "standard", dict(level=payload["level"], line=line, revision=secrets.token_hex(32)))
        elif action == "personal_exception":
            now = int(time.time())
            pending = _pending(root, host, state, now)
            if (not pending or set(payload) != {"action","revision","minutes"}
                    or payload["revision"] != pending[1]["revision"]
                    or type(payload["minutes"]) is not int or not 1 <= payload["minutes"] <= pending[1]["max_minutes"]):
                raise ValueError("Refresh the current personal review")
            review = pending[0].review
            exception = PersonalException(review.actor, review.policy_revision, review.release_digest, RULE,
                                          now + 60 * payload["minutes"])
            if host.accept(root, exception) is not True:
                raise PermissionError("Exception unavailable")
        else:
            raise ValueError("Choose a creator action")
    return snapshot(root, host)
