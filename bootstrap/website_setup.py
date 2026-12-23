"""Prepare and undo a local website manifest. Deployment belongs to the creator."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
import stat
import uuid

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors
from bootstrap.fs_file_lock import exclusive_file_lock, workspace_rlock
from bootstrap.policy_monitor import StaleReview
from bootstrap.website_products import local_hashes, manifest, valid_manifest

_DIRS = ("public", "static")
_FOLDER = ".well-known"
_FILE = "compliahead.json"


def validate_receipt(value):
    if value is None:
        return
    if (type(value) is not dict or value.keys() != {"directory", "installed", "prior", "identity"}
            or value["directory"] not in _DIRS or not valid_manifest(value["installed"])
            or value["prior"] is not None and not valid_manifest(value["prior"])
            or type(value["identity"]) is not list or len(value["identity"]) != 4
            or any(type(n) is not int for n in value["identity"])):
        raise ValueError("Invalid setup record")


def _bytes(data):
    if not data:
        return None
    if data["version"] == 2:
        return (json.dumps(data, separators=(",", ":"), sort_keys=True) + "\n").encode()
    return (json.dumps(data, indent=2, sort_keys=True) + "\n").encode()


def _identity(info):
    return [info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns]


@contextmanager
def _folder(root, directory, create=False):
    if directory not in _DIRS:
        raise ValueError("Unexpected site directory")
    verify_no_symlink_ancestors(root)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    with ExitStack() as stack:
        fd = os.open(root, flags)
        stack.callback(os.close, fd)
        parent = os.open(directory, flags, dir_fd=fd)
        stack.callback(os.close, parent)
        if create:
            try:
                os.mkdir(_FOLDER, 0o755, dir_fd=parent)
            except FileExistsError:
                pass
        folder = os.open(_FOLDER, flags, dir_fd=parent)
        stack.callback(os.close, folder)
        yield folder


def _read(folder):
    try:
        fd = os.open(_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
    except FileNotFoundError:
        return None, None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 4096:
            raise ValueError("Unexpected website file")
        raw = stream.read(4097)
        if _identity(info) != _identity(os.stat(_FILE, dir_fd=folder, follow_symlinks=False)):
            raise StaleReview("Website file changed")
        return raw, _identity(info)


def _directories(root):
    choices = []
    for name in _DIRS:
        try:
            info = (root / name).lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("Unexpected directory")
        choices.append(name)
    return choices


def _permission(root, relative, *, verify=False):
    """Never create a ledger on preview. For managed projects verify the grant before any edit."""
    base = root / ".nomos42_data"
    anchors = base / "anchors"
    database = base / "worm_ledger.sqlite3"
    lease = anchors / "active_write_lease.json"
    verify_no_symlink_ancestors(anchors)
    managed = (database, lease, anchors / "fim_anchor.json", anchors / "fim_session.key")
    # Studio also creates an empty anchors directory for uninitialized projects.
    if not any(os.path.lexists(path) for path in managed):
        return True
    for path in managed:
        verify_no_symlink_ancestors(path)
        if not path.is_file() or path.lstat().st_nlink != 1:
            return False
    if not verify:
        # An unsigned hint can only hide a control. It can never authorize a write.
        import time
        from engine.integrity_ledger import _match_glob
        if lease.stat().st_size > 65536:
            return False
        candidate = json.loads(lease.read_bytes())
        return (type(candidate) is dict and type(candidate.get("expires_epoch")) is int
                and candidate["expires_epoch"] > time.time() and type(candidate.get("allowed_globs")) is list
                and any(type(g) is str and _match_glob(relative, g) for g in candidate["allowed_globs"]))
    from engine.integrity_ledger import PersistentWormLedgerFIM
    ledger = PersistentWormLedgerFIM(root)
    return ledger._is_lease_permitted(relative, ledger.get_active_lease_globs())


def preview(root, state, documents):
    """Only inspect fixed local locations, and only within an active whole-project scope."""
    from bootstrap import monitor_settings, policy_review

    receipt, site = state["setup"], state["site"]
    if not receipt and (not site or site["status"] == "off"):
        return None
    result = dict(status="review", path=None, revision=None, can_undo=False, can_download=False)
    if documents is None:
        return result
    policy = policy_review._stored(root)
    if not policy or documents != policy["latest"]:
        return result
    enrolled = site and site["status"] != "off" and monitor_settings.site_selected(root, site)
    hashes = local_hashes(documents)
    available = bool(enrolled and hashes and documents == policy["baseline"])
    material = [state["revision"], policy["revision"], hashes, available]
    result.update(can_download=available, revision=hashlib.sha256(json.dumps(material).encode()).hexdigest())
    if os.name != "posix":
        return dict(result, status="unsupported")
    try:
        choices = _directories(root)
        if not receipt and len(choices) != 1:
            return dict(result, status="unsupported" if available else "review")
        directory = receipt["directory"] if receipt else choices[0]
        result["path"] = "/".join([directory, _FOLDER, _FILE])
        root_info = (root / directory).lstat()
        material.extend([directory, root_info.st_dev, root_info.st_ino])
        result["revision"] = hashlib.sha256(json.dumps(material).encode()).hexdigest()
        if not _permission(root, result["path"]):
            return dict(result, status="protected")
        if directory not in choices:
            return dict(result, status="conflict")
        try:
            with _folder(root, directory) as folder:
                current, identity = _read(folder)
        except FileNotFoundError:
            current, identity = None, None
        if receipt:
            if identity != receipt["identity"] or current != _bytes(receipt["installed"]):
                return dict(result, status="conflict")
            result["can_undo"] = True
        elif current is not None:
            return dict(result, status="conflict")
        if available:
            desired = manifest(site["site_id"], hashes)
            result["status"] = "ready" if not receipt else "installed" if current == _bytes(desired) else "update"
        return result
    except (OSError, ValueError, RecursionError):
        return dict(result, status="conflict")


def _write_new(folder, name, body):
    fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o644, dir_fd=folder)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        os.unlink(name, dir_fd=folder)
        raise


def _replace(folder, old, identity, new):
    """Never adopt a pre-existing file. Only replace the exact tracked version."""
    if old is None:
        _write_new(folder, _FILE, _bytes(new))
    elif new is None:
        if _read(folder) != (_bytes(old), identity):
            raise StaleReview("Website file changed")
        os.unlink(_FILE, dir_fd=folder)
    else:
        temporary = ".compliahead-" + uuid.uuid4().hex
        _write_new(folder, temporary, _bytes(new))
        try:
            if _read(folder) != (_bytes(old), identity):
                raise StaleReview("Website file changed")
            os.replace(temporary, _FILE, src_dir_fd=folder, dst_dir_fd=folder)
        finally:
            try:
                os.unlink(temporary, dir_fd=folder)
            except FileNotFoundError:
                pass
    content, after = _read(folder)
    if content != _bytes(new):
        raise StaleReview("Website file changed")
    return after


def _apply(root, state, action, revision):
    from bootstrap import monitor_settings as settings, policy_review

    docs = policy_review.website_documents(root)
    info = preview(root, state, docs)
    if not info or not revision or revision != info["revision"]:
        raise StaleReview("Refresh website setup")
    receipt = state["setup"]
    previous = receipt and receipt["installed"]
    identity = receipt and receipt["identity"]
    if action == "site_undo":
        if not info["can_undo"]:
            raise StaleReview("Website file changed")
        desired = receipt["prior"]
    else:
        if not info["can_download"]:
            raise PermissionError("Review project notices first")
        live = policy_review.current_policy_digests(root, lambda provider: True)
        if live != docs or policy_review.website_documents(root) != docs:
            raise StaleReview("Project notices changed")
        desired = manifest(state["site"]["site_id"], local_hashes(live))
        if action != "site_download" and (action != "site_prepare" or info["status"] not in ("ready", "update")):
            raise StaleReview("Check current website file")
    if (settings.load(root)["revision"] != state["revision"]
            or preview(root, state, policy_review.website_documents(root)) != info):
        raise StaleReview("Setup changed")
    if action == "site_download":
        return {"manifest": desired}
    if not _permission(root, info["path"], verify=True):
        raise PermissionError("Active website file permission required")
    directory = info["path"].split("/")[0]
    with _folder(root, directory, create=not receipt) as folder:
        after = _replace(folder, previous, identity, desired)
        try:
            record = None if not desired else dict(directory=directory, installed=desired, identity=after,
                                                    prior=previous if action == "site_prepare" else None)
            settings.save(root, dict(state, setup=record))
        except (OSError, ValueError):
            restored = _replace(folder, desired, after, previous)
            if previous:
                # A concurrent monitor refresh can invalidate this save. Restore
                # the identity of the recreated original without undoing the refresh.
                latest = settings.load(root)
                if latest["setup"] == receipt:
                    settings.save(root, dict(latest, setup=dict(receipt, identity=restored)))
            raise
    return None


def apply(root, state, action, revision):
    lock = root / ".nomos42_data" / "live-monitor" / ".setup.lock"
    if not state["revision"]:
        raise StaleReview("No active setup")
    with workspace_rlock(root, "website-setup"):
        verify_no_symlink_ancestors(lock)
        with exclusive_file_lock(lock) as fd:
            if os.fstat(fd).st_nlink != 1:
                raise PermissionError("Invalid setup lock")
            return _apply(root, state, action, revision)
