"""Read-only signing schedule and checks for a separately supplied executor plan.

Pair each signature with a strict verification. Each batch needs fresh review
and its own executor confirmation. No command is executed by this module.
"""
from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat

from readiness.bundled_runtime import FOLDER, INDEX, inventory
from scripts import execute_signing_plan as executor
from scripts.build_creator_launcher import MAC_APP, MAC_BIN
from scripts.category_b_desktop_notarize import require_sha256

APP = MAC_APP.split("/")[0]


def schedule(runtime):
    """Only the original archive supplies the ordered runtime inventory."""
    width = executor.MAX_STEPS // 2
    if width < 1 or APP in runtime or len(set(runtime)) != len(runtime):
        raise ValueError("Invalid signing schedule")
    groups = [runtime[i:i + width] for i in range(0, len(runtime), width)] + [[APP]]
    return [
        dict(batch=i, targets=targets, executor_steps=2 * len(targets),
             previous_batch=i - 1 or None, separate_confirmation_required=True,
             input_source=("original_kit" if i == 1 else
                           "rebuilt_launcher_and_signed_runtime" if targets == [APP] else
                           "reviewed_previous_outputs"))
        for i, targets in enumerate(groups, 1)
    ]


def _read_tree(root, original, max_size):
    # Match only known paths. Reject extra files, directories, links and devices.
    folders = {p for k in original for p in (root / k).parents if p != root and root in p.parents}
    files = {}
    remaining = max_size

    def fail(error):
        raise error

    for folder, dirs, names, fd in os.fwalk(root, onerror=fail, follow_symlinks=False):
        for name in dirs:
            if (Path(folder) / name not in folders
                    or not stat.S_ISDIR(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode)):
                raise ValueError("Unexpected staged directory")
        for name in names:
            key = (Path(folder) / name).relative_to(root).as_posix()
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if (key not in original or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or not 0 < info.st_size <= remaining):
                raise ValueError("Unexpected staged file")
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
                if not os.path.samestat(info, os.fstat(stream.fileno())):
                    raise ValueError("Staged input changed")
                files[key] = stream.read(info.st_size + 1)
            remaining -= len(files[key])
            if remaining < 0 or len(files[key]) != info.st_size:
                raise ValueError("Staged input size changed")
    if files.keys() != original.keys():
        raise ValueError("Incomplete staging directory")
    return files


def _check_state(original, files, batches, number):
    prior = {p for b in batches[:number - 1] for p in b["targets"]}
    changed = {k for k in files if files[k] != original[k]}
    if number > 1 and number == len(batches):
        runtime = {k[len(FOLDER) + 1:]: v for k, v in files.items() if k.startswith(FOLDER + "/")}
        if (inventory(runtime) != files[INDEX]
                or sha256(files[INDEX]).hexdigest().encode() not in files[MAC_BIN]
                or sha256(original[INDEX]).hexdigest().encode() in files[MAC_BIN]
                or sha256(files["setup_compliahead.py"]).hexdigest().encode() not in files[MAC_BIN]):
            raise ValueError("Refresh the runtime index and rebuild the launcher")
        prior.update((INDEX, MAC_BIN))
        changed.discard(MAC_APP + "_CodeSignature/CodeResources")
    if changed != prior:
        raise ValueError("Previous or pending signing inputs changed unexpectedly")


def _expected_steps(root, targets, files, identity):
    if not re.fullmatch(r"[0-9a-fA-F]{40}", identity) or set(identity) == {"0"}:
        raise ValueError("Choose the reviewed signing certificate fingerprint")
    for target in targets:
        path = str(root / target)
        inputs = ([str(root / k) for k in sorted(files) if k.startswith(APP + "/")]
                  if target == APP else [path])
        yield dict(argv=[executor.CODESIGN, "--force", "--timestamp", "--options", "runtime",
                         "--sign", identity, path], inputs=inputs)
        yield dict(argv=[executor.CODESIGN, "--verify", "--strict", path], inputs=inputs)


def tree_digest(files):
    hashes = {k: sha256(v).hexdigest() for k, v in files.items()}
    return sha256(json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def check_batch(original, runtime, max_size, *, number, plan_path, identity, input_sha256):
    """Compare one proposed plan with trusted input bytes. No release authorization.

    Keep the original outer manifest until all batches are complete. Pin each
    reviewed staging tree independently using the SHA-256 of a sorted JSON map
    of relative paths to lowercase file digests, compact separators, no newline.
    """
    batches = schedule(runtime)
    if type(number) is not int or not 1 <= number <= len(batches):
        raise ValueError("Unknown signing batch")
    expected = require_sha256(input_sha256, "INPUT_TREE")
    digest, steps, root = executor.load_and_validate_plan(Path(plan_path))
    files = _read_tree(Path(root), original, max_size)
    actual = tree_digest(files)
    if actual != expected:
        raise ValueError("Stale staged input digest")
    _check_state(original, files, batches, number)
    batch = batches[number - 1]
    if steps != list(_expected_steps(Path(root), batch["targets"], files, identity)):
        raise ValueError("Plan differs from the signing batch")
    return dict(batch=number, plan_sha256=digest, input_sha256=actual,
                validated_steps=len(steps), steps_executed=0, separate_confirmation_required=True)
