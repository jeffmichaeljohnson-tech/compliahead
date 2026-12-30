"""Install Studio's two baseline hooks only at confirmed, unoccupied Git paths."""

import hashlib
import os
from pathlib import Path
import stat
import subprocess

from bootstrap.fs_atomic_writer import read_regular_file_bytes, verify_no_symlink_ancestors

inferred_anger_or_yelling: bool = False

HOOKS = {"pre-commit": "git_pre_commit_hook", "pre-push": "git_pre_push_hook"}
_UNCONFIRMED = "GIT_HOOKS_PATH_UNCONFIRMED"
_OVERRIDE = "GIT_HOOKS_PATH_OVERRIDE"


def _git_path_conflict(root: Path) -> str:
    """Confirm the selected worktree, Git directory and effective hook location."""
    git_dir = root / ".git"
    config = git_dir / "config"
    verify_no_symlink_ancestors(config, boundary=root)
    if os.path.lexists(config) and not config.is_file():
        return _UNCONFIRMED
    # Studio can be started from another repository. Keep global/conditional Git settings.
    env = os.environ.copy()
    for name in ("GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_IMPLICIT_WORK_TREE", "GIT_PREFIX"):
        env.pop(name, None)

    def git(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["git", "-C", str(root), *args], env=env,
            capture_output=True, stdin=subprocess.DEVNULL, timeout=5, check=False,
        )

    result = git("rev-parse", "--path-format=absolute", "--show-toplevel", "--absolute-git-dir",
                 "--git-path", "hooks/pre-push")
    paths = [Path(os.fsdecode(line)) for line in result.stdout.splitlines()]
    if result.returncode or len(paths) != 3 or paths[:2] != [root, git_dir] or not paths[2].is_absolute():
        return _UNCONFIRMED
    if paths[2] != git_dir / "hooks" / "pre-push":
        return _OVERRIDE
    # Gate 2 rejects even a local override that currently resolves to the default directory.
    local = git("config", "--local", "--get", "core.hooksPath")
    if local.returncode == 0:
        return _OVERRIDE
    return "" if local.returncode == 1 else _UNCONFIRMED


def hook_conflict(root: Path) -> str:
    """An existing hook belongs to the project. Do not unilaterally replace or chain it."""
    folder = root / ".git" / "hooks"
    try:
        verify_no_symlink_ancestors(folder, boundary=root)
        if any(os.path.lexists(folder / name) for name in HOOKS):
            return "GIT_HOOK_EXISTS"
        if folder.exists() and not folder.is_dir():
            return _UNCONFIRMED
        return _git_path_conflict(root)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return _UNCONFIRMED


def create_hooks(root: Path, scripts: dict, created: dict) -> dict[str, str]:
    """Create each hook exclusively and enable execution only after the write succeeds."""
    folder = root / ".git" / "hooks"
    verify_no_symlink_ancestors(folder, boundary=root)
    folder.mkdir(exist_ok=True)
    for name, field in HOOKS.items():
        destination = folder / name
        content = scripts[field].encode("utf-8")
        verify_no_symlink_ancestors(destination, boundary=root)
        fd = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
        try:
            created[destination] = (os.fstat(fd), hashlib.sha256(b"").hexdigest())
            written = os.write(fd, content)
            digest = hashlib.sha256(content[:written]).hexdigest()
            created[destination] = (os.fstat(fd), digest)
            if written != len(content):
                raise OSError("Incomplete Git hook")
            os.fsync(fd)
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o750)
            else:
                os.chmod(destination, 0o750)
            created[destination] = (os.fstat(fd), digest)
        finally:
            os.close(fd)
    return {p.name: digest for p, (_, digest) in created.items()}


def _unchanged(root: Path, path: Path, metadata: os.stat_result, digest: str) -> bool:
    """Check the created file's identity, permissions and content with a bounded read."""
    content = read_regular_file_bytes(path, max_bytes=metadata.st_size, boundary=root)
    current = path.lstat()
    return (stat.S_ISREG(current.st_mode) and os.path.samestat(metadata, current)
            and current.st_mode == metadata.st_mode and hashlib.sha256(content).hexdigest() == digest)


def verify_installed_hooks(root: Path, created: dict) -> None:
    """Do not checkpoint a hook installation changed during onboarding."""
    if _git_path_conflict(root):
        raise OSError("Git hook location changed")
    for path, (metadata, digest) in created.items():
        if not _unchanged(root, path, metadata, digest) or not os.access(path, os.X_OK):
            raise OSError("Git hook changed")


def roll_back_hooks(root: Path, created: dict) -> None:
    """Keep hooks edited or replaced by another process during initialization."""
    for path, (metadata, digest) in created.items():
        try:
            if _unchanged(root, path, metadata, digest):
                path.unlink()
        except (OSError, ValueError):
            continue
