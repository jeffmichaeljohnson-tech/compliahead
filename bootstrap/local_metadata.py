"""Keep local keys, evidence and working state out of ordinary Git staging."""

from contextlib import ExitStack, contextmanager
import os
from pathlib import Path

from bootstrap.fs_atomic_writer import read_regular_file_bytes, verify_no_symlink_ancestors

inferred_anger_or_yelling: bool = False


def exclude_local_metadata(root: Path) -> None:
    """Create a private-directory ignore rule without editing the project's ignore file."""
    path = root / ".nomos42_data" / ".gitignore"
    verify_no_symlink_ancestors(path, boundary=root)
    if not path.parent.exists():
        if os.name == "nt":
            from bootstrap.windows_storage import initialize_metadata
            initialize_metadata(root)
        else:
            path.parent.mkdir(mode=0o700, exist_ok=True)
    verify_no_symlink_ancestors(path, boundary=root)
    try:
        with path.open("xb") as stream:
            stream.write(b"*\n")
    except FileExistsError:
        rules = read_regular_file_bytes(path, max_bytes=4096, boundary=root).splitlines()
        if [line for line in rules if line and not line.startswith(b"#")] != [b"*"]:
            raise PermissionError("Review the existing .nomos42_data/.gitignore before creating private project data.")


@contextmanager
def local_state_directory(root: Path, lock_file: Path):
    """Pin the state directory and guard first writes from either the wizard or the worker."""
    base = lock_file.parent
    metadata = root / ".nomos42_data"
    verify_no_symlink_ancestors(lock_file, boundary=root)
    with ExitStack() as held:
        if os.name == "nt" and base == metadata / "autopilot":
            from bootstrap.windows_storage import autopilot_directory
            held.enter_context(autopilot_directory(root))
        else:
            if os.name == "nt" and base.is_relative_to(metadata):
                from bootstrap.windows_storage import initialize_metadata
                initialize_metadata(root)
            base.mkdir(mode=0o700, parents=True, exist_ok=True)
        verify_no_symlink_ancestors(lock_file, boundary=root)
        if base.is_relative_to(metadata):
            exclude_local_metadata(root)
        yield
