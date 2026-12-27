//! Prepare only the current account's local Studio data directory.
//! Embed the same handle and ACL implementation that the Python runtime uses.
//! No module is loaded from the proposed workspace.
use super::{apply_sanitized_env, resolve_python_binary, run_bounded_router_command};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub(super) fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    meta.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
}

const ACCESS: &str = include_str!("../../../../bootstrap/windows_access.py");
const WORKSPACE: &str = r#"
from contextlib import ExitStack
import sys

def known_local_folder():
    buf = c.create_unicode_buffer(260)
    # CSIDL_LOCAL_APPDATA. Do not create a folder from an environment override.
    if c.WinDLL("shell32").SHGetFolderPathW(None, 28, None, 0, buf) != 0:
        raise OSError("Local application data unavailable")
    base = Path(buf.value)
    if not base.is_absolute() or len(base.drive) != 2 or base.drive[1] != ":":
        raise OSError("Expected a local drive")
    return base

def prepare_private(base, target):
    if target != base / "CompliAhead" / "workspace":
        raise PermissionError("Unexpected Studio workspace")
    with ExitStack() as handles:
        for parent in reversed(base.parents):
            handles.enter_context(pin(parent))
        handles.enter_context(pin(base, private=False))
        for folder in (target.parent, target):
            try:
                make_directory(folder)
            except FileExistsError:
                pass
            # Existing shared settings may have trusted system writers. The
            # actual workspace must have a protected, user-only DACL.
            handles.enter_context(pin(folder, private=folder == target))

"#;

pub(super) fn prepare(dir: &Path) -> Option<PathBuf> {
    if !dir.is_absolute() || super::workspace_paths::is_bundle_layout(dir, false) {
        return None;
    }
    let script = format!("{ACCESS}\n{WORKSPACE}\nprepare_private(known_local_folder(), Path(sys.argv[1]))\nprint('READY')");
    let mut cmd = Command::new(resolve_python_binary());
    apply_sanitized_env(&mut cmd);
    cmd.args(["-I", "-B", "-S", "-c", &script]).arg(dir);
    let output = run_bounded_router_command(&mut cmd, true, Duration::from_secs(8))?;
    if !matches!(output.as_slice(), b"READY\r\n" | b"READY\n") {
        return None;
    }
    super::has_safe_ancestors(dir, 0).then(|| dir.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shell_process::workspace_paths::resolve_writable_workspace_root_with;

    #[test]
    fn windows_workspace_rejects_overrides_and_relative_paths() {
        let bundle = Path::new(r"C:\Program Files\CompliAhead\compliahead_runtime");
        assert!(prepare(Path::new(r"\workspace")).is_none());
        assert!(prepare(Path::new(r"C:workspace")).is_none());
        assert!(resolve_writable_workspace_root_with(bundle, Some(bundle.as_os_str()), None).is_none());
    }

    #[test]
    fn windows_private_workspace_round_trip() {
        let checks = r#"
import tempfile
known_local_folder()
with tempfile.TemporaryDirectory() as tmp:
    base = Path(tmp) / "local"
    make_directory(base)
    target = base / "CompliAhead" / "workspace"
    prepare_private(base, target)
    prepare_private(base, target)
    with pin(target, private=True):
        pass
    try:
        prepare_private(base, base / "wrong")
    except PermissionError:
        pass
    else:
        raise AssertionError("unexpected path accepted")
    target.rmdir()
    target.mkdir()  # Inherits permissions, lacks a protected private DACL.
    try:
        prepare_private(base, target)
    except PermissionError:
        pass
    else:
        raise AssertionError("inherited workspace accepted")
"#;
        let status = Command::new("python.exe")
            .args(["-I", "-B", "-S", "-c", &format!("{ACCESS}\n{WORKSPACE}\n{checks}")])
            .status().expect("Python is required for desktop tests");
        assert!(status.success());
    }
}
