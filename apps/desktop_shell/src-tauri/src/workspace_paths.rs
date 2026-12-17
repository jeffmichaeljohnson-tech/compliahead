//! Read-only signed bundle vs writable per-user workspace split (`workspace_paths.rs`, child of `shell_process`):
//! a packaged runtime is never the Studio's cwd, so `.nomos42_data` cannot land in signed `Contents/Resources`.

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

#[cfg(unix)] extern "C" { fn getuid() -> u32; }

/// Real uid (`0` off Unix). SAFETY: getuid(2) takes no arguments, cannot fail, and touches no memory.
pub(crate) fn current_uid() -> u32 {
    #[cfg(unix)] return unsafe { getuid() };
    #[cfg(not(unix))] return 0;
}

/// `is_safe_unix_ancestor_mode`, plus macOS `/Applications` itself as root:admin (gid 80) 0o40775. Other group-writable
/// root:admin folders (`/Library/Fonts`), world-writable ones (`/tmp` 0o1777) and 0o775 user folders stay refused.
#[cfg(unix)]
pub(crate) fn is_safe_unix_ancestor_mode_with_gid(dir: &Path, mode: u32, dir_uid: u32, dir_gid: u32, trusted_uid: u32) -> bool {
    super::is_safe_unix_ancestor_mode(mode, dir_uid, trusted_uid)
        || (cfg!(target_os = "macos") && dir == Path::new("/Applications") && dir_uid == 0 && dir_gid == 80 && (mode & 0o002) == 0)
}

/// Pure layout check: `.app/Contents/Resources`, Linux `/usr/lib` or `/opt`, or any `Program Files` folder.
pub(crate) fn is_bundle_layout(app_root: &Path, linux: bool) -> bool {
    let parts: Vec<String> = app_root.components().filter_map(|c| if let Component::Normal(s) = c { Some(s.to_string_lossy().into_owned()) } else { None }).collect();
    let app_bundle = parts.windows(3).any(|w| w[0].ends_with(".app") && w[1] == "Contents" && w[2] == "Resources") || parts.iter().any(|p| p == "compliahead_runtime");
    let program_files = parts.iter().any(|p| p.eq_ignore_ascii_case("Program Files") || p.eq_ignore_ascii_case("Program Files (x86)"));
    let linux_system = linux && app_root.is_absolute() && (parts.first().is_some_and(|p| p == "opt") || parts.starts_with(&["usr".into(), "lib".into()]));
    app_bundle || program_files || linux_system
}

/// Readonly metadata, or a failed create-and-remove probe, marks the root as not writable.
fn is_writable_dir(dir: &Path) -> bool {
    let probe = dir.join(format!(".compliahead_write_probe_{}", std::process::id()));
    std::fs::metadata(dir).is_ok_and(|m| m.is_dir() && !m.permissions().readonly())
        && std::fs::OpenOptions::new().write(true).create_new(true).open(&probe).is_ok()
        && std::fs::remove_file(&probe).is_ok()
}

pub(crate) fn is_bundled_readonly_runtime(app_root: &Path) -> bool { is_bundle_layout(app_root, cfg!(target_os = "linux")) || !is_writable_dir(app_root) }

/// Existing non-symlink dir outside any bundle layout, owned by `uid`, no `refused_mode` bits (read from the canonical path), safe ancestors.
pub(crate) fn validated_workspace_dir(raw: &Path, uid: u32, _refused_mode: u32) -> Option<PathBuf> {
    std::fs::symlink_metadata(raw).ok().filter(|m| m.is_dir() && !m.file_type().is_symlink())?;
    let real = std::fs::canonicalize(raw).ok().filter(|r| !is_bundle_layout(r, cfg!(target_os = "linux")))?;
    let _meta = std::fs::metadata(&real).ok()?;
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::uid(&_meta) != uid || (std::os::unix::fs::MetadataExt::mode(&_meta) & _refused_mode) != 0 {
        return None;
    }
    super::has_safe_ancestors(&real, uid).then_some(real)
}

/// `COMPLIAHEAD_ROOT` may be shared on purpose (only group/world write refused); off Unix no ACL check exists yet, so it is refused.
fn validated_override(raw: &Path) -> Option<PathBuf> {
    if cfg!(unix) { validated_workspace_dir(raw, current_uid(), 0o022) } else { None }
}

/// Per-user data folder: macOS Application Support, Windows `%LOCALAPPDATA%`, Linux `$XDG_DATA_HOME` or `~/.local/share`.
pub(crate) fn default_workspace_dir(os: &str, home: Option<&Path>, local_app_data: Option<&Path>, xdg_data_home: Option<&Path>) -> Option<PathBuf> {
    let base = match (os, xdg_data_home.filter(|p| p.is_absolute())) {
        ("macos", _) => home?.join("Library").join("Application Support").join("org.compliahead.studio"),
        ("windows", _) => local_app_data.filter(|p| p.is_absolute())?.join("CompliAhead"),
        (_, Some(xdg)) => xdg.join("compliahead"),
        (_, None) => home?.join(".local").join("share").join("compliahead"),
    };
    base.is_absolute().then(|| base.join("workspace"))
}

fn create_private_dir(dir: &Path) -> bool {
    let mut builder = std::fs::DirBuilder::new(); builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir).is_ok()
}

/// Testable core: validated override, else the checkout itself for dev runs, else a private (0o700) per-user workspace.
/// A set but unusable override fails closed (`None`) rather than falling back, and never resolves inside a bundled root.
pub(crate) fn resolve_writable_workspace_root_with(app_root: &Path, override_root: Option<&OsStr>, default_dir: Option<PathBuf>) -> Option<PathBuf> {
    let bundled = is_bundled_readonly_runtime(app_root);
    if let Some(raw) = override_root.filter(|v| !v.is_empty()) {
        let bundle_real = std::fs::canonicalize(app_root).ok().filter(|_| bundled);
        return validated_override(Path::new(raw)).filter(|p| !bundle_real.as_ref().is_some_and(|b| p.starts_with(b)));
    } else if !bundled {
        return Some(app_root.to_path_buf());
    }
    let dir = default_dir?;
    let ready = std::fs::symlink_metadata(&dir).is_ok() || create_private_dir(&dir);
    ready.then(|| validated_workspace_dir(&dir, current_uid(), 0o077)).flatten()
}

/// The validated `COMPLIAHEAD_ROOT` override, the only form in which that variable reaches a child process.
pub(crate) fn validated_env_override() -> Option<PathBuf> {
    std::env::var_os("COMPLIAHEAD_ROOT").filter(|v| !v.is_empty()).and_then(|v| validated_override(Path::new(&v)))
}

pub(crate) fn resolve_writable_workspace_root(app_root: &Path) -> Option<PathBuf> {
    let env_path = |k: &str| std::env::var_os(k).map(PathBuf::from);
    let home = env_path("HOME").or_else(|| env_path("USERPROFILE"));
    let default_dir = default_workspace_dir(std::env::consts::OS, home.as_deref(), env_path("LOCALAPPDATA").as_deref(), env_path("XDG_DATA_HOME").as_deref());
    resolve_writable_workspace_root_with(app_root, std::env::var_os("COMPLIAHEAD_ROOT").as_deref(), default_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)] #[test]
    fn applications_root_admin_accepted_on_macos_and_writable_dirs_refused() {
        let apps = Path::new("/Applications");
        assert_eq!(is_safe_unix_ancestor_mode_with_gid(apps, 0o40775, 0, 80, 501), cfg!(target_os = "macos"));
        assert!(!is_safe_unix_ancestor_mode_with_gid(Path::new("/Library/Fonts"), 0o40775, 0, 80, 501));
        for (mode, uid, gid) in [(0o41777, 0, 0), (0o40777, 0, 80), (0o40775, 501, 80), (0o40775, 501, 20), (0o40755, 999, 80)] { assert!(!is_safe_unix_ancestor_mode_with_gid(apps, mode, uid, gid, 501), "{mode:o} {uid}:{gid}"); }
        assert!(is_safe_unix_ancestor_mode_with_gid(Path::new("/tmp/x"), 0o40755, 0, 0, 501));
    }

    #[test]
    fn bundle_layouts_and_default_workspace_dirs() {
        assert!(is_bundle_layout(Path::new("/Applications/CompliAhead Studio.app/Contents/Resources/compliahead_runtime"), false) && is_bundle_layout(Path::new("C:/Users/u/AppData/Local/Programs/CompliAhead Studio/compliahead_runtime"), false));
        assert!(is_bundle_layout(Path::new("/usr/lib/ca"), true) && is_bundle_layout(Path::new("/opt/ca"), true) && is_bundle_layout(Path::new("C:/Program Files/ca"), false));
        assert!(!is_bundle_layout(Path::new("/usr/lib/compliahead-studio"), false) && !is_bundle_layout(Path::new("/Users/dev/ca"), true));
        let home = Path::new("/Users/u");
        assert_eq!(default_workspace_dir("macos", Some(home), None, None), Some(home.join("Library/Application Support/org.compliahead.studio/workspace")));
        assert_eq!(default_workspace_dir("linux", Some(home), None, Some(Path::new("/x/data"))), Some(PathBuf::from("/x/data/compliahead/workspace")));
        assert_eq!(default_workspace_dir("linux", Some(home), None, Some(Path::new("rel"))), Some(home.join(".local/share/compliahead/workspace")));
        assert_eq!(default_workspace_dir("windows", None, Some(Path::new("relative")), None), None);
    }

    #[cfg(unix)] #[test]
    fn bundled_runtime_redirects_to_private_workspace_and_override_wins() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        if !super::super::has_safe_ancestors(&tmp, current_uid()) { return; } // a shared sticky temp dir (Linux `/tmp`) cannot host one
        println!("WORKSPACE_REDIRECT_EXERCISED");
        let base = tmp.join(format!("ca_ws_paths_{}", std::process::id()));
        let (bundle, ws, over, dev) = (base.join("Studio.app/Contents/Resources"), base.join("home/workspace"), base.join("override"), base.join("checkout"));
        std::fs::create_dir_all(&bundle).unwrap(); std::fs::create_dir_all(&dev).unwrap();
        assert_eq!(resolve_writable_workspace_root_with(&bundle, None, Some(ws.clone())), Some(ws.clone()));
        assert_eq!(std::fs::metadata(&ws).unwrap().permissions().mode() & 0o777, 0o700);
        assert!(create_private_dir(&over) && std::os::unix::fs::symlink(&over, base.join("link")).is_ok());
        assert_eq!(resolve_writable_workspace_root_with(&bundle, Some(over.as_os_str()), Some(ws.clone())), Some(over.clone()));
        assert_eq!(validated_workspace_dir(&base.join("link"), current_uid(), 0o022), None);
        let inside = bundle.join("data"); // an override into the signed bundle is refused, not used
        assert!(create_private_dir(&inside) && resolve_writable_workspace_root_with(&bundle, Some(inside.as_os_str()), Some(ws.clone())).is_none());
        let open = base.join("open/workspace"); // a pre-existing default readable by others is refused
        assert!(create_private_dir(&open) && std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).is_ok() && resolve_writable_workspace_root_with(&bundle, None, Some(open)).is_none());
        std::fs::set_permissions(&over, std::fs::Permissions::from_mode(0o775)).unwrap(); // set but unusable: fail closed, no fallback
        assert_eq!(resolve_writable_workspace_root_with(&dev, Some(over.as_os_str()), Some(ws)), None);
        std::fs::remove_dir_all(&base).unwrap();
    }
}
