//! Trusted app-root resolution, dual-stack loopback Studio verification, and bounded worker lifecycle (`shell_process.rs`).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

#[path = "workspace_paths.rs"] pub(crate) mod workspace_paths;
#[cfg(windows)]
#[path = "windows_workspace.rs"] mod windows_workspace;

const SAFE_ENV_KEYS: &[&str] = &[
    "PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "SystemRoot", "USERPROFILE", "TEMP", "COMPLIAHEAD_ROOT", "LOCALAPPDATA", "XDG_DATA_HOME",
];

pub(crate) fn apply_sanitized_env(cmd: &mut Command) {
    cmd.env_clear();
    for key in SAFE_ENV_KEYS {
        if *key == "COMPLIAHEAD_ROOT" {
            // Forwarded only after validation: an existing, non-symlink, owner-only directory.
            if let Some(root) = workspace_paths::validated_env_override() {
                cmd.env(key, root);
            }
        } else if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    cmd.env("PYTHONSAFEPATH", "1").env("PYTHONNOUSERSITE", "1").env("PYTHONDONTWRITEBYTECODE", "1");
}

pub(crate) fn is_regular_non_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file() && !m.file_type().is_symlink())
}

#[cfg(unix)]
pub(crate) fn is_safe_unix_ancestor_mode(mode: u32, dir_uid: u32, trusted_uid: u32) -> bool {
    (mode & 0o022) == 0 && (dir_uid == 0 || dir_uid == trusted_uid)
}

pub(crate) fn has_safe_ancestors(candidate_root: &Path, trusted_uid: u32) -> bool {
    #[cfg(not(unix))]
    let _ = trusted_uid;
    for dir in candidate_root.ancestors() {
        let Ok(meta) = std::fs::symlink_metadata(dir) else { return false };
        #[cfg(windows)]
        if windows_workspace::is_reparse_point(&meta) { return false; }
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if !workspace_paths::is_safe_unix_ancestor_mode_with_gid(dir, meta.mode(), meta.uid(), meta.gid(), trusted_uid) {
                return false;
            }
        }
    }
    true
}

fn current_exe_uid() -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(std::fs::symlink_metadata(std::env::current_exe().ok()?).ok()?.uid())
    }
    #[cfg(not(unix))]
    {
        Some(0u32)
    }
}

pub(crate) fn validate_candidate_root(path: PathBuf) -> Option<PathBuf> {
    let uid = current_exe_uid()?;
    let ok = is_regular_non_symlink(&path.join("bootstrap/cli_main.py"))
        && is_regular_non_symlink(&path.join("apps/desktop_shell/deep_link_router.py"))
        && has_safe_ancestors(&path, uid);
    ok.then_some(path)
}

/// Bundle siblings, built with `join` only (no `..`): macOS `Contents/Resources`, Linux `../lib/<productName>` and
/// `/usr/lib/compliahead{,-studio}`, and Windows `<exe_dir>[/resources]`, each both direct and with `compliahead_runtime`.
pub(crate) fn packaged_root_candidates(exe_dir: &Path) -> Vec<PathBuf> {
    let pair = |base: PathBuf| [base.clone(), base.join("compliahead_runtime")];
    let mut out: Vec<PathBuf> = exe_dir.parent().into_iter().flat_map(|c| pair(c.join("Resources"))).collect();
    out.extend(exe_dir.parent().into_iter().flat_map(|c| pair(c.join("lib").join("CompliAhead"))));
    out.extend(exe_dir.parent().into_iter().flat_map(|c| pair(c.join("lib").join("CompliAhead Studio"))));
    out.push(exe_dir.join("compliahead_runtime"));
    out.extend(pair(exe_dir.join("resources")));
    out.extend(pair(PathBuf::from("/usr/lib/compliahead")));
    out.extend(pair(PathBuf::from("/usr/lib/compliahead-studio")));
    out
}

pub(crate) fn resolve_trusted_app_root() -> Option<PathBuf> {
    // Bundled runtime first, so a same-user directory above the installed app cannot shadow it; dev builds fall through.
    let exe = std::env::current_exe().ok()?;
    let bundled = exe.parent().and_then(|d| packaged_root_candidates(d).into_iter().find_map(validate_candidate_root));
    bundled.or_else(|| exe.ancestors().find_map(|a| validate_candidate_root(a.to_path_buf())))
}

/// Windows Python 3.11+ candidates in preference order: `%LOCALAPPDATA%`, `C:\Program Files`, and `C:\Python3xx`.
pub(crate) fn windows_python_candidates(local_app_data: Option<&Path>) -> Vec<PathBuf> {
    let vers = ["Python315", "Python314", "Python313", "Python312", "Python311"];
    let user = local_app_data.into_iter().flat_map(|b| vers.map(|v| b.join("Programs").join("Python").join(v).join("python.exe")));
    let prog = vers.map(|v| PathBuf::from(r"C:\Program Files").join(v).join("python.exe"));
    let root = vers.map(|v| PathBuf::from(format!(r"C:\{v}\python.exe")));
    user.chain(prog).chain(root).collect()
}

/// Interpreter candidates in preference order across POSIX and Windows.
pub(crate) fn python_candidates(local_app_data: Option<&Path>) -> Vec<PathBuf> {
    if cfg!(windows) {
        return windows_python_candidates(local_app_data);
    }
    ["/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3"].map(PathBuf::from).to_vec()
}

/// First existing candidate passing `is_supported`; else the first existing file; else the first candidate.
pub(crate) fn select_python_binary(candidates: &[PathBuf], is_supported: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    let existing: Vec<&PathBuf> = candidates.iter().filter(|p| p.is_file()).collect();
    existing.iter().find(|p| is_supported(p)).or(existing.first()).map(|p| (*p).clone()).or_else(|| candidates.first().cloned())
}

static PYTHON_BIN: OnceLock<PathBuf> = OnceLock::new();

/// Cached `>= 3.11` interpreter, probed once per process (skips Apple CLT Python 3.9 when a newer one exists).
pub(crate) fn resolve_python_binary() -> &'static Path {
    PYTHON_BIN.get_or_init(|| {
        let probe = |bin: &Path| {
            let mut cmd = Command::new(bin);
            apply_sanitized_env(&mut cmd);
            cmd.args(["-I", "-c", "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)"]);
            run_bounded_router_command(&mut cmd, false, Duration::from_secs(3)).is_some()
        };
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let fallback = if cfg!(windows) { r"C:\Python313\python.exe" } else { "/usr/bin/python3" };
        select_python_binary(&python_candidates(local.as_deref()), probe).unwrap_or_else(|| PathBuf::from(fallback))
    })
}

pub(crate) fn is_loopback_port_listening(port: u16) -> bool {
    let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let v6 = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port));
    TcpStream::connect_timeout(&v4, Duration::from_millis(50)).is_ok()
        || TcpStream::connect_timeout(&v6, Duration::from_millis(50)).is_ok()
}

pub(crate) fn is_valid_bootstrap_meta_with_nonce(buf: &[u8], expected_nonce: Option<&str>) -> bool {
    let text = String::from_utf8_lossy(buf);
    let Some((head, body)) = text.split_once("\r\n\r\n") else { return false };
    let first = head.lines().next().unwrap_or("");
    if !(first.starts_with("HTTP/1.1 200") || first.starts_with("HTTP/1.0 200")) {
        return false;
    }
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(body.trim()) else { return false };
    let base_ok = parsed.get("csrf_token").and_then(|v| v.as_str()).is_some()
        && parsed.get("rp_id").and_then(|v| v.as_str()).is_some();
    base_ok && expected_nonce.map_or(true, |n| parsed.get("launch_nonce").and_then(|v| v.as_str()) == Some(n))
}

#[cfg(test)]
pub(crate) fn is_valid_bootstrap_meta_response(buf: &[u8]) -> bool {
    is_valid_bootstrap_meta_with_nonce(buf, None)
}

pub(crate) fn probe_bootstrap_meta_addr_with_nonce(addr: SocketAddr, port: u16, expected_nonce: Option<&str>) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(80)) else { return false };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let req = format!("GET /api/bootstrap-meta HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = Vec::with_capacity(4096);
    stream.take(262_144).read_to_end(&mut buf).is_ok() && is_valid_bootstrap_meta_with_nonce(&buf, expected_nonce)
}

pub(crate) fn probe_bootstrap_meta_addr(addr: SocketAddr, port: u16) -> bool {
    probe_bootstrap_meta_addr_with_nonce(addr, port, None)
}

#[cfg(test)]
pub(crate) fn probe_bootstrap_meta(port: u16) -> bool {
    probe_bootstrap_meta_addr_with_nonce(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port), port, None)
}

pub(crate) fn probe_bootstrap_meta_with_nonce(port: u16, nonce: &str) -> bool {
    probe_bootstrap_meta_addr_with_nonce(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port), port, Some(nonce))
}

pub(crate) fn is_ipv6_loopback_hijacked(port: u16) -> bool {
    let v6 = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port));
    TcpStream::connect_timeout(&v6, Duration::from_millis(50)).is_ok()
        && !probe_bootstrap_meta_addr(v6, port)
}

pub(crate) fn graceful_stop_child(child: &mut Child) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    drop(child.stdin.take());
    #[cfg(unix)]
    {
        let pid = child.id().to_string();
        let _ = Command::new("/bin/kill")
            .args(["-s", "TERM", &pid])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        for _ in 0..20 {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Runs the bundled `cli_main.py` with a writable workspace as cwd and `COMPLIAHEAD_ROOT`, so a signed read-only
/// bundle never receives `.nomos42_data`.
pub(crate) fn spawn_local_studio_server(app_root: &Path) -> Option<Child> {
    let cli_script = app_root.join("bootstrap/cli_main.py");
    if !is_regular_non_symlink(&cli_script) || is_loopback_port_listening(8430) {
        return None;
    }
    let ws_root = workspace_paths::resolve_writable_workspace_root(app_root)?;
    let mut cmd = Command::new(resolve_python_binary());
    apply_sanitized_env(&mut cmd);
    let mut child = cmd
        .args(["-I", "-B", "-u", &cli_script.to_string_lossy(), "studio", "--host", "127.0.0.1", "--port", "8430"])
        .env("COMPLIAHEAD_ROOT", &ws_root)
        .current_dir(&ws_root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    if let Some(stdout) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut sender = Some(tx);
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Some(s) = sender.as_ref() {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim()) {
                        if let Some(n) = v.get("launch_nonce").and_then(|x| x.as_str()).filter(|x| !x.is_empty()) {
                            let _ = s.send(n.to_string());
                            sender = None;
                        }
                    }
                }
            }
        });
    }
    let Some(nonce) = rx.recv_timeout(Duration::from_millis(8000)).ok() else {
        graceful_stop_child(&mut child);
        return None;
    };
    for _ in 0..40 {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return None;
        }
        if probe_bootstrap_meta_with_nonce(8430, &nonce) {
            return Some(child);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    graceful_stop_child(&mut child);
    None
}

pub(crate) fn verify_or_spawn_studio_server(app_root: &Path) -> Result<Option<Child>, &'static str> {
    if is_ipv6_loopback_hijacked(8430) {
        return Err("IPV6_LOOPBACK_ORIGIN_CONFLICT");
    }
    if is_loopback_port_listening(8430) {
        return Err("UNTRUSTED_PORT_8430_OCCUPANT");
    }
    let Some(mut child) = spawn_local_studio_server(app_root) else {
        return Err("STUDIO_SERVER_STARTUP_FAILED");
    };
    if is_ipv6_loopback_hijacked(8430) {
        graceful_stop_child(&mut child);
        return Err("IPV6_LOOPBACK_ORIGIN_CONFLICT");
    }
    Ok(Some(child))
}

pub(crate) fn run_bounded_router_command(cmd: &mut Command, capture_stdout: bool, timeout: Duration) -> Option<Vec<u8>> {
    cmd.stdin(Stdio::null()).stderr(Stdio::null());
    cmd.stdout(if capture_stdout { Stdio::piped() } else { Stdio::null() });
    let mut child = cmd.spawn().ok()?;
    for _ in 0..(timeout.as_millis() / 50).max(1) {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => {
                if !capture_stdout {
                    return Some(Vec::new());
                }
                let mut out = Vec::with_capacity(512);
                child.stdout.take()?.take(16_384).read_to_end(&mut out).ok()?;
                return Some(out);
            }
            Ok(Some(_)) | Err(_) => return None,
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    graceful_stop_child(&mut child);
    None
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn unix_ancestor_mode_rejects_world_or_group_writable_and_foreign_uid() {
        assert!(is_safe_unix_ancestor_mode(0o755, 0, 501));
        assert!(is_safe_unix_ancestor_mode(0o700, 501, 501));
        assert!(!is_safe_unix_ancestor_mode(0o1777, 0, 501));
        assert!(!is_safe_unix_ancestor_mode(0o775, 501, 501));
        assert!(!is_safe_unix_ancestor_mode(0o755, 999, 501));
    }

    #[cfg(unix)]
    #[test]
    fn graceful_stop_child_terminates_via_sigterm_before_sigkill() {
        use std::os::unix::process::ExitStatusExt;
        let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        graceful_stop_child(&mut child);
        assert_eq!(child.wait().unwrap().signal(), Some(15));
        assert!(run_bounded_router_command(Command::new("/bin/sleep").arg("30"), true, Duration::from_millis(120)).is_none());
    }
}
