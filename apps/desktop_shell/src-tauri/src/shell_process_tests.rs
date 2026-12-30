//! Test process lifecycle and startup responses independently of a running WebView.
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
    assert!(run_bounded_router_command(
        Command::new("/bin/sleep").arg("30"),
        true,
        Duration::from_millis(120)
    )
    .is_none());
}

#[test]
fn respects_registration_opt_out() {
    assert!(SAFE_ENV_KEYS.contains(&"COMPLIAHEAD_DISABLE_OS_REGISTER"));
}

#[test]
fn desktop_requires_healthy_local_metadata() {
    let valid = "HTTP/1.1 200 OK\r\n\r\n{\"csrf_token\":\"stub-token\",\"rp_id\":\"localhost\",\"launch_nonce\":\"stub-nonce\"}";
    let accepts = |s: &str| is_valid_bootstrap_meta_with_nonce(s.as_bytes(), Some("stub-nonce"));
    assert!(accepts(valid));
    for (from, to) in [
        ("200", "2000"),
        ("stub-token", " "),
        ("localhost", "other.invalid"),
        ("stub-nonce", "wrong"),
    ] {
        assert!(!accepts(&valid.replace(from, to)));
    }
}

#[test]
fn accepts_large_startup_payload_only_from_expected_child() {
    let payload = serde_json::json!({
        "rp_id": "localhost",
        "csrf_token": "fixture",
        "launch_nonce": "first",
        "pad": "x".repeat(22_528)
    });
    let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{payload}");
    assert!(is_valid_bootstrap_meta_with_nonce(
        reply.as_bytes(),
        Some("first")
    ));
    assert!(!is_valid_bootstrap_meta_with_nonce(
        reply.as_bytes(),
        Some("another")
    ));
}
