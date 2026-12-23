//! Unit tests for the pure deep-link, navigation, worker-cap and activation-mode guards in `main.rs`.
//! Compiled only under `cargo test`; `main.rs` declares this module behind `#[cfg(test)]`.
//! No test reads or writes process environment variables, so the suite is safe to run in parallel.

use super::{
    guardian_mode_for, validate_deep_link_surface, validated_navigation_url, DeepLinkWorkerPermit,
};

const STUDIO_PREFIX: &str = "compliahead://studio?tab=";

fn nav(path: &str) -> Option<String> {
    let body = serde_json::json!({ "navigation_path": path }).to_string();
    validated_navigation_url(body.as_bytes()).map(|url| url.to_string())
}

fn studio_tab(total_bytes: usize, filler: char) -> String {
    let mut uri = String::from(STUDIO_PREFIX);
    while uri.len() + filler.len_utf8() <= total_bytes {
        uri.push(filler);
    }
    uri
}

#[test]
fn deep_link_surface_accepts_router_shaped_links() {
    for uri in [
        "compliahead://studio?tab=quorum",
        "compliahead://studio?view=os-layer",
        "compliahead://verify?ticket_id=TKT-abc_123",
        "compliahead://pair?session_id=abc123",
        "compliahead://pair?session_id=abc_123&pub_sha256=deadbeef",
    ] {
        assert_eq!(validate_deep_link_surface(uri), Ok(uri), "{uri}");
    }
}

#[test]
fn deep_link_surface_accepts_multi_param_pair_and_rejects_malformed_query_ampersands() {
    let valid_pair = "compliahead://pair?session_id=abc_123&pub_sha256=deadbeef";
    assert_eq!(validate_deep_link_surface(valid_pair), Ok(valid_pair));
    for rejected in [
        "compliahead://studio?tab=a&b",
        "compliahead://pair&x=1",
        "compliahead://pair&x=1?session_id=abc_123",
        "compliahead://studio?tab=a&&x=1",
        "compliahead://studio?tab=a&=1",
        "compliahead://studio?tab=a&bad-key=1",
        "compliahead://studio?",
    ] {
        assert_eq!(
            validate_deep_link_surface(rejected),
            Err("DEEP_LINK_UNSAFE_CHARACTER"),
            "{rejected}"
        );
    }
}

#[test]
fn deep_link_surface_length_limit_is_512_bytes_inclusive() {
    let at_limit = studio_tab(512, 'a');
    assert_eq!(at_limit.len(), 512);
    assert_eq!(validate_deep_link_surface(&at_limit), Ok(at_limit.as_str()));
    let over_limit = format!("{at_limit}a");
    assert_eq!(
        validate_deep_link_surface(&over_limit),
        Err("DEEP_LINK_LENGTH_INVALID")
    );
    assert_eq!(
        validate_deep_link_surface(""),
        Err("DEEP_LINK_LENGTH_INVALID")
    );
}

#[test]
fn deep_link_surface_length_counts_bytes_not_characters() {
    let multibyte = studio_tab(513, '\u{e9}');
    assert!(multibyte.len() > 512 && multibyte.chars().count() < 512);
    assert_eq!(
        validate_deep_link_surface(&multibyte),
        Err("DEEP_LINK_LENGTH_INVALID")
    );
}

#[test]
fn deep_link_surface_rejects_foreign_and_case_variant_schemes() {
    for uri in [
        "https://evil.example/",
        "COMPLIAHEAD://studio",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "compliahead:/studio",
    ] {
        assert_eq!(
            validate_deep_link_surface(uri),
            Err("DEEP_LINK_SCHEME_REJECTED"),
            "{uri}"
        );
    }
}

#[test]
fn deep_link_surface_rejects_traversal_and_encoded_controls() {
    for uri in [
        "compliahead://studio/../admin",
        "compliahead://studio?tab=%2e%2e",
        "compliahead://studio?tab=%2E%2E",
        "compliahead://studio?tab=%00",
        "compliahead://studio?tab=a%2fb",
        "compliahead://studio?tab=a%5Cb",
        "compliahead://studio?tab=a%0Ab",
        "compliahead://studio?tab=a%0db",
    ] {
        assert_eq!(
            validate_deep_link_surface(uri),
            Err("DEEP_LINK_TRAVERSAL_OR_ENCODED_CONTROL_REJECTED"),
            "{uri}"
        );
    }
}

#[test]
fn deep_link_surface_rejects_unsafe_and_invisible_characters() {
    for uri in [
        "compliahead://studio?tab=a;b",
        "compliahead://studio?tab=a|b",
        "compliahead://studio?tab=a&b",
        "compliahead://studio?tab=a$b",
        "compliahead://studio?tab=a`b",
        "compliahead://studio?tab=a>b",
        "compliahead://studio?tab=a<b",
        "compliahead://studio?tab=a'b",
        "compliahead://studio?tab=a\"b",
        "compliahead://studio?tab=a\\b",
        "compliahead://studio?tab=a\nb",
        "compliahead://studio?tab=a\u{7f}b",
        "compliahead://studio?tab=a\u{202e}b",
        "compliahead://studio?tab=a\u{2066}b",
        "compliahead://studio?tab=a\u{200b}b",
        "compliahead://studio?tab=a\u{200f}b",
        "compliahead://studio?tab=a\u{61c}b",
        "compliahead://studio?tab=a\u{feff}b",
    ] {
        assert_eq!(
            validate_deep_link_surface(uri),
            Err("DEEP_LINK_UNSAFE_CHARACTER"),
            "{uri:?}"
        );
    }
}

#[test]
fn navigation_url_accepts_router_paths_on_fixed_origin() {
    for (path, url) in [
        ("/os-layer", "http://localhost:8430/os-layer"),
        ("/studio", "http://localhost:8430/studio"),
        ("/?tab=quorum", "http://localhost:8430/?tab=quorum"),
        (
            "/?view=onboarding",
            "http://localhost:8430/?view=onboarding",
        ),
        (
            "/os-layer?host=tauri",
            "http://localhost:8430/os-layer?host=tauri",
        ),
        (
            "/?tab=tab-verify&ticket_id=TKT-abc_123",
            "http://localhost:8430/?tab=tab-verify&ticket_id=TKT-abc_123",
        ),
        (
            "/?tab=quorum&pair_session_id=zk_p26",
            "http://localhost:8430/?tab=quorum&pair_session_id=zk_p26",
        ),
    ] {
        assert_eq!(nav(path).as_deref(), Some(url), "{path}");
    }
}

#[test]
fn navigation_url_rejects_paths_outside_allowlist() {
    // Bare "/" is never emitted by `studio_navigation_path`, so it stays outside the allowlist.
    for path in [
        "/",
        "",
        "//evil.example",
        "//evil.example/os-layer",
        "/admin",
        "/studio/",
        "/studio?tab=quorum",
        "/os-layer/../admin",
        "/%2e%2e/admin",
        "/?tab=%2e%2e",
        "/?",
        "/os-layer?",
        "/?tab=a b",
        "/?tab=x#frag",
        "/?tab=x/../y",
        "/?tab=@evil.example",
        "https://evil.example/",
        "http://localhost:8430/studio",
        "/\\evil.example",
    ] {
        assert_eq!(nav(path), None, "{path:?}");
    }
}

#[test]
fn navigation_url_rejects_malformed_router_output() {
    let bodies: [&[u8]; 6] = [
        b"",
        b"not json",
        br#"{"valid": true}"#,
        br#"{"navigation_path": 7}"#,
        br#"{"navigation_path": null}"#,
        br#"["/studio"]"#,
    ];
    for body in bodies {
        assert!(validated_navigation_url(body).is_none(), "{body:?}");
    }
}

#[test]
fn guardian_mode_is_opt_in_and_only_exact_values_enable_it() {
    for (value, expected) in [
        (None, false), (Some("regular"), false), (Some("hybrid"), false),
        (Some("guardian"), true), (Some("accessory"), true), (Some(""), false),
        (Some("GUARDIAN"), false), (Some("Accessory"), false), (Some(" guardian"), false), (Some("guardian "), false),
    ] {
        assert_eq!(guardian_mode_for(value), expected, "{value:?}");
    }
}

#[test]
fn deep_link_worker_permit_caps_concurrency_at_two() {
    let p1 = DeepLinkWorkerPermit::try_acquire();
    let p2 = DeepLinkWorkerPermit::try_acquire();
    assert!(p1.is_some() && p2.is_some());
    assert!(DeepLinkWorkerPermit::try_acquire().is_none());
    drop(p1);
    let p3 = DeepLinkWorkerPermit::try_acquire();
    assert!(p3.is_some());
}

mod shell_process_resolution {
    use crate::shell_process::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::{Component, Path, PathBuf};

    #[cfg(unix)] #[test]
    fn applications_root_admin_accepted_on_macos_and_writable_dirs_refused() {
        use workspace_paths::is_safe_unix_ancestor_mode_with_gid;
        let apps = Path::new("/Applications");
        assert_eq!(is_safe_unix_ancestor_mode_with_gid(apps, 0o40775, 0, 80, 501), cfg!(target_os = "macos"));
        assert!(!is_safe_unix_ancestor_mode_with_gid(Path::new("/Library/Fonts"), 0o40775, 0, 80, 501));
        for (mode, uid, gid) in [(0o41777, 0, 0), (0o40777, 0, 80), (0o40775, 501, 80), (0o40775, 501, 20), (0o40755, 999, 80)] { assert!(!is_safe_unix_ancestor_mode_with_gid(apps, mode, uid, gid, 501), "{mode:o} {uid}:{gid}"); }
        assert!(is_safe_unix_ancestor_mode_with_gid(Path::new("/tmp/x"), 0o40755, 0, 0, 501));
    }

    #[test]
    fn packaged_root_candidates_cover_bundle_siblings_without_parent_components() {
        let exe_dir = Path::new("/Applications/CompliAhead.app/Contents/MacOS");
        let c = exe_dir.parent().unwrap();
        let (res, lib_ca, lib) = (c.join("Resources"), c.join("lib").join("CompliAhead"), c.join("lib").join("CompliAhead Studio"));
        let (sys_ca, sys_lib) = (PathBuf::from("/usr/lib/compliahead"), PathBuf::from("/usr/lib/compliahead-studio"));
        let want = [
            res.clone(), res.join("compliahead_runtime"), lib_ca.clone(), lib_ca.join("compliahead_runtime"),
            lib.clone(), lib.join("compliahead_runtime"), exe_dir.join("compliahead_runtime"),
            exe_dir.join("resources"), exe_dir.join("resources").join("compliahead_runtime"),
            sys_ca.clone(), sys_ca.join("compliahead_runtime"), sys_lib.clone(), sys_lib.join("compliahead_runtime"),
        ];
        let got = packaged_root_candidates(exe_dir);
        assert_eq!(got, want);
        assert!(got.iter().all(|p| !p.components().any(|x| x == Component::ParentDir)));
    }

    #[test]
    fn windows_python_candidates_cover_user_program_files_and_c_drive_installs() {
        let got = windows_python_candidates(Some(Path::new(r"C:\Users\alice\AppData\Local")));
        assert_eq!(got.len(), 15);
        assert_eq!(got[0], Path::new(r"C:\Users\alice\AppData\Local").join("Programs").join("Python").join("Python315").join("python.exe"));
        assert_eq!(got[5], PathBuf::from(r"C:\Program Files").join("Python315").join("python.exe"));
        assert_eq!(got[10], PathBuf::from(r"C:\Python315\python.exe"));
        assert_eq!(windows_python_candidates(None).len(), 10);
    }

    #[cfg(unix)]
    #[test]
    fn python_candidates_prefer_homebrew_then_usr_local_then_system() {
        let want = ["/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3"].map(PathBuf::from);
        assert_eq!(python_candidates(None), want.to_vec());
    }

    #[test]
    fn select_python_binary_skips_unsupported_and_missing_interpreters_and_caches() {
        let dir = std::env::temp_dir().join(format!("compliahead_shell_py_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(validate_candidate_root(dir.clone()).is_none());
        let (old, new, missing) = (dir.join("python39"), dir.join("python313"), dir.join("absent"));
        [&old, &new].iter().for_each(|f| std::fs::write(f, b"").unwrap());
        let only_new = |p: &Path| p.ends_with("python313");
        assert_eq!(select_python_binary(&[missing.clone(), old.clone(), new.clone()], only_new), Some(new.clone()));
        assert_eq!(select_python_binary(&[missing.clone(), old.clone()], only_new), Some(old.clone()));
        assert_eq!(select_python_binary(std::slice::from_ref(&missing), only_new), Some(missing.clone()));
        assert_eq!(select_python_binary(&[], only_new), None);
        let _ = std::fs::remove_dir_all(dir);
        let first = resolve_python_binary();
        assert!(std::ptr::eq(first, resolve_python_binary()) && first.is_absolute());
    }

    #[test]
    fn probe_bootstrap_meta_validates_status_and_json_contract() {
        assert!(!is_valid_bootstrap_meta_response(b"HTTP/1.1 200 OK\r\n\r\nrogue listener"));
        assert!(!is_valid_bootstrap_meta_response(b"HTTP/1.1 404 Not Found\r\n\r\n{\"csrf_token\":\"a\",\"rp_id\":\"b\"}"));
        assert!(is_valid_bootstrap_meta_response(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"csrf_token\":\"tok\",\"rp_id\":\"localhost\"}"
        ));
        let listener = TcpListener::bind("127.0.0.1:0").expect("test needs loopback access");
        let addr = listener.local_addr().unwrap();
        let port = addr.port();
        let handle = std::thread::spawn(move || {
            for reply in [
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nrogue listener",
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"csrf_token\":\"tok\",\"rp_id\":\"localhost\"}",
            ] {
                if let Ok((mut sock, _)) = listener.accept() {
                    let mut req_buf = [0u8; 512];
                    let _ = sock.read(&mut req_buf);
                    let _ = sock.write_all(reply.as_bytes());
                }
            }
        });
        assert!(!probe_bootstrap_meta(port));
        assert!(probe_bootstrap_meta(port));
        handle.join().unwrap();
    }

    #[test]
    fn probe_bootstrap_meta_handles_large_payload_and_checks_nonce() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("test needs loopback access");
        let (addr, body) = (listener.local_addr().unwrap(), format!(r#"{{"csrf_token":"t","rp_id":"localhost","launch_nonce":"n1","pad":"{}"}}"#, "x".repeat(22_528)));
        let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let h = std::thread::spawn(move || (0..2).for_each(|_| if let Ok((mut s, _)) = listener.accept() {
            let _ = (s.read(&mut [0u8; 256]), s.write_all(reply.as_bytes()));
        }));
        assert!(probe_bootstrap_meta_addr_with_nonce(addr, addr.port(), Some("n1")) && !probe_bootstrap_meta_addr_with_nonce(addr, addr.port(), Some("wrong")));
        h.join().unwrap();
    }
}
