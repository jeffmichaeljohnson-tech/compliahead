// Prevents an extra console window on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod shell_process;

use shell_process::{
    apply_sanitized_env, graceful_stop_child, is_regular_non_symlink, resolve_python_binary,
    resolve_trusted_app_root, run_bounded_router_command, validate_candidate_root, verify_or_spawn_studio_server,
};
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use tauri::menu::MenuBuilder;
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::Manager;
use tauri_plugin_deep_link::DeepLinkExt;

struct LocalStudioDaemon(Mutex<Option<Child>>);
impl Drop for LocalStudioDaemon { fn drop(&mut self) { terminate_worker(&self.0); } }

const STUDIO_ORIGIN: &str = "http://localhost:8430";
const MAX_DEEP_LINK_WORKERS: usize = 2;
const ROUTER_TIMEOUT: Duration = Duration::from_secs(5);
static ACTIVE_DEEP_LINK_WORKERS: AtomicUsize = AtomicUsize::new(0);

struct DeepLinkWorkerPermit;
impl DeepLinkWorkerPermit {
    fn try_acquire() -> Option<Self> {
        ACTIVE_DEEP_LINK_WORKERS
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| (c < MAX_DEEP_LINK_WORKERS).then_some(c + 1))
            .ok()
            .map(|_| Self)
    }
}
impl Drop for DeepLinkWorkerPermit {
    fn drop(&mut self) {
        ACTIVE_DEEP_LINK_WORKERS.fetch_sub(1, Ordering::AcqRel);
    }
}

fn validate_deep_link_surface(raw_uri: &str) -> Result<&str, &'static str> {
    if raw_uri.is_empty() || raw_uri.len() > 512 {
        return Err("DEEP_LINK_LENGTH_INVALID");
    }
    if !raw_uri.starts_with("compliahead://") {
        return Err("DEEP_LINK_SCHEME_REJECTED");
    }
    let lowered = raw_uri.to_ascii_lowercase();
    if ["..", "%2e", "%00", "%2f", "%5c", "%0a", "%0d"].iter().any(|p| lowered.contains(p)) {
        return Err("DEEP_LINK_TRAVERSAL_OR_ENCODED_CONTROL_REJECTED");
    }
    for ch in raw_uri.chars() {
        let code = ch as u32;
        if code < 32
            || code == 127
            || matches!(code, 0x202A..=0x202E | 0x2066..=0x2069 | 0x200B..=0x200F | 0x061C | 0xFEFF)
            || matches!(ch, ';' | '|' | '$' | '`' | '>' | '<' | '\'' | '"' | '\\')
        {
            return Err("DEEP_LINK_UNSAFE_CHARACTER");
        }
    }
    match raw_uri.split_once('?') {
        None if raw_uri.contains('&') => return Err("DEEP_LINK_UNSAFE_CHARACTER"),
        None => {}
        Some((before_q, query)) if before_q.contains('&') || query.is_empty() || query.contains('?') => {
            return Err("DEEP_LINK_UNSAFE_CHARACTER");
        }
        Some((_, query)) => {
            for seg in query.split('&') {
                let Some((k, _)) = seg.split_once('=') else {
                    return Err("DEEP_LINK_UNSAFE_CHARACTER");
                };
                if k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                    return Err("DEEP_LINK_UNSAFE_CHARACTER");
                }
            }
        }
    }
    Ok(raw_uri)
}

fn validated_navigation_url(router_stdout: &[u8]) -> Option<tauri::Url> {
    let parsed: serde_json::Value = serde_json::from_slice(router_stdout).ok()?;
    let path = parsed.get("navigation_path")?.as_str()?;
    let ok = if path == "/os-layer" || path == "/studio" {
        true
    } else if let Some(q) = path.strip_prefix("/os-layer?").or_else(|| path.strip_prefix("/?")) {
        !q.is_empty() && q.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '=' | '&' | '-' | '_'))
    } else {
        false
    };
    ok.then(|| tauri::Url::parse(&format!("{STUDIO_ORIGIN}{path}")).ok())?
}

fn pure_guardian_mode_enabled() -> bool {
    guardian_mode_for(std::env::var("COMPLIAHEAD_SHELL_MODE").ok().as_deref())
}

fn guardian_mode_for(shell_mode: Option<&str>) -> bool {
    !matches!(shell_mode, Some("regular" | "hybrid"))
}

fn fail_untrusted_startup(app: &tauri::AppHandle, reason: &'static str) -> ! {
    if let Ok(blank) = tauri::Url::parse("about:blank") {
        for label in ["compliahead-studio", "compliahead-os-popover"] {
            if let Some(win) = app.get_webview_window(label) {
                let _ = win.navigate(blank.clone());
                let _ = win.hide();
            }
        }
    }
    terminate_worker(&app.state::<LocalStudioDaemon>().0);
    eprintln!("CompliAhead startup refused: {reason}");
    std::process::exit(1)
}

fn toggle_os_popover(app_handle: &tauri::AppHandle) {
    if let Some(popover) = app_handle.get_webview_window("compliahead-os-popover") {
        if popover.is_visible().unwrap_or(false) {
            let _ = popover.hide();
        } else {
            let _ = popover.show();
            let _ = popover.set_focus();
        }
    }
}

fn activate_studio_window(app_handle: &tauri::AppHandle) {
    #[cfg(target_os = "macos")]
    {
        let _ = app_handle.set_activation_policy(tauri::ActivationPolicy::Regular);
    }
    if let Some(studio) = app_handle.get_webview_window("compliahead-studio") {
        let _ = studio.show();
        let _ = studio.set_focus();
    }
}

fn show_full_studio(app_handle: &tauri::AppHandle) {
    if let Some(studio) = app_handle.get_webview_window("compliahead-studio") {
        if let Ok(url) = tauri::Url::parse(&format!("{STUDIO_ORIGIN}/studio")) {
            let _ = studio.navigate(url);
        }
    }
    activate_studio_window(app_handle);
}

fn build_router_command(app_root: &PathBuf, router_script: &PathBuf, raw_uri: &str) -> Command {
    let mut cmd = Command::new(resolve_python_binary());
    apply_sanitized_env(&mut cmd);
    cmd.args(["-I", "-B"]).arg(router_script).arg(raw_uri).current_dir(app_root);
    cmd
}

fn navigate_studio_webview(app_handle: tauri::AppHandle, app_root: PathBuf, router_script: PathBuf, raw_uri: String) {
    let Some(permit) = DeepLinkWorkerPermit::try_acquire() else { return };
    std::thread::spawn(move || {
        let _permit = permit;
        let mut cmd = build_router_command(&app_root, &router_script, &raw_uri);
        let Some(stdout) = run_bounded_router_command(&mut cmd, true, ROUTER_TIMEOUT) else { return };
        let Some(url) = validated_navigation_url(&stdout) else { return };
        let target = if url.path() == "/os-layer" { "compliahead-os-popover" } else { "compliahead-studio" };
        if target == "compliahead-studio" {
            activate_studio_window(&app_handle);
        }
        if let Some(win) = app_handle.get_webview_window(target).or_else(|| app_handle.get_webview_window("compliahead-studio")) {
            let _ = win.navigate(url);
            let _ = win.show();
            let _ = win.set_focus();
        }
    });
}

fn dispatch_validated_deep_link(app_handle: tauri::AppHandle, app_root: PathBuf, raw_uri: String) {
    if validate_deep_link_surface(&raw_uri).is_err() {
        return;
    }
    let router_script = app_root.join("apps/desktop_shell/deep_link_router.py");
    if !is_regular_non_symlink(&router_script) {
        return;
    }
    if ["compliahead://studio", "compliahead://verify", "compliahead://pair"].iter().any(|p| raw_uri.starts_with(p)) {
        navigate_studio_webview(app_handle, app_root, router_script, raw_uri);
        return;
    }
    let Some(permit) = DeepLinkWorkerPermit::try_acquire() else { return };
    std::thread::spawn(move || {
        let _permit = permit;
        let mut cmd = build_router_command(&app_root, &router_script, &raw_uri);
        if raw_uri.starts_with("compliahead://trademark") {
            cmd.arg("--execute");
        }
        let _ = run_bounded_router_command(&mut cmd, false, ROUTER_TIMEOUT);
    });
}

fn terminate_worker(child_guard: &Mutex<Option<Child>>) {
    if let Ok(mut slot) = child_guard.lock() {
        if let Some(mut child) = slot.take() {
            graceful_stop_child(&mut child);
        }
    }
}

fn setup_menu_bar_guardian(app_handle: &tauri::AppHandle) -> tauri::Result<()> {
    let guardian = cfg!(target_os = "macos") && pure_guardian_mode_enabled();
    #[cfg(target_os = "macos")]
    if guardian {
        let _ = app_handle.set_activation_policy(tauri::ActivationPolicy::Accessory);
    }
    let _ = guardian;
    let tray_menu = MenuBuilder::new(app_handle)
        .text("toggle-os-layer", "Toggle OS-Layer Popover")
        .text("open-studio", "Open Full Compliance Studio")
        .separator()
        .text("quit-compliahead", "Quit CompliAhead")
        .build()?;
    let mut tray_builder = TrayIconBuilder::with_id("compliahead-tray")
        .tooltip("CompliAhead — Invisible OS Layer")
        .menu(&tray_menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "toggle-os-layer" => toggle_os_popover(app),
            "open-studio" => show_full_studio(app),
            "quit-compliahead" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                toggle_os_popover(tray.app_handle());
            }
        });
    if let Some(icon) = app_handle.default_window_icon().cloned() {
        tray_builder = tray_builder.icon(icon);
    }
    let _ = tray_builder.build(app_handle)?;
    Ok(())
}

fn main() {
    let trusted_root = resolve_trusted_app_root();
    let (initial_daemon, initial_err) = match trusted_root.as_deref().map(verify_or_spawn_studio_server) {
        Some(Ok(child)) => (child, None),
        Some(Err(err)) => (None, Some(err)),
        None => (None, None),
    };
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_deep_link::init())
        .manage(LocalStudioDaemon(Mutex::new(initial_daemon)))
        .on_window_event(|window, event| {
            let lbl = window.label();
            if (lbl == "compliahead-os-popover" || lbl == "compliahead-studio")
                && matches!(event, tauri::WindowEvent::CloseRequested { .. })
            {
                if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                }
                let _ = window.hide();
                #[cfg(target_os = "macos")]
                if lbl == "compliahead-studio" && pure_guardian_mode_enabled() {
                    let _ = window.app_handle().set_activation_policy(tauri::ActivationPolicy::Accessory);
                }
            }
        })
        .setup(move |app_handle| {
            if let Some(err) = initial_err {
                fail_untrusted_startup(app_handle.handle(), err);
            }
            let resolved_root = trusted_root.clone().or_else(|| {
                app_handle.path().resource_dir().ok().and_then(|r| {
                    validate_candidate_root(r.clone()).or_else(|| validate_candidate_root(r.join("compliahead_runtime")))
                })
            });
            let Some(root) = resolved_root else {
                fail_untrusted_startup(app_handle.handle(), "UNTRUSTED_APP_ROOT");
            };
            if trusted_root.is_none() {
                match verify_or_spawn_studio_server(&root) {
                    Ok(opt_child) => {
                        if let Ok(mut slot) = app_handle.state::<LocalStudioDaemon>().0.lock() {
                            *slot = opt_child;
                        }
                    }
                    Err(err) => fail_untrusted_startup(app_handle.handle(), err),
                }
            }
            let _ = setup_menu_bar_guardian(app_handle.handle());
            let cold_root = root.clone();
            let link_handle = app_handle.handle().clone();
            app_handle.deep_link().on_open_url(move |event| {
                for url in event.urls() {
                    dispatch_validated_deep_link(link_handle.clone(), root.clone(), url.as_str().to_string());
                }
            });
            if let Ok(Some(urls)) = app_handle.deep_link().get_current() {
                for url in urls {
                    dispatch_validated_deep_link(app_handle.handle().clone(), cold_root.clone(), url.as_str().to_string());
                }
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .unwrap_or_else(|err| {
            eprintln!("CompliAhead desktop shell initialization failed: {err}");
            std::process::exit(1);
        });

    app.run(|app_handle, event| match event {
        tauri::RunEvent::Ready if !pure_guardian_mode_enabled() => activate_studio_window(app_handle),
        tauri::RunEvent::Exit => terminate_worker(&app_handle.state::<LocalStudioDaemon>().0),
        #[cfg(target_os = "macos")]
        tauri::RunEvent::Reopen { has_visible_windows: false, .. } if !pure_guardian_mode_enabled() => activate_studio_window(app_handle),
        _ => {}
    });
}

#[cfg(test)]
mod shell_guards;
