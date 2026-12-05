use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::PathBuf;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, WindowEvent};

const TRAY_ID: &str = "separ";

fn show_dashboard(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn install_tray(app: &tauri::AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "tray-open", "Open Separ", true, None::<&str>)?;
    let hide = MenuItem::with_id(app, "tray-hide", "Hide Separ", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "tray-quit", "Quit Separ", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &hide, &quit])?;
    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip("Separ")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "tray-open" => show_dashboard(app),
            "tray-hide" => {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.hide();
                }
            }
            "tray-quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_dashboard(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

/// Minimizing sends Separ to the tray (when one exists) instead of the taskbar or dock.
#[cfg(target_os = "linux")]
fn hide_on_minimize(app: &tauri::AppHandle) {
    use gtk::prelude::*;
    let Some(window) = app.get_webview_window("main") else { return };
    let Ok(gtk_window) = window.gtk_window() else { return };
    gtk_window.connect_window_state_event(move |_, event| {
        let iconified = event
            .new_window_state()
            .contains(gtk::gdk::WindowState::ICONIFIED);
        if iconified && window.app_handle().tray_by_id(TRAY_ID).is_some() {
            let _ = window.hide();
        }
        gtk::glib::Propagation::Proceed
    });
}

#[tauri::command]
fn minimize_to_tray(window: tauri::WebviewWindow) -> Result<(), String> {
    if window.app_handle().tray_by_id(TRAY_ID).is_some() {
        window.hide()
    } else {
        window.minimize()
    }
    .map_err(|error| error.to_string())
}

#[derive(Default)]
struct Sidecar {
    connection: std::sync::Mutex<Option<DaemonDiscovery>>,
    #[cfg(windows)]
    child: std::sync::Mutex<Option<std::process::Child>>,
}

#[cfg(windows)]
fn start_sidecar(app: &tauri::AppHandle) {
    use std::io::{BufRead, BufReader};
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    let Ok(exe) = env::current_exe() else { return };
    let Ok(mut child) = Command::new(exe.with_file_name("separ.exe"))
        .arg("--desktop-sidecar")
        .creation_flags(0x0800_0000)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn() else { return };
    let Some(stdout) = child.stdout.take() else { return };
    let state = app.state::<Sidecar>();
    *state.child.lock().unwrap() = Some(child);
    let handle = app.clone();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        if reader.read_line(&mut line).is_ok() {
            if let Some((port, token)) = line.trim().split_once(' ') {
                if let Ok(port) = port.parse::<u16>() {
                    *handle.state::<Sidecar>().connection.lock().unwrap() = Some(DaemonDiscovery {
                        endpoint: format!("http://127.0.0.1:{port}"),
                        token: token.to_string(), workdir: String::new(), os_platform: "windows".to_string(),
                    });
                }
            }
        }
        while reader.read_line(&mut line).is_ok_and(|bytes| bytes > 0) {
            line.clear();
        }
    });
}

#[derive(Clone, Serialize)]
pub struct DaemonDiscovery {
    pub endpoint: String,
    pub token: String,
    pub workdir: String,
    pub os_platform: String,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct LocalUiPrefs {
    pub theme: String,
    pub locale: String,
    pub profile_mode: String,
    pub sidebar_collapsed: bool,
    pub save_conversations: bool,
    pub assistant_setup_done: bool,
    pub assistant_model: String,
}

impl Default for LocalUiPrefs {
    fn default() -> Self {
        Self {
            theme: "system".to_string(),
            locale: "en".to_string(),
            profile_mode: "auto".to_string(),
            sidebar_collapsed: false,
            save_conversations: false,
            assistant_setup_done: false,
            assistant_model: "auto".to_string(),
        }
    }
}

fn candidate_workdirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(explicit) = env::var("SEPAR_WORKDIR") {
        if !explicit.trim().is_empty() {
            dirs.push(PathBuf::from(explicit.trim()));
        }
    }
    if let Ok(xdg_state) = env::var("XDG_STATE_HOME") {
        dirs.push(PathBuf::from(xdg_state).join("separ"));
    }
    if let Ok(xdg_data) = env::var("XDG_DATA_HOME") {
        if !xdg_data.trim().is_empty() {
            dirs.push(PathBuf::from(&xdg_data).join("separ"));
            dirs.push(PathBuf::from(&xdg_data).join("refmon"));
        }
    }
    if let Ok(home) = env::var("HOME").or_else(|_| env::var("USERPROFILE")) {
        let base = PathBuf::from(home);
        dirs.push(base.join(".local").join("state").join("separ"));
        dirs.push(base.join(".local").join("share").join("separ"));
        dirs.push(base.join(".local").join("share").join("refmon"));
        dirs.push(base.join("AppData").join("Local").join("Separ"));
    }
    dirs.push(PathBuf::from("/var/lib/separ"));
    dirs
}

fn local_prefs_path() -> PathBuf {
    if let Ok(xdg_cfg) = env::var("XDG_CONFIG_HOME") {
        if !xdg_cfg.trim().is_empty() {
            return PathBuf::from(xdg_cfg).join("separ").join("ui-prefs.json");
        }
    }
    if let Ok(appdata) = env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            return PathBuf::from(appdata).join("Separ").join("ui-prefs.json");
        }
    }
    if let Ok(home) = env::var("HOME").or_else(|_| env::var("USERPROFILE")) {
        return PathBuf::from(home)
            .join(".config")
            .join("separ")
            .join("ui-prefs.json");
    }
    PathBuf::from("ui-prefs.json")
}

#[tauri::command]
fn discover_daemon(sidecar: tauri::State<'_, Sidecar>) -> DaemonDiscovery {
    if let Some(connection) = sidecar.connection.lock().unwrap().clone() {
        return connection;
    }
    let os_platform = env::consts::OS.to_string();
    let explicit_url = env::var("SEPAR_DAEMON_URL").unwrap_or_default();
    let explicit_url = explicit_url
        .strip_prefix("http://127.0.0.1:")
        .or_else(|| explicit_url.strip_prefix("http://localhost:"))
        .and_then(|value| value.parse::<u16>().ok())
        .map(|port| format!("http://127.0.0.1:{port}"))
        .unwrap_or_default();

    for wdir in candidate_workdirs() {
        let token_path = wdir.join("api.token");
        if let Ok(raw_token) = fs::read_to_string(&token_path) {
            let token = raw_token.trim().to_string();
            let port = fs::read_to_string(wdir.join("daemon.port"))
                .ok()
                .and_then(|s| s.trim().parse::<u16>().ok())
                .unwrap_or(8765);
            let endpoint = if !explicit_url.trim().is_empty() {
                explicit_url.trim().to_string()
            } else {
                format!("http://127.0.0.1:{}", port)
            };
            return DaemonDiscovery {
                endpoint,
                token,
                workdir: wdir.display().to_string(),
                os_platform,
            };
        }
    }

    DaemonDiscovery {
        endpoint: if !explicit_url.trim().is_empty() {
            explicit_url.trim().to_string()
        } else {
            "http://127.0.0.1:8765".to_string()
        },
        token: String::new(),
        workdir: String::new(),
        os_platform,
    }
}

#[tauri::command]
fn read_local_prefs() -> LocalUiPrefs {
    let path = local_prefs_path();
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<LocalUiPrefs>(&raw).ok())
        .unwrap_or_default()
}

#[tauri::command]
fn write_local_prefs(prefs: LocalUiPrefs) -> Result<LocalUiPrefs, String> {
    let path = local_prefs_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let body = serde_json::to_string_pretty(&prefs).map_err(|e| e.to_string())?;
    fs::write(&path, format!("{}\n", body)).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(prefs)
}

pub fn enforce_non_root() {
    #[cfg(windows)]
    {
        #[link(name = "shell32")]
        extern "system" {
            fn IsUserAnAdmin() -> i32;
        }
        if unsafe { IsUserAnAdmin() } != 0 {
            eprintln!("Launch Separ Desktop as a normal user.");
            std::process::exit(1);
        }
    }
    #[cfg(unix)]
    unsafe {
        if libc::geteuid() == 0 {
            eprintln!(
                "separ-app: refusing to run as root (Part E2 privilege split). \
                 Run the desktop UI as a normal user; only `separ serve --enforce` runs as root."
            );
            std::process::exit(1);
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    enforce_non_root();
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| show_dashboard(app)))
        .manage(Sidecar::default())
        .setup(|app| {
            #[cfg(windows)]
            start_sidecar(app.handle());
            if let Err(error) = install_tray(app.handle()) {
                eprintln!("Separ tray unavailable: {error}");
            }
            #[cfg(target_os = "linux")]
            hide_on_minimize(app.handle());
            Ok(())
        })
        .on_window_event(|window, event| {
            let has_tray = window.app_handle().tray_by_id(TRAY_ID).is_some();
            match event {
                WindowEvent::CloseRequested { api, .. } => {
                    if has_tray && window.hide().is_ok() {
                        api.prevent_close();
                    }
                }
                // Windows and macOS report a minimize as a resize of a minimized window.
                #[cfg(not(target_os = "linux"))]
                WindowEvent::Resized(_) => {
                    if has_tray && window.is_minimized().unwrap_or(false) {
                        let _ = window.hide();
                    }
                }
                _ => {}
            }
        })
        .invoke_handler(tauri::generate_handler![
            minimize_to_tray,
            discover_daemon,
            read_local_prefs,
            write_local_prefs
        ])
        .build(tauri::generate_context!())
        .expect("error while building Separ desktop application");
    app.run(|handle, event| {
        #[cfg(target_os = "macos")]
        if matches!(&event, tauri::RunEvent::Reopen { has_visible_windows: false, .. }) {
            show_dashboard(handle);
        }
        #[cfg(windows)]
        if matches!(event, tauri::RunEvent::Exit) {
            if let Some(mut child) = handle.state::<Sidecar>().child.lock().unwrap().take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        #[cfg(not(windows))]
        let _ = (handle, event);
    });
}
