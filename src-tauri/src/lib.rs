mod config;
mod icon_and_lnk;
mod injector;
mod logger;
mod monitor;
mod watcher;

use config::{load_config, save_config_atomic, AppConfig, AppEntry};
use icon_and_lnk::{extract_icon_base64, normalize_existing_path, resolve_dropped_path};
use injector::{launch_with_proxy, sync_runtime_config, test_socks5_proxy, LaunchResult};
use logger::{start_udp_log_listener, LogSnapshot, LogStore};
use monitor::{ProcessMonitor, ProcessStatus};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, State, WindowEvent};
use uuid::Uuid;
use watcher::start_auto_watcher;

struct AppState {
    config_path: PathBuf,
    config: Arc<Mutex<AppConfig>>,
    monitor: Arc<Mutex<ProcessMonitor>>,
    launching_apps: Arc<Mutex<HashSet<String>>>,
    logs: Arc<LogStore>,
}

fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[tauri::command]
fn get_config(state: State<'_, AppState>) -> Result<AppConfig, String> {
    let cfg = state
        .config
        .lock()
        .map_err(|_| "内部状态锁异常".to_string())?;
    Ok(cfg.clone())
}

#[tauri::command]
fn save_proxy_addr(state: State<'_, AppState>, proxy_addr: String) -> Result<AppConfig, String> {
    let trimmed = proxy_addr.trim().to_string();
    trimmed
        .parse::<std::net::SocketAddrV4>()
        .map_err(|_| format!("无效的代理地址格式 (示例 127.0.0.1:7897): {trimmed}"))?;

    let mut cfg = state
        .config
        .lock()
        .map_err(|_| "内部状态锁异常".to_string())?;
    cfg.proxy_addr = trimmed.clone();
    save_config_atomic(&state.config_path, &cfg)?;
    let log_addr = state.logs.snapshot(false).log_addr;
    sync_runtime_config(&trimmed, log_addr.as_deref());
    state
        .logs
        .push("info", "launcher", format!("代理地址已更新为 {trimmed}"));
    Ok(cfg.clone())
}

#[tauri::command]
fn set_auto_watch(state: State<'_, AppState>, enabled: bool) -> Result<AppConfig, String> {
    let mut cfg = state
        .config
        .lock()
        .map_err(|_| "内部状态锁异常".to_string())?;
    cfg.auto_watch = enabled;
    save_config_atomic(&state.config_path, &cfg)?;
    state.logs.push(
        "info",
        "watcher",
        if enabled {
            "已开启后台自动监听：外部启动已添加应用时将自动注入代理"
        } else {
            "已暂停后台自动监听"
        },
    );
    Ok(cfg.clone())
}

#[tauri::command]
fn set_app_auto_proxy(
    state: State<'_, AppState>,
    id: String,
    enabled: bool,
) -> Result<AppConfig, String> {
    let mut cfg = state
        .config
        .lock()
        .map_err(|_| "内部状态锁异常".to_string())?;
    let entry = cfg
        .apps
        .iter_mut()
        .find(|a| a.id == id)
        .ok_or_else(|| "未找到指定应用".to_string())?;
    entry.auto_proxy = enabled;
    let name = entry.name.clone();
    save_config_atomic(&state.config_path, &cfg)?;
    state.logs.push(
        "info",
        "watcher",
        format!(
            "{} 自动监听接管已{}",
            name,
            if enabled { "开启" } else { "关闭" }
        ),
    );
    Ok(cfg.clone())
}

#[tauri::command]
fn add_apps_from_paths(state: State<'_, AppState>, paths: Vec<String>) -> Result<AppConfig, String> {
    let mut cfg = state
        .config
        .lock()
        .map_err(|_| "内部状态锁异常".to_string())?;

    let mut errors = Vec::new();
    for path in paths {
        match resolve_dropped_path(&path) {
            Ok(resolved) => {
                let already_exists = cfg.apps.iter().any(|existing| {
                    existing.exe_path.eq_ignore_ascii_case(&resolved.exe_path)
                        && existing.args == resolved.args
                });
                if already_exists {
                    continue;
                }
                cfg.apps.push(AppEntry {
                    id: Uuid::new_v4().to_string(),
                    name: resolved.name,
                    exe_path: resolved.exe_path,
                    args: resolved.args,
                    working_dir: resolved.working_dir,
                    icon_base64: resolved.icon_base64,
                    added_at: unix_timestamp_secs(),
                    auto_proxy: true,
                });
            }
            Err(e) => errors.push(e),
        }
    }

    save_config_atomic(&state.config_path, &cfg)?;
    if !errors.is_empty() && cfg.apps.is_empty() {
        return Err(errors.join("; "));
    }
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    Ok(cfg.clone())
}

#[tauri::command]
fn update_app_entry(
    state: State<'_, AppState>,
    id: String,
    name: String,
    args: String,
    working_dir: String,
) -> Result<AppConfig, String> {
    let mut cfg = state
        .config
        .lock()
        .map_err(|_| "内部状态锁异常".to_string())?;
    let entry = cfg
        .apps
        .iter_mut()
        .find(|a| a.id == id)
        .ok_or_else(|| "未找到指定应用".to_string())?;

    let trimmed_name = name.trim();
    if !trimmed_name.is_empty() {
        entry.name = trimmed_name.to_string();
    }
    entry.args = args.trim().to_string();
    entry.working_dir = working_dir.trim().to_string();

    save_config_atomic(&state.config_path, &cfg)?;
    Ok(cfg.clone())
}

#[tauri::command]
fn remove_app(state: State<'_, AppState>, id: String) -> Result<AppConfig, String> {
    let mut cfg = state
        .config
        .lock()
        .map_err(|_| "内部状态锁异常".to_string())?;
    cfg.apps.retain(|a| a.id != id);
    save_config_atomic(&state.config_path, &cfg)?;
    Ok(cfg.clone())
}

#[tauri::command]
fn launch_app(
    app_handle: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<LaunchResult, String> {
    let (entry, proxy_addr) = {
        let cfg = state
            .config
            .lock()
            .map_err(|_| "内部状态锁异常".to_string())?;
        let app = cfg
            .apps
            .iter()
            .find(|a| a.id == id)
            .cloned()
            .ok_or_else(|| "未找到要启动的应用".to_string())?;
        (app, cfg.proxy_addr.clone())
    };

    if let Ok(mut launching) = state.launching_apps.lock() {
        launching.insert(id.clone());
    }

    let launch_res = launch_with_proxy(
        &app_handle,
        &entry.exe_path,
        &entry.args,
        &entry.working_dir,
        &proxy_addr,
    );

    let result = match launch_res {
        Ok(res) => res,
        Err(err) => {
            if let Ok(mut launching) = state.launching_apps.lock() {
                launching.remove(&id);
            }
            state.logs.push(
                "error",
                "injector",
                format!("启动 {} 失败: {err}", entry.name),
            );
            return Err(err);
        }
    };

    if let Ok(mut mon) = state.monitor.lock() {
        mon.register_launch(id.clone(), result.pid);
    }
    if let Ok(mut launching) = state.launching_apps.lock() {
        launching.remove(&id);
    }

    state.logs.push(
        "info",
        "injector",
        format!(
            "已注入启动 {} (PID {} · {}) -> {}",
            entry.name, result.pid, result.arch, proxy_addr
        ),
    );

    Ok(result)
}

#[tauri::command]
fn poll_running_statuses(state: State<'_, AppState>) -> Result<HashMap<String, ProcessStatus>, String> {
    let mut mon = state
        .monitor
        .lock()
        .map_err(|_| "内部状态锁异常".to_string())?;
    Ok(mon.poll_statuses())
}

#[tauri::command]
fn stop_app(state: State<'_, AppState>, id: String) -> Result<usize, String> {
    let mut mon = state
        .monitor
        .lock()
        .map_err(|_| "内部状态锁异常".to_string())?;
    let killed = mon.stop_app(&id)?;
    state
        .logs
        .push("info", "monitor", format!("已结束进程树 ({killed} 个进程)"));
    Ok(killed)
}

#[tauri::command]
fn test_proxy_connection(proxy_addr: String) -> Result<u64, String> {
    test_socks5_proxy(&proxy_addr)
}

#[tauri::command]
fn get_logs(state: State<'_, AppState>, mark_read: bool) -> Result<LogSnapshot, String> {
    Ok(state.logs.snapshot(mark_read))
}

#[tauri::command]
fn clear_logs(state: State<'_, AppState>) -> Result<LogSnapshot, String> {
    state.logs.clear();
    Ok(state.logs.snapshot(true))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let config_dir = app
                .path()
                .app_config_dir()
                .unwrap_or_else(|_| PathBuf::from("."));
            let config_path = config_dir.join("config.json");
            let mut initial_config = load_config(&config_path);
            let mut migrated = false;
            for entry in &mut initial_config.apps {
                if entry.exe_path.contains("..") || entry.exe_path.starts_with(r"\\?\") {
                    let norm = normalize_existing_path(&entry.exe_path);
                    if norm != entry.exe_path {
                        entry.exe_path = norm;
                        migrated = true;
                    }
                }
                if entry.working_dir.contains("..") || entry.working_dir.starts_with(r"\\?\") {
                    let norm = normalize_existing_path(&entry.working_dir);
                    if norm != entry.working_dir {
                        entry.working_dir = norm;
                        migrated = true;
                    }
                }
                if entry.icon_base64.is_none() {
                    if let Some(icon) = extract_icon_base64(&entry.exe_path) {
                        entry.icon_base64 = Some(icon);
                        migrated = true;
                    }
                }
            }
            if migrated {
                let _ = save_config_atomic(&config_path, &initial_config);
            }

            let logs = Arc::new(LogStore::default());
            let udp_addr = start_udp_log_listener(logs.clone());
            if let Some(ref addr) = udp_addr {
                logs.push(
                    "info",
                    "engine",
                    format!("代理遥测日志通道已就绪 (UDP {addr})"),
                );
            } else {
                logs.push("warn", "engine", "未能绑定本地 UDP 遥测端口，仅记录宿主事件");
            }

            sync_runtime_config(&initial_config.proxy_addr, udp_addr.as_deref());

            let config_arc = Arc::new(Mutex::new(initial_config));
            let monitor_arc = Arc::new(Mutex::new(ProcessMonitor::default()));
            let launching_arc = Arc::new(Mutex::new(HashSet::new()));

            app.manage(AppState {
                config_path,
                config: config_arc.clone(),
                monitor: monitor_arc.clone(),
                launching_apps: launching_arc.clone(),
                logs: logs.clone(),
            });

            start_auto_watcher(
                app.handle().clone(),
                config_arc,
                monitor_arc,
                launching_arc,
                logs.clone(),
            );
            logs.push(
                "info",
                "watcher",
                "后台进程自动监听服务已启动，添加应用后可直接从外部启动",
            );

            // System tray icon & menu
            let show_item = MenuItem::with_id(app, "show", "显示主窗口", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "退出", true, None::<&str>)?;
            let tray_menu = Menu::with_items(app, &[&show_item, &quit_item])?;

            let mut tray_builder = TrayIconBuilder::with_id("main-tray")
                .menu(&tray_menu)
                .tooltip("AppProxy Launcher")
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => show_main_window(app),
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| match event {
                    TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    }
                    | TrayIconEvent::DoubleClick {
                        button: MouseButton::Left,
                        ..
                    } => {
                        show_main_window(tray.app_handle());
                    }
                    _ => {}
                });

            if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }
            let _tray = tray_builder.build(app)?;

            show_main_window(app.handle());
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_config,
            save_proxy_addr,
            set_auto_watch,
            set_app_auto_proxy,
            add_apps_from_paths,
            update_app_entry,
            remove_app,
            launch_app,
            poll_running_statuses,
            stop_app,
            test_proxy_connection,
            get_logs,
            clear_logs,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
