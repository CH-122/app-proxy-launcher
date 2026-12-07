mod config;
mod icon_and_lnk;
mod injector;
mod logger;
mod monitor;
mod watcher;

use config::{load_config, save_config_atomic, AppConfig, AppEntry};
use icon_and_lnk::{
    extract_icon_base64, normalize_existing_path, resolve_dropped_path, scan_installed_apps,
    InstalledAppItem,
};
use injector::{launch_with_proxy, sync_runtime_config, test_socks5_proxy, LaunchResult};
use logger::{start_udp_log_listener, LogSnapshot, LogStore};
use monitor::{ProcessMonitor, ProcessStatus};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};
use uuid::Uuid;

#[cfg(windows)]
use watcher::start_auto_watcher;

struct AppState {
    config_path: PathBuf,
    config: Arc<Mutex<AppConfig>>,
    monitor: Arc<Mutex<ProcessMonitor>>,
    launching_apps: Arc<Mutex<HashSet<String>>>,
    logs: Arc<LogStore>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformInfo {
    pub os: String,
    pub supports_auto_watch: bool,
    pub supports_installed_app_scan: bool,
    pub default_shortcut: String,
}

fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn toggle_quick_launcher(app: &AppHandle) {
    let Some(win) = app.get_webview_window("quick-launcher") else {
        return;
    };
    if win.is_visible().unwrap_or(false) {
        let _ = win.hide();
    } else {
        let _ = win.center();
        let _ = win.show();
        let _ = win.set_focus();
        let _ = win.emit("quick-launcher-opened", ());
    }
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn build_tray_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let menu = Menu::new(app)?;

    let (shortcut, apps_list, running_ids) = if let Some(state) = app.try_state::<AppState>() {
        let (sc, apps) = state
            .config
            .lock()
            .map(|c| (c.quick_launch_shortcut.clone(), c.apps.clone()))
            .unwrap_or_else(|_| ("Alt+Space".to_string(), Vec::new()));
        let running: HashSet<String> = state
            .monitor
            .lock()
            .map(|m| m.tracked_seed_pids().into_keys().collect())
            .unwrap_or_default();
        (sc, apps, running)
    } else {
        ("Alt+Space".to_string(), Vec::new(), HashSet::new())
    };

    let quick_item = MenuItem::with_id(
        app,
        "quick_launch",
        format!("快速启动搜索… ({shortcut})"),
        true,
        None::<&str>,
    )?;
    let show_item = MenuItem::with_id(app, "show", "显示主窗口", true, None::<&str>)?;
    menu.append(&quick_item)?;
    menu.append(&show_item)?;

    let sep1 = PredefinedMenuItem::separator(app)?;
    menu.append(&sep1)?;

    if apps_list.is_empty() {
        let empty_item = MenuItem::with_id(app, "empty_hint", "暂无已添加应用", false, None::<&str>)?;
        menu.append(&empty_item)?;
    } else {
        for entry in apps_list.iter().take(15) {
            let label = if running_ids.contains(&entry.id) {
                format!("● {} (运行中)", entry.name)
            } else {
                format!("▶ {}", entry.name)
            };
            let item = MenuItem::with_id(
                app,
                format!("launch_app:{}", entry.id),
                label,
                true,
                None::<&str>,
            )?;
            menu.append(&item)?;
        }
    }

    let sep2 = PredefinedMenuItem::separator(app)?;
    menu.append(&sep2)?;
    let quit_item = MenuItem::with_id(app, "quit", "退出", true, None::<&str>)?;
    menu.append(&quit_item)?;

    Ok(menu)
}

fn rebuild_tray_menu(app: &AppHandle) {
    let Some(tray) = app.tray_by_id("main-tray") else {
        return;
    };
    if let Ok(menu) = build_tray_menu(app) {
        let _ = tray.set_menu(Some(menu));
    }
}

fn launch_app_by_id(
    app_handle: &AppHandle,
    state: &AppState,
    id: &str,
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
        launching.insert(id.to_string());
    }

    let launch_res = launch_with_proxy(
        app_handle,
        &entry.exe_path,
        &entry.args,
        &entry.working_dir,
        &proxy_addr,
    );

    let result = match launch_res {
        Ok(res) => res,
        Err(err) => {
            if let Ok(mut launching) = state.launching_apps.lock() {
                launching.remove(id);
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
        mon.register_launch(id.to_string(), result.pid);
    }
    if let Ok(mut launching) = state.launching_apps.lock() {
        launching.remove(id);
    }

    state.logs.push(
        "info",
        "injector",
        format!(
            "已代理启动 {} (PID {} · {}) -> {}",
            entry.name, result.pid, result.arch, proxy_addr
        ),
    );
    rebuild_tray_menu(app_handle);

    Ok(result)
}

#[tauri::command]
fn get_platform_info() -> PlatformInfo {
    PlatformInfo {
        os: std::env::consts::OS.to_string(),
        supports_auto_watch: cfg!(windows),
        supports_installed_app_scan: cfg!(target_os = "macos"),
        default_shortcut: "Alt+Space".to_string(),
    }
}

#[tauri::command]
fn list_installed_apps() -> Vec<InstalledAppItem> {
    scan_installed_apps()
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
fn set_quick_launch_shortcut(
    app_handle: AppHandle,
    state: State<'_, AppState>,
    shortcut: String,
) -> Result<AppConfig, String> {
    let trimmed = shortcut.trim().to_string();
    if trimmed.is_empty() {
        return Err("快捷键不能为空 (示例 Alt+Space)".to_string());
    }
    let parsed: Shortcut = trimmed
        .parse()
        .map_err(|e| format!("无效的快捷键格式 ({trimmed}): {e:?}"))?;

    let prev_shortcut = {
        let cfg = state
            .config
            .lock()
            .map_err(|_| "内部状态锁异常".to_string())?;
        cfg.quick_launch_shortcut.clone()
    };

    app_handle
        .global_shortcut()
        .unregister_all()
        .map_err(|e| format!("注销旧快捷键失败: {e}"))?;

    if let Err(err) = app_handle.global_shortcut().register(parsed) {
        if let Ok(prev_parsed) = prev_shortcut.parse::<Shortcut>() {
            let _ = app_handle.global_shortcut().register(prev_parsed);
        }
        return Err(format!("注册全局快捷键失败 ({trimmed}): {err}"));
    }

    let updated = {
        let mut cfg = state
            .config
            .lock()
            .map_err(|_| "内部状态锁异常".to_string())?;
        cfg.quick_launch_shortcut = trimmed.clone();
        save_config_atomic(&state.config_path, &cfg)?;
        cfg.clone()
    };

    state.logs.push(
        "info",
        "launcher",
        format!("全局快速启动快捷键已更新为 {trimmed}"),
    );
    rebuild_tray_menu(&app_handle);
    Ok(updated)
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
fn add_apps_from_paths(
    app_handle: AppHandle,
    state: State<'_, AppState>,
    paths: Vec<String>,
) -> Result<AppConfig, String> {
    let updated = {
        let mut cfg = state
            .config
            .lock()
            .map_err(|_| "内部状态锁异常".to_string())?;

        let mut errors = Vec::new();
        for path in paths {
            match resolve_dropped_path(&path) {
                Ok(resolved) => {
                    let already_exists = cfg.apps.iter().any(|existing| {
                        #[cfg(windows)]
                        {
                            existing.exe_path.eq_ignore_ascii_case(&resolved.exe_path)
                                && existing.args == resolved.args
                        }
                        #[cfg(not(windows))]
                        {
                            existing.exe_path == resolved.exe_path
                                && existing.args == resolved.args
                        }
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
                        auto_proxy: cfg!(windows),
                    });
                }
                Err(e) => errors.push(e),
            }
        }

        save_config_atomic(&state.config_path, &cfg)?;
        if !errors.is_empty() {
            return Err(errors.join("; "));
        }
        cfg.clone()
    };

    rebuild_tray_menu(&app_handle);
    Ok(updated)
}

#[tauri::command]
fn update_app_entry(
    app_handle: AppHandle,
    state: State<'_, AppState>,
    id: String,
    name: String,
    args: String,
    working_dir: String,
) -> Result<AppConfig, String> {
    let updated = {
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
        cfg.clone()
    };

    rebuild_tray_menu(&app_handle);
    Ok(updated)
}

#[tauri::command]
fn remove_app(
    app_handle: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<AppConfig, String> {
    let updated = {
        let mut cfg = state
            .config
            .lock()
            .map_err(|_| "内部状态锁异常".to_string())?;
        cfg.apps.retain(|a| a.id != id);
        save_config_atomic(&state.config_path, &cfg)?;
        cfg.clone()
    };

    rebuild_tray_menu(&app_handle);
    Ok(updated)
}

#[tauri::command]
fn launch_app(
    app_handle: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<LaunchResult, String> {
    launch_app_by_id(&app_handle, &state, &id)
}

#[tauri::command]
fn quick_launch_path(
    app_handle: AppHandle,
    state: State<'_, AppState>,
    path: String,
) -> Result<LaunchResult, String> {
    let resolved = resolve_dropped_path(&path)?;
    let app_id = {
        let mut cfg = state
            .config
            .lock()
            .map_err(|_| "内部状态锁异常".to_string())?;
        if let Some(existing) = cfg.apps.iter().find(|a| {
            #[cfg(windows)]
            {
                a.exe_path.eq_ignore_ascii_case(&resolved.exe_path) && a.args == resolved.args
            }
            #[cfg(not(windows))]
            {
                a.exe_path == resolved.exe_path && a.args == resolved.args
            }
        }) {
            existing.id.clone()
        } else {
            let new_id = Uuid::new_v4().to_string();
            cfg.apps.push(AppEntry {
                id: new_id.clone(),
                name: resolved.name,
                exe_path: resolved.exe_path,
                args: resolved.args,
                working_dir: resolved.working_dir,
                icon_base64: resolved.icon_base64,
                added_at: unix_timestamp_secs(),
                auto_proxy: cfg!(windows),
            });
            save_config_atomic(&state.config_path, &cfg)?;
            new_id
        }
    };

    rebuild_tray_menu(&app_handle);
    if let Some(main_win) = app_handle.get_webview_window("main") {
        let _ = main_win.emit("apps-updated", ());
    }
    launch_app_by_id(&app_handle, &state, &app_id)
}

#[tauri::command]
fn poll_running_statuses(
    app_handle: AppHandle,
    state: State<'_, AppState>,
) -> Result<HashMap<String, ProcessStatus>, String> {
    let statuses = {
        let mut mon = state
            .monitor
            .lock()
            .map_err(|_| "内部状态锁异常".to_string())?;
        mon.poll_statuses()
    };
    let _ = &app_handle;
    Ok(statuses)
}

#[tauri::command]
fn stop_app(
    app_handle: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<usize, String> {
    let killed = {
        let mut mon = state
            .monitor
            .lock()
            .map_err(|_| "内部状态锁异常".to_string())?;
        mon.stop_app(&id)?
    };
    state
        .logs
        .push("info", "monitor", format!("已结束进程树 ({killed} 个进程)"));
    rebuild_tray_menu(&app_handle);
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
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, _shortcut, event| {
                    if event.state() == ShortcutState::Pressed {
                        toggle_quick_launcher(app);
                    }
                })
                .build(),
        )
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

            let initial_shortcut = initial_config.quick_launch_shortcut.clone();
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

            #[cfg(windows)]
            {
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
            }

            #[cfg(target_os = "macos")]
            logs.push(
                "info",
                "engine",
                "macOS 代理启动器就绪：通过环境变量与 Electron/Chromium 启动参数为目标应用配置代理",
            );

            // Register global shortcut for Quick Launcher
            match initial_shortcut.parse::<Shortcut>() {
                Ok(parsed) => {
                    if let Err(err) = app.global_shortcut().register(parsed) {
                        logs.push(
                            "warn",
                            "launcher",
                            format!("注册全局快捷键 {initial_shortcut} 失败（可能与其他应用冲突）: {err}"),
                        );
                    } else {
                        logs.push(
                            "info",
                            "launcher",
                            format!("全局快速启动快捷键已启用: {initial_shortcut}"),
                        );
                    }
                }
                Err(err) => {
                    logs.push(
                        "warn",
                        "launcher",
                        format!("无效的快捷键配置 {initial_shortcut}: {err:?}"),
                    );
                }
            }

            // System tray / macOS Menu Bar icon & dynamic menu
            let tray_menu = build_tray_menu(app.handle())?;

            let mut tray_builder = TrayIconBuilder::with_id("main-tray")
                .menu(&tray_menu)
                .tooltip("AppProxy Launcher")
                .show_menu_on_left_click(cfg!(target_os = "macos"))
                .on_menu_event(|app, event| {
                    let id = event.id.as_ref();
                    match id {
                        "quick_launch" => toggle_quick_launcher(app),
                        "show" => show_main_window(app),
                        "quit" => app.exit(0),
                        _ if id.starts_with("launch_app:") => {
                            let app_id = id.trim_start_matches("launch_app:").to_string();
                            let app_handle = app.clone();
                            std::thread::spawn(move || {
                                if let Some(state) = app_handle.try_state::<AppState>() {
                                    let _ = launch_app_by_id(&app_handle, &state, &app_id);
                                }
                            });
                        }
                        _ => {}
                    }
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
                        if !cfg!(target_os = "macos") {
                            show_main_window(tray.app_handle());
                        }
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
        .on_window_event(|window, event| match event {
            WindowEvent::CloseRequested { api, .. } => {
                api.prevent_close();
                let _ = window.hide();
            }
            WindowEvent::Focused(false) if window.label() == "quick-launcher" => {
                let _ = window.hide();
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            get_platform_info,
            list_installed_apps,
            get_config,
            save_proxy_addr,
            set_quick_launch_shortcut,
            set_auto_watch,
            set_app_auto_proxy,
            add_apps_from_paths,
            update_app_entry,
            remove_app,
            launch_app,
            quick_launch_path,
            poll_running_statuses,
            stop_app,
            test_proxy_connection,
            get_logs,
            clear_logs,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
