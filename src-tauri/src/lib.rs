mod config;
mod icon_and_lnk;
mod injector;
mod logger;
mod monitor;
mod sessions;
mod watcher;

use config::{load_config, save_config_atomic, AppConfig, AppEntry};
use icon_and_lnk::{
    extract_icon_base64, normalize_existing_path, resolve_dropped_path, scan_installed_apps,
    InstalledAppItem,
};
#[cfg(not(windows))]
use injector::activate_app_bundle;
use injector::{launch_with_proxy, sync_runtime_config, test_socks5_proxy, LaunchResult};
use logger::{start_udp_log_listener, LogSnapshot, LogStore};
#[cfg(not(windows))]
use monitor::terminate_app_processes;
use monitor::{ProcessMonitor, ProcessStatus, ProxyState};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(target_os = "macos")]
use tauri::menu::{MenuBuilder, SubmenuBuilder};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};
#[cfg(target_os = "macos")]
use tauri_plugin_dialog::{
    DialogExt, MessageDialogButtons, MessageDialogKind, MessageDialogResult,
};
use uuid::Uuid;

#[cfg(any(windows, target_os = "macos"))]
use watcher::start_auto_watcher;

#[derive(Clone)]
pub(crate) struct AppState {
    config_path: PathBuf,
    config: Arc<Mutex<AppConfig>>,
    monitor: Arc<Mutex<ProcessMonitor>>,
    launching_apps: Arc<Mutex<HashSet<String>>>,
    logs: Arc<LogStore>,
}

struct LaunchingGuard {
    set: Arc<Mutex<HashSet<String>>>,
    id: String,
}

impl LaunchingGuard {
    fn acquire(set: &Arc<Mutex<HashSet<String>>>, id: &str) -> Self {
        if let Ok(mut guard) = set.lock() {
            guard.insert(id.to_string());
        }
        Self {
            set: set.clone(),
            id: id.to_string(),
        }
    }
}

impl Drop for LaunchingGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.set.lock() {
            guard.remove(&self.id);
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformInfo {
    pub os: String,
    pub supports_auto_watch: bool,
    pub auto_watch_mode: String,
    pub supports_installed_app_scan: bool,
    pub default_shortcut: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TakeoverBatchResult {
    pub succeeded: usize,
    pub failed: Vec<String>,
}

fn show_main_window(app: &AppHandle) {
    #[cfg(target_os = "macos")]
    {
        let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
        let _ = app.show();
    }
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn hide_main_window_to_background(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.hide();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = app.set_activation_policy(tauri::ActivationPolicy::Accessory);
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

pub(crate) fn emit_apps_updated(app: &AppHandle) {
    if let Some(main_win) = app.get_webview_window("main") {
        let _ = main_win.emit("apps-updated", ());
    }
    if let Some(ql_win) = app.get_webview_window("quick-launcher") {
        if ql_win.is_visible().unwrap_or(false) {
            let _ = ql_win.emit("apps-updated", ());
        }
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

    let (shortcut, apps_list, statuses) = if let Some(state) = app.try_state::<AppState>() {
        let (sc, apps) = state
            .config
            .lock()
            .map(|c| (c.quick_launch_shortcut.clone(), c.apps.clone()))
            .unwrap_or_else(|_| ("Alt+Space".to_string(), Vec::new()));
        let cached = state
            .monitor
            .lock()
            .map(|m| m.cached_statuses())
            .unwrap_or_default();
        (sc, apps, cached)
    } else {
        ("Alt+Space".to_string(), Vec::new(), HashMap::new())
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

    let unproxied_count = apps_list
        .iter()
        .filter(|entry| {
            statuses.get(&entry.id).is_some_and(|st| {
                st.running
                    && matches!(
                        st.proxy_state,
                        ProxyState::Unproxied | ProxyState::ProxyMismatch
                    )
            })
        })
        .count();

    if cfg!(not(windows)) && unproxied_count > 0 {
        let takeover_item = MenuItem::with_id(
            app,
            "takeover_all",
            format!("↻ 重启并接管全部未代理应用 ({unproxied_count})"),
            true,
            None::<&str>,
        )?;
        menu.append(&takeover_item)?;
    }

    let sep1 = PredefinedMenuItem::separator(app)?;
    menu.append(&sep1)?;

    if apps_list.is_empty() {
        let empty_item = MenuItem::with_id(app, "empty_hint", "暂无已添加应用", false, None::<&str>)?;
        menu.append(&empty_item)?;
    } else {
        for entry in apps_list.iter().take(15) {
            let label = match statuses.get(&entry.id) {
                Some(st) if st.running => match st.proxy_state {
                    ProxyState::Proxied => format!("● {} (已代理运行中)", entry.name),
                    ProxyState::Unproxied => format!("⚠ {} (未代理 · 点击重启接管)", entry.name),
                    ProxyState::ProxyMismatch => format!("↻ {} (代理已变更 · 点击重启)", entry.name),
                    ProxyState::Stopped => format!("▶ {}", entry.name),
                },
                _ => format!("▶ {}", entry.name),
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

pub(crate) fn rebuild_tray_menu(app: &AppHandle) {
    let Some(tray) = app.tray_by_id("main-tray") else {
        return;
    };
    if let Ok(menu) = build_tray_menu(app) {
        let _ = tray.set_menu(Some(menu));
    }
}

fn terminate_app_by_entry(state: &AppState, entry: &AppEntry) -> Result<usize, String> {
    #[cfg(windows)]
    {
        let mut mon = state
            .monitor
            .lock()
            .map_err(|_| "内部状态锁异常".to_string())?;
        return mon.stop_app(&entry.id);
    }

    #[cfg(not(windows))]
    {
        let seed_records = {
            let mon = state
                .monitor
                .lock()
                .map_err(|_| "内部状态锁异常".to_string())?;
            mon.collect_seed_records(&entry.id)
        };
        let killed = terminate_app_processes(entry, seed_records);
        if let Ok(mut mon) = state.monitor.lock() {
            mon.remove_session(&entry.id);
        }
        Ok(killed)
    }
}

pub(crate) fn takeover_app_by_id(
    app_handle: &AppHandle,
    state: &AppState,
    id: &str,
) -> Result<LaunchResult, String> {
    let (entry, proxy_addr, all_apps) = {
        let cfg = state
            .config
            .lock()
            .map_err(|_| "内部状态锁异常".to_string())?;
        let app = cfg
            .apps
            .iter()
            .find(|a| a.id == id)
            .cloned()
            .ok_or_else(|| "未找到要重启接管的应用".to_string())?;
        (app, cfg.proxy_addr.clone(), cfg.apps.clone())
    };

    let _guard = LaunchingGuard::acquire(&state.launching_apps, id);

    let killed = terminate_app_by_entry(state, &entry)?;
    if killed > 0 {
        state.logs.push(
            "info",
            "monitor",
            format!("已优雅结束 {} 原有进程 ({killed} 个)，准备带代理重新启动...", entry.name),
        );
        std::thread::sleep(std::time::Duration::from_millis(150));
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
            if let Ok(mut mon) = state.monitor.lock() {
                let _ = mon.poll_statuses_for_apps(&all_apps, &proxy_addr);
            }
            state.logs.push(
                "error",
                "injector",
                format!("重启接管 {} 失败: {err}", entry.name),
            );
            rebuild_tray_menu(app_handle);
            emit_apps_updated(app_handle);
            return Err(err);
        }
    };

    if let Ok(mut mon) = state.monitor.lock() {
        mon.register_launch_with_meta(
            id.to_string(),
            result.pid,
            entry.exe_path.clone(),
            proxy_addr.clone(),
            result.arch.clone(),
        );
    }

    state.logs.push(
        "info",
        "injector",
        format!(
            "已重启并代理接管 {} (PID {} · {}) -> {}",
            entry.name, result.pid, result.arch, proxy_addr
        ),
    );
    rebuild_tray_menu(app_handle);
    emit_apps_updated(app_handle);

    Ok(LaunchResult {
        pid: result.pid,
        arch: result.arch,
        restarted: true,
        already_proxied: false,
    })
}

fn launch_app_by_id(
    app_handle: &AppHandle,
    state: &AppState,
    id: &str,
    force_restart: bool,
) -> Result<LaunchResult, String> {
    let (entry, proxy_addr, all_apps) = {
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
        (app, cfg.proxy_addr.clone(), cfg.apps.clone())
    };

    if force_restart {
        return takeover_app_by_id(app_handle, state, id);
    }

    #[cfg(not(windows))]
    {
        let current_status = {
            let mut mon = state
                .monitor
                .lock()
                .map_err(|_| "内部状态锁异常".to_string())?;
            mon.poll_statuses_for_apps(&all_apps, &proxy_addr)
                .get(id)
                .cloned()
        };

        if let Some(st) = current_status {
            if st.running {
                match st.proxy_state {
                    ProxyState::Proxied => {
                        let activated = activate_app_bundle(&entry.exe_path);
                        let pid = st.root_pid.unwrap_or(0);
                        state.logs.push(
                            "info",
                            "launcher",
                            if activated {
                                format!("{} 已在代理下运行 (PID {pid})，已置前应用窗口", entry.name)
                            } else {
                                format!("{} 已在代理下运行 (PID {pid})", entry.name)
                            },
                        );
                        rebuild_tray_menu(app_handle);
                        return Ok(LaunchResult {
                            pid,
                            arch: "already-proxied".to_string(),
                            restarted: false,
                            already_proxied: true,
                        });
                    }
                    ProxyState::Unproxied | ProxyState::ProxyMismatch => {
                        return takeover_app_by_id(app_handle, state, id);
                    }
                    ProxyState::Stopped => {}
                }
            }
        }
    }

    #[cfg(windows)]
    {
        let _ = &all_apps;
    }

    let _guard = LaunchingGuard::acquire(&state.launching_apps, id);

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
            state.logs.push(
                "error",
                "injector",
                format!("启动 {} 失败: {err}", entry.name),
            );
            return Err(err);
        }
    };

    if let Ok(mut mon) = state.monitor.lock() {
        mon.register_launch_with_meta(
            id.to_string(),
            result.pid,
            entry.exe_path.clone(),
            proxy_addr.clone(),
            result.arch.clone(),
        );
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
    emit_apps_updated(app_handle);

    Ok(result)
}

fn takeover_all_unproxied_sync(
    app_handle: &AppHandle,
    state: &AppState,
) -> Result<TakeoverBatchResult, String> {
    let (apps, proxy_addr) = {
        let cfg = state
            .config
            .lock()
            .map_err(|_| "内部状态锁异常".to_string())?;
        (cfg.apps.clone(), cfg.proxy_addr.clone())
    };

    let statuses = {
        let mut mon = state
            .monitor
            .lock()
            .map_err(|_| "内部状态锁异常".to_string())?;
        mon.poll_statuses_for_apps(&apps, &proxy_addr)
    };

    let targets: Vec<(String, String)> = apps
        .into_iter()
        .filter(|app| {
            statuses.get(&app.id).is_some_and(|st| {
                st.running
                    && matches!(
                        st.proxy_state,
                        ProxyState::Unproxied | ProxyState::ProxyMismatch
                    )
            })
        })
        .map(|app| (app.id, app.name))
        .collect();

    let mut succeeded = 0usize;
    let mut failed = Vec::new();
    for (id, name) in targets {
        match takeover_app_by_id(app_handle, state, &id) {
            Ok(_) => succeeded += 1,
            Err(err) => failed.push(format!("{name}: {err}")),
        }
    }

    Ok(TakeoverBatchResult { succeeded, failed })
}

#[tauri::command]
fn get_platform_info() -> PlatformInfo {
    PlatformInfo {
        os: std::env::consts::OS.to_string(),
        supports_auto_watch: cfg!(any(windows, target_os = "macos")),
        auto_watch_mode: if cfg!(windows) {
            "inject".to_string()
        } else if cfg!(target_os = "macos") {
            "restart".to_string()
        } else {
            "none".to_string()
        },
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
fn save_proxy_addr(
    app_handle: AppHandle,
    state: State<'_, AppState>,
    proxy_addr: String,
) -> Result<AppConfig, String> {
    let trimmed = proxy_addr.trim().to_string();
    trimmed
        .parse::<std::net::SocketAddrV4>()
        .map_err(|_| format!("无效的代理地址格式 (示例 127.0.0.1:7897): {trimmed}"))?;

    let updated = {
        let mut cfg = state
            .config
            .lock()
            .map_err(|_| "内部状态锁异常".to_string())?;
        cfg.proxy_addr = trimmed.clone();
        save_config_atomic(&state.config_path, &cfg)?;
        cfg.clone()
    };

    let log_addr = state.logs.snapshot(false).log_addr;
    sync_runtime_config(&trimmed, log_addr.as_deref());
    state
        .logs
        .push("info", "launcher", format!("代理地址已更新为 {trimmed}"));

    if let Ok(mut mon) = state.monitor.lock() {
        let _ = mon.poll_statuses_for_apps(&updated.apps, &trimmed);
    }
    rebuild_tray_menu(&app_handle);
    emit_apps_updated(&app_handle);

    Ok(updated)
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
            if cfg!(windows) {
                "已开启后台自动监听：外部启动已添加应用时将自动注入代理"
            } else {
                "已开启外部无代理自动接管：检测到新外部启动且未走代理的应用时将自动重启并接管"
            }
        } else {
            if cfg!(windows) {
                "已暂停后台自动监听"
            } else {
                "已暂停外部无代理自动接管（仍持续监听状态并在界面提示）"
            }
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
                        auto_proxy: true,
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

    if let Ok(mut mon) = state.monitor.lock() {
        let _ = mon.poll_statuses_for_apps(&updated.apps, &updated.proxy_addr);
    }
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

    if let Ok(mut mon) = state.monitor.lock() {
        mon.remove_session(&id);
    }
    rebuild_tray_menu(&app_handle);
    Ok(updated)
}

#[tauri::command]
async fn launch_app(
    app_handle: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<LaunchResult, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || launch_app_by_id(&app_handle, &st, &id, false))
        .await
        .map_err(|e| format!("启动任务执行异常: {e}"))?
}

#[tauri::command]
async fn restart_app_with_proxy(
    app_handle: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<LaunchResult, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || launch_app_by_id(&app_handle, &st, &id, true))
        .await
        .map_err(|e| format!("重启接管任务执行异常: {e}"))?
}

#[tauri::command]
async fn takeover_all_unproxied(
    app_handle: AppHandle,
    state: State<'_, AppState>,
) -> Result<TakeoverBatchResult, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || takeover_all_unproxied_sync(&app_handle, &st))
        .await
        .map_err(|e| format!("批量接管任务执行异常: {e}"))?
}

#[tauri::command]
async fn quick_launch_path(
    app_handle: AppHandle,
    state: State<'_, AppState>,
    path: String,
) -> Result<LaunchResult, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let resolved = resolve_dropped_path(&path)?;
        let app_id = {
            let mut cfg = st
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
                    auto_proxy: true,
                });
                save_config_atomic(&st.config_path, &cfg)?;
                new_id
            }
        };

        rebuild_tray_menu(&app_handle);
        emit_apps_updated(&app_handle);
        launch_app_by_id(&app_handle, &st, &app_id, false)
    })
    .await
    .map_err(|e| format!("快速启动任务执行异常: {e}"))?
}

#[tauri::command]
fn poll_running_statuses(state: State<'_, AppState>) -> Result<HashMap<String, ProcessStatus>, String> {
    let (apps, proxy_addr) = {
        let cfg = state
            .config
            .lock()
            .map_err(|_| "内部状态锁异常".to_string())?;
        (cfg.apps.clone(), cfg.proxy_addr.clone())
    };
    let mut mon = state
        .monitor
        .lock()
        .map_err(|_| "内部状态锁异常".to_string())?;
    Ok(mon.poll_statuses_for_apps(&apps, &proxy_addr))
}

#[tauri::command]
async fn stop_app(
    app_handle: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<usize, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let entry_opt = {
            let cfg = st
                .config
                .lock()
                .map_err(|_| "内部状态锁异常".to_string())?;
            cfg.apps.iter().find(|a| a.id == id).cloned()
        };

        let killed = if let Some(entry) = entry_opt {
            terminate_app_by_entry(&st, &entry)?
        } else {
            let mut mon = st
                .monitor
                .lock()
                .map_err(|_| "内部状态锁异常".to_string())?;
            mon.stop_app(&id)?
        };

        st.logs
            .push("info", "monitor", format!("已结束进程树 ({killed} 个进程)"));
        rebuild_tray_menu(&app_handle);
        emit_apps_updated(&app_handle);
        Ok(killed)
    })
    .await
    .map_err(|e| format!("结束进程任务执行异常: {e}"))?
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
    let app = tauri::Builder::default()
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
        .on_menu_event(|app, event| {
            let id = event.id.as_ref();
            match id {
                "app_show" => show_main_window(app),
                "app_quick_launch" => toggle_quick_launcher(app),
                "app_quit_confirm" => {
                    #[cfg(target_os = "macos")]
                    {
                        let handle = app.clone();
                        let running_proxied_count = handle
                            .try_state::<AppState>()
                            .and_then(|s| {
                                s.monitor.lock().ok().map(|m| {
                                    m.cached_statuses()
                                        .values()
                                        .filter(|st| {
                                            st.running && st.proxy_state == ProxyState::Proxied
                                        })
                                        .count()
                                })
                            })
                            .unwrap_or(0);
                        let msg = if running_proxied_count > 0 {
                            format!(
                                "当前仍有 {running_proxied_count} 个应用正在通过本工具代理运行。\n\n退出后已代理的软件会继续保持运行（重新打开本工具可自动恢复关联），但快捷键与状态监听将暂停。\n\n建议选择「保留在后台」，关闭窗口并隐藏 Dock 图标，保持顶部菜单栏常驻。"
                            )
                        } else {
                            "退出后快捷键与状态监听将停止。\n\n建议选择「保留在后台」，关闭窗口并隐藏 Dock 图标，保持顶部菜单栏常驻。"
                                .to_string()
                        };
                        handle
                            .dialog()
                            .message(msg)
                            .title("确认退出 AppProxy Launcher？")
                            .kind(MessageDialogKind::Warning)
                            .buttons(MessageDialogButtons::YesNoCancelCustom(
                                "保留在后台".to_string(),
                                "仍然退出".to_string(),
                                "取消".to_string(),
                            ))
                            .show_with_result(move |res| match res {
                                MessageDialogResult::Custom(ref label) if label == "仍然退出" => {
                                    handle.exit(0);
                                }
                                MessageDialogResult::Custom(ref label) if label == "保留在后台" => {
                                    hide_main_window_to_background(&handle);
                                }
                                _ => {}
                            });
                    }
                    #[cfg(not(target_os = "macos"))]
                    {
                        app.exit(0);
                    }
                }
                _ => {}
            }
        })
        .setup(|app| {
            let config_dir = app
                .path()
                .app_config_dir()
                .unwrap_or_else(|_| PathBuf::from("."));
            let config_path = config_dir.join("config.json");
            let sessions_path = config_dir.join("sessions.json");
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

            let mut initial_monitor = ProcessMonitor::with_sessions_path(sessions_path);
            let initial_statuses = initial_monitor
                .poll_statuses_for_apps(&initial_config.apps, &initial_config.proxy_addr);
            for entry in &initial_config.apps {
                if let Some(st) = initial_statuses.get(&entry.id) {
                    if st.running {
                        let pid = st.root_pid.unwrap_or(0);
                        match st.proxy_state {
                            ProxyState::Proxied => {
                                logs.push(
                                    "info",
                                    "monitor",
                                    format!(
                                        "重启恢复关联已代理应用: {} (PID {pid} -> {})",
                                        entry.name, initial_config.proxy_addr
                                    ),
                                );
                            }
                            ProxyState::ProxyMismatch => {
                                logs.push(
                                    "warn",
                                    "monitor",
                                    format!(
                                        "重启恢复关联 {} (PID {pid})，但当前配置代理 {} 与其原代理 {} 不一致，请重启接管",
                                        entry.name,
                                        initial_config.proxy_addr,
                                        st.active_proxy_addr.as_deref().unwrap_or("未知")
                                    ),
                                );
                            }
                            ProxyState::Unproxied => {
                                logs.push(
                                    "warn",
                                    "monitor",
                                    format!(
                                        "检测到 {} (PID {pid}) 当前正在无代理运行，可在主界面或菜单栏点击「重启并接管代理」",
                                        entry.name
                                    ),
                                );
                            }
                            ProxyState::Stopped => {}
                        }
                    }
                }
            }

            let initial_shortcut = initial_config.quick_launch_shortcut.clone();
            let config_arc = Arc::new(Mutex::new(initial_config));
            let monitor_arc = Arc::new(Mutex::new(initial_monitor));
            let launching_arc = Arc::new(Mutex::new(HashSet::new()));

            app.manage(AppState {
                config_path,
                config: config_arc.clone(),
                monitor: monitor_arc.clone(),
                launching_apps: launching_arc.clone(),
                logs: logs.clone(),
            });

            #[cfg(any(windows, target_os = "macos"))]
            {
                start_auto_watcher(
                    app.handle().clone(),
                    config_arc,
                    monitor_arc,
                    launching_arc,
                    logs.clone(),
                );
                #[cfg(windows)]
                logs.push(
                    "info",
                    "watcher",
                    "后台进程自动监听服务已启动，添加应用后可直接从外部启动",
                );
                #[cfg(target_os = "macos")]
                logs.push(
                    "info",
                    "watcher",
                    "macOS 状态监听服务已就绪：重启本工具可自动恢复关联运行中的应用，也支持一键重启接管外部无代理应用",
                );
            }

            #[cfg(target_os = "macos")]
            logs.push(
                "info",
                "engine",
                "macOS 代理启动器就绪：通过环境变量与 Electron/Chromium 启动参数为目标应用配置代理",
            );

            // macOS native application menu with accidental Cmd+Q quit guard & standard Edit shortcuts
            #[cfg(target_os = "macos")]
            {
                let menu_handle = app.handle();
                let quit_confirm_item = MenuItem::with_id(
                    menu_handle,
                    "app_quit_confirm",
                    "退出 AppProxy Launcher",
                    true,
                    Some("CmdOrCtrl+Q"),
                )?;
                let app_submenu = SubmenuBuilder::new(menu_handle, "AppProxy Launcher")
                    .about(None)
                    .separator()
                    .hide()
                    .hide_others()
                    .show_all()
                    .separator()
                    .item(&quit_confirm_item)
                    .build()?;
                let edit_submenu = SubmenuBuilder::new(menu_handle, "编辑")
                    .undo()
                    .redo()
                    .separator()
                    .cut()
                    .copy()
                    .paste()
                    .select_all()
                    .build()?;
                let window_submenu = SubmenuBuilder::new(menu_handle, "窗口")
                    .text("app_show", "显示主窗口")
                    .text("app_quick_launch", "快速启动搜索…")
                    .separator()
                    .minimize()
                    .close_window()
                    .build()?;
                let app_menu = MenuBuilder::new(menu_handle)
                    .items(&[&app_submenu, &edit_submenu, &window_submenu])
                    .build()?;
                app.set_menu(app_menu)?;
            }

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
                        "takeover_all" => {
                            let app_handle = app.clone();
                            std::thread::spawn(move || {
                                if let Some(state) = app_handle.try_state::<AppState>() {
                                    let _ = takeover_all_unproxied_sync(&app_handle, &state);
                                }
                            });
                        }
                        _ if id.starts_with("launch_app:") => {
                            let app_id = id.trim_start_matches("launch_app:").to_string();
                            let app_handle = app.clone();
                            std::thread::spawn(move || {
                                if let Some(state) = app_handle.try_state::<AppState>() {
                                    let _ = launch_app_by_id(&app_handle, &state, &app_id, false);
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
                    } if !cfg!(target_os = "macos") => {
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
        .on_window_event(|window, event| match event {
            WindowEvent::CloseRequested { api, .. } => {
                api.prevent_close();
                if window.label() == "main" {
                    hide_main_window_to_background(window.app_handle());
                } else {
                    let _ = window.hide();
                }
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
            restart_app_with_proxy,
            takeover_all_unproxied,
            quick_launch_path,
            poll_running_statuses,
            stop_app,
            test_proxy_connection,
            get_logs,
            clear_logs,
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application");

    app.run(|app_handle, event| match event {
        #[cfg(target_os = "macos")]
        tauri::RunEvent::Reopen { .. } => {
            show_main_window(app_handle);
        }
        tauri::RunEvent::ExitRequested { api, code, .. } => {
            let _ = &app_handle;
            if code.is_none() {
                api.prevent_exit();
            }
        }
        _ => {
            let _ = &app_handle;
        }
    });
}
