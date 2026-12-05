mod config;
mod icon_and_lnk;
mod injector;
mod logger;
mod monitor;

use config::{load_config, save_config_atomic, AppConfig, AppEntry};
use icon_and_lnk::{extract_icon_base64, normalize_existing_path, resolve_dropped_path};
use injector::{launch_with_proxy, test_socks5_proxy, LaunchResult};
use logger::{start_udp_log_listener, LogSnapshot, LogStore};
use monitor::{ProcessMonitor, ProcessStatus};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Manager, State};
use uuid::Uuid;

struct AppState {
    config_path: PathBuf,
    config: Mutex<AppConfig>,
    monitor: Mutex<ProcessMonitor>,
    logs: Arc<LogStore>,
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
    state
        .logs
        .push("info", "launcher", format!("代理地址已更新为 {trimmed}"));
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

    let result = match launch_with_proxy(
        &app_handle,
        &entry.exe_path,
        &entry.args,
        &entry.working_dir,
        &proxy_addr,
    ) {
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

    state.logs.push(
        "info",
        "injector",
        format!(
            "已注入启动 {} (PID {} · {}) -> {}",
            entry.name, result.pid, result.arch, proxy_addr
        ),
    );

    if let Ok(mut mon) = state.monitor.lock() {
        mon.register_launch(id, result.pid);
    }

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
            if let Some(udp_addr) = start_udp_log_listener(logs.clone()) {
                logs.push(
                    "info",
                    "engine",
                    format!("代理遥测日志通道已就绪 (UDP {udp_addr})"),
                );
            } else {
                logs.push("warn", "engine", "未能绑定本地 UDP 遥测端口，仅记录宿主事件");
            }

            app.manage(AppState {
                config_path,
                config: Mutex::new(initial_config),
                monitor: Mutex::new(ProcessMonitor::default()),
                logs,
            });

            if let Some(win) = app.get_webview_window("main") {
                let _ = win.unminimize();
                let _ = win.show();
                let _ = win.set_focus();
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_config,
            save_proxy_addr,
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
