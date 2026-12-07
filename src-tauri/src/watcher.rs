use crate::config::AppConfig;
use crate::injector::{attach_existing_process, strip_verbatim_prefix};
use crate::logger::LogStore;
use crate::monitor::ProcessMonitor;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use tauri::AppHandle;

fn normalize_path_key(path: &Path) -> String {
    strip_verbatim_prefix(path)
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase()
}

fn should_skip_cmdline(cmdline: &str) -> bool {
    let lower = cmdline.to_ascii_lowercase();
    if lower.contains("--type=gpu-process")
        || lower.contains("--type=renderer")
        || lower.contains("--type=crashpad-handler")
        || lower.contains("--type=ppapi")
        || lower.contains("--type=zygote")
        || lower.contains("--type=broker")
    {
        return true;
    }
    if lower.contains("--type=utility") {
        let is_network = lower.contains("network.mojom.networkservice")
            || lower.contains("networkservice");
        if !is_network {
            return true;
        }
    }
    false
}

pub fn start_auto_watcher(
    app_handle: AppHandle,
    config: Arc<Mutex<AppConfig>>,
    monitor: Arc<Mutex<ProcessMonitor>>,
    launching_apps: Arc<Mutex<HashSet<String>>>,
    logs: Arc<LogStore>,
) {
    thread::spawn(move || {
        let self_pid = std::process::id();
        let mut sys = System::new();
        let mut attempted_pids: HashSet<u32> = HashSet::new();
        let refresh_kind = ProcessRefreshKind::nothing()
            .with_exe(UpdateKind::OnlyIfNotSet)
            .with_cmd(UpdateKind::OnlyIfNotSet);

        loop {
            thread::sleep(Duration::from_millis(350));

            let (auto_watch, proxy_addr, watched_map): (bool, String, HashMap<String, (String, String, String)>) = {
                let Ok(cfg) = config.lock() else {
                    continue;
                };
                if !cfg.auto_watch {
                    (false, cfg.proxy_addr.clone(), HashMap::new())
                } else {
                    let mut map = HashMap::new();
                    for app in &cfg.apps {
                        if app.auto_proxy {
                            let key = normalize_path_key(Path::new(&app.exe_path));
                            map.insert(key, (app.id.clone(), app.name.clone(), app.exe_path.clone()));
                        }
                    }
                    (true, cfg.proxy_addr.clone(), map)
                }
            };

            if !auto_watch || watched_map.is_empty() {
                continue;
            }

            sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh_kind);
            let procs = sys.processes();

            // Clean up exited PIDs from attempted set.
            attempted_pids.retain(|pid| procs.contains_key(&sysinfo::Pid::from_u32(*pid)));

            // Collect candidate new processes matching any watched exe path.
            struct Candidate {
                pid: u32,
                parent_pid: Option<u32>,
                exe_key: String,
                cmdline: String,
                app_id: String,
                app_name: String,
                app_exe_path: String,
            }

            let mut candidates: Vec<Candidate> = Vec::new();
            for (pid_obj, proc_info) in procs {
                let pid = pid_obj.as_u32();
                if pid == self_pid || attempted_pids.contains(&pid) {
                    continue;
                }
                let Some(exe) = proc_info.exe() else {
                    continue;
                };
                let exe_key = normalize_path_key(exe);
                let Some((app_id, app_name, app_exe_path)) = watched_map.get(&exe_key) else {
                    continue;
                };
                let cmdline = proc_info
                    .cmd()
                    .iter()
                    .map(|s| s.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join(" ");
                candidates.push(Candidate {
                    pid,
                    parent_pid: proc_info.parent().map(|p| p.as_u32()),
                    exe_key,
                    cmdline,
                    app_id: app_id.clone(),
                    app_name: app_name.clone(),
                    app_exe_path: app_exe_path.clone(),
                });
            }

            if candidates.is_empty() {
                continue;
            }

            // Sort by PID ascending so parent processes are processed before newly spawned children.
            candidates.sort_by_key(|c| c.pid);

            for cand in candidates {
                // Skip while manual launch is in progress for this app.
                if let Ok(launching) = launching_apps.lock() {
                    if launching.contains(&cand.app_id) {
                        continue;
                    }
                }

                // Skip if already tracked or if its parent is already tracked.
                if let Ok(mon) = monitor.lock() {
                    if mon.is_pid_tracked(cand.pid) {
                        attempted_pids.insert(cand.pid);
                        continue;
                    }
                    if let Some(ppid) = cand.parent_pid {
                        if mon.is_pid_tracked(ppid) {
                            attempted_pids.insert(cand.pid);
                            continue;
                        }
                    }
                }

                // If parent has the same executable and was already handled in this or previous tick,
                // let the parent's CreateProcess hook handle child propagation instead of double-injecting.
                if let Some(ppid) = cand.parent_pid {
                    if attempted_pids.contains(&ppid) {
                        if let Some(parent_proc) = procs.get(&sysinfo::Pid::from_u32(ppid)) {
                            if let Some(parent_exe) = parent_proc.exe() {
                                if normalize_path_key(parent_exe) == cand.exe_key {
                                    attempted_pids.insert(cand.pid);
                                    continue;
                                }
                            }
                        }
                    }
                }

                if should_skip_cmdline(&cand.cmdline) {
                    attempted_pids.insert(cand.pid);
                    continue;
                }

                attempted_pids.insert(cand.pid);

                match attach_existing_process(&app_handle, cand.pid, &cand.app_exe_path) {
                    Ok(arch) => {
                        if let Ok(mut mon) = monitor.lock() {
                            mon.register_attached(cand.app_id.clone(), cand.pid);
                        }
                        logs.push(
                            "info",
                            "watcher",
                            format!(
                                "自动接管外部启动的 {} (PID {} · {}) -> {}",
                                cand.app_name, cand.pid, arch, proxy_addr
                            ),
                        );
                    }
                    Err(err) => {
                        logs.push(
                            "warn",
                            "watcher",
                            format!("自动接管 {} (PID {}) 失败: {err}", cand.app_name, cand.pid),
                        );
                    }
                }
            }
        }
    });
}
