#[cfg(windows)]
mod win_impl {
    use crate::config::AppConfig;
    use crate::injector::{attach_existing_process, is_versioned_app_subdir, strip_verbatim_prefix};
    use crate::logger::LogStore;
    use crate::monitor::{is_detached_external_exe, ProcessMonitor};
    use std::collections::{HashMap, HashSet, VecDeque};
    use std::mem::{size_of, zeroed};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    use tauri::AppHandle;
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, INVALID_HANDLE_VALUE,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
        MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const POLL_INTERVAL: Duration = Duration::from_millis(40);
    const DESCENDANT_GRACE_PERIOD: Duration = Duration::from_millis(150);
    const MAX_MODULE_CHECK_RETRIES: u8 = 10;

    fn normalize_path_key(path: &Path) -> String {
        strip_verbatim_prefix(path)
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase()
    }

    fn match_watched_app<'a>(
        exe_key: &str,
        watched_map: &'a HashMap<String, (String, String, String)>,
    ) -> Option<&'a (String, String, String)> {
        if let Some(hit) = watched_map.get(exe_key) {
            return Some(hit);
        }
        let (dir, file) = exe_key.rsplit_once('\\')?;
        let (parent_dir, subdir) = dir.rsplit_once('\\')?;
        if !is_versioned_app_subdir(subdir) {
            return None;
        }
        let parent_key = format!("{parent_dir}\\{file}");
        watched_map.get(&parent_key)
    }

    fn wide_z_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    /// Skips non-network Chromium/Electron sandboxed helper processes whose strict
    /// mitigation/sandbox initialization can fail if injected, while allowing
    /// NetworkService, utility/extension hosts, and non-Chromium child processes.
    fn should_skip_cmdline(cmdline: &str) -> bool {
        let lower = cmdline.to_ascii_lowercase();
        const SKIP_FLAGS: [&str; 13] = [
            "--type=gpu-process",
            "--type=renderer",
            "--type=crashpad-handler",
            "--type=ppapi",
            "--type=zygote",
            "--type=broker",
            "--type=audio",
            "--utility-sub-type=audio.",
            "--utility-sub-type=storage.",
            "--utility-sub-type=video_capture.",
            "--utility-sub-type=data_decoder.",
            "--utility-sub-type=unzip.",
            "--utility-sub-type=patch.",
        ];
        SKIP_FLAGS.iter().any(|flag| lower.contains(flag))
    }

    fn should_skip_exe_name(exe_name_lower: &str) -> bool {
        matches!(
            exe_name_lower,
            "conhost.exe"
                | "openconsole.exe"
                | "werfault.exe"
                | "wermgr.exe"
                | "dllhost.exe"
                | "svchost.exe"
                | "consent.exe"
        )
    }

    fn should_skip_descendant_exe(
        app_exe_name_lower: Option<&str>,
        child_exe_name_lower: &str,
    ) -> bool {
        if should_skip_exe_name(child_exe_name_lower) {
            return true;
        }
        is_detached_external_exe(child_exe_name_lower)
            && app_exe_name_lower != Some(child_exe_name_lower)
    }

    #[derive(Clone)]
    struct ProcSnapEntry {
        pid: u32,
        parent_pid: u32,
        exe_name_lower: String,
    }

    fn snapshot_processes() -> Option<HashMap<u32, ProcSnapEntry>> {
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
            if snap == INVALID_HANDLE_VALUE {
                return None;
            }

            let mut map = HashMap::new();
            let mut pe: PROCESSENTRY32W = zeroed();
            pe.dwSize = size_of::<PROCESSENTRY32W>() as u32;

            if Process32FirstW(snap, &mut pe).is_ok() {
                loop {
                    let exe_name_lower = wide_z_to_string(&pe.szExeFile).to_ascii_lowercase();
                    map.insert(
                        pe.th32ProcessID,
                        ProcSnapEntry {
                            pid: pe.th32ProcessID,
                            parent_pid: pe.th32ParentProcessID,
                            exe_name_lower,
                        },
                    );
                    if Process32NextW(snap, &mut pe).is_err() {
                        break;
                    }
                }
            }

            let _ = CloseHandle(snap);
            Some(map)
        }
    }

    fn query_process_exe_path(pid: u32) -> Option<PathBuf> {
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let mut buf = vec![0u16; 1024];
            let mut size = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut size,
            )
            .is_ok();
            let _ = CloseHandle(handle);
            if !ok || size == 0 {
                return None;
            }
            Some(PathBuf::from(String::from_utf16_lossy(
                &buf[..size as usize],
            )))
        }
    }

    #[derive(Copy, Clone, Eq, PartialEq)]
    enum ModuleCheck {
        Loaded,
        NotLoaded,
        Retryable,
        AccessDenied,
    }

    fn check_hook_dll_loaded(pid: u32) -> ModuleCheck {
        unsafe {
            let snap =
                match CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) {
                    Ok(h) => h,
                    Err(_) => {
                        let err = GetLastError();
                        if err == ERROR_ACCESS_DENIED {
                            return ModuleCheck::AccessDenied;
                        }
                        return ModuleCheck::Retryable;
                    }
                };
            if snap == INVALID_HANDLE_VALUE {
                return ModuleCheck::Retryable;
            }

            let mut loaded = false;
            let mut me: MODULEENTRY32W = zeroed();
            me.dwSize = size_of::<MODULEENTRY32W>() as u32;

            if Module32FirstW(snap, &mut me).is_ok() {
                loop {
                    let mod_name = wide_z_to_string(&me.szModule).to_ascii_lowercase();
                    if mod_name == "hook_x64.dll" || mod_name == "hook_x86.dll" {
                        loaded = true;
                        break;
                    }
                    if Module32NextW(snap, &mut me).is_err() {
                        break;
                    }
                }
            }

            let _ = CloseHandle(snap);
            if loaded {
                ModuleCheck::Loaded
            } else {
                ModuleCheck::NotLoaded
            }
        }
    }

    fn query_cmdline(sys: &mut System, pid: u32) -> String {
        let pid_obj = Pid::from_u32(pid);
        let kind = ProcessRefreshKind::nothing().with_cmd(UpdateKind::Always);
        sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid_obj]), false, kind);
        sys.process(pid_obj)
            .map(|p| {
                p.cmd()
                    .iter()
                    .map(|s| s.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default()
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
            let mut handled_pids: HashSet<u32> = HashSet::new();
            let mut descendant_first_seen: HashMap<u32, Instant> = HashMap::new();
            let mut module_retry_counts: HashMap<u32, u8> = HashMap::new();

            loop {
                thread::sleep(POLL_INTERVAL);

                let (
                    auto_watch,
                    proxy_addr,
                    watched_map,
                    watched_exe_names,
                    app_names_by_id,
                    app_exe_names_by_id,
                    auto_proxy_ids,
                ): (
                    bool,
                    String,
                    HashMap<String, (String, String, String)>,
                    HashSet<String>,
                    HashMap<String, String>,
                    HashMap<String, String>,
                    HashSet<String>,
                ) = {
                    let Ok(cfg) = config.lock() else {
                        continue;
                    };
                    if !cfg.auto_watch {
                        (
                            false,
                            cfg.proxy_addr.clone(),
                            HashMap::new(),
                            HashSet::new(),
                            HashMap::new(),
                            HashMap::new(),
                            HashSet::new(),
                        )
                    } else {
                        let mut map = HashMap::new();
                        let mut exe_names = HashSet::new();
                        let mut names_by_id = HashMap::new();
                        let mut exe_names_by_id = HashMap::new();
                        let mut auto_ids = HashSet::new();
                        for app in &cfg.apps {
                            names_by_id.insert(app.id.clone(), app.name.clone());
                            let p = Path::new(&app.exe_path);
                            if let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
                                exe_names_by_id
                                    .insert(app.id.clone(), fname.to_ascii_lowercase());
                            }
                            if app.auto_proxy {
                                let key = normalize_path_key(p);
                                if let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
                                    exe_names.insert(fname.to_ascii_lowercase());
                                }
                                auto_ids.insert(app.id.clone());
                                map.insert(
                                    key,
                                    (app.id.clone(), app.name.clone(), app.exe_path.clone()),
                                );
                            }
                        }
                        (
                            true,
                            cfg.proxy_addr.clone(),
                            map,
                            exe_names,
                            names_by_id,
                            exe_names_by_id,
                            auto_ids,
                        )
                    }
                };

                if !auto_watch || watched_map.is_empty() {
                    continue;
                }

                let Some(snap) = snapshot_processes() else {
                    continue;
                };

                // Prune exited PIDs from watcher state.
                handled_pids.retain(|pid| snap.contains_key(pid));
                descendant_first_seen.retain(|pid, _| snap.contains_key(pid));
                module_retry_counts.retain(|pid, _| snap.contains_key(pid));

                let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
                for entry in snap.values() {
                    if entry.parent_pid != 0 && entry.parent_pid != entry.pid {
                        children_map
                            .entry(entry.parent_pid)
                            .or_default()
                            .push(entry.pid);
                    }
                }

                // Phase 1: Detect newly spawned external processes matching a watched executable.
                struct RootCandidate {
                    pid: u32,
                    parent_pid: u32,
                    app_id: String,
                    app_name: String,
                    app_exe_path: String,
                    proc_exe_path: String,
                }

                let mut candidates: Vec<RootCandidate> = Vec::new();
                for entry in snap.values() {
                    if entry.pid == self_pid || handled_pids.contains(&entry.pid) {
                        continue;
                    }
                    if !watched_exe_names.contains(&entry.exe_name_lower) {
                        continue;
                    }
                    let Some(full_path) = query_process_exe_path(entry.pid) else {
                        continue;
                    };
                    let exe_key = normalize_path_key(&full_path);
                    let Some((app_id, app_name, app_exe_path)) =
                        match_watched_app(&exe_key, &watched_map)
                    else {
                        continue;
                    };
                    let proc_exe_path = strip_verbatim_prefix(&full_path)
                        .to_string_lossy()
                        .into_owned();
                    candidates.push(RootCandidate {
                        pid: entry.pid,
                        parent_pid: entry.parent_pid,
                        app_id: app_id.clone(),
                        app_name: app_name.clone(),
                        app_exe_path: app_exe_path.clone(),
                        proc_exe_path,
                    });
                }

                candidates.sort_by_key(|c| c.pid);
                let matched_pids: HashSet<u32> = candidates.iter().map(|c| c.pid).collect();
                let mut newly_attached_roots: HashSet<u32> = HashSet::new();

                for cand in candidates {
                    if let Ok(launching) = launching_apps.lock() {
                        if launching.contains(&cand.app_id) {
                            continue;
                        }
                    }

                    if let Ok(mon) = monitor.lock() {
                        if mon.is_pid_tracked(cand.pid) {
                            handled_pids.insert(cand.pid);
                            continue;
                        }
                        if cand.parent_pid != 0
                            && snap.contains_key(&cand.parent_pid)
                            && mon.is_pid_tracked(cand.parent_pid)
                        {
                            // Let Phase 2 check whether this child actually has the hook DLL loaded.
                            continue;
                        }
                    }

                    // If parent is also a newly discovered candidate in this tick, wait for parent
                    // to be processed first and let Phase 2 handle this child if needed.
                    if cand.parent_pid != 0 && matched_pids.contains(&cand.parent_pid) {
                        continue;
                    }

                    let cmdline = query_cmdline(&mut sys, cand.pid);
                    if should_skip_cmdline(&cmdline) {
                        handled_pids.insert(cand.pid);
                        continue;
                    }

                    match check_hook_dll_loaded(cand.pid) {
                        ModuleCheck::Loaded => {
                            if let Ok(mut mon) = monitor.lock() {
                                mon.register_attached_with_meta(
                                    cand.app_id.clone(),
                                    cand.pid,
                                    cand.app_exe_path.clone(),
                                    proxy_addr.clone(),
                                    "attached".to_string(),
                                );
                            }
                            handled_pids.insert(cand.pid);
                            crate::rebuild_tray_menu(&app_handle);
                            crate::emit_apps_updated(&app_handle);
                            continue;
                        }
                        ModuleCheck::AccessDenied => {
                            logs.push(
                                "warn",
                                "watcher",
                                format!(
                                    "自动接管 {} (PID {}) 失败: 权限不足 (ERROR_ACCESS_DENIED)，目标程序可能以管理员身份运行，请以管理员身份运行 AppProxy Launcher",
                                    cand.app_name, cand.pid
                                ),
                            );
                            handled_pids.insert(cand.pid);
                            continue;
                        }
                        ModuleCheck::Retryable => {
                            let retries = module_retry_counts.entry(cand.pid).or_insert(0);
                            *retries += 1;
                            if *retries >= MAX_MODULE_CHECK_RETRIES {
                                handled_pids.insert(cand.pid);
                            }
                            continue;
                        }
                        ModuleCheck::NotLoaded => {}
                    }

                    handled_pids.insert(cand.pid);

                    match attach_existing_process(&app_handle, cand.pid, &cand.proc_exe_path) {
                        Ok(arch) => {
                            if matches!(check_hook_dll_loaded(cand.pid), ModuleCheck::NotLoaded) {
                                logs.push(
                                    "warn",
                                    "watcher",
                                    format!(
                                        "自动接管 {} (PID {}) 后未检测到 hook DLL 加载，目标进程可能启用了注入保护",
                                        cand.app_name, cand.pid
                                    ),
                                );
                            } else {
                                if let Ok(mut mon) = monitor.lock() {
                                    mon.register_attached_with_meta(
                                        cand.app_id.clone(),
                                        cand.pid,
                                        cand.app_exe_path.clone(),
                                        proxy_addr.clone(),
                                        arch.clone(),
                                    );
                                }
                                newly_attached_roots.insert(cand.pid);
                                logs.push(
                                    "info",
                                    "watcher",
                                    format!(
                                        "自动接管外部启动的 {} (PID {} · {}) -> {}",
                                        cand.app_name, cand.pid, arch, proxy_addr
                                    ),
                                );
                                crate::rebuild_tray_menu(&app_handle);
                                crate::emit_apps_updated(&app_handle);
                            }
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

                // Phase 2: Full process-tree catch-up injection for all tracked auto_proxy apps,
                // including heterogeneous descendant executables (e.g. language_server).
                let tracked_seeds = match monitor.lock() {
                    Ok(mon) => mon.tracked_seed_pids(),
                    Err(_) => continue,
                };

                let now = Instant::now();
                for (app_id, seeds) in tracked_seeds {
                    if !auto_proxy_ids.contains(&app_id) {
                        continue;
                    }
                    if let Ok(launching) = launching_apps.lock() {
                        if launching.contains(&app_id) {
                            continue;
                        }
                    }

                    let app_name = app_names_by_id
                        .get(&app_id)
                        .cloned()
                        .unwrap_or_else(|| app_id.clone());
                    let app_exe_name = app_exe_names_by_id.get(&app_id).map(String::as_str);

                    let mut visited: HashSet<u32> = HashSet::new();
                    let mut queue: VecDeque<(u32, bool)> = VecDeque::new();
                    for seed in seeds {
                        if snap.contains_key(&seed) && visited.insert(seed) {
                            let is_new = newly_attached_roots.contains(&seed);
                            queue.push_back((seed, is_new));
                        }
                    }

                    let mut descendants: Vec<(u32, bool)> = Vec::new();
                    while let Some((curr, from_new_root)) = queue.pop_front() {
                        if let Some(kids) = children_map.get(&curr) {
                            for &kid in kids {
                                let Some(kid_entry) = snap.get(&kid) else {
                                    continue;
                                };
                                if should_skip_descendant_exe(
                                    app_exe_name,
                                    &kid_entry.exe_name_lower,
                                ) {
                                    // Keep detached external browsers out of global handled_pids
                                    // so Phase 1 can still watch them if explicitly configured.
                                    if should_skip_exe_name(&kid_entry.exe_name_lower) {
                                        handled_pids.insert(kid);
                                    }
                                    continue;
                                }
                                if visited.insert(kid) {
                                    descendants.push((kid, from_new_root));
                                    queue.push_back((kid, from_new_root));
                                }
                            }
                        }
                    }

                    descendants.sort_by_key(|(pid, _)| *pid);

                    for (desc_pid, from_new_root) in descendants {
                        if desc_pid == self_pid || handled_pids.contains(&desc_pid) {
                            continue;
                        }
                        let Some(entry) = snap.get(&desc_pid) else {
                            continue;
                        };
                        if should_skip_exe_name(&entry.exe_name_lower) {
                            handled_pids.insert(desc_pid);
                            continue;
                        }

                        if !from_new_root {
                            let first_seen = *descendant_first_seen.entry(desc_pid).or_insert(now);
                            if now.duration_since(first_seen) < DESCENDANT_GRACE_PERIOD {
                                continue;
                            }
                        }

                        let cmdline = query_cmdline(&mut sys, desc_pid);
                        if should_skip_cmdline(&cmdline) {
                            handled_pids.insert(desc_pid);
                            continue;
                        }

                        match check_hook_dll_loaded(desc_pid) {
                            ModuleCheck::Loaded => {
                                if let Ok(mut mon) = monitor.lock() {
                                    mon.register_attached(app_id.clone(), desc_pid);
                                }
                                handled_pids.insert(desc_pid);
                                continue;
                            }
                            ModuleCheck::AccessDenied => {
                                logs.push(
                                    "warn",
                                    "watcher",
                                    format!(
                                        "补注入子进程 {} [{}] (PID {}) 失败: 权限不足 (ERROR_ACCESS_DENIED)",
                                        app_name, entry.exe_name_lower, desc_pid
                                    ),
                                );
                                handled_pids.insert(desc_pid);
                                continue;
                            }
                            ModuleCheck::Retryable => {
                                let retries = module_retry_counts.entry(desc_pid).or_insert(0);
                                *retries += 1;
                                if *retries >= MAX_MODULE_CHECK_RETRIES {
                                    handled_pids.insert(desc_pid);
                                }
                                continue;
                            }
                            ModuleCheck::NotLoaded => {}
                        }

                        let Some(desc_exe_path) = query_process_exe_path(desc_pid) else {
                            let retries = module_retry_counts.entry(desc_pid).or_insert(0);
                            *retries += 1;
                            if *retries >= MAX_MODULE_CHECK_RETRIES {
                                handled_pids.insert(desc_pid);
                            }
                            continue;
                        };
                        let desc_exe_str = strip_verbatim_prefix(&desc_exe_path)
                            .to_string_lossy()
                            .into_owned();
                        let proc_label = desc_exe_path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(&entry.exe_name_lower)
                            .to_string();

                        handled_pids.insert(desc_pid);

                        match attach_existing_process(&app_handle, desc_pid, &desc_exe_str) {
                            Ok(arch) => {
                                if matches!(check_hook_dll_loaded(desc_pid), ModuleCheck::NotLoaded)
                                {
                                    logs.push(
                                        "warn",
                                        "watcher",
                                        format!(
                                            "补注入子进程 {} [{}] (PID {}) 后未检测到 hook DLL 加载，目标进程可能启用了注入保护",
                                            app_name, proc_label, desc_pid
                                        ),
                                    );
                                } else {
                                    if let Ok(mut mon) = monitor.lock() {
                                        mon.register_attached_with_meta(
                                            app_id.clone(),
                                            desc_pid,
                                            desc_exe_str.clone(),
                                            proxy_addr.clone(),
                                            arch.clone(),
                                        );
                                    }
                                    logs.push(
                                        "info",
                                        "watcher",
                                        format!(
                                            "补注入子进程 {} [{}] (PID {} · {}) -> {}",
                                            app_name, proc_label, desc_pid, arch, proxy_addr
                                        ),
                                    );
                                }
                            }
                            Err(err) => {
                                logs.push(
                                    "warn",
                                    "watcher",
                                    format!(
                                        "补注入子进程 {} [{}] (PID {}) 失败: {err}",
                                        app_name, proc_label, desc_pid
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        });
    }

    #[cfg(test)]
    mod tests {
        use super::{
            match_watched_app, should_skip_cmdline, should_skip_descendant_exe,
            should_skip_exe_name,
        };
        use std::collections::HashMap;

        #[test]
        fn skips_only_non_network_chromium_helpers() {
            assert!(should_skip_cmdline(
                r#""C:\App\Antigravity.exe" --type=gpu-process --gpu-preferences=..."#
            ));
            assert!(should_skip_cmdline(
                r#""C:\App\Antigravity.exe" --type=renderer --user-data-dir=..."#
            ));
            assert!(should_skip_cmdline(
                r#""C:\App\Antigravity.exe" --type=crashpad-handler /prefetch:7"#
            ));
            assert!(should_skip_cmdline(
                r#""C:\App\Antigravity.exe" --type=utility --utility-sub-type=audio.mojom.AudioService"#
            ));
            assert!(should_skip_cmdline(
                r#""C:\App\Antigravity.exe" --type=utility --utility-sub-type=storage.mojom.StorageService"#
            ));
            assert!(!should_skip_cmdline(
                r#""C:\App\Antigravity.exe" --type=utility --utility-sub-type=network.mojom.NetworkService"#
            ));
            assert!(!should_skip_cmdline(
                r#""C:\App\Antigravity.exe" --type=utility --utility-sub-type=node.mojom.NodeService"#
            ));
            assert!(!should_skip_cmdline(
                r#""C:\App\resources\app\extensions\antigravity\bin\language_server_windows_x64.exe" --enable_lsp"#
            ));
        }

        #[test]
        fn skips_os_plumbing_executables() {
            assert!(should_skip_exe_name("conhost.exe"));
            assert!(should_skip_exe_name("openconsole.exe"));
            assert!(should_skip_exe_name("werfault.exe"));
            assert!(!should_skip_exe_name("language_server_windows_x64.exe"));
            assert!(!should_skip_exe_name("antigravity.exe"));
        }

        #[test]
        fn skips_detached_external_browsers_and_explorer_unless_same_app() {
            assert!(should_skip_descendant_exe(Some("antigravity.exe"), "msedge.exe"));
            assert!(should_skip_descendant_exe(Some("antigravity.exe"), "chrome.exe"));
            assert!(should_skip_descendant_exe(Some("antigravity.exe"), "explorer.exe"));
            assert!(should_skip_descendant_exe(Some("antigravity.exe"), "conhost.exe"));
            assert!(!should_skip_descendant_exe(Some("antigravity.exe"), "msedgewebview2.exe"));
            assert!(!should_skip_descendant_exe(
                Some("antigravity.exe"),
                "language_server_windows_x64.exe"
            ));
            assert!(!should_skip_descendant_exe(Some("msedge.exe"), "msedge.exe"));
            assert!(should_skip_descendant_exe(Some("msedge.exe"), "chrome.exe"));
        }

        #[test]
        fn matches_watched_app_in_versioned_subdirs() {
            let mut watched = HashMap::new();
            watched.insert(
                r"c:\users\admin\appdata\local\google\gemini\gemini.exe".to_string(),
                (
                    "gemini-id".to_string(),
                    "Gemini".to_string(),
                    r"C:\Users\admin\AppData\Local\google\Gemini\Gemini.exe".to_string(),
                ),
            );

            assert_eq!(
                match_watched_app(
                    r"c:\users\admin\appdata\local\google\gemini\gemini.exe",
                    &watched
                )
                .map(|v| v.0.as_str()),
                Some("gemini-id")
            );
            assert_eq!(
                match_watched_app(
                    r"c:\users\admin\appdata\local\google\gemini\app-1.29.2\gemini.exe",
                    &watched
                )
                .map(|v| v.0.as_str()),
                Some("gemini-id")
            );
            assert_eq!(
                match_watched_app(
                    r"c:\users\admin\appdata\local\google\gemini\current\gemini.exe",
                    &watched
                )
                .map(|v| v.0.as_str()),
                Some("gemini-id")
            );
            assert!(match_watched_app(
                r"c:\users\admin\appdata\local\google\gemini\resources\gemini.exe",
                &watched
            )
            .is_none());
        }
    }
}

#[cfg(windows)]
pub use win_impl::start_auto_watcher;

#[cfg(not(windows))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod unix_impl {
    use crate::config::AppConfig;
    use crate::logger::LogStore;
    use crate::monitor::{ProcessMonitor, ProxyState};
    use std::collections::{HashMap, HashSet};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};
    use tauri::{AppHandle, Manager};

    const POLL_INTERVAL: Duration = Duration::from_millis(1200);
    const TAKEOVER_COOLDOWN: Duration = Duration::from_secs(10);

    pub fn start_auto_watcher(
        app_handle: AppHandle,
        config: Arc<Mutex<AppConfig>>,
        monitor: Arc<Mutex<ProcessMonitor>>,
        launching_apps: Arc<Mutex<HashSet<String>>>,
        logs: Arc<LogStore>,
    ) {
        thread::spawn(move || {
            let mut initialized = false;
            let mut prev_auto_watch = false;
            let mut prev_states: HashMap<String, (bool, ProxyState)> = HashMap::new();
            let mut preexisting_unproxied_pids: HashSet<u32> = HashSet::new();
            let mut recently_attempted: HashMap<String, Instant> = HashMap::new();

            loop {
                thread::sleep(POLL_INTERVAL);

                let (auto_watch, proxy_addr, apps) = {
                    let Ok(cfg) = config.lock() else {
                        continue;
                    };
                    (cfg.auto_watch, cfg.proxy_addr.clone(), cfg.apps.clone())
                };

                if apps.is_empty() {
                    if !prev_states.is_empty() {
                        prev_states.clear();
                        crate::rebuild_tray_menu(&app_handle);
                    }
                    prev_auto_watch = auto_watch;
                    initialized = true;
                    continue;
                }

                let statuses = {
                    let Ok(mut mon) = monitor.lock() else {
                        continue;
                    };
                    mon.poll_statuses_for_apps(&apps, &proxy_addr)
                };

                let launching_snapshot: HashSet<String> = launching_apps
                    .lock()
                    .map(|s| s.clone())
                    .unwrap_or_default();

                let mut next_states: HashMap<String, (bool, ProxyState)> =
                    HashMap::with_capacity(apps.len());
                for app in &apps {
                    let st = statuses.get(&app.id);
                    let tuple = st
                        .map(|s| (s.running, s.proxy_state))
                        .unwrap_or((false, ProxyState::Stopped));
                    next_states.insert(app.id.clone(), tuple);
                }

                if !initialized {
                    for st in statuses.values() {
                        if matches!(
                            st.proxy_state,
                            ProxyState::Unproxied | ProxyState::ProxyMismatch
                        ) {
                            if let Some(pid) = st.root_pid {
                                preexisting_unproxied_pids.insert(pid);
                            }
                        }
                    }
                    prev_states = next_states;
                    prev_auto_watch = auto_watch;
                    initialized = true;
                    continue;
                }

                // When auto_watch transitions from OFF -> ON, exempt already-running unproxied apps
                // so toggling the switch doesn't abruptly terminate existing sessions.
                if auto_watch && !prev_auto_watch {
                    for st in statuses.values() {
                        if matches!(
                            st.proxy_state,
                            ProxyState::Unproxied | ProxyState::ProxyMismatch
                        ) {
                            if let Some(pid) = st.root_pid {
                                preexisting_unproxied_pids.insert(pid);
                            }
                        }
                    }
                }

                // Prune PIDs that are no longer running unproxied so future relaunches can be watched.
                let live_unproxied_pids: HashSet<u32> = statuses
                    .values()
                    .filter(|st| {
                        matches!(
                            st.proxy_state,
                            ProxyState::Unproxied | ProxyState::ProxyMismatch
                        )
                    })
                    .filter_map(|st| st.root_pid)
                    .collect();
                preexisting_unproxied_pids.retain(|pid| live_unproxied_pids.contains(pid));

                let mut changed = prev_states.len() != next_states.len();
                let mut takeover_candidates: Vec<(String, String, u32)> = Vec::new();

                for app in &apps {
                    let cur = next_states
                        .get(&app.id)
                        .copied()
                        .unwrap_or((false, ProxyState::Stopped));
                    let prev = prev_states
                        .get(&app.id)
                        .copied()
                        .unwrap_or((false, ProxyState::Stopped));
                    if cur != prev {
                        changed = true;
                    }

                    let is_launching = launching_snapshot.contains(&app.id);
                    let st = statuses.get(&app.id);
                    let root_pid = st.and_then(|s| s.root_pid);

                    let eligible_for_auto_takeover = auto_watch
                        && app.auto_proxy
                        && !is_launching
                        && cur.1 == ProxyState::Unproxied
                        && root_pid.is_some_and(|pid| !preexisting_unproxied_pids.contains(&pid))
                        && recently_attempted
                            .get(&app.id)
                            .is_none_or(|t| t.elapsed() >= TAKEOVER_COOLDOWN);

                    if eligible_for_auto_takeover {
                        if let Some(pid) = root_pid {
                            takeover_candidates.push((app.id.clone(), app.name.clone(), pid));
                            continue;
                        }
                    }

                    if cur != prev && !is_launching {
                        match cur {
                            (true, ProxyState::Unproxied) => {
                                logs.push(
                                    "warn",
                                    "watcher",
                                    format!(
                                        "检测到外部启动的 {} 未走代理，可在主界面或菜单栏点击「重启并接管代理」",
                                        app.name
                                    ),
                                );
                            }
                            (true, ProxyState::Proxied) if !prev.0 => {
                                logs.push(
                                    "info",
                                    "watcher",
                                    format!("已关联运行中的代理进程 {} -> {}", app.name, proxy_addr),
                                );
                            }
                            (false, ProxyState::Stopped) if prev.0 => {
                                logs.push(
                                    "info",
                                    "monitor",
                                    format!("{} 已退出运行", app.name),
                                );
                            }
                            _ => {}
                        }
                    }
                }

                prev_states = next_states;
                prev_auto_watch = auto_watch;

                if changed {
                    crate::rebuild_tray_menu(&app_handle);
                    crate::emit_apps_updated(&app_handle);
                }

                for (app_id, app_name, pid) in takeover_candidates {
                    recently_attempted.insert(app_id.clone(), Instant::now());
                    thread::sleep(Duration::from_millis(400));

                    let (still_enabled, fresh_apps, fresh_proxy) = {
                        let Ok(cfg) = config.lock() else {
                            continue;
                        };
                        let app_enabled = cfg
                            .apps
                            .iter()
                            .find(|a| a.id == app_id)
                            .is_some_and(|a| a.auto_proxy);
                        (cfg.auto_watch && app_enabled, cfg.apps.clone(), cfg.proxy_addr.clone())
                    };
                    if !still_enabled {
                        continue;
                    }
                    if launching_apps
                        .lock()
                        .map(|s| s.contains(&app_id))
                        .unwrap_or(false)
                    {
                        continue;
                    }

                    let still_unproxied = {
                        let Ok(mut mon) = monitor.lock() else {
                            continue;
                        };
                        let fresh = mon.poll_statuses_for_apps(&fresh_apps, &fresh_proxy);
                        fresh
                            .get(&app_id)
                            .is_some_and(|s| s.running && s.proxy_state == ProxyState::Unproxied)
                    };
                    if !still_unproxied {
                        continue;
                    }

                    if let Some(state) = app_handle.try_state::<crate::AppState>() {
                        logs.push(
                            "info",
                            "watcher",
                            format!(
                                "自动监听到外部无代理启动的 {} (PID {pid})，正在重启并接管代理...",
                                app_name
                            ),
                        );
                        if let Err(err) = crate::takeover_app_by_id(&app_handle, &state, &app_id) {
                            preexisting_unproxied_pids.insert(pid);
                            logs.push(
                                "warn",
                                "watcher",
                                format!("自动接管 {} 失败: {err}", app_name),
                            );
                        }
                    }
                }
            }
        });
    }
}

#[cfg(not(windows))]
#[cfg_attr(not(target_os = "macos"), allow(unused_imports))]
pub use unix_impl::start_auto_watcher;
