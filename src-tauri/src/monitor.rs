use crate::config::AppEntry;
use crate::icon_and_lnk::{find_enclosing_app_bundle, strip_verbatim_prefix};
use crate::injector::windows_exe_matches_target;
use crate::sessions::{load_sessions, save_sessions_atomic, ActiveSession, SessionStoreData, TrackedPidRecord};
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::time::Duration;
use sysinfo::{
    Pid, Process, ProcessRefreshKind, ProcessesToUpdate, ProcessStatus as SysProcessStatus,
    System, UpdateKind,
};
#[cfg(not(windows))]
use sysinfo::Signal;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyState {
    Stopped,
    Proxied,
    Unproxied,
    ProxyMismatch,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessStatus {
    pub running: bool,
    pub process_count: usize,
    pub root_pid: Option<u32>,
    pub proxy_state: ProxyState,
    pub active_proxy_addr: Option<String>,
}

impl Default for ProcessStatus {
    fn default() -> Self {
        Self {
            running: false,
            process_count: 0,
            root_pid: None,
            proxy_state: ProxyState::Stopped,
            active_proxy_addr: None,
        }
    }
}

struct TrackedApp {
    root_pid: u32,
    #[cfg_attr(windows, allow(dead_code))]
    root_start_time: u64,
    #[cfg_attr(not(windows), allow(dead_code))]
    exe_path: String,
    known_pids: HashMap<u32, u64>,
    proxy_addr: String,
    #[cfg_attr(windows, allow(dead_code))]
    arch: String,
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn is_windows_plumbing_exe(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "conhost.exe"
            | "openconsole.exe"
            | "werfault.exe"
            | "wermgr.exe"
            | "dllhost.exe"
            | "svchost.exe"
            | "consent.exe"
    )
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn is_detached_external_exe(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "msedge.exe"
            | "edge.exe"
            | "chrome.exe"
            | "chromium.exe"
            | "firefox.exe"
            | "brave.exe"
            | "opera.exe"
            | "vivaldi.exe"
            | "arc.exe"
            | "iexplore.exe"
            | "qqbrowser.exe"
            | "360chrome.exe"
            | "360chromex.exe"
            | "360se.exe"
            | "sogouexplorer.exe"
            | "2345explorer.exe"
            | "ucbrowser.exe"
            | "liebao.exe"
            | "maxthon.exe"
            | "yandex.exe"
            | "whale.exe"
            | "waterfox.exe"
            | "librewolf.exe"
            | "floorp.exe"
            | "zen.exe"
            | "thorium.exe"
            | "centbrowser.exe"
            | "explorer.exe"
    )
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn should_skip_windows_descendant_exe(app_exe_key: &str, child_name_lower: &str) -> bool {
    if is_windows_plumbing_exe(child_name_lower) {
        return true;
    }
    if is_detached_external_exe(child_name_lower) {
        let app_exe_name = app_exe_key
            .rsplit(['\\', '/'])
            .next()
            .filter(|s| !s.is_empty());
        return app_exe_name != Some(child_name_lower);
    }
    false
}

#[cfg_attr(not(windows), allow(dead_code))]
fn normalize_windows_exe_key(path: &str) -> String {
    strip_verbatim_prefix(path)
        .replace('/', "\\")
        .to_ascii_lowercase()
}

#[cfg_attr(not(windows), allow(dead_code))]
fn pid_start_time_matches(recorded: u64, actual: u64) -> bool {
    if recorded == 0 || actual == 0 {
        return true;
    }
    recorded.abs_diff(actual) <= 1
}

#[cfg_attr(not(windows), allow(dead_code))]
fn is_windows_app_alive(
    target_exe_key: &str,
    verified_root_alive: bool,
    main_exe_alive: bool,
    any_alive: bool,
) -> bool {
    if !target_exe_key.is_empty() {
        verified_root_alive || main_exe_alive
    } else {
        any_alive
    }
}

#[cfg(windows)]
fn has_hook_dll_loaded(pid: u32) -> bool {
    use std::mem::{size_of, zeroed};
    use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W,
        TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32,
    };

    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
        else {
            return false;
        };
        if snap == INVALID_HANDLE_VALUE {
            return false;
        }

        let mut loaded = false;
        let mut me: MODULEENTRY32W = zeroed();
        me.dwSize = size_of::<MODULEENTRY32W>() as u32;

        if Module32FirstW(snap, &mut me).is_ok() {
            loop {
                let len = me
                    .szModule
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(me.szModule.len());
                let mod_name = String::from_utf16_lossy(&me.szModule[..len]).to_ascii_lowercase();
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
        loaded
    }
}

#[cfg(not(windows))]
#[allow(dead_code)]
fn has_hook_dll_loaded(_pid: u32) -> bool {
    false
}

pub struct ProcessMonitor {
    system: System,
    tracked: HashMap<String, TrackedApp>,
    sessions_path: Option<PathBuf>,
    persisted_sessions: HashMap<String, ActiveSession>,
    external_unproxied: HashMap<String, HashSet<u32>>,
    last_statuses: HashMap<String, ProcessStatus>,
}

impl Default for ProcessMonitor {
    fn default() -> Self {
        Self {
            system: System::new(),
            tracked: HashMap::new(),
            sessions_path: None,
            persisted_sessions: HashMap::new(),
            external_unproxied: HashMap::new(),
            last_statuses: HashMap::new(),
        }
    }
}

pub fn is_process_alive(proc_info: &Process) -> bool {
    !matches!(
        proc_info.status(),
        SysProcessStatus::Zombie | SysProcessStatus::Dead
    )
}

fn normalize_proxy_value(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
    {
        s = &s[1..s.len() - 1];
    }
    let lower = s.to_ascii_lowercase();
    for prefix in [
        "socks5h://",
        "socks5://",
        "socks4a://",
        "socks4://",
        "https://",
        "http://",
    ] {
        if lower.starts_with(prefix) {
            s = &s[prefix.len()..];
            break;
        }
    }
    let trimmed = s.trim_end_matches('/').trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn detect_proxy_from_cmd_and_env(cmd: &[String], environ: &[String]) -> Option<String> {
    // 1. Explicit launcher marker in environment
    for entry in environ {
        if let Some((k, v)) = entry.split_once('=') {
            if k == "APPPROXY_PROXY_ADDR" {
                if let Some(norm) = normalize_proxy_value(v) {
                    return Some(norm);
                }
            }
        }
    }

    // 2. Chromium / Electron --proxy-server CLI argument
    let mut iter = cmd.iter().peekable();
    while let Some(arg) = iter.next() {
        if let Some(rest) = arg.strip_prefix("--proxy-server=") {
            if let Some(norm) = normalize_proxy_value(rest) {
                return Some(norm);
            }
        } else if arg == "--proxy-server" {
            if let Some(next_arg) = iter.next() {
                if let Some(norm) = normalize_proxy_value(next_arg) {
                    return Some(norm);
                }
            }
        }
    }

    // 3. Standard proxy environment variables
    const ENV_KEYS: [&str; 6] = [
        "ALL_PROXY",
        "all_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ];
    for target_key in ENV_KEYS {
        for entry in environ {
            if let Some((k, v)) = entry.split_once('=') {
                if k == target_key {
                    if let Some(norm) = normalize_proxy_value(v) {
                        return Some(norm);
                    }
                }
            }
        }
    }

    None
}

#[cfg(not(windows))]
fn canonicalize_cached(path: &Path, cache: &mut HashMap<PathBuf, PathBuf>) -> PathBuf {
    if let Some(cached) = cache.get(path) {
        return cached.clone();
    }
    let resolved = std::fs::canonicalize(path)
        .map(|p| PathBuf::from(strip_verbatim_prefix(&p.to_string_lossy())))
        .unwrap_or_else(|_| PathBuf::from(strip_verbatim_prefix(&path.to_string_lossy())));
    cache.insert(path.to_path_buf(), resolved.clone());
    resolved
}

#[cfg(not(windows))]
fn start_time_matches(recorded: u64, actual: u64) -> bool {
    if recorded == 0 || actual == 0 {
        return false;
    }
    recorded.abs_diff(actual) <= 1
}

#[cfg(not(windows))]
fn collect_matching_app_pids(
    procs: &HashMap<Pid, Process>,
    app: &AppEntry,
    tracked_seeds: &[(u32, u64)],
    self_pid: u32,
    canon_cache: &mut HashMap<PathBuf, PathBuf>,
) -> (Vec<u32>, Vec<u32>, HashSet<u32>) {
    let target_raw = PathBuf::from(strip_verbatim_prefix(&app.exe_path));
    let target_canon = canonicalize_cached(&target_raw, canon_cache);
    let target_bundle = find_enclosing_app_bundle(&target_canon)
        .or_else(|| find_enclosing_app_bundle(&target_raw));
    let target_bundle_canon = target_bundle
        .as_ref()
        .map(|b| canonicalize_cached(b, canon_cache));
    let target_macos_raw = target_bundle.as_ref().map(|b| b.join("Contents").join("MacOS"));
    let target_macos_canon = target_bundle_canon
        .as_ref()
        .map(|b| b.join("Contents").join("MacOS"));

    let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut alive_set: HashSet<u32> = HashSet::new();
    let mut exe_map: HashMap<u32, (Option<PathBuf>, Option<PathBuf>)> = HashMap::new();

    for (pid, p) in procs {
        let pid_u32 = pid.as_u32();
        if pid_u32 == self_pid || !is_process_alive(p) {
            continue;
        }
        alive_set.insert(pid_u32);
        if let Some(parent) = p.parent() {
            let parent_u32 = parent.as_u32();
            if parent_u32 != self_pid && parent_u32 != pid_u32 {
                children_map.entry(parent_u32).or_default().push(pid_u32);
            }
        }
        let raw_exe = p
            .exe()
            .map(|e| PathBuf::from(strip_verbatim_prefix(&e.to_string_lossy())));
        let canon_exe = raw_exe
            .as_ref()
            .map(|e| canonicalize_cached(e, canon_cache));
        exe_map.insert(pid_u32, (raw_exe, canon_exe));
    }

    let matches_main_exe = |pid_u32: u32| -> bool {
        let Some((raw_exe, canon_exe)) = exe_map.get(&pid_u32) else {
            return false;
        };
        let exact = raw_exe.as_ref() == Some(&target_raw)
            || raw_exe.as_ref() == Some(&target_canon)
            || canon_exe.as_ref() == Some(&target_raw)
            || canon_exe.as_ref() == Some(&target_canon);
        if exact {
            return true;
        }
        if let (Some(macos_raw), Some(macos_canon)) = (&target_macos_raw, &target_macos_canon) {
            if raw_exe
                .as_ref()
                .is_some_and(|p| p.starts_with(macos_raw) || p.starts_with(macos_canon))
                || canon_exe
                    .as_ref()
                    .is_some_and(|p| p.starts_with(macos_raw) || p.starts_with(macos_canon))
            {
                return true;
            }
        }
        false
    };

    let matches_bundle = |pid_u32: u32| -> bool {
        let (Some(b_raw), Some(b_canon)) = (&target_bundle, &target_bundle_canon) else {
            return false;
        };
        let Some((raw_exe, canon_exe)) = exe_map.get(&pid_u32) else {
            return false;
        };
        raw_exe
            .as_ref()
            .is_some_and(|p| p.starts_with(b_raw) || p.starts_with(b_canon))
            || canon_exe
                .as_ref()
                .is_some_and(|p| p.starts_with(b_raw) || p.starts_with(b_canon))
    };

    let mut matched_main_pids = Vec::new();
    for &pid_u32 in &alive_set {
        if matches_main_exe(pid_u32) {
            matched_main_pids.push(pid_u32);
        }
    }
    matched_main_pids.sort_unstable();

    let mut verified_tracked_pids = Vec::new();
    for &(seed_pid, recorded_start) in tracked_seeds {
        if !alive_set.contains(&seed_pid) {
            continue;
        }
        if let Some(proc_info) = procs.get(&Pid::from_u32(seed_pid)) {
            let actual_start = proc_info.start_time();
            let verified = if recorded_start > 0 && actual_start > 0 {
                start_time_matches(recorded_start, actual_start)
            } else {
                matches_main_exe(seed_pid) || matches_bundle(seed_pid)
            };
            if verified && !verified_tracked_pids.contains(&seed_pid) {
                verified_tracked_pids.push(seed_pid);
            }
        }
    }

    let mut all_pids = HashSet::new();
    let mut queue = VecDeque::new();
    for &pid_u32 in &matched_main_pids {
        if all_pids.insert(pid_u32) {
            queue.push_back(pid_u32);
        }
    }
    for &pid_u32 in &verified_tracked_pids {
        if all_pids.insert(pid_u32) {
            queue.push_back(pid_u32);
        }
    }
    if target_bundle.is_some() {
        for &pid_u32 in &alive_set {
            if matches_bundle(pid_u32) && all_pids.insert(pid_u32) {
                queue.push_back(pid_u32);
            }
        }
    }

    while let Some(curr) = queue.pop_front() {
        if let Some(kids) = children_map.get(&curr) {
            for &kid in kids {
                if alive_set.contains(&kid) && all_pids.insert(kid) {
                    queue.push_back(kid);
                }
            }
        }
    }

    (matched_main_pids, verified_tracked_pids, all_pids)
}

impl ProcessMonitor {
    pub fn with_sessions_path(sessions_path: PathBuf) -> Self {
        let loaded = load_sessions(&sessions_path);
        Self {
            system: System::new(),
            tracked: HashMap::new(),
            sessions_path: Some(sessions_path),
            persisted_sessions: loaded.sessions,
            external_unproxied: HashMap::new(),
            last_statuses: HashMap::new(),
        }
    }

    fn persist_sessions(&self) {
        if let Some(ref path) = self.sessions_path {
            let data = SessionStoreData {
                sessions: self.persisted_sessions.clone(),
            };
            let _ = save_sessions_atomic(path, &data);
        }
    }

    pub fn register_launch(&mut self, app_id: String, root_pid: u32) {
        let pid_obj = Pid::from_u32(root_pid);
        self.system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid_obj]),
            false,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
        );
        let (start_time, exe_path) = self
            .system
            .process(pid_obj)
            .map(|p| {
                (
                    p.start_time(),
                    p.exe()
                        .map(|e| strip_verbatim_prefix(&e.to_string_lossy()))
                        .unwrap_or_default(),
                )
            })
            .unwrap_or((0, String::new()));

        let mut known_pids = HashMap::new();
        known_pids.insert(root_pid, start_time);
        self.external_unproxied.remove(&app_id);
        self.tracked.insert(
            app_id,
            TrackedApp {
                root_pid,
                root_start_time: start_time,
                exe_path,
                known_pids,
                proxy_addr: String::new(),
                arch: String::new(),
            },
        );
    }

    pub fn register_launch_with_meta(
        &mut self,
        app_id: String,
        root_pid: u32,
        exe_path: String,
        proxy_addr: String,
        arch: String,
    ) {
        let pid_obj = Pid::from_u32(root_pid);
        self.system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid_obj]),
            false,
            ProcessRefreshKind::nothing(),
        );
        let start_time = self
            .system
            .process(pid_obj)
            .map(|p| p.start_time())
            .unwrap_or(0);

        let clean_exe_path = strip_verbatim_prefix(&exe_path);
        let mut known_pids = HashMap::new();
        known_pids.insert(root_pid, start_time);
        self.external_unproxied.remove(&app_id);
        self.tracked.insert(
            app_id.clone(),
            TrackedApp {
                root_pid,
                root_start_time: start_time,
                exe_path: clean_exe_path.clone(),
                known_pids,
                proxy_addr: proxy_addr.clone(),
                arch: arch.clone(),
            },
        );

        let bundle_path = find_enclosing_app_bundle(Path::new(&clean_exe_path))
            .map(|b| strip_verbatim_prefix(&b.to_string_lossy()));

        self.persisted_sessions.insert(
            app_id.clone(),
            ActiveSession {
                app_id: app_id.clone(),
                root_pid,
                tracked_pids: vec![TrackedPidRecord {
                    pid: root_pid,
                    start_time,
                }],
                exe_path: clean_exe_path,
                bundle_path,
                start_time,
                proxy_addr: proxy_addr.clone(),
                arch,
            },
        );
        self.persist_sessions();

        self.last_statuses.insert(
            app_id,
            ProcessStatus {
                running: true,
                process_count: 1,
                root_pid: Some(root_pid),
                proxy_state: ProxyState::Proxied,
                active_proxy_addr: Some(proxy_addr),
            },
        );
    }

    #[allow(dead_code)]
    pub fn register_attached_with_meta(
        &mut self,
        app_id: String,
        pid: u32,
        exe_path: String,
        proxy_addr: String,
        arch: String,
    ) {
        let pid_obj = Pid::from_u32(pid);
        self.system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid_obj]),
            false,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
        );
        let (start_time, queried_exe) = self
            .system
            .process(pid_obj)
            .map(|p| {
                (
                    p.start_time(),
                    p.exe()
                        .map(|e| strip_verbatim_prefix(&e.to_string_lossy()))
                        .unwrap_or_default(),
                )
            })
            .unwrap_or((0, String::new()));

        let effective_exe = if !exe_path.trim().is_empty() {
            strip_verbatim_prefix(exe_path.trim())
        } else {
            queried_exe
        };

        if let Some(existing) = self.tracked.get_mut(&app_id) {
            existing.known_pids.insert(pid, start_time);
            if existing.exe_path.is_empty() && !effective_exe.is_empty() {
                existing.exe_path = effective_exe;
            }
            if existing.proxy_addr.is_empty() && !proxy_addr.trim().is_empty() {
                existing.proxy_addr = proxy_addr.trim().to_string();
            }
            if existing.arch.is_empty() && !arch.trim().is_empty() {
                existing.arch = arch.trim().to_string();
            }
            if existing.root_pid == 0 || !existing.known_pids.contains_key(&existing.root_pid) {
                existing.root_pid = pid;
                existing.root_start_time = start_time;
            }
        } else {
            let mut known_pids = HashMap::new();
            known_pids.insert(pid, start_time);
            self.external_unproxied.remove(&app_id);
            self.tracked.insert(
                app_id.clone(),
                TrackedApp {
                    root_pid: pid,
                    root_start_time: start_time,
                    exe_path: effective_exe,
                    known_pids,
                    proxy_addr: proxy_addr.trim().to_string(),
                    arch: arch.trim().to_string(),
                },
            );
        }

        if let Some(entry) = self.tracked.get(&app_id) {
            let active_proxy_addr = if entry.proxy_addr.is_empty() {
                None
            } else {
                Some(entry.proxy_addr.clone())
            };
            self.last_statuses.insert(
                app_id,
                ProcessStatus {
                    running: true,
                    process_count: entry.known_pids.len().max(1),
                    root_pid: Some(entry.root_pid),
                    proxy_state: ProxyState::Proxied,
                    active_proxy_addr,
                },
            );
        }
    }

    #[allow(dead_code)]
    pub fn register_attached(&mut self, app_id: String, pid: u32) {
        self.register_attached_with_meta(
            app_id,
            pid,
            String::new(),
            String::new(),
            String::new(),
        );
    }

    #[allow(dead_code)]
    pub fn is_pid_tracked(&self, pid: u32) -> bool {
        self.tracked
            .values()
            .any(|entry| entry.root_pid == pid || entry.known_pids.contains_key(&pid))
    }

    #[allow(dead_code)]
    pub fn tracked_seed_pids(&self) -> HashMap<String, Vec<u32>> {
        self.tracked
            .iter()
            .map(|(app_id, entry)| {
                let mut pids: Vec<u32> = entry.known_pids.keys().copied().collect();
                if !pids.contains(&entry.root_pid) {
                    pids.push(entry.root_pid);
                }
                (app_id.clone(), pids)
            })
            .collect()
    }

    pub fn cached_statuses(&self) -> HashMap<String, ProcessStatus> {
        self.last_statuses.clone()
    }

    pub fn remove_session(&mut self, app_id: &str) {
        self.tracked.remove(app_id);
        self.external_unproxied.remove(app_id);
        self.last_statuses.remove(app_id);
        if self.persisted_sessions.remove(app_id).is_some() {
            self.persist_sessions();
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    fn poll_windows_statuses(&mut self, apps: Option<&[AppEntry]>) -> HashMap<String, ProcessStatus> {
        if self.tracked.is_empty() && apps.is_none_or(|a| a.is_empty()) {
            self.last_statuses.clear();
            return HashMap::new();
        }

        let self_pid = std::process::id();
        let refresh_kind = ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet);
        self.system
            .refresh_processes_specifics(ProcessesToUpdate::All, true, refresh_kind);
        let procs = self.system.processes();

        let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut exe_to_pids: HashMap<String, Vec<u32>> = HashMap::new();
        for (pid, proc_info) in procs {
            let pid_u32 = pid.as_u32();
            if pid_u32 == self_pid || !is_process_alive(proc_info) {
                continue;
            }
            if let Some(parent) = proc_info.parent() {
                children_map
                    .entry(parent.as_u32())
                    .or_default()
                    .push(pid_u32);
            }
            if apps.is_some() {
                if let Some(exe) = proc_info.exe() {
                    let key = normalize_windows_exe_key(&exe.to_string_lossy());
                    if !key.is_empty() {
                        exe_to_pids.entry(key).or_default().push(pid_u32);
                    }
                }
            }
        }

        if let Some(app_list) = apps {
            for app in app_list {
                if self.tracked.contains_key(&app.id) {
                    continue;
                }
                let target_key = normalize_windows_exe_key(&app.exe_path);
                if target_key.is_empty() {
                    continue;
                }
                let matching_pids: Vec<u32> = exe_to_pids
                    .iter()
                    .filter(|(key, _)| windows_exe_matches_target(key, &target_key))
                    .flat_map(|(_, pids)| pids.iter().copied())
                    .collect();
                if matching_pids.is_empty() {
                    continue;
                }
                let mut any_hooked = matching_pids.iter().any(|&pid| has_hook_dll_loaded(pid));
                if !any_hooked {
                    let mut visited: HashSet<u32> = matching_pids.iter().copied().collect();
                    let mut queue: VecDeque<u32> = matching_pids.iter().copied().collect();
                    while let Some(curr) = queue.pop_front() {
                        if let Some(kids) = children_map.get(&curr) {
                            for &kid in kids {
                                if !visited.insert(kid) {
                                    continue;
                                }
                                if let Some(p) = procs.get(&Pid::from_u32(kid)) {
                                    if !is_process_alive(p) {
                                        continue;
                                    }
                                    let name_lower =
                                        p.name().to_string_lossy().to_ascii_lowercase();
                                    if should_skip_windows_descendant_exe(&target_key, &name_lower) {
                                        continue;
                                    }
                                    if has_hook_dll_loaded(kid) {
                                        any_hooked = true;
                                        break;
                                    }
                                    queue.push_back(kid);
                                }
                            }
                        }
                        if any_hooked {
                            break;
                        }
                    }
                }
                if !any_hooked {
                    continue;
                }

                let mut sorted_pids = matching_pids;
                sorted_pids.sort_unstable();
                let matching_set: HashSet<u32> = sorted_pids.iter().copied().collect();
                let root_pid = sorted_pids
                    .iter()
                    .copied()
                    .find(|&pid| {
                        procs
                            .get(&Pid::from_u32(pid))
                            .and_then(|p| p.parent())
                            .map(|pp| !matching_set.contains(&pp.as_u32()))
                            .unwrap_or(true)
                    })
                    .unwrap_or(sorted_pids[0]);
                let root_start_time = procs
                    .get(&Pid::from_u32(root_pid))
                    .map(|p| p.start_time())
                    .unwrap_or(0);
                let mut known_pids = HashMap::new();
                for &pid in &sorted_pids {
                    let st = procs
                        .get(&Pid::from_u32(pid))
                        .map(|p| p.start_time())
                        .unwrap_or(0);
                    known_pids.insert(pid, st);
                }

                self.external_unproxied.remove(&app.id);
                self.tracked.insert(
                    app.id.clone(),
                    TrackedApp {
                        root_pid,
                        root_start_time,
                        exe_path: strip_verbatim_prefix(&app.exe_path),
                        known_pids,
                        proxy_addr: String::new(),
                        arch: "attached".to_string(),
                    },
                );
            }
        }

        let app_exe_by_id: HashMap<&str, String> = apps
            .map(|list| {
                list.iter()
                    .map(|a| (a.id.as_str(), normalize_windows_exe_key(&a.exe_path)))
                    .collect()
            })
            .unwrap_or_default();

        let mut result = HashMap::new();
        let mut finished_ids = Vec::new();

        for (app_id, entry) in self.tracked.iter_mut() {
            let mut alive: HashMap<u32, u64> = HashMap::new();
            let mut queue = VecDeque::new();

            for (&pid, &recorded_start) in &entry.known_pids {
                if let Some(p) = procs.get(&Pid::from_u32(pid)) {
                    let actual_start = p.start_time();
                    if is_process_alive(p)
                        && pid_start_time_matches(recorded_start, actual_start)
                    {
                        let stored_start = if actual_start != 0 {
                            actual_start
                        } else {
                            recorded_start
                        };
                        if alive.insert(pid, stored_start).is_none() {
                            queue.push_back(pid);
                        }
                    }
                }
            }

            let target_exe_key = app_exe_by_id
                .get(app_id.as_str())
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| normalize_windows_exe_key(&entry.exe_path));

            while let Some(curr) = queue.pop_front() {
                if let Some(kids) = children_map.get(&curr) {
                    for &kid in kids {
                        if let Some(p) = procs.get(&Pid::from_u32(kid)) {
                            if !is_process_alive(p) {
                                continue;
                            }
                            let name_lower = p.name().to_string_lossy().to_ascii_lowercase();
                            if should_skip_windows_descendant_exe(&target_exe_key, &name_lower) {
                                continue;
                            }
                            if alive.insert(kid, p.start_time()).is_none() {
                                queue.push_back(kid);
                            }
                        }
                    }
                }
            }

            let verified_root_alive = alive.contains_key(&entry.root_pid);
            let mut matching_main_pid = if target_exe_key.is_empty() {
                None
            } else {
                alive
                    .keys()
                    .copied()
                    .filter(|&pid| {
                        procs
                            .get(&Pid::from_u32(pid))
                            .and_then(|p| p.exe())
                            .is_some_and(|e| {
                                windows_exe_matches_target(
                                    &normalize_windows_exe_key(&e.to_string_lossy()),
                                    &target_exe_key,
                                )
                            })
                    })
                    .min()
            };

            if !verified_root_alive && matching_main_pid.is_none() && !target_exe_key.is_empty() {
                for (exe_key, pids) in &exe_to_pids {
                    if !windows_exe_matches_target(exe_key, &target_exe_key) {
                        continue;
                    }
                    for &pid in pids {
                        let Some(p) = procs.get(&Pid::from_u32(pid)) else {
                            continue;
                        };
                        let is_child_of_root = p
                            .parent()
                            .is_some_and(|pp| pp.as_u32() == entry.root_pid);
                        if (is_child_of_root || has_hook_dll_loaded(pid))
                            && alive.insert(pid, p.start_time()).is_none()
                        {
                            queue.push_back(pid);
                        }
                    }
                }
                while let Some(curr) = queue.pop_front() {
                    if let Some(kids) = children_map.get(&curr) {
                        for &kid in kids {
                            if let Some(p) = procs.get(&Pid::from_u32(kid)) {
                                if !is_process_alive(p) {
                                    continue;
                                }
                                let name_lower = p.name().to_string_lossy().to_ascii_lowercase();
                                if should_skip_windows_descendant_exe(&target_exe_key, &name_lower) {
                                    continue;
                                }
                                if alive.insert(kid, p.start_time()).is_none() {
                                    queue.push_back(kid);
                                }
                            }
                        }
                    }
                }
                matching_main_pid = alive
                    .keys()
                    .copied()
                    .filter(|&pid| {
                        procs
                            .get(&Pid::from_u32(pid))
                            .and_then(|p| p.exe())
                            .is_some_and(|e| {
                                windows_exe_matches_target(
                                    &normalize_windows_exe_key(&e.to_string_lossy()),
                                    &target_exe_key,
                                )
                            })
                    })
                    .min();
            }

            let main_exe_alive = matching_main_pid.is_some();

            if !is_windows_app_alive(
                &target_exe_key,
                verified_root_alive,
                main_exe_alive,
                !alive.is_empty(),
            ) {
                entry.known_pids.clear();
                finished_ids.push(app_id.clone());
                result.insert(app_id.clone(), ProcessStatus::default());
                continue;
            }

            if !verified_root_alive {
                if let Some(new_root) = matching_main_pid {
                    entry.root_pid = new_root;
                    entry.root_start_time = alive.get(&new_root).copied().unwrap_or(0);
                }
            }

            entry.known_pids = alive;
            let count = entry.known_pids.len();

            let active_proxy_addr = if entry.proxy_addr.is_empty() {
                None
            } else {
                Some(entry.proxy_addr.clone())
            };
            result.insert(
                app_id.clone(),
                ProcessStatus {
                    running: true,
                    process_count: count,
                    root_pid: Some(entry.root_pid),
                    proxy_state: ProxyState::Proxied,
                    active_proxy_addr,
                },
            );
        }

        let mut persisted_dirty = false;
        for id in finished_ids {
            self.tracked.remove(&id);
            if self.persisted_sessions.remove(&id).is_some() {
                persisted_dirty = true;
            }
        }
        if persisted_dirty {
            self.persist_sessions();
        }

        self.last_statuses = result.clone();
        result
    }

    pub fn poll_statuses(&mut self) -> HashMap<String, ProcessStatus> {
        #[cfg(windows)]
        {
            return self.poll_windows_statuses(None);
        }

        #[cfg(not(windows))]
        {
            if self.tracked.is_empty() {
                self.last_statuses.clear();
                return HashMap::new();
            }

            self.system.refresh_processes(ProcessesToUpdate::All, true);
            let procs = self.system.processes();

            let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
            for (pid, proc_info) in procs {
                if !is_process_alive(proc_info) {
                    continue;
                }
                if let Some(parent) = proc_info.parent() {
                    children_map
                        .entry(parent.as_u32())
                        .or_default()
                        .push(pid.as_u32());
                }
            }

            let mut result = HashMap::new();
            let mut finished_ids = Vec::new();

            for (app_id, entry) in self.tracked.iter_mut() {
                let mut alive = HashMap::new();
                let mut queue = VecDeque::new();

                for (&pid, &recorded_start) in &entry.known_pids {
                    if let Some(p) = procs.get(&Pid::from_u32(pid)) {
                        let actual_start = p.start_time();
                        if is_process_alive(p)
                            && pid_start_time_matches(recorded_start, actual_start)
                        {
                            let stored_start = if actual_start != 0 {
                                actual_start
                            } else {
                                recorded_start
                            };
                            if alive.insert(pid, stored_start).is_none() {
                                queue.push_back(pid);
                            }
                        }
                    }
                }

                while let Some(curr) = queue.pop_front() {
                    if let Some(kids) = children_map.get(&curr) {
                        for &kid in kids {
                            if let Some(p) = procs.get(&Pid::from_u32(kid)) {
                                if is_process_alive(p) && alive.insert(kid, p.start_time()).is_none()
                                {
                                    queue.push_back(kid);
                                }
                            }
                        }
                    }
                }

                entry.known_pids = alive;
                let count = entry.known_pids.len();

                if count == 0 {
                    finished_ids.push(app_id.clone());
                    result.insert(app_id.clone(), ProcessStatus::default());
                } else {
                    let active_proxy_addr = if entry.proxy_addr.is_empty() {
                        None
                    } else {
                        Some(entry.proxy_addr.clone())
                    };
                    result.insert(
                        app_id.clone(),
                        ProcessStatus {
                            running: true,
                            process_count: count,
                            root_pid: Some(entry.root_pid),
                            proxy_state: ProxyState::Proxied,
                            active_proxy_addr,
                        },
                    );
                }
            }

            let mut persisted_dirty = false;
            for id in finished_ids {
                self.tracked.remove(&id);
                if self.persisted_sessions.remove(&id).is_some() {
                    persisted_dirty = true;
                }
            }
            if persisted_dirty {
                self.persist_sessions();
            }

            self.last_statuses = result.clone();
            result
        }
    }

    pub fn poll_statuses_for_apps(
        &mut self,
        apps: &[AppEntry],
        current_proxy_addr: &str,
    ) -> HashMap<String, ProcessStatus> {
        #[cfg(windows)]
        {
            let mut statuses = self.poll_windows_statuses(Some(apps));
            let trimmed_proxy = current_proxy_addr.trim().to_string();
            for app in apps {
                if let Some(st) = statuses.get_mut(&app.id) {
                    if st.running && st.active_proxy_addr.is_none() && !trimmed_proxy.is_empty() {
                        st.active_proxy_addr = Some(trimmed_proxy.clone());
                    }
                } else {
                    statuses.insert(app.id.clone(), ProcessStatus::default());
                }
            }
            self.last_statuses = statuses.clone();
            return statuses;
        }

        #[cfg(not(windows))]
        {
            let current_proxy = current_proxy_addr.trim();
            let self_pid = std::process::id();

            let refresh_kind = ProcessRefreshKind::nothing()
                .with_exe(UpdateKind::OnlyIfNotSet)
                .with_cmd(UpdateKind::OnlyIfNotSet)
                .with_environ(UpdateKind::OnlyIfNotSet);
            self.system
                .refresh_processes_specifics(ProcessesToUpdate::All, true, refresh_kind);

            let procs = self.system.processes();
            let mut canon_cache: HashMap<PathBuf, PathBuf> = HashMap::new();
            let mut result: HashMap<String, ProcessStatus> = HashMap::new();
            let mut sessions_dirty = false;
            let app_ids_set: HashSet<&str> = apps.iter().map(|a| a.id.as_str()).collect();

            for app in apps {
                let mut seed_records: Vec<(u32, u64)> = Vec::new();
                if let Some(tracked) = self.tracked.get(&app.id) {
                    seed_records.push((tracked.root_pid, tracked.root_start_time));
                    for (&pid, &st) in &tracked.known_pids {
                        if pid != tracked.root_pid {
                            seed_records.push((pid, st));
                        }
                    }
                }
                if let Some(session) = self.persisted_sessions.get(&app.id) {
                    seed_records.push((session.root_pid, session.start_time));
                    for rec in &session.tracked_pids {
                        seed_records.push((rec.pid, rec.start_time));
                    }
                }

                let (matched_main_pids, verified_tracked_pids, all_pids) =
                    collect_matching_app_pids(procs, app, &seed_records, self_pid, &mut canon_cache);

                // Only treat as running if a main-exe process or a verified tracked/session main/root PID is alive.
                let tracked_root_alive = self.tracked.get(&app.id).is_some_and(|t| {
                    verified_tracked_pids.contains(&t.root_pid)
                });
                let session_pid_alive = self.persisted_sessions.get(&app.id).is_some_and(|s| {
                    verified_tracked_pids.contains(&s.root_pid)
                        || s.tracked_pids
                            .iter()
                            .any(|rec| verified_tracked_pids.contains(&rec.pid))
                });

                let is_alive =
                    !matched_main_pids.is_empty() || tracked_root_alive || session_pid_alive;

                if !is_alive {
                    self.tracked.remove(&app.id);
                    self.external_unproxied.remove(&app.id);
                    if self.persisted_sessions.remove(&app.id).is_some() {
                        sessions_dirty = true;
                    }
                    result.insert(app.id.clone(), ProcessStatus::default());
                    continue;
                }

                // Determine primary root_pid
                let matched_set: HashSet<u32> = matched_main_pids.iter().copied().collect();
                let pick_external_root = || -> u32 {
                    matched_main_pids
                        .iter()
                        .copied()
                        .find(|&pid| {
                            procs
                                .get(&Pid::from_u32(pid))
                                .and_then(|p| p.parent())
                                .map(|pp| !matched_set.contains(&pp.as_u32()))
                                .unwrap_or(true)
                        })
                        .unwrap_or(matched_main_pids[0])
                };
                let root_pid = if tracked_root_alive {
                    self.tracked[&app.id].root_pid
                } else if let Some(session) = self.persisted_sessions.get(&app.id) {
                    if verified_tracked_pids.contains(&session.root_pid) {
                        session.root_pid
                    } else if let Some(rec) = session
                        .tracked_pids
                        .iter()
                        .find(|r| verified_tracked_pids.contains(&r.pid))
                    {
                        rec.pid
                    } else {
                        pick_external_root()
                    }
                } else {
                    pick_external_root()
                };

                let root_start_time = procs
                    .get(&Pid::from_u32(root_pid))
                    .map(|p| p.start_time())
                    .unwrap_or(0);

                // Classify proxy state: in-memory tracked -> persisted session -> cmd/environ
                let detected_proxy: Option<String> = if tracked_root_alive {
                    let addr = self.tracked[&app.id].proxy_addr.trim().to_string();
                    if addr.is_empty() {
                        None
                    } else {
                        Some(addr)
                    }
                } else if session_pid_alive {
                    let addr = self.persisted_sessions[&app.id].proxy_addr.trim().to_string();
                    if addr.is_empty() {
                        None
                    } else {
                        Some(addr)
                    }
                } else {
                    let mut found = None;
                    for &pid_u32 in std::iter::once(&root_pid).chain(matched_main_pids.iter()) {
                        if let Some(p) = procs.get(&Pid::from_u32(pid_u32)) {
                            let cmd: Vec<String> = p
                                .cmd()
                                .iter()
                                .map(|s| s.to_string_lossy().into_owned())
                                .collect();
                            let environ: Vec<String> = p
                                .environ()
                                .iter()
                                .map(|s| s.to_string_lossy().into_owned())
                                .collect();
                            if let Some(addr) = detect_proxy_from_cmd_and_env(&cmd, &environ) {
                                found = Some(addr);
                                break;
                            }
                        }
                    }
                    found
                };

                let process_count = all_pids.len().max(1);

                match detected_proxy {
                    Some(addr) => {
                        let state = if addr == current_proxy {
                            ProxyState::Proxied
                        } else {
                            ProxyState::ProxyMismatch
                        };

                        let arch = self
                            .tracked
                            .get(&app.id)
                            .map(|t| t.arch.clone())
                            .or_else(|| {
                                self.persisted_sessions
                                    .get(&app.id)
                                    .map(|s| s.arch.clone())
                            })
                            .unwrap_or_else(|| "macos-adopted".to_string());

                        self.external_unproxied.remove(&app.id);
                        let known_pids_map: HashMap<u32, u64> = all_pids
                            .iter()
                            .map(|&pid| {
                                let st = procs
                                    .get(&Pid::from_u32(pid))
                                    .map(|p| p.start_time())
                                    .unwrap_or(0);
                                (pid, st)
                            })
                            .collect();
                        self.tracked.insert(
                            app.id.clone(),
                            TrackedApp {
                                root_pid,
                                root_start_time,
                                exe_path: app.exe_path.clone(),
                                known_pids: known_pids_map,
                                proxy_addr: addr.clone(),
                                arch: arch.clone(),
                            },
                        );

                        // Persist main-exe PIDs so wrapper exit or launcher restart keeps tracking alive
                        let mut tracked_records = Vec::new();
                        let mut rec_pids = HashSet::new();
                        for pid_u32 in std::iter::once(root_pid).chain(matched_main_pids.iter().copied()) {
                            if rec_pids.insert(pid_u32) {
                                let st = procs
                                    .get(&Pid::from_u32(pid_u32))
                                    .map(|p| p.start_time())
                                    .unwrap_or(0);
                                tracked_records.push(TrackedPidRecord {
                                    pid: pid_u32,
                                    start_time: st,
                                });
                            }
                        }

                        let bundle_path = find_enclosing_app_bundle(Path::new(&app.exe_path))
                            .map(|b| strip_verbatim_prefix(&b.to_string_lossy()));

                        let new_session = ActiveSession {
                            app_id: app.id.clone(),
                            root_pid,
                            tracked_pids: tracked_records,
                            exe_path: app.exe_path.clone(),
                            bundle_path,
                            start_time: root_start_time,
                            proxy_addr: addr.clone(),
                            arch,
                        };
                        if self.persisted_sessions.get(&app.id) != Some(&new_session) {
                            self.persisted_sessions.insert(app.id.clone(), new_session);
                            sessions_dirty = true;
                        }

                        result.insert(
                            app.id.clone(),
                            ProcessStatus {
                                running: true,
                                process_count,
                                root_pid: Some(root_pid),
                                proxy_state: state,
                                active_proxy_addr: Some(addr),
                            },
                        );
                    }
                    None => {
                        self.tracked.remove(&app.id);
                        self.external_unproxied.insert(app.id.clone(), all_pids);
                        if self.persisted_sessions.remove(&app.id).is_some() {
                            sessions_dirty = true;
                        }

                        result.insert(
                            app.id.clone(),
                            ProcessStatus {
                                running: true,
                                process_count,
                                root_pid: Some(root_pid),
                                proxy_state: ProxyState::Unproxied,
                                active_proxy_addr: None,
                            },
                        );
                    }
                }
            }

            let stale_session_ids: Vec<String> = self
                .persisted_sessions
                .keys()
                .filter(|id| !app_ids_set.contains(id.as_str()))
                .cloned()
                .collect();
            for stale_id in stale_session_ids {
                self.persisted_sessions.remove(&stale_id);
                self.tracked.remove(&stale_id);
                self.external_unproxied.remove(&stale_id);
                sessions_dirty = true;
            }

            if sessions_dirty {
                self.persist_sessions();
            }

            self.last_statuses = result.clone();
            result
        }
    }

    pub fn stop_app(&mut self, app_id: &str) -> Result<usize, String> {
        let _ = self.poll_statuses();
        let Some(entry) = self.tracked.remove(app_id) else {
            return Ok(0);
        };
        if self.persisted_sessions.remove(app_id).is_some() {
            self.persist_sessions();
        }
        self.external_unproxied.remove(app_id);

        self.system.refresh_processes(ProcessesToUpdate::All, true);
        let procs = self.system.processes();
        let self_pid = std::process::id();
        let mut killed = 0usize;

        for pid in entry.known_pids.into_keys() {
            if pid == self_pid {
                continue;
            }
            if let Some(proc_info) = procs.get(&Pid::from_u32(pid)) {
                if proc_info.kill() {
                    killed += 1;
                }
            }
        }

        self.last_statuses
            .insert(app_id.to_string(), ProcessStatus::default());

        Ok(killed)
    }

    #[cfg(not(windows))]
    pub fn collect_seed_records(&self, app_id: &str) -> Vec<(u32, u64)> {
        let mut seed_records: Vec<(u32, u64)> = Vec::new();
        if let Some(t) = self.tracked.get(app_id) {
            seed_records.push((t.root_pid, t.root_start_time));
            for (&p, &st) in &t.known_pids {
                if p != t.root_pid {
                    seed_records.push((p, st));
                }
            }
        }
        if let Some(ext) = self.external_unproxied.get(app_id) {
            for &p in ext {
                seed_records.push((p, 0));
            }
        }
        if let Some(s) = self.persisted_sessions.get(app_id) {
            seed_records.push((s.root_pid, s.start_time));
            for rec in &s.tracked_pids {
                seed_records.push((rec.pid, rec.start_time));
            }
        }
        seed_records
    }

    #[allow(dead_code)]
    pub fn terminate_app_gracefully(&mut self, app: &AppEntry) -> Result<usize, String> {
        #[cfg(windows)]
        {
            return self.stop_app(&app.id);
        }

        #[cfg(not(windows))]
        {
            let seed_records = self.collect_seed_records(&app.id);
            let killed = terminate_app_processes(app, seed_records);
            self.remove_session(&app.id);
            self.last_statuses
                .insert(app.id.clone(), ProcessStatus::default());
            Ok(killed)
        }
    }
}

#[cfg(not(windows))]
pub fn terminate_app_processes(app: &AppEntry, seed_records: Vec<(u32, u64)>) -> usize {
    let self_pid = std::process::id();
    let mut system = System::new();
    let refresh_kind = ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet);
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh_kind);

    let mut canon_cache: HashMap<PathBuf, PathBuf> = HashMap::new();
    let (matched_main_pids, verified_tracked_pids, all_pids) = collect_matching_app_pids(
        system.processes(),
        app,
        &seed_records,
        self_pid,
        &mut canon_cache,
    );

    if all_pids.is_empty() {
        return 0;
    }

    let mut root_pids: Vec<u32> = Vec::new();
    for pid_u32 in matched_main_pids
        .iter()
        .copied()
        .chain(verified_tracked_pids.iter().copied())
    {
        if pid_u32 != self_pid && !root_pids.contains(&pid_u32) {
            root_pids.push(pid_u32);
        }
    }
    if root_pids.is_empty() {
        root_pids = all_pids
            .iter()
            .copied()
            .filter(|&p| p != self_pid)
            .collect();
    }

    let mut signaled: HashSet<u32> = HashSet::new();

    // 1. Graceful SIGTERM to root / main processes first
    for &pid_u32 in &root_pids {
        if pid_u32 == self_pid {
            continue;
        }
        if let Some(p) = system.process(Pid::from_u32(pid_u32)) {
            if is_process_alive(p)
                && p.kill_with(Signal::Term).unwrap_or_else(|| p.kill())
            {
                signaled.insert(pid_u32);
            }
        }
    }

    let mut tracked_all = all_pids;
    let collect_remaining = |sys: &mut System,
                             tracked_all: &mut HashSet<u32>,
                             canon_cache: &mut HashMap<PathBuf, PathBuf>|
     -> Vec<u32> {
        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh_kind);
        let (_, _, fresh_all) =
            collect_matching_app_pids(sys.processes(), app, &[], self_pid, canon_cache);
        tracked_all.extend(fresh_all);
        tracked_all
            .iter()
            .copied()
            .filter(|&pid_u32| {
                pid_u32 != self_pid
                    && sys
                        .process(Pid::from_u32(pid_u32))
                        .is_some_and(is_process_alive)
            })
            .collect()
    };

    let mut remaining = Vec::new();
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(100));
        remaining = collect_remaining(&mut system, &mut tracked_all, &mut canon_cache);
        if remaining.is_empty() {
            break;
        }
    }

    // 2. SIGTERM any surviving descendants/helpers
    if !remaining.is_empty() {
        for &pid_u32 in &remaining {
            if let Some(p) = system.process(Pid::from_u32(pid_u32)) {
                if is_process_alive(p)
                    && p.kill_with(Signal::Term).unwrap_or_else(|| p.kill())
                {
                    signaled.insert(pid_u32);
                }
            }
        }
        for _ in 0..10 {
            std::thread::sleep(Duration::from_millis(100));
            remaining = collect_remaining(&mut system, &mut tracked_all, &mut canon_cache);
            if remaining.is_empty() {
                break;
            }
        }
    }

    // 3. SIGKILL any stubborn processes
    if !remaining.is_empty() {
        for &pid_u32 in &remaining {
            if let Some(p) = system.process(Pid::from_u32(pid_u32)) {
                if is_process_alive(p) && p.kill() {
                    signaled.insert(pid_u32);
                }
            }
        }
        for _ in 0..15 {
            std::thread::sleep(Duration::from_millis(100));
            remaining = collect_remaining(&mut system, &mut tracked_all, &mut canon_cache);
            if remaining.is_empty() {
                break;
            }
        }
    }

    signaled.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_proxy_from_cmd_and_env_variants() {
        assert_eq!(
            detect_proxy_from_cmd_and_env(
                &[],
                &["APPPROXY_PROXY_ADDR=127.0.0.1:7897".to_string()]
            )
            .as_deref(),
            Some("127.0.0.1:7897")
        );

        assert_eq!(
            detect_proxy_from_cmd_and_env(
                &[
                    "/Applications/Foo.app/Contents/MacOS/Foo".to_string(),
                    "--proxy-server=socks5://127.0.0.1:7890".to_string(),
                ],
                &[]
            )
            .as_deref(),
            Some("127.0.0.1:7890")
        );

        assert_eq!(
            detect_proxy_from_cmd_and_env(
                &[
                    "chrome".to_string(),
                    "--proxy-server".to_string(),
                    "http://127.0.0.1:8080/".to_string(),
                ],
                &[]
            )
            .as_deref(),
            Some("127.0.0.1:8080")
        );

        assert_eq!(
            detect_proxy_from_cmd_and_env(&[], &["all_proxy=socks5h://127.0.0.1:1080".to_string()])
                .as_deref(),
            Some("127.0.0.1:1080")
        );

        assert_eq!(
            detect_proxy_from_cmd_and_env(
                &["app".to_string()],
                &["PATH=/usr/bin".to_string(), "HOME=/tmp".to_string()]
            ),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn detached_session_recovers_after_monitor_restart_and_gracefully_terminates() {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("appproxy_mon_test_{}_{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sessions_path = dir.join("sessions.json");

        // Copy `sleep` binary to a unique path in temp dir so no unrelated OS processes match.
        let sleep_src = if Path::new("/bin/sleep").exists() {
            Path::new("/bin/sleep")
        } else {
            Path::new("/usr/bin/sleep")
        };
        let unique_bin = dir.join("appproxy_test_sleep");
        std::fs::copy(sleep_src, &unique_bin).unwrap();

        let app = AppEntry {
            id: "test-sleep".to_string(),
            name: "TestSleep".to_string(),
            exe_path: unique_bin.to_string_lossy().into_owned(),
            args: "30".to_string(),
            working_dir: dir.to_string_lossy().into_owned(),
            icon_base64: None,
            added_at: 1,
            auto_proxy: true,
        };

        // 1. Spawn a detached proxied child process and reap it in a background thread
        let mut child = Command::new(&unique_bin)
            .arg("30")
            .env("APPPROXY_LAUNCHER_MANAGED", "1")
            .env("APPPROXY_PROXY_ADDR", "127.0.0.1:7897")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn unique sleep");
        let pid = child.id();
        std::thread::spawn(move || {
            let _ = child.wait();
        });

        let mut mon1 = ProcessMonitor::with_sessions_path(sessions_path.clone());
        mon1.register_launch_with_meta(
            app.id.clone(),
            pid,
            app.exe_path.clone(),
            "127.0.0.1:7897".to_string(),
            "macos-env".to_string(),
        );
        let st1 = mon1.poll_statuses_for_apps(std::slice::from_ref(&app), "127.0.0.1:7897");
        assert!(st1[&app.id].running);
        assert_eq!(st1[&app.id].proxy_state, ProxyState::Proxied);
        assert_eq!(st1[&app.id].root_pid, Some(pid));

        // 2. Simulate quitting & reopening AppProxy Launcher by creating a fresh ProcessMonitor
        drop(mon1);
        let mut mon2 = ProcessMonitor::with_sessions_path(sessions_path.clone());
        let st2 = mon2.poll_statuses_for_apps(std::slice::from_ref(&app), "127.0.0.1:7897");
        assert!(st2[&app.id].running);
        assert_eq!(st2[&app.id].proxy_state, ProxyState::Proxied);
        assert_eq!(st2[&app.id].active_proxy_addr.as_deref(), Some("127.0.0.1:7897"));

        // 3. Changing proxy address transitions recovered process to ProxyMismatch
        let st3 = mon2.poll_statuses_for_apps(std::slice::from_ref(&app), "127.0.0.1:7898");
        assert!(st3[&app.id].running);
        assert_eq!(st3[&app.id].proxy_state, ProxyState::ProxyMismatch);
        assert_eq!(st3[&app.id].active_proxy_addr.as_deref(), Some("127.0.0.1:7897"));

        // 4. Gracefully terminate proxied instance
        let killed = mon2.terminate_app_gracefully(&app).expect("graceful terminate");
        assert!(killed >= 1);
        let st4 = mon2.poll_statuses_for_apps(std::slice::from_ref(&app), "127.0.0.1:7898");
        assert!(!st4[&app.id].running);
        assert_eq!(st4[&app.id].proxy_state, ProxyState::Stopped);

        // 5. External unproxied process detection & takeover termination
        let mut ext_child = Command::new(&unique_bin)
            .arg("30")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn unproxied sleep");
        let ext_pid = ext_child.id();
        std::thread::spawn(move || {
            let _ = ext_child.wait();
        });

        let st5 = mon2.poll_statuses_for_apps(std::slice::from_ref(&app), "127.0.0.1:7898");
        assert!(st5[&app.id].running);
        assert_eq!(st5[&app.id].proxy_state, ProxyState::Unproxied);
        assert_eq!(st5[&app.id].root_pid, Some(ext_pid));

        let killed_ext = mon2.terminate_app_gracefully(&app).expect("terminate unproxied");
        assert!(killed_ext >= 1);
        let st6 = mon2.poll_statuses_for_apps(std::slice::from_ref(&app), "127.0.0.1:7898");
        assert!(!st6[&app.id].running);
        assert_eq!(st6[&app.id].proxy_state, ProxyState::Stopped);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_plumbing_executables_are_excluded() {
        assert!(is_windows_plumbing_exe("conhost.exe"));
        assert!(is_windows_plumbing_exe("openconsole.exe"));
        assert!(is_windows_plumbing_exe("werfault.exe"));
        assert!(is_windows_plumbing_exe("wermgr.exe"));
        assert!(is_windows_plumbing_exe("dllhost.exe"));
        assert!(is_windows_plumbing_exe("svchost.exe"));
        assert!(is_windows_plumbing_exe("consent.exe"));
        assert!(!is_windows_plumbing_exe("wave.exe"));
        assert!(!is_windows_plumbing_exe("wavesrv.x64.exe"));
        assert!(!is_windows_plumbing_exe("pwsh.exe"));
        assert!(!is_windows_plumbing_exe("bash.exe"));
    }

    #[test]
    fn windows_detached_external_exes_are_excluded_unless_self() {
        let antigravity = r"c:\users\administrator\appdata\local\programs\antigravity\antigravity.exe";
        let edge = r"c:\program files (x86)\microsoft\edge\application\msedge.exe";
        assert!(should_skip_windows_descendant_exe(antigravity, "msedge.exe"));
        assert!(should_skip_windows_descendant_exe(antigravity, "chrome.exe"));
        assert!(should_skip_windows_descendant_exe(antigravity, "explorer.exe"));
        assert!(should_skip_windows_descendant_exe(antigravity, "conhost.exe"));
        assert!(!should_skip_windows_descendant_exe(antigravity, "msedgewebview2.exe"));
        assert!(!should_skip_windows_descendant_exe(antigravity, "language_server_windows_x64.exe"));
        assert!(!should_skip_windows_descendant_exe(edge, "msedge.exe"));
        assert!(should_skip_windows_descendant_exe(edge, "chrome.exe"));
    }

    #[test]
    fn pid_start_time_verification_rejects_recycled_pids() {
        assert!(pid_start_time_matches(1_700_000_100, 1_700_000_100));
        assert!(pid_start_time_matches(1_700_000_100, 1_700_000_101));
        assert!(!pid_start_time_matches(1_700_000_100, 1_700_000_250));
        assert!(pid_start_time_matches(0, 1_700_000_100));
        assert!(pid_start_time_matches(1_700_000_100, 0));
    }

    #[test]
    fn windows_app_liveness_stops_when_main_exe_exits_despite_lingering_children() {
        let wave_exe = r"c:\users\administrator\appdata\local\programs\waveterm\wave.exe";
        assert!(is_windows_app_alive(wave_exe, true, true, true));
        assert!(is_windows_app_alive(wave_exe, false, true, true));
        // Wave.exe exited, only wavesrv.x64.exe / pwsh.exe remain alive -> Stopped
        assert!(!is_windows_app_alive(wave_exe, false, false, true));
        assert!(!is_windows_app_alive(wave_exe, false, false, false));
        // Fallback when exe path is unavailable
        assert!(is_windows_app_alive("", false, false, true));
        assert!(!is_windows_app_alive("", false, false, false));
    }

    #[test]
    fn windows_versioned_main_exe_matching_handles_squirrel_layout() {
        let target = r"c:\users\administrator\appdata\local\google\gemini\gemini.exe";
        assert!(windows_exe_matches_target(
            r"c:\users\administrator\appdata\local\google\gemini\app-1.29.2\gemini.exe",
            target
        ));
        assert!(!windows_exe_matches_target(
            r"c:\users\administrator\appdata\local\programs\waveterm\wavesrv.x64.exe",
            target
        ));
        assert!(!windows_exe_matches_target(
            r"c:\users\administrator\appdata\local\google\gemini\resources\gemini.exe",
            target
        ));
    }
}
