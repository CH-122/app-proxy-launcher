use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use sysinfo::{Pid, ProcessesToUpdate, System};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessStatus {
    pub running: bool,
    pub process_count: usize,
    pub root_pid: Option<u32>,
}

struct TrackedApp {
    root_pid: u32,
    known_pids: HashSet<u32>,
}

pub struct ProcessMonitor {
    system: System,
    tracked: HashMap<String, TrackedApp>,
}

impl Default for ProcessMonitor {
    fn default() -> Self {
        Self {
            system: System::new(),
            tracked: HashMap::new(),
        }
    }
}

impl ProcessMonitor {
    pub fn register_launch(&mut self, app_id: String, root_pid: u32) {
        let mut known_pids = HashSet::new();
        known_pids.insert(root_pid);
        self.tracked.insert(
            app_id,
            TrackedApp {
                root_pid,
                known_pids,
            },
        );
    }

    pub fn register_attached(&mut self, app_id: String, pid: u32) {
        if let Some(existing) = self.tracked.get_mut(&app_id) {
            existing.known_pids.insert(pid);
        } else {
            self.register_launch(app_id, pid);
        }
    }

    pub fn is_pid_tracked(&self, pid: u32) -> bool {
        self.tracked
            .values()
            .any(|entry| entry.root_pid == pid || entry.known_pids.contains(&pid))
    }

    pub fn tracked_seed_pids(&self) -> HashMap<String, Vec<u32>> {
        self.tracked
            .iter()
            .map(|(app_id, entry)| {
                let mut pids: Vec<u32> = entry.known_pids.iter().copied().collect();
                if !pids.contains(&entry.root_pid) {
                    pids.push(entry.root_pid);
                }
                (app_id.clone(), pids)
            })
            .collect()
    }

    pub fn poll_statuses(&mut self) -> HashMap<String, ProcessStatus> {
        if self.tracked.is_empty() {
            return HashMap::new();
        }

        self.system.refresh_processes(ProcessesToUpdate::All, true);
        let procs = self.system.processes();

        let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
        for (pid, proc_info) in procs {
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
            // Keep only currently alive PIDs from known_pids and expand descendants via BFS.
            let mut alive = HashSet::new();
            let mut queue = VecDeque::new();

            for &pid in &entry.known_pids {
                if procs.contains_key(&Pid::from_u32(pid)) {
                    if alive.insert(pid) {
                        queue.push_back(pid);
                    }
                }
            }

            while let Some(curr) = queue.pop_front() {
                if let Some(kids) = children_map.get(&curr) {
                    for &kid in kids {
                        if procs.contains_key(&Pid::from_u32(kid)) && alive.insert(kid) {
                            queue.push_back(kid);
                        }
                    }
                }
            }

            entry.known_pids = alive;
            let count = entry.known_pids.len();

            if count == 0 {
                finished_ids.push(app_id.clone());
                result.insert(
                    app_id.clone(),
                    ProcessStatus {
                        running: false,
                        process_count: 0,
                        root_pid: None,
                    },
                );
            } else {
                result.insert(
                    app_id.clone(),
                    ProcessStatus {
                        running: true,
                        process_count: count,
                        root_pid: Some(entry.root_pid),
                    },
                );
            }
        }

        for id in finished_ids {
            self.tracked.remove(&id);
        }

        result
    }

    pub fn stop_app(&mut self, app_id: &str) -> Result<usize, String> {
        let _ = self.poll_statuses();
        let Some(entry) = self.tracked.remove(app_id) else {
            return Ok(0);
        };

        self.system.refresh_processes(ProcessesToUpdate::All, true);
        let procs = self.system.processes();
        let mut killed = 0usize;

        for pid in entry.known_pids {
            if let Some(proc_info) = procs.get(&Pid::from_u32(pid)) {
                if proc_info.kill() {
                    killed += 1;
                }
            }
        }

        Ok(killed)
    }
}
