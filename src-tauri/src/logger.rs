use serde::Serialize;
use std::collections::VecDeque;
use std::net::UdpSocket;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_LOG_ENTRIES: usize = 400;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub id: u64,
    pub timestamp_ms: u64,
    pub level: String,
    pub source: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogSnapshot {
    pub entries: Vec<LogEntry>,
    pub unread_warnings: usize,
    pub log_addr: Option<String>,
}

struct LogBuffer {
    next_id: u64,
    unread_warnings: usize,
    entries: VecDeque<LogEntry>,
}

impl Default for LogBuffer {
    fn default() -> Self {
        Self {
            next_id: 1,
            unread_warnings: 0,
            entries: VecDeque::with_capacity(MAX_LOG_ENTRIES),
        }
    }
}

pub struct LogStore {
    inner: Mutex<LogBuffer>,
    log_addr: Mutex<Option<String>>,
}

impl Default for LogStore {
    fn default() -> Self {
        Self {
            inner: Mutex::new(LogBuffer::default()),
            log_addr: Mutex::new(None),
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl LogStore {
    pub fn push(&self, level: &str, source: &str, message: impl Into<String>) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        let id = guard.next_id;
        guard.next_id += 1;

        let normalized_level = match level.to_ascii_lowercase().as_str() {
            "warn" | "warning" => "warn",
            "error" | "err" => "error",
            _ => "info",
        };
        if normalized_level == "warn" || normalized_level == "error" {
            guard.unread_warnings += 1;
        }

        if guard.entries.len() >= MAX_LOG_ENTRIES {
            guard.entries.pop_front();
        }
        guard.entries.push_back(LogEntry {
            id,
            timestamp_ms: now_ms(),
            level: normalized_level.to_string(),
            source: source.to_string(),
            message: message.into(),
        });
    }

    pub fn snapshot(&self, mark_read: bool) -> LogSnapshot {
        let log_addr = self.log_addr.lock().ok().and_then(|g| g.clone());
        let Ok(mut guard) = self.inner.lock() else {
            return LogSnapshot {
                entries: Vec::new(),
                unread_warnings: 0,
                log_addr,
            };
        };
        if mark_read {
            guard.unread_warnings = 0;
        }
        LogSnapshot {
            entries: guard.entries.iter().cloned().collect(),
            unread_warnings: guard.unread_warnings,
            log_addr,
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.entries.clear();
            guard.unread_warnings = 0;
        }
    }

    pub fn set_log_addr(&self, addr: String) {
        if let Ok(mut guard) = self.log_addr.lock() {
            *guard = Some(addr);
        }
    }
}

pub fn start_udp_log_listener(store: Arc<LogStore>) -> Option<String> {
    let socket = UdpSocket::bind("127.0.0.1:0").ok()?;
    let addr = socket.local_addr().ok()?.to_string();
    std::env::set_var("MY_PROXY_LOG_ADDR", &addr);
    store.set_log_addr(addr.clone());

    thread::spawn(move || {
        let mut buf = [0u8; 2048];
        loop {
            match socket.recv_from(&mut buf) {
                Ok((len, _)) => {
                    let text = String::from_utf8_lossy(&buf[..len]);
                    for line in text.lines() {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let mut parts = trimmed.splitn(3, '|');
                        match (parts.next(), parts.next(), parts.next()) {
                            (Some(level), Some(source), Some(msg)) => {
                                store.push(level, source, msg);
                            }
                            _ => {
                                store.push("info", "hook-dll", trimmed);
                            }
                        }
                    }
                }
                Err(_) => break,
            }
        }
    });

    Some(addr)
}
