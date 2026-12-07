use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrackedPidRecord {
    pub pid: u32,
    pub start_time: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ActiveSession {
    pub app_id: String,
    pub root_pid: u32,
    #[serde(default)]
    pub tracked_pids: Vec<TrackedPidRecord>,
    pub exe_path: String,
    #[serde(default)]
    pub bundle_path: Option<String>,
    pub start_time: u64,
    pub proxy_addr: String,
    #[serde(default)]
    pub arch: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SessionStoreData {
    #[serde(default)]
    pub sessions: HashMap<String, ActiveSession>,
}

pub fn load_sessions(path: &Path) -> SessionStoreData {
    match fs::read_to_string(path) {
        Ok(content) => serde_json::from_str::<SessionStoreData>(&content).unwrap_or_default(),
        Err(_) => SessionStoreData::default(),
    }
}

pub fn save_sessions_atomic(path: &Path, data: &SessionStoreData) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create sessions directory: {e}"))?;
    }

    let tmp_path = path.with_extension("json.tmp");
    let payload = serde_json::to_string_pretty(data)
        .map_err(|e| format!("failed to serialize sessions: {e}"))?;

    {
        let mut file = fs::File::create(&tmp_path)
            .map_err(|e| format!("failed to create temp sessions file: {e}"))?;
        file.write_all(payload.as_bytes())
            .map_err(|e| format!("failed to write temp sessions file: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("failed to sync temp sessions file: {e}"))?;
    }

    fs::rename(&tmp_path, path)
        .map_err(|e| format!("failed to atomically replace sessions file: {e}"))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(prefix: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()))
    }

    #[test]
    fn atomic_save_and_load_sessions_roundtrip() {
        let dir = unique_temp_dir("appproxy_sessions_test");
        let sessions_path = dir.join("sessions.json");

        let mut data = SessionStoreData::default();
        data.sessions.insert(
            "app-1".to_string(),
            ActiveSession {
                app_id: "app-1".to_string(),
                root_pid: 4242,
                tracked_pids: vec![
                    TrackedPidRecord {
                        pid: 4242,
                        start_time: 1700000100,
                    },
                    TrackedPidRecord {
                        pid: 4243,
                        start_time: 1700000101,
                    },
                ],
                exe_path: "/Applications/Test.app/Contents/MacOS/Test".to_string(),
                bundle_path: Some("/Applications/Test.app".to_string()),
                start_time: 1700000100,
                proxy_addr: "127.0.0.1:7897".to_string(),
                arch: "macos-electron".to_string(),
            },
        );

        save_sessions_atomic(&sessions_path, &data).expect("atomic sessions save should succeed");
        assert!(sessions_path.exists());
        assert!(!sessions_path.with_extension("json.tmp").exists());

        let loaded = load_sessions(&sessions_path);
        assert_eq!(loaded, data);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_sessions_handles_missing_and_corrupt_files() {
        let dir = unique_temp_dir("appproxy_sessions_fallback");
        fs::create_dir_all(&dir).unwrap();

        let missing = dir.join("missing.json");
        assert!(load_sessions(&missing).sessions.is_empty());

        let corrupt = dir.join("corrupt.json");
        fs::write(&corrupt, "{ not valid json !!!").unwrap();
        assert!(load_sessions(&corrupt).sessions.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
