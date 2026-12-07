use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::Path;

fn default_true() -> bool {
    true
}

fn default_auto_watch() -> bool {
    cfg!(windows)
}

fn default_quick_launch_shortcut() -> String {
    "Alt+Space".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppEntry {
    pub id: String,
    pub name: String,
    pub exe_path: String,
    pub args: String,
    pub working_dir: String,
    pub icon_base64: Option<String>,
    pub added_at: u64,
    #[serde(default = "default_true")]
    pub auto_proxy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppConfig {
    pub proxy_addr: String,
    #[serde(default = "default_auto_watch")]
    pub auto_watch: bool,
    #[serde(default = "default_quick_launch_shortcut")]
    pub quick_launch_shortcut: String,
    pub apps: Vec<AppEntry>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            proxy_addr: "127.0.0.1:7897".to_string(),
            auto_watch: default_auto_watch(),
            quick_launch_shortcut: default_quick_launch_shortcut(),
            apps: Vec::new(),
        }
    }
}

pub fn load_config(config_path: &Path) -> AppConfig {
    match fs::read_to_string(config_path) {
        Ok(content) => serde_json::from_str::<AppConfig>(&content).unwrap_or_default(),
        Err(_) => AppConfig::default(),
    }
}

pub fn save_config_atomic(config_path: &Path, config: &AppConfig) -> Result<(), String> {
    if let Some(parent) = config_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create config directory: {e}"))?;
    }

    let tmp_path = config_path.with_extension("json.tmp");
    let payload = serde_json::to_string_pretty(config)
        .map_err(|e| format!("failed to serialize config: {e}"))?;

    {
        let mut file = fs::File::create(&tmp_path)
            .map_err(|e| format!("failed to create temp config file: {e}"))?;
        file.write_all(payload.as_bytes())
            .map_err(|e| format!("failed to write temp config file: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("failed to sync temp config file: {e}"))?;
    }

    fs::rename(&tmp_path, config_path)
        .map_err(|e| format!("failed to atomically replace config file: {e}"))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn atomic_save_and_load_roundtrip() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("appproxy_cfg_test_{nanos}"));
        let cfg_path = dir.join("config.json");

        let cfg = AppConfig {
            proxy_addr: "127.0.0.1:7897".to_string(),
            auto_watch: true,
            quick_launch_shortcut: "Alt+Space".to_string(),
            apps: vec![AppEntry {
                id: "test-1".to_string(),
                name: "Notepad".to_string(),
                exe_path: r"C:\Windows\System32\notepad.exe".to_string(),
                args: String::new(),
                working_dir: r"C:\Windows\System32".to_string(),
                icon_base64: None,
                added_at: 123456,
                auto_proxy: true,
            }],
        };

        save_config_atomic(&cfg_path, &cfg).expect("atomic save should succeed");
        assert!(cfg_path.exists());
        assert!(!cfg_path.with_extension("json.tmp").exists());

        let loaded = load_config(&cfg_path);
        assert_eq!(loaded.proxy_addr, "127.0.0.1:7897");
        assert_eq!(loaded.quick_launch_shortcut, "Alt+Space");
        assert_eq!(loaded.apps.len(), 1);
        assert_eq!(loaded.apps[0].name, "Notepad");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_json_defaults_quick_launch_shortcut() {
        let legacy = r#"{"proxyAddr":"127.0.0.1:7897","apps":[]}"#;
        let parsed: AppConfig = serde_json::from_str(legacy).expect("parse legacy config");
        assert_eq!(parsed.quick_launch_shortcut, "Alt+Space");
        assert_eq!(parsed.auto_watch, cfg!(windows));
    }
}
