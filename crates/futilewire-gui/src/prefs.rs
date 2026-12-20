use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::theme::AppTheme;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserPrefs {
    pub theme: String,
    pub sidebar_pinned: bool,
    pub packet_split_ratio: f32,
    pub detail_split_ratio: f32,
    pub recent_files: Vec<PathBuf>,
    #[serde(default)]
    pub tshark_path: Option<PathBuf>,
    #[serde(default = "default_tshark_timeout")]
    pub tshark_timeout_secs: u64,
    #[serde(default)]
    pub export_preserve_name: bool,
}

fn default_tshark_timeout() -> u64 {
    30
}

impl Default for UserPrefs {
    fn default() -> Self {
        Self {
            theme: "light".to_string(),
            sidebar_pinned: false,
            packet_split_ratio: 0.56,
            detail_split_ratio: 0.48,
            recent_files: Vec::new(),
            tshark_path: None,
            tshark_timeout_secs: default_tshark_timeout(),
            export_preserve_name: false,
        }
    }
}

impl UserPrefs {
    pub fn theme_kind(&self) -> AppTheme {
        match self.theme.as_str() {
            "dark" => AppTheme::Dark,
            "sakura" => AppTheme::Sakura,
            _ => AppTheme::Light,
        }
    }

    pub fn set_theme_kind(&mut self, kind: AppTheme) {
        self.theme = match kind {
            AppTheme::Light => "light",
            AppTheme::Dark => "dark",
            AppTheme::Sakura => "sakura",
        }
        .to_string();
    }

    pub fn push_recent(&mut self, path: PathBuf) {
        self.recent_files.retain(|p| p != &path);
        self.recent_files.insert(0, path);
        self.recent_files.truncate(8);
    }

    fn config_path() -> Option<PathBuf> {
        #[cfg(windows)]
        {
            std::env::var_os("APPDATA")
                .map(|dir| PathBuf::from(dir).join("futilewire").join("prefs.json"))
        }
        #[cfg(not(windows))]
        {
            std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
                .map(|dir| dir.join("futilewire").join("prefs.json"))
        }
    }

    pub fn load() -> Self {
        let Some(path) = Self::config_path() else {
            return Self::default();
        };
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) {
        let Some(path) = Self::config_path() else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(path, json);
        }
    }
}
