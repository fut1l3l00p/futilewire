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
        let mut prefs: Self = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        if prefs.tshark_timeout_secs == 0 {
            prefs.tshark_timeout_secs = default_tshark_timeout();
        } else {
            prefs.tshark_timeout_secs = prefs.tshark_timeout_secs.clamp(1, 600);
        }
        prefs
    }

    pub fn save(&self) {
        let Some(path) = Self::config_path() else {
            return;
        };
        let _ = Self::save_to(&path, self);
    }

    pub fn save_to(path: &std::path::Path, prefs: &Self) -> std::io::Result<()> {
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "拒绝写入符号链接配置文件",
            ));
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        std::fs::create_dir_all(parent)?;
        let json = serde_json::to_string_pretty(prefs).map_err(std::io::Error::other)?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let tmp = parent.join(format!(".prefs.{}.{nanos}.tmp", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        use std::io::Write as _;
        if let Err(err) = file.write_all(json.as_bytes()).and_then(|_| file.flush()) {
            drop(file);
            let _ = std::fs::remove_file(&tmp);
            return Err(err);
        }
        drop(file);
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            let _ = std::fs::remove_file(&tmp);
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "目标配置文件在写入期间变为符号链接",
            ));
        }
        if let Err(err) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(err);
        }
        Ok(())
    }
}
