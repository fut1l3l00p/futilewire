use std::path::{Path, PathBuf};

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
    #[serde(default)]
    pub noise_whitelist: futilewire_core::NoiseWhitelistConfig,
    #[serde(default)]
    pub external_tools: Vec<futilewire_core::ExternalToolConfig>,
}

fn default_tshark_timeout() -> u64 {
    30
}

const MAX_RECENT_FILES: usize = 8;

fn absolute_env_dir(name: &str) -> Option<PathBuf> {
    let value = std::env::var_os(name)?;
    if value.is_empty() {
        return None;
    }
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return None;
    }
    Some(path)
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
            noise_whitelist: futilewire_core::NoiseWhitelistConfig::default(),
            external_tools: Vec::new(),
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
        self.recent_files.truncate(MAX_RECENT_FILES);
    }

    /// Detect a pre-existing, real (non-symlink) sibling `data/` directory next
    /// to `exe_path` for portable configuration storage. Never creates it.
    pub fn portable_data_dir_from_exe(exe_path: &Path) -> Option<PathBuf> {
        let dir = exe_path.parent()?.join("data");
        futilewire_core::fs_safe::validate_ancestors_real_dirs(&dir, "便携数据目录").ok()?;
        let meta = std::fs::symlink_metadata(&dir).ok()?;
        if futilewire_core::fs_safe::is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
            return None;
        }
        Some(dir)
    }

    /// Resolve `prefs.json` preferring portable sibling `data/` when present,
    /// otherwise falling back to the OS standard configuration directory.
    pub fn resolve_config_path_with_exe(exe_path: Option<&Path>) -> Option<PathBuf> {
        if let Some(exe) = exe_path
            && let Some(portable_dir) = Self::portable_data_dir_from_exe(exe)
        {
            return Some(portable_dir.join("prefs.json"));
        }
        #[cfg(windows)]
        let config_root = absolute_env_dir("APPDATA").or_else(|| {
            absolute_env_dir("USERPROFILE").map(|home| home.join("AppData").join("Roaming"))
        });
        #[cfg(not(windows))]
        let config_root = absolute_env_dir("XDG_CONFIG_HOME")
            .or_else(|| absolute_env_dir("HOME").map(|home| home.join(".config")));
        config_root.map(|dir| dir.join("futilewire").join("prefs.json"))
    }

    fn config_path() -> Option<PathBuf> {
        let exe = std::env::current_exe().ok();
        Self::resolve_config_path_with_exe(exe.as_deref())
    }

    fn parse_prefs_bytes(bytes: &[u8]) -> Result<Self, String> {
        let text = std::str::from_utf8(bytes).map_err(|err| format!("无效 UTF-8：{err}"))?;
        serde_json::from_str(text).map_err(|err| format!("JSON 解析失败：{err}"))
    }

    fn preserve_corrupt_config(path: &Path) -> std::io::Result<PathBuf> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let file_name = path.file_name().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "配置文件路径缺少文件名")
        })?;
        let mut backup_name = file_name.to_os_string();
        backup_name.push(format!(".corrupt.{nanos}.bak"));
        let backup = path.with_file_name(backup_name);
        match std::fs::rename(path, &backup) {
            Ok(()) => Ok(backup),
            Err(rename_err) => std::fs::copy(path, &backup)
                .map(|_| backup)
                .map_err(|copy_err| {
                    std::io::Error::new(
                        copy_err.kind(),
                        format!("重命名失败（{rename_err}），复制备份也失败：{copy_err}"),
                    )
                }),
        }
    }

    pub fn load() -> Self {
        const MAX_PREFS_BYTES: usize = 2 * 1024 * 1024;
        let Some(path) = Self::config_path() else {
            return Self::default();
        };
        let mut prefs = match futilewire_core::fs_safe::read_bounded_regular_file(
            &path,
            MAX_PREFS_BYTES,
            "配置文件",
        ) {
            Ok(bytes) => match Self::parse_prefs_bytes(&bytes) {
                Ok(parsed) => parsed,
                Err(diag) => {
                    eprintln!(
                        "偏好设置解析失败（{}）：{diag}；将保留损坏配置备份并使用默认设置",
                        path.display()
                    );
                    match Self::preserve_corrupt_config(&path) {
                        Ok(backup) => {
                            eprintln!("已备份损坏的偏好设置到：{}", backup.display());
                        }
                        Err(err) => {
                            eprintln!("无法备份损坏的偏好设置（{}）：{err}", path.display());
                        }
                    }
                    Self::default()
                }
            },
            Err(futilewire_core::CoreError::Io(err))
                if err.kind() == std::io::ErrorKind::NotFound =>
            {
                Self::default()
            }
            Err(err) => {
                eprintln!("读取偏好设置失败（{}）：{err}", path.display());
                Self::default()
            }
        };
        prefs.recent_files.truncate(MAX_RECENT_FILES);
        if prefs.tshark_timeout_secs == 0 {
            prefs.tshark_timeout_secs = default_tshark_timeout();
        } else {
            prefs.tshark_timeout_secs = prefs.tshark_timeout_secs.clamp(1, 600);
        }
        prefs.noise_whitelist = prefs.noise_whitelist.normalized();
        prefs.external_tools = futilewire_core::normalize_external_tools(&prefs.external_tools);
        prefs
    }

    pub fn save_avoiding_captures(&self, capture_paths: &[&Path]) -> std::io::Result<()> {
        let Some(path) = Self::config_path() else {
            return Ok(());
        };
        let mut all_capture_paths: Vec<&Path> =
            Vec::with_capacity(capture_paths.len() + self.recent_files.len());
        all_capture_paths.extend_from_slice(capture_paths);
        for recent in &self.recent_files {
            let recent = recent.as_path();
            if !all_capture_paths.contains(&recent) {
                all_capture_paths.push(recent);
            }
        }
        Self::save_to_checked(&path, self, &all_capture_paths)
    }

    /// Save preferences while refusing symlinks and any path located inside an
    /// active capture directory tree (failing closed on containment errors).
    pub fn save_to_checked(
        path: &Path,
        prefs: &Self,
        capture_paths: &[&Path],
    ) -> std::io::Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        for cap in capture_paths {
            let inside = futilewire_core::extract::try_is_inside_capture_tree(cap, parent)
                .map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string())
                })?;
            if inside {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "拒绝将配置写入原抓包文件所在目录树内",
                ));
            }
        }
        Self::save_to(path, prefs)
    }

    pub fn save_to(path: &Path, prefs: &Self) -> std::io::Result<()> {
        futilewire_core::fs_safe::validate_ancestors_real_dirs(path, "配置文件")
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && futilewire_core::fs_safe::is_symlink_or_reparse(&meta)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "拒绝写入符号链接或重解析点配置文件",
            ));
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if let Ok(meta) = std::fs::symlink_metadata(parent)
            && (futilewire_core::fs_safe::is_symlink_or_reparse(&meta)
                || !meta.file_type().is_dir())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "拒绝写入符号链接、重解析点或非目录的配置目录",
            ));
        }
        std::fs::create_dir_all(parent)?;
        futilewire_core::fs_safe::validate_ancestors_real_dirs(path, "配置文件")
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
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
        if let Err(err) = file
            .write_all(json.as_bytes())
            .and_then(|_| file.flush())
            .and_then(|_| file.sync_all())
        {
            drop(file);
            let _ = std::fs::remove_file(&tmp);
            return Err(err);
        }
        drop(file);
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && futilewire_core::fs_safe::is_symlink_or_reparse(&meta)
        {
            let _ = std::fs::remove_file(&tmp);
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "目标配置文件在写入期间变为符号链接或重解析点",
            ));
        }
        if let Err(err) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(err);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_dir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fw_prefs_m3_{}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
            label
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn portable_data_dir_activates_only_for_existing_real_directory() {
        let root = temp_dir("portable");
        let exe = root.join("futilewire.exe");
        std::fs::write(&exe, b"exe").unwrap();

        // Missing data/ -> None (never auto-created)
        assert!(UserPrefs::portable_data_dir_from_exe(&exe).is_none());
        assert!(!root.join("data").exists());

        // File named data -> None
        std::fs::write(root.join("data"), b"not-a-dir").unwrap();
        assert!(UserPrefs::portable_data_dir_from_exe(&exe).is_none());
        std::fs::remove_file(root.join("data")).unwrap();

        // Real data/ directory -> activated
        let data_dir = root.join("data");
        std::fs::create_dir(&data_dir).unwrap();
        assert_eq!(
            UserPrefs::portable_data_dir_from_exe(&exe),
            Some(data_dir.clone())
        );
        assert_eq!(
            UserPrefs::resolve_config_path_with_exe(Some(&exe)),
            Some(data_dir.join("prefs.json"))
        );

        #[cfg(unix)]
        {
            let link_root = temp_dir("portable_sym");
            let sym_exe = link_root.join("futilewire");
            std::fs::write(&sym_exe, b"exe").unwrap();
            std::os::unix::fs::symlink(&data_dir, link_root.join("data")).unwrap();
            assert!(UserPrefs::portable_data_dir_from_exe(&sym_exe).is_none());
            let _ = std::fs::remove_dir_all(&link_root);
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn save_to_checked_refuses_capture_directory_tree() {
        let root = temp_dir("cap_tree");
        let cap_file = root.join("evidence.pcap");
        std::fs::write(&cap_file, b"pcap").unwrap();
        let sub_data = root.join("data");
        std::fs::create_dir(&sub_data).unwrap();
        let prefs = UserPrefs::default();

        let err = UserPrefs::save_to_checked(&sub_data.join("prefs.json"), &prefs, &[&cap_file])
            .expect_err("must refuse saving prefs inside capture tree");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(!sub_data.join("prefs.json").exists());

        let safe_dir = temp_dir("safe_out");
        let safe_path = safe_dir.join("prefs.json");
        UserPrefs::save_to_checked(&safe_path, &prefs, &[&cap_file]).expect("safe save");
        assert!(safe_path.is_file());

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&safe_dir);
    }

    #[cfg(unix)]
    #[test]
    fn save_to_checked_refuses_symlink_config_and_symlink_parent() {
        let root = temp_dir("sym_reject");
        let real_dir = root.join("real_dir");
        std::fs::create_dir(&real_dir).unwrap();
        let target_file = real_dir.join("target.json");
        std::fs::write(&target_file, b"{}").unwrap();
        let cap_file = root.join("evidence.pcap");
        std::fs::write(&cap_file, b"pcap").unwrap();
        let prefs = UserPrefs::default();

        // Symlink config file must be refused
        let link_cfg = real_dir.join("prefs.json");
        std::os::unix::fs::symlink(&target_file, &link_cfg).unwrap();
        assert!(UserPrefs::save_to_checked(&link_cfg, &prefs, &[&cap_file]).is_err());

        // Symlink parent directory must be refused
        let link_parent = root.join("link_dir");
        std::os::unix::fs::symlink(&real_dir, &link_parent).unwrap();
        assert!(
            UserPrefs::save_to_checked(&link_parent.join("new_prefs.json"), &prefs, &[&cap_file])
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
