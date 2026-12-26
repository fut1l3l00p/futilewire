use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::discovery;
use crate::fields::FieldMap;
use crate::{TsharkError, TsharkInfo, TsharkStatus};

const DEFAULT_FILTER_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_DETAIL_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_DECRYPT_TIMEOUT: Duration = Duration::from_secs(120);

/// One Bluetooth ATT packet row extracted via tshark for cross-enrichment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsharkBtAttRow {
    pub frame_number: u32,
    pub opcode: String,
    pub handle: String,
    pub value_hex: String,
}

/// One Bluetooth OBEX packet row extracted via tshark for cross-enrichment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsharkBtObexRow {
    pub frame_number: u32,
    pub opcode: String,
    pub name: String,
    pub mime_type: String,
    pub header_ids: String,
}

/// Escape a value for Wireshark UAT string fields (`\` and `"`).
pub fn escape_uat_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(ch),
        }
    }
    out
}

fn resolve_dir_fail_closed(path: &Path) -> Result<std::path::PathBuf, TsharkError> {
    if let Ok(c) = std::fs::canonicalize(path) {
        return Ok(c);
    }
    if path.exists() {
        return Err(TsharkError::ExecutionFailed(format!(
            "安全拒绝：无法规范化已存在路径 {}",
            path.display()
        )));
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_err(TsharkError::Io)?.join(path)
    };
    if abs
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(TsharkError::ExecutionFailed(format!(
            "安全拒绝：未解析路径中包含 `..`，无法可靠判定目录边界：{}",
            path.display()
        )));
    }
    let mut suffix = Vec::new();
    let mut cur = abs.as_path();
    while !cur.exists() {
        match cur.components().next_back() {
            Some(std::path::Component::CurDir) => {}
            Some(other) => suffix.push(other.as_os_str().to_os_string()),
            None => break,
        }
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => {
                return Err(TsharkError::ExecutionFailed(format!(
                    "安全拒绝：无法定位已存在祖先目录 {}",
                    path.display()
                )));
            }
        }
    }
    let mut base = std::fs::canonicalize(cur).map_err(|e| {
        TsharkError::ExecutionFailed(format!(
            "安全拒绝：无法规范化祖先目录 {}：{e}",
            cur.display()
        ))
    })?;
    for part in suffix.into_iter().rev() {
        base.push(part);
    }
    Ok(base)
}

fn ensure_out_outside_capture_dir(capture: &Path, out_path: &Path) -> Result<(), TsharkError> {
    let raw_cap_parent = capture
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let raw_cap_dir = resolve_dir_fail_closed(raw_cap_parent)?;
    let canon_cap = std::fs::canonicalize(capture).map_err(TsharkError::Io)?;
    let canon_cap_dir = canon_cap.parent().map(std::path::Path::to_path_buf);
    let out_parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let out_dir = resolve_dir_fail_closed(out_parent)?;
    let inside_raw = out_dir == raw_cap_dir || out_dir.starts_with(&raw_cap_dir);
    let inside_canon = canon_cap_dir
        .as_ref()
        .is_some_and(|cd| out_dir == *cd || out_dir.starts_with(cd));
    if inside_raw || inside_canon {
        return Err(TsharkError::ExecutionFailed(
            "安全拒绝：输出文件不得位于原始抓包目录或其子目录内".to_string(),
        ));
    }
    Ok(())
}

/// Validate the decrypt output target before handing it to `tshark -w` (K-04):
/// reject paths inside the capture directory tree, and refuse any pre-existing
/// entry (symlink, directory, special file, or regular file/hard link).
fn ensure_out_target_safe(capture: &Path, out_path: &Path) -> Result<(), TsharkError> {
    ensure_out_outside_capture_dir(capture, out_path)?;
    match std::fs::symlink_metadata(out_path) {
        Ok(meta) => {
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                Err(TsharkError::ExecutionFailed(
                    "安全拒绝：输出目标为符号链接".to_string(),
                ))
            } else if file_type.is_dir() {
                Err(TsharkError::ExecutionFailed(
                    "安全拒绝：输出目标为目录".to_string(),
                ))
            } else if !file_type.is_file() {
                Err(TsharkError::ExecutionFailed(
                    "安全拒绝：输出目标不是常规文件".to_string(),
                ))
            } else {
                Err(TsharkError::ExecutionFailed(
                    "安全拒绝：输出文件已存在，拒绝覆盖（可能为硬链接证据）".to_string(),
                ))
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(TsharkError::Io(err)),
    }
}

fn env_timeout_secs() -> Option<u64> {
    std::env::var("FUTILEWIRE_TSHARK_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        // Disallow 0 from environment variables so untrusted env cannot disable timeouts (R2-18).
        .filter(|&s| s > 0)
        .map(|s| s.min(600))
}

/// High-level tshark discovery and capture interrogation bridge.
#[derive(Clone, Debug)]
pub struct TsharkBridge {
    status: TsharkStatus,
    fields: FieldMap,
    timeout_secs: Option<u64>,
}

impl TsharkBridge {
    /// Construct an empty placeholder bridge before background detection finishes.
    pub fn undetected() -> Self {
        Self {
            status: TsharkStatus::NotFound,
            fields: FieldMap::default(),
            timeout_secs: env_timeout_secs(),
        }
    }

    /// Probe the system for tshark without panicking when it is missing.
    pub fn detect(custom_path: Option<&Path>) -> Self {
        Self::detect_with_timeout(custom_path, env_timeout_secs())
    }

    /// Probe the system for tshark using an explicit optional timeout in seconds
    /// (clamped to `1..=600`; `Some(0)` or `None` uses probe/command defaults).
    pub fn detect_with_timeout(custom_path: Option<&Path>, timeout_secs: Option<u64>) -> Self {
        let clamped = timeout_secs.filter(|&s| s > 0).map(|s| s.min(600));
        let probe_override = clamped.map(Duration::from_secs);
        let (status, fields) =
            discovery::detect_tshark_with_fields(custom_path, probe_override.map(Some));
        Self {
            status,
            fields,
            timeout_secs: clamped,
        }
    }

    /// Override per-command timeout in seconds (clamped to `1..=600`; `Some(0)`/`None` uses defaults).
    pub fn with_timeout_secs(mut self, secs: Option<u64>) -> Self {
        self.timeout_secs = secs.filter(|&s| s > 0).map(|s| s.min(600));
        self
    }

    fn effective_timeout(&self, default: Duration) -> Option<Duration> {
        let secs = self.timeout_secs.filter(|&s| s > 0).map(|s| s.min(600));
        match secs {
            Some(s) => Some(Duration::from_secs(s)),
            None => Some(default),
        }
    }

    pub fn status(&self) -> &TsharkStatus {
        &self.status
    }

    pub fn is_available(&self) -> bool {
        matches!(self.status, TsharkStatus::Available(_))
    }

    /// Concise Chinese summary suitable for a UI status bar.
    pub fn summary_line(&self) -> String {
        match &self.status {
            TsharkStatus::Available(info) => format!(
                "tshark 可用：{} (v{}.{}.{})，字段 {} 个",
                info.path.display(),
                info.version.major,
                info.version.minor,
                info.version.patch,
                info.field_count
            ),
            TsharkStatus::NotFound => "未检测到 tshark（可选组件）".to_string(),
            TsharkStatus::TooOld { path, version } => format!(
                "tshark 版本过旧：{} (v{}.{}.{})，需要 3.4 及以上",
                path.display(),
                version.major,
                version.minor,
                version.patch
            ),
            TsharkStatus::Error(message) => format!("tshark 检测异常：{message}"),
        }
    }

    pub fn resolve_field(&self, key: &str) -> Option<&str> {
        self.fields.resolve(key)
    }

    pub fn has_field(&self, field: &str) -> bool {
        self.fields.has_field(field)
    }

    pub fn resolved_mappings(&self) -> Vec<(&'static str, Option<String>)> {
        self.fields.resolved_mappings()
    }

    fn available_info(&self) -> Result<&TsharkInfo, TsharkError> {
        match &self.status {
            TsharkStatus::Available(info) => Ok(info),
            _ => Err(TsharkError::NotAvailable(self.summary_line())),
        }
    }

    fn run_on_capture_limited(
        &self,
        capture: &Path,
        extra_args: &[&str],
        max_lines: Option<usize>,
        timeout: Option<Duration>,
    ) -> Result<(String, bool), TsharkError> {
        let info = self.available_info()?;
        let mut cmd = discovery::new_command(&info.path);
        cmd.arg("-n").arg("-r").arg(capture).args(extra_args);
        let (output, truncated) = discovery::run_command_with_line_limit(
            &mut cmd,
            timeout,
            "tshark",
            max_lines,
            discovery::MAX_STDOUT_BYTES,
            discovery::MAX_STDERR_BYTES,
        )?;

        if !truncated && !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = if stderr.trim().is_empty() {
                format!("tshark 退出状态：{}", output.status)
            } else {
                format!("tshark 退出状态：{}：{}", output.status, stderr.trim())
            };
            return Err(TsharkError::ExecutionFailed(detail));
        }

        Ok((
            String::from_utf8_lossy(&output.stdout).into_owned(),
            truncated,
        ))
    }

    fn run_on_capture(
        &self,
        capture: &Path,
        extra_args: &[&str],
        timeout: Option<Duration>,
    ) -> Result<String, TsharkError> {
        self.run_on_capture_limited(capture, extra_args, None, timeout)
            .map(|(s, _)| s)
    }

    /// Run a display filter and return the matching 1-based frame numbers.
    pub fn filter_frame_numbers(
        &self,
        capture: &Path,
        expr: &str,
    ) -> Result<Vec<u32>, TsharkError> {
        let stdout = self.run_on_capture(
            capture,
            &["-Y", expr, "-T", "fields", "-e", "frame.number"],
            self.effective_timeout(DEFAULT_FILTER_TIMEOUT),
        )?;

        let mut frames = Vec::new();
        for token in stdout.split(|ch: char| ch.is_whitespace() || ch == ',') {
            if token.is_empty() {
                continue;
            }
            let frame = token
                .parse::<u32>()
                .map_err(|err| TsharkError::ParseError(format!("无法解析帧号 {token:?}：{err}")))?;
            frames.push(frame);
        }
        Ok(frames)
    }

    /// Return the verbose protocol tree (`-V`) for a single packet.
    pub fn packet_detail_tree(
        &self,
        capture: &Path,
        frame_number: u32,
    ) -> Result<String, TsharkError> {
        let filter = format!("frame.number == {frame_number}");
        self.run_on_capture(
            capture,
            &["-Y", &filter, "-V"],
            self.effective_timeout(DEFAULT_DETAIL_TIMEOUT),
        )
    }

    /// Decrypt an IEEE 802.11 capture using one or more `wpa-pwd` entries (`pass` or `pass:ssid`)
    /// and write the decrypted capture to `out_pcap` outside the original capture directory.
    pub fn decrypt_wifi_to_pcap(
        &self,
        capture: &Path,
        out_pcap: &Path,
        wpa_pwds: &[String],
    ) -> Result<(), TsharkError> {
        let info = self.available_info()?;
        ensure_out_target_safe(capture, out_pcap)?;
        if wpa_pwds.is_empty() {
            return Err(TsharkError::ExecutionFailed(
                "未提供任何 wpa-pwd 密钥".to_string(),
            ));
        }

        let mut cmd = discovery::new_command(&info.path);
        cmd.arg("-n")
            .arg("-r")
            .arg(capture)
            .args(["-o", "wlan.enable_decryption:TRUE"]);

        let mut uat_lines = Vec::new();
        for raw in wpa_pwds {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.contains('\n') || trimmed.contains('\r') || trimmed.contains('\0') {
                return Err(TsharkError::ExecutionFailed(
                    "wpa-pwd 包含非法控制字符".to_string(),
                ));
            }
            let escaped = escape_uat_value(trimmed);
            uat_lines.push(format!("\"wpa-pwd\",\"{escaped}\""));
        }
        if uat_lines.is_empty() {
            return Err(TsharkError::ExecutionFailed(
                "未提供任何有效的非空 wpa-pwd 密钥".to_string(),
            ));
        }

        // Choose a private 0700 staging directory outside the capture tree:
        // prefer system temp_dir; if the capture sits at temp root or user home root,
        // fall back to a private sibling directory next to `out_pcap` (already validated outside).
        struct PrivateTempDir(std::path::PathBuf);
        impl Drop for PrivateTempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        static DECRYPT_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let ts_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = DECRYPT_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let stage_name = format!(
            ".futilewire_decrypt_stage_{}_{}_{}",
            std::process::id(),
            ts_ns,
            seq
        );
        let temp_candidate = std::env::temp_dir().join(&stage_name);
        let priv_dir_path = if ensure_out_outside_capture_dir(capture, &temp_candidate).is_ok()
            && ensure_out_outside_capture_dir(capture, &temp_candidate.join("decrypted.pcap"))
                .is_ok()
        {
            temp_candidate
        } else {
            let out_parent = out_pcap
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let sibling_candidate = out_parent.join(&stage_name);
            ensure_out_outside_capture_dir(capture, &sibling_candidate)?;
            ensure_out_outside_capture_dir(capture, &sibling_candidate.join("decrypted.pcap"))?;
            sibling_candidate
        };
        {
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut db = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                db.mode(0o700);
            }
            db.create(&priv_dir_path).map_err(|e| {
                TsharkError::ExecutionFailed(format!("无法创建私有临时解密目录：{e}"))
            })?;
        }
        let priv_dir = PrivateTempDir(priv_dir_path);

        // Pass `wpa-pwd` through a private 0600 `80211_keys` UAT file inside the temp config
        // directory (never on argv) so local process listings cannot read plaintext secrets.
        let cfg_root = priv_dir.0.join("cfg");
        let cfg_subdir = if cfg!(windows) {
            cfg_root.join("Wireshark")
        } else {
            cfg_root.join("wireshark")
        };
        {
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut db = std::fs::DirBuilder::new();
            db.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                db.mode(0o700);
            }
            db.create(&cfg_subdir).map_err(|e| {
                TsharkError::ExecutionFailed(format!("无法创建私有 tshark 配置目录：{e}"))
            })?;
        }
        let keys_path = cfg_subdir.join("80211_keys");
        {
            use std::io::Write as _;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            let mut kf = opts
                .open(&keys_path)
                .map_err(|e| TsharkError::ExecutionFailed(format!("无法创建临时密钥表：{e}")))?;
            let content = uat_lines.join("\n") + "\n";
            kf.write_all(content.as_bytes())
                .and_then(|_| kf.flush())
                .map_err(|e| TsharkError::ExecutionFailed(format!("无法写入临时密钥表：{e}")))?;
        }
        #[cfg(windows)]
        cmd.env("APPDATA", &cfg_root);
        #[cfg(not(windows))]
        cmd.env("XDG_CONFIG_HOME", &cfg_root);

        let staged_pcap = priv_dir.0.join("decrypted.pcap");

        cmd.arg("-w").arg(&staged_pcap);

        let output = discovery::run_command_with_timeout(
            &mut cmd,
            self.effective_timeout(DEFAULT_DECRYPT_TIMEOUT),
            "tshark wifi decrypt",
        )?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = if stderr.trim().is_empty() {
                format!("tshark 退出状态：{}", output.status)
            } else {
                format!("tshark 退出状态：{}：{}", output.status, stderr.trim())
            };
            return Err(TsharkError::ExecutionFailed(detail));
        }

        let staged_meta = std::fs::symlink_metadata(&staged_pcap)
            .map_err(|e| TsharkError::ExecutionFailed(format!("无法读取解密输出元数据：{e}")))?;
        if !staged_meta.file_type().is_file() || staged_meta.file_type().is_symlink() {
            return Err(TsharkError::ExecutionFailed(
                "安全拒绝：临时解密输出不是常规文件或为符号链接".to_string(),
            ));
        }
        let mut src_file = std::fs::File::open(&staged_pcap)
            .map_err(|e| TsharkError::ExecutionFailed(format!("无法打开临时解密输出：{e}")))?;
        let open_meta = src_file.metadata()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if open_meta.dev() != staged_meta.dev() || open_meta.ino() != staged_meta.ino() {
                return Err(TsharkError::ExecutionFailed(
                    "安全拒绝：临时解密输出文件在校验后发生替换".to_string(),
                ));
            }
        }
        if open_meta.len() < 24 {
            return Err(TsharkError::ExecutionFailed(
                "解密输出为空或缺少合法 PCAP/PCAPNG 文件头".to_string(),
            ));
        }
        {
            use std::io::{Read as _, Seek as _, SeekFrom};
            let mut magic = [0u8; 4];
            src_file.read_exact(&mut magic).map_err(|e| {
                TsharkError::ExecutionFailed(format!("读取解密输出文件头失败：{e}"))
            })?;
            let is_pcapng = magic == [0x0a, 0x0d, 0x0d, 0x0a];
            let is_pcap = matches!(
                magic,
                [0xd4, 0xc3, 0xb2, 0xa1]
                    | [0xa1, 0xb2, 0xc3, 0xd4]
                    | [0x4d, 0x3c, 0xb2, 0xa1]
                    | [0xa1, 0xb2, 0x3c, 0x4d]
            );
            if !is_pcap && !is_pcapng {
                return Err(TsharkError::ExecutionFailed(
                    "解密输出不是合法的 PCAP/PCAPNG 文件".to_string(),
                ));
            }
            if is_pcapng {
                if open_meta.len() < 28 {
                    return Err(TsharkError::ExecutionFailed(
                        "解密输出 PCAPNG SHB 头不完整（不足 28 字节）".to_string(),
                    ));
                }
                let mut shb = [0u8; 12];
                src_file.read_exact(&mut shb).map_err(|e| {
                    TsharkError::ExecutionFailed(format!("读取 PCAPNG SHB 头失败：{e}"))
                })?;
                let bom = [shb[4], shb[5], shb[6], shb[7]];
                if !matches!(bom, [0x1a, 0x2b, 0x3c, 0x4d] | [0x4d, 0x3c, 0x2b, 0x1a]) {
                    return Err(TsharkError::ExecutionFailed(
                        "解密输出 PCAPNG 字节序标记无效".to_string(),
                    ));
                }
            }
            src_file.seek(SeekFrom::Start(0))?;
        }

        // Re-check containment immediately before creating `out_pcap` to narrow the
        // parent-directory symlink replacement window (R2-08 / HM2-06).
        ensure_out_target_safe(capture, out_pcap)?;

        // Atomically create `out_pcap` without overwriting any existing file/link.
        // Only remove `out_pcap` if this call actually created it and copying fails.
        let mut out_opts = std::fs::OpenOptions::new();
        out_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            out_opts.mode(0o600);
        }
        let mut dst_file = out_opts
            .open(out_pcap)
            .map_err(|e| TsharkError::ExecutionFailed(format!("无法排他创建输出文件：{e}")))?;
        let copy_res = std::io::copy(&mut src_file, &mut dst_file).and_then(|_| {
            use std::io::Write as _;
            dst_file.flush()?;
            dst_file.sync_all()
        });
        drop(dst_file);
        if let Err(e) = copy_res {
            let _ = std::fs::remove_file(out_pcap);
            return Err(TsharkError::ExecutionFailed(format!(
                "写入解密输出文件失败：{e}"
            )));
        }
        Ok(())
    }

    /// Extract Bluetooth ATT rows via `tshark -T fields` for optional cross-enrichment.
    pub fn extract_bt_att_rows(
        &self,
        capture: &Path,
        limit: usize,
    ) -> Result<Vec<TsharkBtAttRow>, TsharkError> {
        self.extract_bt_att_rows_bounded(capture, limit)
            .map(|(rows, _)| rows)
    }

    /// Bounded variant returning `(rows, truncated)` while streaming stdout line-by-line.
    pub fn extract_bt_att_rows_bounded(
        &self,
        capture: &Path,
        limit: usize,
    ) -> Result<(Vec<TsharkBtAttRow>, bool), TsharkError> {
        let Some(handle_field) = self.resolve_field("bt_att_handle") else {
            return Err(TsharkError::FieldMissing("btatt.handle".to_string()));
        };
        if limit == 0 {
            return Ok((Vec::new(), false));
        }
        let opcode_field = self
            .resolve_field("bt_att_opcode")
            .unwrap_or("btatt.opcode");
        let value_field = self.resolve_field("bt_att_value").unwrap_or("btatt.value");
        let (stdout, line_truncated) = self.run_on_capture_limited(
            capture,
            &[
                "-Y",
                "btatt",
                "-T",
                "fields",
                "-E",
                "separator=/t",
                "-e",
                "frame.number",
                "-e",
                opcode_field,
                "-e",
                handle_field,
                "-e",
                value_field,
            ],
            Some(limit),
            self.effective_timeout(DEFAULT_FILTER_TIMEOUT),
        )?;

        let mut rows = Vec::new();
        let mut hit_cap = line_truncated;
        for line in stdout.lines() {
            if line.trim().is_empty() {
                continue;
            }
            if rows.len() >= limit {
                hit_cap = true;
                break;
            }
            let mut cols = line.split('\t');
            let Some(frame_str) = cols.next() else {
                continue;
            };
            let Ok(frame_number) = frame_str.trim().parse::<u32>() else {
                continue;
            };
            let opcode = cols.next().unwrap_or("").trim().to_string();
            let handle = cols.next().unwrap_or("").trim().to_string();
            let value_hex = cols.next().unwrap_or("").trim().to_string();
            if handle.is_empty() && value_hex.is_empty() {
                continue;
            }
            rows.push(TsharkBtAttRow {
                frame_number,
                opcode,
                handle,
                value_hex,
            });
        }
        Ok((rows, hit_cap))
    }

    /// Extract Bluetooth OBEX rows via `tshark -T fields` using resolved `obex.*` / `btobex.*` fields.
    pub fn extract_bt_obex_rows(
        &self,
        capture: &Path,
        limit: usize,
    ) -> Result<Vec<TsharkBtObexRow>, TsharkError> {
        self.extract_bt_obex_rows_bounded(capture, limit)
            .map(|(rows, _)| rows)
    }

    /// Bounded variant returning `(rows, truncated)` while streaming stdout line-by-line.
    pub fn extract_bt_obex_rows_bounded(
        &self,
        capture: &Path,
        limit: usize,
    ) -> Result<(Vec<TsharkBtObexRow>, bool), TsharkError> {
        let Some(opcode_field) = self.resolve_field("bt_obex_opcode") else {
            return Err(TsharkError::FieldMissing(
                "obex.opcode / btobex.opcode".to_string(),
            ));
        };
        if limit == 0 {
            return Ok((Vec::new(), false));
        }
        let display_filter = if opcode_field.starts_with("btobex.") {
            "btobex"
        } else {
            "obex"
        };
        let mut args: Vec<&str> = vec![
            "-Y",
            display_filter,
            "-T",
            "fields",
            "-E",
            "separator=/t",
            "-e",
            "frame.number",
            "-e",
            opcode_field,
        ];
        let name_field = self.resolve_field("bt_obex_name");
        let type_field = self.resolve_field("bt_obex_type");
        let hdr_field = self.resolve_field("bt_obex_header_id");
        if let Some(f) = name_field {
            args.push("-e");
            args.push(f);
        }
        if let Some(f) = type_field {
            args.push("-e");
            args.push(f);
        }
        if let Some(f) = hdr_field {
            args.push("-e");
            args.push(f);
        }

        let (stdout, line_truncated) = self.run_on_capture_limited(
            capture,
            &args,
            Some(limit),
            self.effective_timeout(DEFAULT_FILTER_TIMEOUT),
        )?;

        let mut rows = Vec::new();
        let mut hit_cap = line_truncated;
        for line in stdout.lines() {
            if line.trim().is_empty() {
                continue;
            }
            if rows.len() >= limit {
                hit_cap = true;
                break;
            }
            let mut cols = line.split('\t');
            let Some(frame_str) = cols.next() else {
                continue;
            };
            let Ok(frame_number) = frame_str.trim().parse::<u32>() else {
                continue;
            };
            let opcode = cols.next().unwrap_or("").trim().to_string();
            let name = if name_field.is_some() {
                cols.next().unwrap_or("").trim().to_string()
            } else {
                String::new()
            };
            let mime_type = if type_field.is_some() {
                cols.next().unwrap_or("").trim().to_string()
            } else {
                String::new()
            };
            let header_ids = if hdr_field.is_some() {
                cols.next().unwrap_or("").trim().to_string()
            } else {
                String::new()
            };
            rows.push(TsharkBtObexRow {
                frame_number,
                opcode,
                name,
                mime_type,
                header_ids,
            });
        }
        Ok((rows, hit_cap))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TsharkVersion;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn dummy_bridge() -> TsharkBridge {
        TsharkBridge {
            status: TsharkStatus::Available(TsharkInfo {
                path: PathBuf::from("nonexistent-tshark-for-target-check"),
                version: TsharkVersion {
                    major: 4,
                    minor: 0,
                    patch: 0,
                    raw: "TShark (Wireshark) 4.0.0".to_string(),
                },
                field_count: 0,
            }),
            fields: FieldMap::default(),
            timeout_secs: None,
        }
    }

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "futilewire_tshark_{tag}_{}_{}",
                std::process::id(),
                n
            ));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn setup_capture() -> (TempDir, PathBuf, PathBuf) {
        let root = TempDir::new("bridge_root");
        let cap_dir = root.path.join("capture");
        let out_dir = root.path.join("output");
        std::fs::create_dir_all(&cap_dir).expect("create capture dir");
        std::fs::create_dir_all(&out_dir).expect("create out dir");
        let capture = cap_dir.join("sample.pcap");
        std::fs::write(&capture, b"original-capture-bytes").expect("write capture");
        (root, capture, out_dir)
    }

    #[test]
    fn decrypt_rejects_existing_regular_target() {
        let (_root, capture, out_dir) = setup_capture();
        let target = out_dir.join("existing.pcap");
        std::fs::write(&target, b"existing").expect("write existing target");
        let err = dummy_bridge()
            .decrypt_wifi_to_pcap(&capture, &target, &[])
            .expect_err("existing target must be rejected");
        assert!(err.to_string().contains("拒绝覆盖"), "err={err}");
        assert_eq!(
            std::fs::read(&target).expect("target stays intact"),
            b"existing"
        );
    }

    #[test]
    fn decrypt_rejects_hard_link_target() {
        let (_root, capture, out_dir) = setup_capture();
        let target = out_dir.join("hardlink.pcap");
        std::fs::hard_link(&capture, &target).expect("create hard link");
        let err = dummy_bridge()
            .decrypt_wifi_to_pcap(&capture, &target, &[])
            .expect_err("hard link target must be rejected");
        assert!(err.to_string().contains("拒绝"), "err={err}");
        assert_eq!(
            std::fs::read(&capture).expect("capture stays intact"),
            b"original-capture-bytes"
        );
    }

    #[test]
    fn decrypt_rejects_symlink_and_directory_target() {
        let (_root, capture, out_dir) = setup_capture();
        let dir_target = out_dir.join("existing_dir");
        std::fs::create_dir_all(&dir_target).expect("create target dir");
        let err = dummy_bridge()
            .decrypt_wifi_to_pcap(&capture, &dir_target, &[])
            .expect_err("directory target must be rejected");
        assert!(err.to_string().contains("目录"), "err={err}");

        let link_target = out_dir.join("symlink.pcap");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&capture, &link_target).expect("create symlink");
            let err = dummy_bridge()
                .decrypt_wifi_to_pcap(&capture, &link_target, &[])
                .expect_err("symlink target must be rejected");
            assert!(err.to_string().contains("符号链接"), "err={err}");
        }
        #[cfg(windows)]
        {
            if std::os::windows::fs::symlink_file(&capture, &link_target).is_ok() {
                let err = dummy_bridge()
                    .decrypt_wifi_to_pcap(&capture, &link_target, &[])
                    .expect_err("symlink target must be rejected");
                assert!(err.to_string().contains("符号链接"), "err={err}");
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = link_target;
        }
    }

    #[test]
    fn decrypt_rejects_target_inside_capture_directory_tree() {
        let (_root, capture, out_dir) = setup_capture();
        let cap_dir = capture.parent().expect("capture parent");
        let nested = cap_dir.join("nested");
        std::fs::create_dir_all(&nested).expect("create nested dir");
        for target in [
            capture.clone(),
            cap_dir.join("new.pcap"),
            nested.join("deep.pcap"),
        ] {
            let err = dummy_bridge()
                .decrypt_wifi_to_pcap(&capture, &target, &[])
                .expect_err("target inside capture tree must be rejected");
            assert!(err.to_string().contains("安全拒绝"), "err={err}");
        }
        let outside = out_dir.join("ok.pcap");
        let res = dummy_bridge().decrypt_wifi_to_pcap(&capture, &outside, &[]);
        // Target validation passes; empty wpa list is the next rejection.
        let err = res.expect_err("empty wpa list rejected after target check");
        assert!(err.to_string().contains("wpa-pwd"), "err={err}");
    }
}
