//! Controlled handoff bundle export (Interface B) and optional external tool
//! launch preparation (Interface C).
//!
//! Safety guarantees:
//! - Interface B refuses writing inside the capture directory tree, refuses
//!   symlink/Windows reparse-point ancestors and targets, refuses overwriting
//!   existing directories or files, exports artifacts under content-addressed
//!   safe names (`<sha256>.<safe_ext>`), sets exported files read-only, writes
//!   atomically via temp file + `hard_link` (`Unsupported`-only `rename`), and
//!   cleans up temporary files/directory on error or cancel.
//! - Interface C is default-empty, validates that `exe_path` is absolute and a
//!   real regular non-symlink/non-reparse file with no control chars, substitutes
//!   `{handoff_dir}` / `{path}` per-element into `argv: Vec<String>`, and NEVER
//!   constructs shell command strings or invokes `cmd`/`sh`.

use std::collections::HashSet;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::CoreError;
use crate::evidence::Redactor;
use crate::extract::{ExtractedArtifact, is_dangerous_extension, try_is_inside_capture_tree};
use crate::intel::{StorylineReport, render_storyline_markdown};
use crate::ioc::IocMatchReport;
use crate::model::{CaptureIndex, sanitize_terminal_inline};

/// Maximum artifacts included in one handoff bundle.
pub const MAX_HANDOFF_ARTIFACTS: usize = 4_096;
/// Maximum single artifact bytes exported in one handoff bundle (64 MiB).
pub const MAX_HANDOFF_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;
/// Maximum cumulative artifact bytes exported in one handoff bundle (512 MiB).
pub const MAX_HANDOFF_TOTAL_BYTES: usize = 512 * 1024 * 1024;
/// Maximum configured external tools (Interface C).
pub const MAX_EXTERNAL_TOOLS: usize = 16;
/// Maximum template argument elements per external tool.
pub const MAX_EXTERNAL_TOOL_ARGS: usize = 32;
/// Maximum byte length of any external tool string field.
pub const MAX_EXTERNAL_TOOL_STR_LEN: usize = 1024;
/// Current handoff manifest schema version.
pub const HANDOFF_MANIFEST_VERSION: &str = "1.0";

static HANDOFF_TMP_SERIAL: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Shared filesystem safety helpers
// ---------------------------------------------------------------------------

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        meta.file_type().is_symlink() || (meta.file_attributes() & 0x0400) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn set_file_handle_readonly(file: &File) -> Result<(), CoreError> {
    let mut perms = file.metadata()?.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        perms.set_mode(0o400);
    }
    #[cfg(not(unix))]
    {
        perms.set_readonly(true);
    }
    file.set_permissions(perms)?;
    Ok(())
}

#[cfg(windows)]
fn set_path_readonly_no_follow(path: &Path) -> Result<(), CoreError> {
    let link_meta = std::fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&link_meta) || !link_meta.file_type().is_file() {
        return Err(CoreError::Malformed(format!(
            "安全拒绝：目标不是普通非符号链接文件：{}",
            path.display()
        )));
    }
    let mut opts = OpenOptions::new();
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.access_mode(FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    let file_meta = file.metadata()?;
    if is_symlink_or_reparse(&file_meta) || !file_meta.file_type().is_file() {
        return Err(CoreError::Malformed(format!(
            "安全拒绝：目标打开后不是普通非符号链接文件：{}",
            path.display()
        )));
    }
    set_file_handle_readonly(&file)
}

fn clear_readonly_for_cleanup(path: &Path) {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && !is_symlink_or_reparse(&meta)
        && meta.file_type().is_file()
    {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                perms.set_mode(0o600);
            }
            #[cfg(not(unix))]
            {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
            }
            let _ = std::fs::set_permissions(path, perms);
        }
    }
}

struct HandoffDirGuard {
    dir: PathBuf,
    created_files: Vec<PathBuf>,
    committed: bool,
}

impl Drop for HandoffDirGuard {
    fn drop(&mut self) {
        if !self.committed {
            for f in self.created_files.iter().rev() {
                clear_readonly_for_cleanup(f);
                let _ = std::fs::remove_file(f);
            }
            let art_dir = self.dir.join("artifacts");
            let _ = std::fs::remove_dir(&art_dir);
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            clear_readonly_for_cleanup(&self.path);
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn write_handoff_file_atomic(
    dir: &Path,
    file_name: &str,
    bytes: &[u8],
    guard: &mut HandoffDirGuard,
) -> Result<(PathBuf, String), CoreError> {
    let dest = dir.join(file_name);
    let serial = HANDOFF_TMP_SERIAL.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(
        ".fw_handoff.tmp.{}.{}.{}",
        std::process::id(),
        file_name.len(),
        serial
    ));
    let mut tmp_guard = TempFileGuard::new(tmp.clone());
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    let write_res = file
        .write_all(bytes)
        .and_then(|_| file.flush())
        .and_then(|_| file.sync_all());
    if let Err(err) = write_res {
        drop(file);
        return Err(err.into());
    }
    #[cfg(unix)]
    set_file_handle_readonly(&file)?;
    drop(file);

    crate::fs_safe::commit_temp_file_no_overwrite(&tmp, &dest).map_err(|err| {
        if err.kind() == io::ErrorKind::AlreadyExists {
            CoreError::Malformed(format!("安全拒绝：交接目标文件已存在：{}", dest.display()))
        } else {
            err.into()
        }
    })?;
    tmp_guard.disarm();
    #[cfg(windows)]
    if let Err(err) = set_path_readonly_no_follow(&dest) {
        clear_readonly_for_cleanup(&dest);
        let _ = std::fs::remove_file(&dest);
        return Err(err);
    }
    guard.created_files.push(dest.clone());
    let sha = hex::encode(Sha256::digest(bytes));
    Ok((dest, sha))
}

fn safe_artifact_ext(detected_ext: &str) -> String {
    let cleaned: String = detected_ext
        .trim()
        .trim_start_matches('.')
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(16)
        .collect::<String>()
        .to_ascii_lowercase();
    if cleaned.is_empty() || is_dangerous_extension(&format!("a.{cleaned}")) {
        "bin".to_string()
    } else {
        cleaned
    }
}

enum QuarantineExportOutcome {
    Exported {
        sha256: String,
        bytes_written: usize,
    },
    Duplicate,
    NotFound,
    BudgetExceeded,
}

fn open_quarantined_candidate(
    quarantine_dir: &Path,
    expected_sha256: &str,
    safe_ext: &str,
) -> Result<Option<(PathBuf, File)>, CoreError> {
    if expected_sha256.len() != 64 || !expected_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoreError::InvalidArgument(format!(
            "隔离工件 SHA-256 非法：{expected_sha256}"
        )));
    }
    crate::fs_safe::validate_ancestors_real_dirs(quarantine_dir, "隔离区目录")?;
    match std::fs::symlink_metadata(quarantine_dir) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                return Err(CoreError::Malformed(format!(
                    "安全拒绝：隔离区目录是符号链接、重解析点或非目录：{}",
                    quarantine_dir.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    }
    let sha_low = expected_sha256.to_ascii_lowercase();
    let ext = if safe_ext.is_empty() { "bin" } else { safe_ext };
    let mut candidate_names = vec![format!("{sha_low}.{ext}")];
    if ext != "bin" {
        candidate_names.push(format!("{sha_low}.bin"));
    }
    for name in candidate_names {
        let candidate = quarantine_dir.join(name);
        match crate::fs_safe::open_readonly_regular_no_follow(
            &candidate,
            Some(MAX_HANDOFF_ARTIFACT_BYTES),
            "隔离产物",
        ) {
            Ok(file) => return Ok(Some((candidate, file))),
            Err(CoreError::Io(err)) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn export_quarantined_artifact_atomic(
    quarantine_dir: &Path,
    artifacts_dir: &Path,
    expected_sha256: &str,
    safe_ext: &str,
    already_exported: bool,
    max_total_remaining: usize,
    cancel: Option<&AtomicBool>,
    guard: &mut HandoffDirGuard,
) -> Result<QuarantineExportOutcome, CoreError> {
    let Some((candidate, mut src)) =
        open_quarantined_candidate(quarantine_dir, expected_sha256, safe_ext)?
    else {
        return Ok(QuarantineExportOutcome::NotFound);
    };
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];

    if already_exported {
        let mut copied = 0u64;
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(CoreError::Malformed("已取消交接包导出".to_string()));
            }
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let next = copied.saturating_add(n as u64);
            if next > MAX_HANDOFF_ARTIFACT_BYTES as u64 {
                return Err(CoreError::Malformed(format!(
                    "隔离产物文件过大，超过大小上限 {MAX_HANDOFF_ARTIFACT_BYTES} B：{}",
                    candidate.display()
                )));
            }
            hasher.update(&buf[..n]);
            copied = next;
        }
        let actual = hex::encode(hasher.finalize());
        if !actual.eq_ignore_ascii_case(expected_sha256) {
            return Err(CoreError::Malformed(format!(
                "安全拒绝：隔离产物 SHA-256 校验失败：{}",
                candidate.display()
            )));
        }
        return Ok(QuarantineExportOutcome::Duplicate);
    }

    if src.metadata()?.len() > max_total_remaining as u64 {
        return Ok(QuarantineExportOutcome::BudgetExceeded);
    }
    let sha_low = expected_sha256.to_ascii_lowercase();
    let rel_name = format!("{sha_low}.{safe_ext}");
    let dest = artifacts_dir.join(&rel_name);
    let serial = HANDOFF_TMP_SERIAL.fetch_add(1, Ordering::Relaxed);
    let tmp = artifacts_dir.join(format!(
        ".fw_handoff.tmp.{}.{}.{}",
        std::process::id(),
        rel_name.len(),
        serial
    ));
    let mut tmp_guard = TempFileGuard::new(tmp.clone());
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut dst = opts.open(&tmp)?;
    let mut copied = 0u64;
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(CoreError::Malformed("已取消交接包导出".to_string()));
        }
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let next = copied.saturating_add(n as u64);
        if next > MAX_HANDOFF_ARTIFACT_BYTES as u64 {
            return Err(CoreError::Malformed(format!(
                "隔离产物文件过大，超过大小上限 {MAX_HANDOFF_ARTIFACT_BYTES} B：{}",
                candidate.display()
            )));
        }
        if next > max_total_remaining as u64 {
            return Ok(QuarantineExportOutcome::BudgetExceeded);
        }
        hasher.update(&buf[..n]);
        dst.write_all(&buf[..n])?;
        copied = next;
    }
    let actual = hex::encode(hasher.finalize());
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        return Err(CoreError::Malformed(format!(
            "安全拒绝：隔离产物 SHA-256 校验失败：{}",
            candidate.display()
        )));
    }
    dst.flush()?;
    dst.sync_all()?;
    #[cfg(unix)]
    set_file_handle_readonly(&dst)?;
    drop(dst);

    crate::fs_safe::commit_temp_file_no_overwrite(&tmp, &dest).map_err(|err| {
        if err.kind() == io::ErrorKind::AlreadyExists {
            CoreError::Malformed(format!("安全拒绝：交接目标文件已存在：{}", dest.display()))
        } else {
            err.into()
        }
    })?;
    tmp_guard.disarm();
    #[cfg(windows)]
    if let Err(err) = set_path_readonly_no_follow(&dest) {
        clear_readonly_for_cleanup(&dest);
        let _ = std::fs::remove_file(&dest);
        return Err(err);
    }
    guard.created_files.push(dest);
    let bytes_written = usize::try_from(copied)
        .map_err(|_| CoreError::Malformed("隔离产物大小溢出".to_string()))?;
    Ok(QuarantineExportOutcome::Exported {
        sha256: actual,
        bytes_written,
    })
}

fn stream_sha256_verified_capture(
    index: &CaptureIndex,
    cancel: Option<&AtomicBool>,
) -> Result<String, CoreError> {
    let mut file = index.open_verified_capture_file().map_err(|err| {
        CoreError::Malformed(format!(
            "无法打开或校验原始抓包文件 {}：{err}",
            index.path.display()
        ))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(CoreError::Malformed("已取消交接包导出".to_string()));
        }
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn utc_iso8601_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

// ---------------------------------------------------------------------------
// Interface B: Controlled Handoff Bundle Export
// ---------------------------------------------------------------------------

/// Input snapshot passed to [`export_handoff_bundle_cancellable`].
pub struct HandoffInput<'a> {
    pub capture_path: &'a Path,
    pub index: &'a CaptureIndex,
    pub artifacts: &'a [ExtractedArtifact],
    pub storyline: Option<&'a StorylineReport>,
    pub ioc_report: Option<&'a IocMatchReport>,
    pub quarantine_dir: Option<&'a Path>,
    pub redact: bool,
    pub generated_at: Option<String>,
}

/// Metadata entry for one artifact in `handoff_manifest.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HandoffArtifactRecord {
    pub id: usize,
    pub filename: String,
    pub safe_rel_path: Option<String>,
    pub source: String,
    pub detected_mime: String,
    pub size: usize,
    pub sha256: String,
    pub md5: String,
    pub risks: Vec<String>,
    pub truncated: bool,
    pub ioc_matched: bool,
    pub exported: bool,
}

/// Compact summary of IOC/rule correlation embedded in `handoff_manifest.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HandoffIocSummary {
    pub loaded_files: Vec<String>,
    pub total_ioc_entries: usize,
    pub total_eve_alerts: usize,
    pub total_sigma_rules: usize,
    pub total_matches: usize,
    pub matched_endpoints: Vec<String>,
    pub matched_artifact_sha256s: Vec<String>,
    pub truncated: bool,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Structured manifest written to `handoff_manifest.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HandoffManifest {
    pub schema_version: String,
    pub generated_at: String,
    pub redacted: bool,
    pub capture_basename: String,
    pub capture_sha256: Option<String>,
    pub packet_count: u64,
    pub artifact_count: usize,
    pub exported_artifact_count: usize,
    pub skipped_artifact_count: usize,
    pub artifacts: Vec<HandoffArtifactRecord>,
    pub storyline_summary: Option<String>,
    pub storyline_event_count: usize,
    pub ioc_summary: Option<HandoffIocSummary>,
    pub redaction_count: usize,
    pub warnings: Vec<String>,
}

/// Report returned after successfully writing a handoff bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffBundleReport {
    pub out_dir: PathBuf,
    pub files: Vec<String>,
    pub exported_artifacts: usize,
    pub skipped_artifacts: usize,
    pub redacted: bool,
    pub redaction_count: usize,
    pub manifest_path: PathBuf,
    pub sha256sums_path: PathBuf,
    pub warnings: Vec<String>,
}

/// Export a controlled handoff bundle (Interface B) into a brand-new `out_dir`.
pub fn export_handoff_bundle_cancellable(
    input: &HandoffInput<'_>,
    out_dir: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<HandoffBundleReport, CoreError> {
    if out_dir.as_os_str().is_empty() {
        return Err(CoreError::InvalidArgument(
            "交接包输出目录不能为空".to_string(),
        ));
    }
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err(CoreError::Malformed("已取消交接包导出".to_string()));
    }
    if try_is_inside_capture_tree(input.capture_path, out_dir)?
        || (input.index.path != input.capture_path
            && try_is_inside_capture_tree(&input.index.path, out_dir)?)
    {
        return Err(CoreError::Malformed(
            "安全拒绝：交接包目录不能位于原抓包文件所在目录及其子目录内".to_string(),
        ));
    }
    crate::fs_safe::validate_ancestors_real_dirs(out_dir, "交接包输出目录")?;
    match std::fs::symlink_metadata(out_dir) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(CoreError::Malformed(format!(
                    "安全拒绝：交接包目标路径是符号链接或重解析点：{}",
                    out_dir.display()
                )));
            }
            return Err(CoreError::Malformed(format!(
                "安全拒绝：交接包目标目录已存在（禁止覆盖）：{}",
                out_dir.display()
            )));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    if let Some(parent) = out_dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                    return Err(CoreError::Malformed(format!(
                        "安全拒绝：父目录是符号链接、重解析点或非目录：{}",
                        parent.display()
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                std::fs::create_dir_all(parent)?;
                crate::fs_safe::validate_ancestors_real_dirs(out_dir, "交接包输出目录")?;
            }
            Err(err) => return Err(err.into()),
        }
        if try_is_inside_capture_tree(input.capture_path, out_dir)?
            || (input.index.path != input.capture_path
                && try_is_inside_capture_tree(&input.index.path, out_dir)?)
        {
            return Err(CoreError::Malformed(
                "安全拒绝：交接包目录不能位于原抓包文件所在目录及其子目录内".to_string(),
            ));
        }
    }

    let capture_sha256 = Some(stream_sha256_verified_capture(input.index, cancel)?);

    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut db = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        db.mode(0o700);
    }
    db.create(out_dir)?;
    let mut guard = HandoffDirGuard {
        dir: out_dir.to_path_buf(),
        created_files: Vec::new(),
        committed: false,
    };

    let artifacts_dir = out_dir.join("artifacts");
    db.create(&artifacts_dir)?;

    let mut redactor = input.redact.then(Redactor::new);
    let capture_basename = if let Some(ref mut r) = redactor {
        let base = r.redact_capture_path(input.capture_path);
        if input.index.path != input.capture_path {
            let _ = r.redact_capture_path(&input.index.path);
        }
        base
    } else {
        input
            .capture_path
            .file_name()
            .and_then(|n| n.to_str())
            .map(sanitize_terminal_inline)
            .unwrap_or_else(|| "capture".to_string())
    };

    let ioc_matched_shas: HashSet<String> = input
        .ioc_report
        .map(|r| {
            r.matched_artifact_sha256s
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();

    let mut warnings = Vec::new();
    let mut records = Vec::new();
    let mut checksums = Vec::new();
    let mut exported_blobs: HashSet<(String, String)> = HashSet::new();
    let mut total_bytes_written = 0usize;
    let mut exported_count = 0usize;
    let mut skipped_count = 0usize;
    let mut files = Vec::new();

    if input.artifacts.len() > MAX_HANDOFF_ARTIFACTS {
        warnings.push(format!(
            "提取产物数量 {} 超过上限 {MAX_HANDOFF_ARTIFACTS}，仅处理前 {MAX_HANDOFF_ARTIFACTS} 项",
            input.artifacts.len()
        ));
    }

    for art in input.artifacts.iter().take(MAX_HANDOFF_ARTIFACTS) {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(CoreError::Malformed("已取消交接包导出".to_string()));
        }
        let sha_low = art.sha256.to_ascii_lowercase();
        let mut manifest_sha = sha_low.clone();
        let ioc_matched = !sha_low.is_empty() && ioc_matched_shas.contains(&sha_low);
        let safe_ext = safe_artifact_ext(&art.detected_ext);
        let expected_sha_valid =
            sha_low.len() == 64 && sha_low.bytes().all(|b| b.is_ascii_hexdigit());

        let mut exported = false;
        let mut safe_rel_path = None;

        if art.content_retained && !art.data.is_empty() {
            if art.data.len() <= MAX_HANDOFF_ARTIFACT_BYTES {
                // Borrow retained inline bytes directly and verify the actual
                // content hash before allowing content-addressed dedup.
                let bytes = art.data.as_slice();
                let actual_sha = hex::encode(Sha256::digest(bytes));
                let valid_sha = if expected_sha_valid {
                    if actual_sha.eq_ignore_ascii_case(&sha_low) {
                        sha_low.clone()
                    } else {
                        warnings.push(format!("跳过工件 #{}（SHA-256 与字节内容不一致）", art.id));
                        String::new()
                    }
                } else {
                    manifest_sha = actual_sha.clone();
                    actual_sha
                };
                if valid_sha.is_empty() {
                    skipped_count += 1;
                } else {
                    let key = (valid_sha.clone(), safe_ext.clone());
                    let rel_name = format!("{valid_sha}.{safe_ext}");
                    let rel_posix = format!("artifacts/{rel_name}");
                    if exported_blobs.contains(&key) {
                        exported = true;
                        safe_rel_path = Some(rel_posix);
                        exported_count += 1;
                    } else if bytes.len()
                        <= MAX_HANDOFF_TOTAL_BYTES.saturating_sub(total_bytes_written)
                    {
                        let (_, written_sha) = write_handoff_file_atomic(
                            &artifacts_dir,
                            &rel_name,
                            bytes,
                            &mut guard,
                        )?;
                        total_bytes_written = total_bytes_written.saturating_add(bytes.len());
                        exported_blobs.insert(key);
                        checksums.push(format!("{written_sha}  {rel_posix}"));
                        files.push(rel_posix.clone());
                        exported = true;
                        safe_rel_path = Some(rel_posix);
                        exported_count += 1;
                    } else {
                        warnings.push(format!(
                            "达到交接包总字节上限 {MAX_HANDOFF_TOTAL_BYTES} B，跳过工件 #{}",
                            art.id
                        ));
                        skipped_count += 1;
                    }
                }
            } else {
                skipped_count += 1;
            }
        } else if let Some(qdir) = input.quarantine_dir {
            if total_bytes_written >= MAX_HANDOFF_TOTAL_BYTES {
                // Stop reading/hashing remaining quarantined artifacts once the
                // bundle byte budget is exhausted.
                warnings.push(format!(
                    "达到交接包总字节上限 {MAX_HANDOFF_TOTAL_BYTES} B，跳过工件 #{}",
                    art.id
                ));
                skipped_count += 1;
            } else {
                let already_exported = expected_sha_valid
                    && exported_blobs.contains(&(sha_low.clone(), safe_ext.clone()));
                let remaining_budget = MAX_HANDOFF_TOTAL_BYTES.saturating_sub(total_bytes_written);
                match export_quarantined_artifact_atomic(
                    qdir,
                    &artifacts_dir,
                    &sha_low,
                    &safe_ext,
                    already_exported,
                    remaining_budget,
                    cancel,
                    &mut guard,
                ) {
                    Ok(QuarantineExportOutcome::Exported {
                        sha256,
                        bytes_written,
                    }) => {
                        let rel_name = format!("{sha256}.{safe_ext}");
                        let rel_posix = format!("artifacts/{rel_name}");
                        total_bytes_written = total_bytes_written.saturating_add(bytes_written);
                        exported_blobs.insert((sha256.clone(), safe_ext.clone()));
                        manifest_sha = sha256.clone();
                        checksums.push(format!("{sha256}  {rel_posix}"));
                        files.push(rel_posix.clone());
                        exported = true;
                        safe_rel_path = Some(rel_posix);
                        exported_count += 1;
                    }
                    Ok(QuarantineExportOutcome::Duplicate) => {
                        let rel_name = format!("{sha_low}.{safe_ext}");
                        let rel_posix = format!("artifacts/{rel_name}");
                        exported = true;
                        safe_rel_path = Some(rel_posix);
                        exported_count += 1;
                    }
                    Ok(QuarantineExportOutcome::NotFound) => {
                        skipped_count += 1;
                    }
                    Ok(QuarantineExportOutcome::BudgetExceeded) => {
                        warnings.push(format!(
                            "达到交接包总字节上限 {MAX_HANDOFF_TOTAL_BYTES} B，跳过工件 #{}",
                            art.id
                        ));
                        skipped_count += 1;
                    }
                    Err(err) => {
                        warnings.push(format!("跳过工件 #{}（读取隔离文件失败：{err}）", art.id));
                        skipped_count += 1;
                    }
                }
            }
        } else {
            skipped_count += 1;
        }

        let display_name = if let Some(ref mut r) = redactor {
            r.redact_text(&sanitize_terminal_inline(&art.filename))
        } else {
            sanitize_terminal_inline(&art.filename)
        };

        records.push(HandoffArtifactRecord {
            id: art.id,
            filename: display_name,
            safe_rel_path,
            source: format!("{:?}", art.source),
            detected_mime: art.detected_mime.clone(),
            size: art.size,
            sha256: manifest_sha,
            md5: art.md5.to_ascii_lowercase(),
            risks: art.risks.iter().map(|r| format!("{r:?}")).collect(),
            truncated: art.truncated,
            ioc_matched,
            exported,
        });
    }

    // Optional storyline.md
    let storyline_summary = if let Some(sl) = input.storyline {
        let mut md = render_storyline_markdown(sl);
        let summary_text = if let Some(ref mut r) = redactor {
            md = r.redact_text(&md);
            r.redact_text(&sl.summary)
        } else {
            sl.summary.clone()
        };
        let (_, sha) =
            write_handoff_file_atomic(out_dir, "storyline.md", md.as_bytes(), &mut guard)?;
        checksums.push(format!("{sha}  storyline.md"));
        files.push("storyline.md".to_string());
        Some(summary_text)
    } else {
        None
    };

    let mut rule_file_redactions: Vec<(String, String)> = Vec::new();
    let ioc_summary = input.ioc_report.map(|rep| {
        let (matched_endpoints, loaded_files, ioc_warnings) = if let Some(ref mut r) = redactor {
            let eps = rep
                .matched_endpoints
                .iter()
                .map(|ip| r.redact_host_exact(ip))
                .collect();
            let files: Vec<String> = rep
                .loaded_files
                .iter()
                .enumerate()
                .map(|(i, f)| {
                    let placeholder = format!("[RULE_FILE-{:03}]", i + 1);
                    if !f.is_empty() {
                        rule_file_redactions.push((f.clone(), placeholder.clone()));
                    }
                    placeholder
                })
                .collect();
            let warns: Vec<String> = rep
                .warnings
                .iter()
                .map(|w| {
                    let mut s = r.redact_text(w);
                    for (raw, rep_lbl) in &rule_file_redactions {
                        s = s.replace(raw, rep_lbl);
                    }
                    s
                })
                .collect();
            (eps, files, warns)
        } else {
            (
                rep.matched_endpoints.clone(),
                rep.loaded_files.clone(),
                rep.warnings.clone(),
            )
        };
        HandoffIocSummary {
            loaded_files,
            total_ioc_entries: rep.total_ioc_entries,
            total_eve_alerts: rep.total_eve_alerts,
            total_sigma_rules: rep.total_sigma_rules,
            total_matches: rep.total_matches,
            matched_endpoints,
            matched_artifact_sha256s: rep.matched_artifact_sha256s.clone(),
            truncated: rep.truncated,
            warnings: ioc_warnings,
        }
    });

    if let Some(ref mut r) = redactor {
        for w in &mut warnings {
            let mut s = r.redact_text(w);
            for (raw, rep_lbl) in &rule_file_redactions {
                s = s.replace(raw, rep_lbl);
            }
            *w = s;
        }
    }

    let redaction_count = redactor.as_ref().map(|r| r.redaction_count()).unwrap_or(0);
    let manifest = HandoffManifest {
        schema_version: HANDOFF_MANIFEST_VERSION.to_string(),
        generated_at: input.generated_at.clone().unwrap_or_else(utc_iso8601_now),
        redacted: input.redact,
        capture_basename,
        capture_sha256,
        packet_count: input.index.stats.packet_count,
        artifact_count: records.len(),
        exported_artifact_count: exported_count,
        skipped_artifact_count: skipped_count,
        artifacts: records,
        storyline_summary,
        storyline_event_count: input.storyline.map(|s| s.events.len()).unwrap_or(0),
        ioc_summary,
        redaction_count,
        warnings: warnings.clone(),
    };

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| CoreError::Malformed(format!("序列化 handoff_manifest.json 失败：{e}")))?;
    let (manifest_path, manifest_sha) = write_handoff_file_atomic(
        out_dir,
        "handoff_manifest.json",
        &manifest_bytes,
        &mut guard,
    )?;
    checksums.push(format!("{manifest_sha}  handoff_manifest.json"));
    files.push("handoff_manifest.json".to_string());

    checksums.sort();
    let sums_content = format!("{}\n", checksums.join("\n"));
    let (sha256sums_path, _) = write_handoff_file_atomic(
        out_dir,
        "SHA256SUMS.txt",
        sums_content.as_bytes(),
        &mut guard,
    )?;
    files.push("SHA256SUMS.txt".to_string());

    guard.committed = true;
    Ok(HandoffBundleReport {
        out_dir: out_dir.to_path_buf(),
        files,
        exported_artifacts: exported_count,
        skipped_artifacts: skipped_count,
        redacted: input.redact,
        redaction_count,
        manifest_path,
        sha256sums_path,
        warnings,
    })
}

// ---------------------------------------------------------------------------
// Interface C: Optional External Tool Configuration & Safe Argv Builder
// ---------------------------------------------------------------------------

/// User-configured optional external forensic/analysis tool (Interface C).
/// Always defaults to an empty list; never invokes a shell.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalToolConfig {
    pub name: String,
    pub exe_path: String,
    #[serde(default)]
    pub args_template: Vec<String>,
}

/// Validated, shell-free external tool launch specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedExternalLaunch {
    pub name: String,
    pub exe_path: PathBuf,
    pub argv: Vec<String>,
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

fn has_windows_batch_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("bat") || e.eq_ignore_ascii_case("cmd"))
}

/// Re-validate an external tool executable path immediately before spawning.
///
/// Enforces absolute path, no control characters, non-symlink/reparse ancestors,
/// regular non-symlink/reparse target file, and rejects `.bat`/`.cmd` on Windows
/// (since `std::process::Command` implicitly invokes `cmd.exe` for batch files).
pub fn revalidate_external_tool_exe(exe_path: &Path) -> Result<(), CoreError> {
    let exe_str = exe_path.to_string_lossy();
    if exe_str.is_empty()
        || exe_str.len() > MAX_EXTERNAL_TOOL_STR_LEN
        || has_control_chars(&exe_str)
    {
        return Err(CoreError::InvalidArgument(
            "外部工具路径不能为空、超长或包含控制字符".to_string(),
        ));
    }
    if !exe_path.is_absolute() {
        return Err(CoreError::InvalidArgument(format!(
            "安全拒绝：外部工具路径必须为绝对路径：{exe_str}"
        )));
    }
    #[cfg(windows)]
    if has_windows_batch_ext(exe_path) {
        return Err(CoreError::InvalidArgument(format!(
            "安全拒绝：Windows 下禁止启动 .bat/.cmd 批处理脚本（防隐式 cmd.exe 调用）：{exe_str}"
        )));
    }
    let _ = has_windows_batch_ext;
    crate::fs_safe::validate_ancestors_real_dirs(exe_path, "外部工具路径")?;
    let meta = std::fs::symlink_metadata(exe_path)
        .map_err(|_| CoreError::InvalidArgument(format!("外部工具不存在或无法访问：{exe_str}")))?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err(CoreError::InvalidArgument(format!(
            "安全拒绝：外部工具路径必须是普通非符号链接文件：{exe_str}"
        )));
    }
    Ok(())
}

fn substitute_tool_arg(
    raw_arg: &str,
    handoff_dir: Option<&Path>,
    target_file: Option<&Path>,
) -> Result<String, CoreError> {
    const P_HANDOFF: &str = "{handoff_dir}";
    const P_PATH: &str = "{path}";
    let mut out = String::with_capacity(raw_arg.len());
    let mut rest = raw_arg;
    while !rest.is_empty() {
        let next_h = rest.find(P_HANDOFF);
        let next_p = rest.find(P_PATH);
        let chosen = match (next_h, next_p) {
            (Some(a), Some(b)) if a <= b => Some((a, P_HANDOFF)),
            (Some(_), Some(b)) => Some((b, P_PATH)),
            (Some(a), None) => Some((a, P_HANDOFF)),
            (None, Some(b)) => Some((b, P_PATH)),
            (None, None) => None,
        };
        let Some((pos, token)) = chosen else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..pos]);
        if token == P_HANDOFF {
            let hd = handoff_dir.ok_or_else(|| {
                CoreError::InvalidArgument(
                    "参数模板包含 {handoff_dir}，但尚未提供交接目录".to_string(),
                )
            })?;
            let hd_str = hd.to_string_lossy();
            if has_control_chars(&hd_str) {
                return Err(CoreError::InvalidArgument(
                    "交接目录路径包含非法控制字符".to_string(),
                ));
            }
            out.push_str(&hd_str);
        } else {
            let tf = target_file.ok_or_else(|| {
                CoreError::InvalidArgument("参数模板包含 {path}，但尚未提供目标文件".to_string())
            })?;
            let tf_str = tf.to_string_lossy();
            if has_control_chars(&tf_str) {
                return Err(CoreError::InvalidArgument(
                    "目标文件路径包含非法控制字符".to_string(),
                ));
            }
            out.push_str(&tf_str);
        }
        rest = &rest[pos + token.len()..];
    }
    Ok(out)
}

/// Normalize, filter invalid entries, and cap a user-supplied external tool list.
pub fn normalize_external_tools(tools: &[ExternalToolConfig]) -> Vec<ExternalToolConfig> {
    let mut out = Vec::new();
    for t in tools {
        if out.len() >= MAX_EXTERNAL_TOOLS {
            break;
        }
        let name = t.name.trim();
        let exe = t.exe_path.trim();
        if name.is_empty()
            || exe.is_empty()
            || name.len() > MAX_EXTERNAL_TOOL_STR_LEN
            || exe.len() > MAX_EXTERNAL_TOOL_STR_LEN
            || has_control_chars(name)
            || has_control_chars(exe)
            || !Path::new(exe).is_absolute()
        {
            continue;
        }
        let args_template: Vec<String> = t
            .args_template
            .iter()
            .filter(|a| a.len() <= MAX_EXTERNAL_TOOL_STR_LEN && !has_control_chars(a))
            .take(MAX_EXTERNAL_TOOL_ARGS)
            .cloned()
            .collect();
        out.push(ExternalToolConfig {
            name: name.to_string(),
            exe_path: exe.to_string(),
            args_template,
        });
    }
    out
}

/// Validate an [`ExternalToolConfig`] and build a shell-free argument vector.
///
/// Rejects relative paths, control characters, missing executables, symlinks,
/// and Windows reparse points. Substitutes `{handoff_dir}` and `{path}` strictly
/// per-element in `argv` in a single left-to-right pass.
pub fn prepare_external_tool_launch(
    tool: &ExternalToolConfig,
    handoff_dir: Option<&Path>,
    target_file: Option<&Path>,
) -> Result<PreparedExternalLaunch, CoreError> {
    let name = tool.name.trim();
    if name.is_empty() || name.len() > MAX_EXTERNAL_TOOL_STR_LEN || has_control_chars(name) {
        return Err(CoreError::InvalidArgument(
            "外部工具名称不能为空且不能包含控制字符".to_string(),
        ));
    }
    let exe_str = tool.exe_path.trim();
    if exe_str.is_empty() || exe_str.len() > MAX_EXTERNAL_TOOL_STR_LEN || has_control_chars(exe_str)
    {
        return Err(CoreError::InvalidArgument(
            "外部工具路径不能为空且不能包含控制字符".to_string(),
        ));
    }
    let exe_path = Path::new(exe_str);
    revalidate_external_tool_exe(exe_path)?;
    if tool.args_template.len() > MAX_EXTERNAL_TOOL_ARGS {
        return Err(CoreError::InvalidArgument(format!(
            "外部工具参数数量超过上限 {MAX_EXTERNAL_TOOL_ARGS}"
        )));
    }

    let mut argv = Vec::with_capacity(tool.args_template.len());
    for raw_arg in &tool.args_template {
        if raw_arg.len() > MAX_EXTERNAL_TOOL_STR_LEN || has_control_chars(raw_arg) {
            return Err(CoreError::InvalidArgument(
                "外部工具参数模板包含控制字符或超过长度上限".to_string(),
            ));
        }
        argv.push(substitute_tool_arg(raw_arg, handoff_dir, target_file)?);
    }

    Ok(PreparedExternalLaunch {
        name: name.to_string(),
        exe_path: exe_path.to_path_buf(),
        argv,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extract::{ArtifactRisk, ArtifactSource};
    use crate::model::{CaptureFormat, CaptureStats};
    use std::collections::HashMap;

    fn mk_tmp(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fw_handoff_test_{}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
            label
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn mk_dummy_index(path: PathBuf) -> CaptureIndex {
        CaptureIndex {
            path,
            format: CaptureFormat::Pcap,
            base_ts_us: 0,
            dir_b2a: Vec::new(),
            stream_packets: Vec::new(),
            ts_missing: Vec::new(),
            reassembled_frags: HashMap::new(),
            non_stream_endpoints: HashMap::new(),
            tcp_flags_per_pkt: Vec::new(),
            btsnoop_datalink: 0,
            btsnoop_flags: Vec::new(),
            max_global_bytes: 64 * 1024 * 1024,
            packets: Vec::new(),
            meta: HashMap::new(),
            streams: Vec::new(),
            secrets: Vec::new(),
            stats: CaptureStats {
                packet_count: 5,
                ..Default::default()
            },
            capture_identity: None,
        }
    }

    #[test]
    fn exports_handoff_bundle_safely_and_refuses_capture_tree_or_overwrite() {
        let cap_dir = mk_tmp("cap");
        let cap_file = cap_dir.join("sample.pcap");
        std::fs::write(&cap_file, b"synthetic-pcap-bytes").unwrap();
        let out_parent = mk_tmp("out");
        let out_dir = out_parent.join("bundle");

        let payload = b"echo benign";
        let sha = hex::encode(Sha256::digest(payload));
        let md5 = hex::encode(md5::Md5::digest(payload));
        let art = ExtractedArtifact {
            id: 0,
            parent_id: None,
            stream_id: 0,
            source: ArtifactSource::HttpResponse,
            filename: "dropper.exe".to_string(),
            declared_mime: "application/octet-stream".to_string(),
            detected_mime: "text/plain".to_string(),
            detected_ext: "exe".to_string(), // must be downgraded to .bin!
            size: payload.len(),
            sha256: sha.clone(),
            md5,
            entropy: 3.1,
            risks: vec![ArtifactRisk::Executable],
            notes: Vec::new(),
            tail_offset: None,
            truncated: false,
            content_retained: true,
            data: payload.to_vec(),
        };
        let index = mk_dummy_index(cap_file.clone());
        let input = HandoffInput {
            capture_path: &cap_file,
            index: &index,
            artifacts: &[art],
            storyline: None,
            ioc_report: None,
            quarantine_dir: None,
            redact: false,
            generated_at: Some("2026-01-01T00:00:00Z".to_string()),
        };

        // Must refuse writing inside capture tree.
        assert!(export_handoff_bundle_cancellable(&input, &cap_dir.join("sub"), None).is_err());

        // Safe export succeeds and downgrades dangerous ext to .bin.
        let rep = export_handoff_bundle_cancellable(&input, &out_dir, None).expect("export ok");
        assert_eq!(rep.exported_artifacts, 1);
        assert!(
            out_dir
                .join("artifacts")
                .join(format!("{sha}.bin"))
                .is_file()
        );
        assert!(rep.manifest_path.is_file());
        assert!(rep.sha256sums_path.is_file());
        let sums = std::fs::read_to_string(&rep.sha256sums_path).unwrap();
        assert!(sums.contains(&format!("artifacts/{sha}.bin")));
        assert!(sums.contains("handoff_manifest.json"));

        // Must refuse overwriting existing directory.
        assert!(export_handoff_bundle_cancellable(&input, &out_dir, None).is_err());

        clear_readonly_for_cleanup(&out_dir.join("artifacts").join(format!("{sha}.bin")));
        clear_readonly_for_cleanup(&rep.manifest_path);
        clear_readonly_for_cleanup(&rep.sha256sums_path);
        let _ = std::fs::remove_dir_all(&cap_dir);
        let _ = std::fs::remove_dir_all(&out_parent);
    }

    #[test]
    fn prepare_external_tool_launch_validates_strictly_without_shell() {
        let dir = mk_tmp("ext_tool");
        let fake_exe = dir.join("tool.bin");
        std::fs::write(&fake_exe, b"binary").unwrap();
        let handoff = dir.join("handoff");
        std::fs::create_dir(&handoff).unwrap();

        let ok_tool = ExternalToolConfig {
            name: "DemoTool".to_string(),
            exe_path: fake_exe.to_string_lossy().to_string(),
            args_template: vec!["--dir".to_string(), "{handoff_dir}".to_string()],
        };
        let prepared = prepare_external_tool_launch(&ok_tool, Some(&handoff), None)
            .expect("valid tool launch");
        assert_eq!(prepared.exe_path, fake_exe);
        assert_eq!(
            prepared.argv,
            vec!["--dir".to_string(), handoff.to_string_lossy().to_string()]
        );

        // Relative path rejected.
        let rel_tool = ExternalToolConfig {
            name: "Rel".to_string(),
            exe_path: "tool.bin".to_string(),
            args_template: Vec::new(),
        };
        assert!(prepare_external_tool_launch(&rel_tool, None, None).is_err());

        // Control chars rejected.
        let ctrl_tool = ExternalToolConfig {
            name: "Bad".to_string(),
            exe_path: fake_exe.to_string_lossy().to_string(),
            args_template: vec!["ok\nwhoami".to_string()],
        };
        assert!(prepare_external_tool_launch(&ctrl_tool, None, None).is_err());

        // Missing placeholder value rejected.
        assert!(prepare_external_tool_launch(&ok_tool, None, None).is_err());

        // Single-pass substitution: `{handoff_dir}` literally containing `{path}` is not double-substituted.
        let tricky_dir = dir.join("dir_{path}_literal");
        let target_file = dir.join("sample.bin");
        std::fs::create_dir(&tricky_dir).unwrap();
        let combo_tool = ExternalToolConfig {
            name: "Combo".to_string(),
            exe_path: fake_exe.to_string_lossy().to_string(),
            args_template: vec!["{handoff_dir}::{path}".to_string()],
        };
        let combo =
            prepare_external_tool_launch(&combo_tool, Some(&tricky_dir), Some(&target_file))
                .expect("single-pass substitution");
        assert_eq!(
            combo.argv[0],
            format!(
                "{}::{}",
                tricky_dir.to_string_lossy(),
                target_file.to_string_lossy()
            )
        );

        #[cfg(windows)]
        {
            for ext in ["bat", "cmd", "BAT", "CMD"] {
                let batch = dir.join(format!("runner.{ext}"));
                std::fs::write(&batch, b"@echo off\r\n").unwrap();
                let batch_tool = ExternalToolConfig {
                    name: "Batch".to_string(),
                    exe_path: batch.to_string_lossy().to_string(),
                    args_template: Vec::new(),
                };
                assert!(prepare_external_tool_launch(&batch_tool, None, None).is_err());
            }
        }

        #[cfg(unix)]
        {
            let real_sub = dir.join("real_sub");
            std::fs::create_dir(&real_sub).unwrap();
            let sub_bin = real_sub.join("tool.bin");
            std::fs::write(&sub_bin, b"binary").unwrap();
            let sym_sub = dir.join("sym_sub");
            std::os::unix::fs::symlink(&real_sub, &sym_sub).unwrap();
            let sym_tool = ExternalToolConfig {
                name: "SymAnc".to_string(),
                exe_path: sym_sub.join("tool.bin").to_string_lossy().to_string(),
                args_template: Vec::new(),
            };
            assert!(prepare_external_tool_launch(&sym_tool, None, None).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn exported_handoff_files_remain_readonly_0400_on_unix() {
        use std::os::unix::fs::PermissionsExt as _;
        let cap_dir = mk_tmp("unix_ro_cap");
        let cap_file = cap_dir.join("sample.pcap");
        std::fs::write(&cap_file, b"pcap").unwrap();
        let out_parent = mk_tmp("unix_ro_out");
        let out_dir = out_parent.join("bundle");

        let payload = b"readonly-check";
        let sha = hex::encode(Sha256::digest(payload));
        let md5 = hex::encode(md5::Md5::digest(payload));
        let art = ExtractedArtifact {
            id: 0,
            parent_id: None,
            stream_id: 0,
            source: ArtifactSource::HttpResponse,
            filename: "a.bin".to_string(),
            declared_mime: "application/octet-stream".to_string(),
            detected_mime: "application/octet-stream".to_string(),
            detected_ext: "bin".to_string(),
            size: payload.len(),
            sha256: sha.clone(),
            md5,
            entropy: 2.0,
            risks: Vec::new(),
            notes: Vec::new(),
            tail_offset: None,
            truncated: false,
            content_retained: true,
            data: payload.to_vec(),
        };
        let storyline = StorylineReport {
            file: cap_file.display().to_string(),
            format: "Pcap".to_string(),
            stats: CaptureStats::default(),
            summary: "summary".to_string(),
            top_endpoints: Vec::new(),
            beacons: Vec::new(),
            scans: Vec::new(),
            events: Vec::new(),
            total_events: 0,
            truncated: false,
            total_clues: 0,
            clues_truncated: false,
            top_lists_truncated: false,
            packet_fallback_skipped: false,
            beacon_samples_truncated: false,
            beacon_keys_truncated: false,
            sni_truncated: false,
            beacons_truncated: false,
            endpoint_accumulator_truncated: false,
            stream_tracker_truncated: false,
            scan_accumulator_truncated: false,
            tracker_items_truncated: false,
        };
        let index = mk_dummy_index(cap_file.clone());
        let input = HandoffInput {
            capture_path: &cap_file,
            index: &index,
            artifacts: &[art],
            storyline: Some(&storyline),
            ioc_report: None,
            quarantine_dir: None,
            redact: false,
            generated_at: Some("2026-01-01T00:00:00Z".to_string()),
        };
        let rep = export_handoff_bundle_cancellable(&input, &out_dir, None).expect("export ok");
        for rel in [
            format!("artifacts/{sha}.bin"),
            "storyline.md".to_string(),
            "handoff_manifest.json".to_string(),
            "SHA256SUMS.txt".to_string(),
        ] {
            let p = out_dir.join(&rel);
            let mode = std::fs::symlink_metadata(&p).unwrap().permissions().mode();
            assert_eq!(
                mode & 0o222,
                0,
                "{rel} must be read-only, got mode {mode:o}"
            );
        }
        let _ = rep;
        let _ = std::fs::remove_dir_all(&cap_dir);
        let _ = std::fs::remove_dir_all(&out_parent);
    }

    #[test]
    fn redact_scrubs_manifest_loaded_files_warnings_endpoints_filenames_and_temp_index() {
        let cap_dir = mk_tmp("redact_cap");
        let cap_file = cap_dir.join("sensitive_case_capture.pcap");
        std::fs::write(&cap_file, b"pcap").unwrap();
        let temp_index_path = cap_dir.join("ephemeral_decrypted_999.pcap");
        std::fs::write(&temp_index_path, b"pcap").unwrap();
        let out_parent = mk_tmp("redact_out");
        let out_dir = out_parent.join("bundle");

        let payload = b"payload";
        let sha = hex::encode(Sha256::digest(payload));
        let md5 = hex::encode(md5::Md5::digest(payload));
        let art = ExtractedArtifact {
            id: 0,
            parent_id: None,
            stream_id: 0,
            source: ArtifactSource::HttpResponse,
            filename: "secret_198.51.100.7_dump.txt".to_string(),
            declared_mime: "text/plain".to_string(),
            detected_mime: "text/plain".to_string(),
            detected_ext: "txt".to_string(),
            size: payload.len(),
            sha256: sha.clone(),
            md5,
            entropy: 2.0,
            risks: Vec::new(),
            notes: Vec::new(),
            tail_offset: None,
            truncated: false,
            content_retained: true,
            data: payload.to_vec(),
        };
        let storyline = StorylineReport {
            file: temp_index_path.display().to_string(),
            format: "Pcap".to_string(),
            stats: CaptureStats::default(),
            summary: format!(
                "来源 {} 主机 198.51.100.7 域名 secret.example.org",
                temp_index_path.display()
            ),
            top_endpoints: Vec::new(),
            beacons: Vec::new(),
            scans: Vec::new(),
            events: Vec::new(),
            total_events: 0,
            truncated: false,
            total_clues: 0,
            clues_truncated: false,
            top_lists_truncated: false,
            packet_fallback_skipped: false,
            beacon_samples_truncated: false,
            beacon_keys_truncated: false,
            sni_truncated: false,
            beacons_truncated: false,
            endpoint_accumulator_truncated: false,
            stream_tracker_truncated: false,
            scan_accumulator_truncated: false,
            tracker_items_truncated: false,
        };
        let ioc_rep = IocMatchReport {
            loaded_files: vec!["corp_secret_iocs.csv".to_string()],
            total_ioc_entries: 1,
            matched_endpoints: vec!["198.51.100.7".to_string()],
            matched_artifact_sha256s: vec![sha.clone()],
            warnings: vec!["corp_secret_iocs.csv 跳过 198.51.100.8".to_string()],
            ..Default::default()
        };
        let index = mk_dummy_index(temp_index_path.clone());
        let input = HandoffInput {
            capture_path: &cap_file,
            index: &index,
            artifacts: &[art],
            storyline: Some(&storyline),
            ioc_report: Some(&ioc_rep),
            quarantine_dir: None,
            redact: true,
            generated_at: Some("2026-01-01T00:00:00Z".to_string()),
        };
        let rep = export_handoff_bundle_cancellable(&input, &out_dir, None).expect("export ok");
        let manifest = std::fs::read_to_string(&rep.manifest_path).unwrap();
        let md = std::fs::read_to_string(out_dir.join("storyline.md")).unwrap();
        for forbidden in [
            "sensitive_case_capture.pcap",
            "ephemeral_decrypted_999.pcap",
            "corp_secret_iocs.csv",
            "198.51.100.7",
            "198.51.100.8",
            "secret.example.org",
        ] {
            assert!(
                !manifest.contains(forbidden),
                "manifest leaked `{forbidden}`:\n{manifest}"
            );
            assert!(!md.contains(forbidden), "storyline.md leaked `{forbidden}`");
        }
        assert!(manifest.contains("[RULE_FILE-001]"));

        clear_readonly_for_cleanup(&out_dir.join("artifacts").join(format!("{sha}.txt")));
        clear_readonly_for_cleanup(&out_dir.join("storyline.md"));
        clear_readonly_for_cleanup(&rep.manifest_path);
        clear_readonly_for_cleanup(&rep.sha256sums_path);
        let _ = std::fs::remove_dir_all(&cap_dir);
        let _ = std::fs::remove_dir_all(&out_parent);
    }

    fn mk_test_artifact(
        id: usize,
        payload: &[u8],
        detected_ext: &str,
        sha256: String,
        content_retained: bool,
    ) -> ExtractedArtifact {
        ExtractedArtifact {
            id,
            parent_id: None,
            stream_id: 0,
            source: ArtifactSource::HttpResponse,
            filename: format!("art{id}.{detected_ext}"),
            declared_mime: "application/octet-stream".to_string(),
            detected_mime: "application/octet-stream".to_string(),
            detected_ext: detected_ext.to_string(),
            size: payload.len(),
            sha256,
            md5: hex::encode(md5::Md5::digest(payload)),
            entropy: 1.0,
            risks: Vec::new(),
            notes: Vec::new(),
            tail_offset: None,
            truncated: false,
            content_retained,
            data: if content_retained {
                payload.to_vec()
            } else {
                Vec::new()
            },
        }
    }

    #[test]
    fn quarantine_read_uses_safe_extension_falls_back_to_bin_and_verifies_sha() {
        let qdir = mk_tmp("qread");
        let art_dir = mk_tmp("qread_art");
        let mut guard = HandoffDirGuard {
            dir: art_dir.clone(),
            created_files: Vec::new(),
            committed: true,
        };
        let data = b"quarantined-artifact-bytes";
        let sha = hex::encode(Sha256::digest(data));

        // Preferred safe extension is found directly.
        std::fs::write(qdir.join(format!("{sha}.txt")), data).unwrap();
        match export_quarantined_artifact_atomic(
            &qdir,
            &art_dir,
            &sha,
            "txt",
            false,
            MAX_HANDOFF_ARTIFACT_BYTES,
            None,
            &mut guard,
        )
        .unwrap()
        {
            QuarantineExportOutcome::Exported {
                sha256,
                bytes_written,
            } => {
                assert_eq!(sha256, sha);
                assert_eq!(bytes_written, data.len());
            }
            _ => panic!("expected preferred safe extension export"),
        }
        let direct = art_dir.join(format!("{sha}.txt"));
        assert!(direct.is_file());
        clear_readonly_for_cleanup(&direct);
        let _ = std::fs::remove_file(&direct);

        // Missing safe-extension file falls back to legacy `.bin`.
        std::fs::remove_file(qdir.join(format!("{sha}.txt"))).unwrap();
        std::fs::write(qdir.join(format!("{sha}.bin")), data).unwrap();
        match export_quarantined_artifact_atomic(
            &qdir,
            &art_dir,
            &sha,
            "txt",
            false,
            MAX_HANDOFF_ARTIFACT_BYTES,
            None,
            &mut guard,
        )
        .unwrap()
        {
            QuarantineExportOutcome::Exported {
                sha256,
                bytes_written,
            } => {
                assert_eq!(sha256, sha);
                assert_eq!(bytes_written, data.len());
            }
            _ => panic!("expected fallback bin export"),
        }
        let fallback = art_dir.join(format!("{sha}.txt"));
        assert!(fallback.is_file());
        clear_readonly_for_cleanup(&fallback);
        let _ = std::fs::remove_file(&fallback);

        // Content whose SHA-256 does not match expected is rejected.
        std::fs::remove_file(qdir.join(format!("{sha}.bin"))).unwrap();
        std::fs::write(qdir.join(format!("{sha}.txt")), b"tampered").unwrap();
        assert!(
            export_quarantined_artifact_atomic(
                &qdir,
                &art_dir,
                &sha,
                "txt",
                false,
                MAX_HANDOFF_ARTIFACT_BYTES,
                None,
                &mut guard,
            )
            .is_err()
        );
        assert!(!art_dir.join(format!("{sha}.txt")).exists());

        // Invalid expected digest length is rejected.
        assert!(
            export_quarantined_artifact_atomic(
                &qdir,
                &art_dir,
                "not-a-sha",
                "txt",
                false,
                MAX_HANDOFF_ARTIFACT_BYTES,
                None,
                &mut guard,
            )
            .is_err()
        );
        let _ = std::fs::remove_dir_all(&qdir);
        let _ = std::fs::remove_dir_all(&art_dir);
    }

    #[test]
    fn quarantine_export_finds_safe_extension_file() {
        let cap_dir = mk_tmp("qexp_cap");
        let cap_file = cap_dir.join("sample.pcap");
        std::fs::write(&cap_file, b"pcap").unwrap();
        let out_parent = mk_tmp("qexp_out");
        let out_dir = out_parent.join("bundle");
        let qdir = mk_tmp("qexp_q");

        let payload = b"quarantined-text-payload";
        let sha = hex::encode(Sha256::digest(payload));
        std::fs::write(qdir.join(format!("{sha}.txt")), payload).unwrap();
        let art = mk_test_artifact(0, payload, "txt", sha.clone(), false);
        let index = mk_dummy_index(cap_file.clone());
        let input = HandoffInput {
            capture_path: &cap_file,
            index: &index,
            artifacts: &[art],
            storyline: None,
            ioc_report: None,
            quarantine_dir: Some(&qdir),
            redact: false,
            generated_at: Some("2026-01-01T00:00:00Z".to_string()),
        };
        let rep = export_handoff_bundle_cancellable(&input, &out_dir, None).expect("export ok");
        assert_eq!(rep.exported_artifacts, 1);
        let art_path = out_dir.join("artifacts").join(format!("{sha}.txt"));
        assert!(art_path.is_file());
        assert_eq!(std::fs::read(&art_path).unwrap(), payload);
        clear_readonly_for_cleanup(&art_path);
        clear_readonly_for_cleanup(&rep.manifest_path);
        clear_readonly_for_cleanup(&rep.sha256sums_path);
        let _ = std::fs::remove_dir_all(&cap_dir);
        let _ = std::fs::remove_dir_all(&out_parent);
        let _ = std::fs::remove_dir_all(&qdir);
    }

    #[test]
    fn manifest_records_actual_sha_when_artifact_sha_missing_or_invalid() {
        let cap_dir = mk_tmp("actual_sha_cap");
        let cap_file = cap_dir.join("sample.pcap");
        std::fs::write(&cap_file, b"pcap").unwrap();
        let out_parent = mk_tmp("actual_sha_out");
        let out_dir = out_parent.join("bundle");

        let payload = b"payload-with-missing-sha";
        let actual = hex::encode(Sha256::digest(payload));
        let art = mk_test_artifact(0, payload, "txt", "not-a-valid-sha".to_string(), true);
        let index = mk_dummy_index(cap_file.clone());
        let input = HandoffInput {
            capture_path: &cap_file,
            index: &index,
            artifacts: &[art],
            storyline: None,
            ioc_report: None,
            quarantine_dir: None,
            redact: false,
            generated_at: Some("2026-01-01T00:00:00Z".to_string()),
        };
        let rep = export_handoff_bundle_cancellable(&input, &out_dir, None).expect("export ok");
        assert_eq!(rep.exported_artifacts, 1);
        let manifest: HandoffManifest =
            serde_json::from_slice(&std::fs::read(&rep.manifest_path).unwrap()).unwrap();
        assert_eq!(manifest.artifacts.len(), 1);
        assert_eq!(manifest.artifacts[0].sha256, actual);
        assert_eq!(
            manifest.artifacts[0].safe_rel_path,
            Some(format!("artifacts/{actual}.txt"))
        );
        let sums = std::fs::read_to_string(&rep.sha256sums_path).unwrap();
        assert!(sums.contains(&format!("{actual}  artifacts/{actual}.txt")));
        let art_path = out_dir.join("artifacts").join(format!("{actual}.txt"));
        assert!(art_path.is_file());
        clear_readonly_for_cleanup(&art_path);
        clear_readonly_for_cleanup(&rep.manifest_path);
        clear_readonly_for_cleanup(&rep.sha256sums_path);
        let _ = std::fs::remove_dir_all(&cap_dir);
        let _ = std::fs::remove_dir_all(&out_parent);
    }
}
