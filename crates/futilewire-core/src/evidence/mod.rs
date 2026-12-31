//! Offline evidence bundle exporter with optional deterministic redaction.
//!
//! Creates a brand-new directory outside the original capture directory tree and
//! writes six deterministic files:
//! - `alerts.csv` (RFC 4180 UTF-8 CSV with formula-injection neutralization)
//! - `report.html` (self-contained, CSP `default-src 'none'`, full HTML escaping, zero scripts/external links)
//! - `report.json` (structured summary, metadata/hashes only — no raw payloads)
//! - `report.md` (concise Chinese Markdown report)
//! - `storyline.csv` (RFC 4180 UTF-8 CSV with formula-injection neutralization)
//! - `SHA256SUMS.txt` (streamed lowercase SHA-256 digests of the five files above)

use std::collections::HashSet;
#[cfg(test)]
use std::fs::File;
use std::fs::{DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::auth_lateral::AuthLateralReport;
use crate::error::CoreError;
use crate::extract::{ExtractedArtifact, try_is_inside_capture_tree};
use crate::intel::{IntelReport, StorylineReport};
use crate::lan_anomaly::LanAnomalyReport;
use crate::model::CaptureIndex;
use crate::tls::TlsSummary;
use crate::web_audit::WebFinding;
use crate::webshell::{TunnelFinding, WebshellFinding};

mod redaction;
mod render;
mod snapshot;
#[cfg(test)]
mod tests;

pub use redaction::{Redactor, redact_storyline_report};

use render::{render_alerts_csv, render_html, render_markdown, render_storyline_csv};
use snapshot::build_snapshot;

/// Current evidence bundle schema version.
pub const EVIDENCE_BUNDLE_VERSION: &str = "1.0";
/// Maximum allowed byte size of a custom redaction config JSON file (256 KiB).
pub const MAX_REDACTION_CONFIG_BYTES: usize = 256 * 1024;
/// Maximum literal entries per list in [`RedactionConfig`].
pub const MAX_REDACTION_LITERALS: usize = 64;
/// Maximum extra regex patterns in [`RedactionConfig`].
pub const MAX_REDACTION_REGEXES: usize = 16;
/// Compiled regex NFA size limit to guard against ReDoS / memory blowup.
pub const MAX_REDACTION_REGEX_SIZE: usize = 256 * 1024;

/// Optional user-supplied redaction customization loaded from JSON.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionConfig {
    #[serde(default)]
    pub preserve_domains: Vec<String>,
    #[serde(default)]
    pub preserve_ips: Vec<String>,
    #[serde(default)]
    pub extra_literal_secrets: Vec<String>,
    #[serde(default)]
    pub extra_regex_patterns: Vec<String>,
}

/// Load and validate a [`RedactionConfig`] from a non-symlink regular JSON file (`<= 256 KiB`).
pub fn load_redaction_config_file(path: &Path) -> Result<RedactionConfig, CoreError> {
    let buf =
        crate::fs_safe::read_bounded_regular_file(path, MAX_REDACTION_CONFIG_BYTES, "脱敏配置")
            .map_err(|e| match e {
                CoreError::Malformed(msg) => CoreError::InvalidArgument(msg),
                CoreError::Io(io_err) => CoreError::InvalidArgument(format!(
                    "无法读取脱敏配置 {}：{io_err}",
                    path.display()
                )),
                other => other,
            })?;
    let cfg: RedactionConfig = serde_json::from_slice(&buf).map_err(|e| {
        CoreError::InvalidArgument(format!("解析脱敏配置 JSON 失败 {}：{e}", path.display()))
    })?;
    validate_redaction_config(&cfg)?;
    Ok(cfg)
}

fn validate_redaction_config(cfg: &RedactionConfig) -> Result<(), CoreError> {
    if cfg.preserve_domains.len() > MAX_REDACTION_LITERALS {
        return Err(CoreError::InvalidArgument(format!(
            "preserve_domains 数量超过上限 {MAX_REDACTION_LITERALS}"
        )));
    }
    if cfg.preserve_ips.len() > MAX_REDACTION_LITERALS {
        return Err(CoreError::InvalidArgument(format!(
            "preserve_ips 数量超过上限 {MAX_REDACTION_LITERALS}"
        )));
    }
    if cfg.extra_literal_secrets.len() > MAX_REDACTION_LITERALS {
        return Err(CoreError::InvalidArgument(format!(
            "extra_literal_secrets 数量超过上限 {MAX_REDACTION_LITERALS}"
        )));
    }
    if cfg.extra_regex_patterns.len() > MAX_REDACTION_REGEXES {
        return Err(CoreError::InvalidArgument(format!(
            "extra_regex_patterns 数量超过上限 {MAX_REDACTION_REGEXES}"
        )));
    }
    for pat in &cfg.extra_regex_patterns {
        RegexBuilder::new(pat)
            .size_limit(MAX_REDACTION_REGEX_SIZE)
            .build()
            .map_err(|e| {
                CoreError::InvalidArgument(format!("extra_regex_patterns 正则无效：{e}"))
            })?;
    }
    Ok(())
}

static EVIDENCE_TMP_SERIAL: AtomicU64 = AtomicU64::new(0);

/// Input snapshot assembled by CLI or GUI to freeze an offline evidence bundle.
pub struct EvidenceInput<'a> {
    pub capture_path: &'a Path,
    pub index: &'a CaptureIndex,
    pub filter_expr: Option<&'a str>,
    pub matched_packets: Option<usize>,
    /// Optional 1-based matched frame numbers for genuine derived filtering of
    /// storyline events, alerts, artifacts, endpoints, beacons, auth/LAN entries.
    pub matched_frames: Option<&'a HashSet<u32>>,
    pub storyline: &'a StorylineReport,
    pub intel: &'a IntelReport,
    pub web_findings: &'a [WebFinding],
    pub webshell_findings: &'a [WebshellFinding],
    pub tunnel_findings: &'a [TunnelFinding],
    pub artifacts: &'a [ExtractedArtifact],
    pub tls_summary: &'a TlsSummary,
    pub auth_lateral: Option<&'a AuthLateralReport>,
    pub lan_anomaly: Option<&'a LanAnomalyReport>,
    pub diagnostics: &'a [String],
}

/// Export options for [`export_evidence_bundle`].
#[derive(Clone, Debug)]
pub struct EvidenceBundleOptions {
    pub redact: bool,
    pub redaction_config: Option<RedactionConfig>,
    pub bundle_version: String,
    /// Optional explicit timestamp (useful for deterministic builds/tests).
    /// When `None`, the current UTC ISO-8601 time is emitted.
    pub generated_at: Option<String>,
}

impl Default for EvidenceBundleOptions {
    fn default() -> Self {
        Self {
            redact: false,
            redaction_config: None,
            bundle_version: EVIDENCE_BUNDLE_VERSION.to_string(),
            generated_at: None,
        }
    }
}

/// Summary report returned after writing an evidence bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceBundleReport {
    pub out_dir: PathBuf,
    pub files: Vec<String>,
    pub redacted: bool,
    pub sha256sums_path: PathBuf,
    pub redaction_count: usize,
}

// ---------------------------------------------------------------------------
// Escaping & formatting helpers
// ---------------------------------------------------------------------------

/// Escape all HTML-significant characters for safe text/attribute insertion.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c if (c as u32) < 0x20 && c != '\n' && c != '\t' => {
                out.push_str(&format!("&#x{:x};", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Neutralize CSV formula injection and encode as an RFC 4180 field.
///
/// Prefixes `'` whenever the raw value (or the value after leading Unicode whitespace,
/// C0 controls, `\u{200B}`, or `\u{FEFF}`) begins with `=`, `+`, `-`, `@`, `\t`, or `\r`.
/// Also neutralizes dangerous line-starts following `\n` or `\r` inside multiline cells.
pub fn csv_field(raw: &str) -> String {
    let is_ignorable =
        |c: char| c.is_whitespace() || c.is_control() || matches!(c, '\u{200B}' | '\u{FEFF}');
    let is_dangerous_char = |c: char| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r');
    if raw.is_empty() {
        return String::new();
    }
    // Single O(n) backward pass: for each char boundary, whether the first
    // non-ignorable char of the remaining suffix is dangerous. This avoids
    // repeated `trim_start_matches` scans over long runs of whitespace/newlines.
    let chars: Vec<(usize, char)> = raw.char_indices().collect();
    let mut suffix_starts_dangerous = vec![false; chars.len()];
    let mut next_non_ignorable_dangerous = false;
    for i in (0..chars.len()).rev() {
        let ch = chars[i].1;
        if !is_ignorable(ch) {
            next_non_ignorable_dangerous = is_dangerous_char(ch);
        }
        suffix_starts_dangerous[i] = next_non_ignorable_dangerous;
    }
    let line_at_rest_dangerous = |idx: usize| -> bool {
        if idx >= chars.len() {
            return false;
        }
        is_dangerous_char(chars[idx].1) || suffix_starts_dangerous[idx]
    };
    let mut neutralized = String::with_capacity(raw.len() + 2);
    if line_at_rest_dangerous(0) {
        neutralized.push('\'');
    }
    for (idx, (_, ch)) in chars.iter().copied().enumerate() {
        neutralized.push(ch);
        if ch == '\n' || ch == '\r' {
            // Avoid inserting between `\r` and `\n` in a CRLF sequence.
            if ch == '\r' && chars.get(idx + 1).is_some_and(|&(_, next)| next == '\n') {
                continue;
            }
            if line_at_rest_dangerous(idx + 1) {
                neutralized.push('\'');
            }
        }
    }
    let needs_quote =
        neutralized.contains([',', '"', '\n', '\r', '\t']) || neutralized.starts_with('\'');
    if needs_quote {
        let mut out = String::with_capacity(neutralized.len() + 2);
        out.push('"');
        for ch in neutralized.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
        out
    } else {
        neutralized
    }
}

// ---------------------------------------------------------------------------
// Atomic directory/file writing & SHA256SUMS.txt
// ---------------------------------------------------------------------------

struct BundleDirGuard {
    dir: PathBuf,
    expected_dir_id: EvidenceDirIdentity,
    committed: bool,
}

impl Drop for BundleDirGuard {
    fn drop(&mut self) {
        if !self.committed
            && evidence_dir_identity(&self.dir)
                .map(|current| current == self.expected_dir_id)
                .unwrap_or(false)
        {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EvidenceDirIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(windows)]
    attributes: u32,
    #[cfg(windows)]
    creation_time: u64,
}

fn evidence_dir_identity(path: &Path) -> Result<EvidenceDirIdentity, CoreError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        CoreError::Malformed(format!("无法读取证据包目录元数据 {}：{e}", path.display()))
    })?;
    if crate::fs_safe::is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
        return Err(CoreError::Malformed(format!(
            "安全拒绝：证据包目录不是普通非符号链接/重解析点目录：{}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        Ok(EvidenceDirIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        Ok(EvidenceDirIdentity {
            attributes: meta.file_attributes(),
            creation_time: meta.creation_time(),
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = meta;
        Ok(EvidenceDirIdentity {})
    }
}

fn write_file_atomic_new(dir: &Path, rel_name: &str, bytes: &[u8]) -> Result<PathBuf, CoreError> {
    let dest = dir.join(rel_name);
    let serial = EVIDENCE_TMP_SERIAL.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{rel_name}.tmp.{}.{}", std::process::id(), serial));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    if let Err(err) = f.write_all(bytes).and_then(|_| f.flush()) {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err(err.into());
    }
    drop(f);

    crate::fs_safe::commit_temp_file_no_overwrite(&tmp, &dest).map_err(|err| {
        if err.kind() == io::ErrorKind::AlreadyExists {
            CoreError::Malformed(format!("证据包目标文件已存在：{}", dest.display()))
        } else {
            err.into()
        }
    })?;
    Ok(dest)
}

#[cfg(test)]
fn sha256_file_hex(path: &Path) -> Result<String, CoreError> {
    use std::io::Read as _;
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Export an offline evidence bundle into a **new** directory `out_dir`.
///
/// Refuses existing paths, symlinks, and any directory inside the original capture tree.
/// Cleans up the newly created directory on failure.
pub fn export_evidence_bundle(
    input: &EvidenceInput<'_>,
    out_dir: &Path,
    opts: &EvidenceBundleOptions,
) -> Result<EvidenceBundleReport, CoreError> {
    if out_dir.as_os_str().is_empty() {
        return Err(CoreError::InvalidArgument(
            "证据包输出目录不能为空".to_string(),
        ));
    }
    if try_is_inside_capture_tree(input.capture_path, out_dir)?
        || (input.index.path != input.capture_path
            && try_is_inside_capture_tree(&input.index.path, out_dir)?)
    {
        return Err(CoreError::Malformed(
            "证据包目录不能位于原抓包文件所在目录及其子目录内".to_string(),
        ));
    }
    // Path existence and safety pre-checks run before the potentially expensive snapshot build.
    // Validate existing ancestor directories (reject symlinks/reparse points) and
    // create missing parents only after ancestor validation.
    crate::fs_safe::validate_ancestors_real_dirs(out_dir, "证据包输出目录")?;
    if let Some(parent) = out_dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || crate::fs_safe::is_symlink_or_reparse(&meta)
                    || !meta.file_type().is_dir()
                {
                    return Err(CoreError::Malformed(format!(
                        "安全拒绝：父目录是符号链接、重解析点或非目录：{}",
                        parent.display()
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                std::fs::create_dir_all(parent)?;
                crate::fs_safe::validate_ancestors_real_dirs(out_dir, "证据包输出目录")?;
                let meta = std::fs::symlink_metadata(parent)?;
                if meta.file_type().is_symlink()
                    || crate::fs_safe::is_symlink_or_reparse(&meta)
                    || !meta.file_type().is_dir()
                {
                    return Err(CoreError::Malformed(format!(
                        "安全拒绝：父目录是符号链接、重解析点或非目录：{}",
                        parent.display()
                    )));
                }
            }
            Err(err) => return Err(err.into()),
        }
        if try_is_inside_capture_tree(input.capture_path, out_dir)?
            || (input.index.path != input.capture_path
                && try_is_inside_capture_tree(&input.index.path, out_dir)?)
        {
            return Err(CoreError::Malformed(
                "证据包目录不能位于原抓包文件所在目录及其子目录内".to_string(),
            ));
        }
    }

    match std::fs::symlink_metadata(out_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || crate::fs_safe::is_symlink_or_reparse(&meta) {
                return Err(CoreError::Malformed(format!(
                    "安全拒绝：目标路径是符号链接或重解析点：{}",
                    out_dir.display()
                )));
            }
            return Err(CoreError::Malformed(format!(
                "安全拒绝：证据包目录已存在（请指定新目录）：{}",
                out_dir.display()
            )));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    // Build the potentially expensive snapshot only after path safety pre-checks pass.
    let (snapshot, redaction_count) = build_snapshot(input, opts)?;

    let json_bytes = serde_json::to_vec_pretty(&snapshot)
        .map_err(|e| CoreError::Malformed(format!("序列化 report.json 失败：{e}")))?;
    let html_bytes = render_html(&snapshot).into_bytes();
    let md_bytes = render_markdown(&snapshot).into_bytes();
    let alerts_csv = render_alerts_csv(&snapshot).into_bytes();
    let storyline_csv = render_storyline_csv(&snapshot).into_bytes();

    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut db = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        db.mode(0o700);
    }
    db.create(out_dir)?;
    let expected_dir_id = match evidence_dir_identity(out_dir) {
        Ok(id) => id,
        Err(err) => {
            let _ = std::fs::remove_dir(out_dir);
            return Err(err);
        }
    };
    let mut guard = BundleDirGuard {
        dir: out_dir.to_path_buf(),
        expected_dir_id,
        committed: false,
    };

    // Capture directory identity immediately after exclusive creation and verify
    // it (plus non-reparse status) before and after writing bundle files.
    let verify_dir = || -> Result<(), CoreError> {
        let current = evidence_dir_identity(out_dir)?;
        if current != expected_dir_id {
            return Err(CoreError::Malformed(format!(
                "安全拒绝：证据包输出目录在写入期间发生替换：{}",
                out_dir.display()
            )));
        }
        Ok(())
    };
    verify_dir()?;

    // Deterministic sorted order.
    let contents: [(&str, &[u8]); 5] = [
        ("alerts.csv", &alerts_csv),
        ("report.html", &html_bytes),
        ("report.json", &json_bytes),
        ("report.md", &md_bytes),
        ("storyline.csv", &storyline_csv),
    ];

    let mut written_files: Vec<String> = Vec::with_capacity(6);
    let mut checksums = String::new();
    let mut seen = HashSet::new();
    for (name, bytes) in contents {
        debug_assert!(seen.insert(name));
        verify_dir()?;
        write_file_atomic_new(out_dir, name, bytes)?;
        let digest = hex::encode(Sha256::digest(bytes));
        checksums.push_str(&format!("{digest}  {name}\n"));
        written_files.push(name.to_string());
    }

    verify_dir()?;
    let sha_path = write_file_atomic_new(out_dir, "SHA256SUMS.txt", checksums.as_bytes())?;
    verify_dir()?;
    written_files.push("SHA256SUMS.txt".to_string());
    guard.committed = true;

    Ok(EvidenceBundleReport {
        out_dir: out_dir.to_path_buf(),
        files: written_files,
        redacted: opts.redact,
        sha256sums_path: sha_path,
        redaction_count,
    })
}
