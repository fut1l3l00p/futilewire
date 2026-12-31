//! Optional YARA-X static scanning for extracted artifacts.
//! Enabled with `--features yara` (`yara-x >= 1.19`, zero `protoc`).

use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::CoreError;

/// Default embedded YARA rule bundle shipped under `rules/default.yar`.
pub const DEFAULT_YARA_RULES: &str = include_str!("../../../rules/default.yar");

/// Maximum allowed size for a custom YARA rules file (4 MiB).
pub const MAX_YARA_RULE_BYTES: usize = 4 * 1024 * 1024;

/// Hard upper bound on total YARA rule source bytes passed to compilation (4 MiB).
pub const MAX_YARA_RULES_TOTAL_BYTES: usize = MAX_YARA_RULE_BYTES;

/// Default global time budget for one batch YARA scan.
pub const DEFAULT_YARA_BATCH_TIME_BUDGET: std::time::Duration = std::time::Duration::from_secs(60);

/// Maximum bytes re-read from a quarantined artifact on disk for YARA scanning (32 MiB).
pub const MAX_YARA_DISK_READ_BYTES: usize = 32 * 1024 * 1024;

/// Default per-artifact YARA scan timeout to guard against adversarial rules/payloads.
pub const DEFAULT_YARA_SCAN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraMatch {
    pub rule: String,
    pub namespace: String,
    pub description: Option<String>,
    pub severity: Option<String>,
}

/// Reusable pre-compiled YARA ruleset so batch scans compile only once.
#[cfg(feature = "yara")]
pub struct CompiledYaraRules {
    rules: yara_x::Rules,
}

/// Stub compiled ruleset when compiled without `--features yara`.
#[cfg(not(feature = "yara"))]
pub struct CompiledYaraRules {
    _private: (),
}

/// Returns `true` if `futilewire-core` was compiled with `--features yara`.
pub fn is_yara_enabled() -> bool {
    cfg!(feature = "yara")
}

/// Load a custom YARA rule file from disk using a single-handle non-symlink,
/// non-reparse, ancestor-verified bounded read (`MAX_YARA_RULE_BYTES`).
pub fn load_yara_rules_file(path: &Path) -> Result<String, CoreError> {
    let buf = crate::fs_safe::read_bounded_regular_file(path, MAX_YARA_RULE_BYTES, "YARA 规则")
        .map_err(|e| match e {
            CoreError::Malformed(msg) => CoreError::InvalidArgument(msg),
            CoreError::Io(io_err) => CoreError::InvalidArgument(format!(
                "无法读取 YARA 规则 {}：{io_err}",
                path.display()
            )),
            other => other,
        })?;
    String::from_utf8(buf).map_err(|e| {
        CoreError::InvalidArgument(format!("YARA 规则文件非有效 UTF-8 {}：{e}", path.display()))
    })
}

/// Safely re-read a quarantined artifact (`<quarantine_dir>/<sha256>.bin`) from disk
/// using a bounded single-handle non-symlink/non-reparse read (`<= 32 MiB`).
///
/// Returns `Ok(None)` if the quarantined copy does not exist or `sha256` is malformed.
/// Files larger than [`MAX_YARA_DISK_READ_BYTES`] are rejected from metadata before
/// any bulk read is attempted, and every returned payload must pass full SHA-256
/// verification (truncated data is never returned fail-open). The second tuple
/// element is retained for API compatibility and is always `false` on success.
pub fn read_quarantined_artifact_bytes_checked(
    quarantine_dir: &Path,
    sha256: &str,
) -> Result<Option<(Vec<u8>, bool)>, CoreError> {
    use std::io::Read as _;
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(None);
    }
    let root_meta = match std::fs::symlink_metadata(quarantine_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    crate::fs_safe::validate_ancestors_no_symlink(quarantine_dir, "隔离目录")?;
    if crate::fs_safe::is_symlink_or_reparse(&root_meta) || !root_meta.file_type().is_dir() {
        return Err(CoreError::Malformed(
            "安全拒绝：隔离目录不得为符号链接、重解析点或非目录".to_string(),
        ));
    }
    let root_canon = std::fs::canonicalize(quarantine_dir)?;
    let candidate = quarantine_dir.join(format!("{}.bin", sha256.to_ascii_lowercase()));
    let file = match crate::fs_safe::open_readonly_regular_no_follow(&candidate, None, "隔离产物")
    {
        Ok(f) => f,
        Err(CoreError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    // Cross-platform hard-link check (Unix nlink; Windows nNumberOfLinks > 1).
    let link_count = crate::fs_safe::hard_link_count_from_file(&file)?;
    if link_count > 1 {
        return Err(CoreError::Malformed(format!(
            "安全拒绝：隔离产物存在硬链接（nlink={link_count}）：{}",
            candidate.display()
        )));
    }
    let open_meta = file.metadata()?;
    if open_meta.len() > MAX_YARA_DISK_READ_BYTES as u64 {
        return Err(CoreError::Malformed(format!(
            "隔离产物超过 YARA 磁盘读取上限 {MAX_YARA_DISK_READ_BYTES} B，拒绝读取：{}",
            candidate.display()
        )));
    }
    let file_canon = std::fs::canonicalize(&candidate)?;
    if file_canon.parent() != Some(root_canon.as_path()) {
        return Err(CoreError::Malformed(format!(
            "安全拒绝：隔离产物规范路径越界：{}",
            candidate.display()
        )));
    }
    let expected_prealloc = usize::try_from(open_meta.len())
        .unwrap_or(0)
        .min(MAX_YARA_DISK_READ_BYTES);
    let mut buf = Vec::with_capacity(expected_prealloc);
    let mut hasher = Sha256::new();
    let mut limited = file.take(MAX_YARA_DISK_READ_BYTES as u64 + 1);
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let n = limited.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        if buf.len().saturating_add(n) > MAX_YARA_DISK_READ_BYTES {
            return Err(CoreError::Malformed(format!(
                "隔离产物在读取过程中超过 YARA 磁盘读取上限 {MAX_YARA_DISK_READ_BYTES} B，拒绝返回未校验数据：{}",
                candidate.display()
            )));
        }
        buf.extend_from_slice(&chunk[..n]);
        hasher.update(&chunk[..n]);
    }
    // Fail closed: never return bytes whose full SHA-256 has not been verified.
    let actual = hex::encode(hasher.finalize());
    if !actual.eq_ignore_ascii_case(sha256) {
        return Err(CoreError::Malformed(format!(
            "隔离产物 SHA-256 校验不一致：期望 {sha256}，实际 {actual}"
        )));
    }
    Ok(Some((buf, false)))
}

/// Backwards-compatible wrapper around [`read_quarantined_artifact_bytes_checked`].
///
/// Rejects files larger than [`MAX_YARA_DISK_READ_BYTES`] instead of silently
/// scanning a truncated prefix.
pub fn read_quarantined_artifact_bytes(
    quarantine_dir: &Path,
    sha256: &str,
) -> Result<Option<Vec<u8>>, CoreError> {
    match read_quarantined_artifact_bytes_checked(quarantine_dir, sha256)? {
        None => Ok(None),
        Some((_bytes, true)) => Err(CoreError::Malformed(format!(
            "隔离产物超过 YARA 磁盘读取上限 {MAX_YARA_DISK_READ_BYTES} B，拒绝静默截断扫描"
        ))),
        Some((bytes, false)) => Ok(Some(bytes)),
    }
}

#[cfg(feature = "yara")]
fn meta_value_to_string(v: yara_x::MetaValue<'_>) -> String {
    match v {
        yara_x::MetaValue::String(s) => s.to_string(),
        yara_x::MetaValue::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
        yara_x::MetaValue::Integer(i) => i.to_string(),
        yara_x::MetaValue::Float(f) => f.to_string(),
        yara_x::MetaValue::Bool(b) => b.to_string(),
    }
}

/// Compile a YARA rule source string once for repeated scanning (trusted rules only).
///
/// Rejects rule sources larger than [`MAX_YARA_RULES_TOTAL_BYTES`] before handing
/// them to the compiler to bound memory/CPU use against a hostile rules file.
#[cfg(feature = "yara")]
pub fn compile_yara_rules(rules_src: &str) -> Result<CompiledYaraRules, CoreError> {
    if rules_src.len() > MAX_YARA_RULES_TOTAL_BYTES {
        return Err(CoreError::InvalidArgument(format!(
            "YARA 规则源码超过总大小上限 {MAX_YARA_RULES_TOTAL_BYTES} B，拒绝编译"
        )));
    }
    let mut compiler = yara_x::Compiler::new();
    compiler
        .add_source(rules_src)
        .map_err(|e| CoreError::InvalidArgument(format!("YARA 规则编译失败：{e}")))?;
    Ok(CompiledYaraRules {
        rules: compiler.build(),
    })
}

/// Stub when compiled without `--features yara`.
#[cfg(not(feature = "yara"))]
pub fn compile_yara_rules(rules_src: &str) -> Result<CompiledYaraRules, CoreError> {
    if rules_src.len() > MAX_YARA_RULES_TOTAL_BYTES {
        return Err(CoreError::InvalidArgument(format!(
            "YARA 规则源码超过总大小上限 {MAX_YARA_RULES_TOTAL_BYTES} B，拒绝编译"
        )));
    }
    Err(CoreError::InvalidArgument(
        "未启用 yara feature，请使用 `--features yara` 编译".to_string(),
    ))
}

/// Scan raw bytes using pre-compiled YARA rules with a configurable per-scan timeout.
#[cfg(feature = "yara")]
fn scan_bytes_with_compiled_timeout(
    data: &[u8],
    compiled: &CompiledYaraRules,
    timeout: std::time::Duration,
) -> Result<Vec<YaraMatch>, CoreError> {
    let mut scanner = yara_x::Scanner::new(&compiled.rules);
    scanner.set_timeout(timeout);
    let results = scanner
        .scan(data)
        .map_err(|e| CoreError::InvalidArgument(format!("YARA 扫描失败：{e}")))?;
    let matches = results
        .matching_rules()
        .map(|r| {
            let mut description = None;
            let mut severity = None;
            for (k, v) in r.metadata() {
                if k == "description" {
                    description = Some(meta_value_to_string(v));
                } else if k == "severity" {
                    severity = Some(meta_value_to_string(v));
                }
            }
            YaraMatch {
                rule: r.identifier().to_string(),
                namespace: r.namespace().to_string(),
                description,
                severity,
            }
        })
        .collect();
    Ok(matches)
}

/// Stub when compiled without `--features yara`.
#[cfg(not(feature = "yara"))]
fn scan_bytes_with_compiled_timeout(
    _data: &[u8],
    _compiled: &CompiledYaraRules,
    _timeout: std::time::Duration,
) -> Result<Vec<YaraMatch>, CoreError> {
    Err(CoreError::InvalidArgument(
        "未启用 yara feature，请使用 `--features yara` 编译".to_string(),
    ))
}

/// Scan raw bytes using pre-compiled YARA rules.
pub fn scan_bytes_with_compiled(
    data: &[u8],
    compiled: &CompiledYaraRules,
) -> Result<Vec<YaraMatch>, CoreError> {
    scan_bytes_with_compiled_timeout(data, compiled, DEFAULT_YARA_SCAN_TIMEOUT)
}

/// Convenience wrapper that compiles and scans raw bytes in one call.
pub fn scan_bytes_with_yara(data: &[u8], rules_src: &str) -> Result<Vec<YaraMatch>, CoreError> {
    let compiled = compile_yara_rules(rules_src)?;
    scan_bytes_with_compiled(data, &compiled)
}

/// One artifact payload submitted to a batch YARA scan.
#[derive(Clone, Copy, Debug)]
pub struct YaraScanTarget<'a> {
    pub artifact_id: usize,
    pub data: &'a [u8],
    /// True when `data` is only a bounded/truncated prefix of the artifact.
    pub truncated: bool,
    /// Full artifact size in bytes when known (for coverage reporting).
    pub declared_size: Option<usize>,
}

impl<'a> YaraScanTarget<'a> {
    /// Build a complete (non-truncated) scan target.
    pub fn new(artifact_id: usize, data: &'a [u8]) -> Self {
        Self {
            artifact_id,
            data,
            truncated: false,
            declared_size: Some(data.len()),
        }
    }

    /// Build a target whose `data` is only a truncated prefix.
    pub fn truncated(artifact_id: usize, data: &'a [u8], declared_size: Option<usize>) -> Self {
        Self {
            artifact_id,
            data,
            truncated: true,
            declared_size,
        }
    }
}

/// Per-artifact YARA scan result with explicit scan coverage reporting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraArtifactScanResult {
    pub artifact_id: usize,
    pub matches: Vec<YaraMatch>,
    /// Bytes actually scanned from the artifact payload.
    pub scanned_bytes: usize,
    /// True when the payload was truncated and only a prefix was scanned.
    pub truncated: bool,
    /// Original artifact size when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_size: Option<usize>,
    /// Human-readable notes (e.g. truncated coverage warning).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Per-artifact failure recorded while batch scanning.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraArtifactScanError {
    pub artifact_id: usize,
    pub error: String,
    pub timed_out: bool,
}

/// Outcome of a batch YARA scan: single-artifact errors are collected without
/// aborting the remaining artifacts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraBatchScanReport {
    pub results: Vec<YaraArtifactScanResult>,
    pub errors: Vec<YaraArtifactScanError>,
    pub cancelled: bool,
    pub budget_exhausted: bool,
    /// Number of targets not scanned because cancellation or the global budget stopped the batch.
    pub unprocessed_artifacts: usize,
}

fn is_timeout_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("timeout") || lower.contains("timed out") || message.contains("超时")
}

/// Scan a batch of artifacts with pre-compiled rules.
///
/// * A single artifact error/timeout is recorded in `report.errors` and the batch continues.
/// * Truncated targets record `truncated`, `scanned_bytes`, `declared_size`, and a coverage note.
/// * `global_time_budget` bounds the whole batch; `cancel` is checked before every artifact
///   and is also consulted by callers between chunks/artifacts.
pub fn scan_batch_with_compiled(
    targets: &[YaraScanTarget<'_>],
    compiled: &CompiledYaraRules,
    per_artifact_timeout: std::time::Duration,
    global_time_budget: std::time::Duration,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<YaraBatchScanReport, CoreError> {
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    let start = Instant::now();
    let deadline = start.checked_add(global_time_budget);
    let mut report = YaraBatchScanReport::default();

    for (idx, target) in targets.iter().enumerate() {
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            report.cancelled = true;
            report.unprocessed_artifacts = targets.len().saturating_sub(idx);
            break;
        }
        if global_time_budget.is_zero()
            || deadline.is_some_and(|deadline| Instant::now() >= deadline)
        {
            report.budget_exhausted = true;
            report.unprocessed_artifacts = targets.len().saturating_sub(idx);
            break;
        }
        if per_artifact_timeout.is_zero() {
            report.errors.push(YaraArtifactScanError {
                artifact_id: target.artifact_id,
                error: "YARA 扫描超时（单工件超时预算为 0）".to_string(),
                timed_out: true,
            });
            continue;
        }
        let remaining = deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
        if remaining.is_some_and(|remaining| remaining.is_zero()) {
            report.budget_exhausted = true;
            report.unprocessed_artifacts = targets.len().saturating_sub(idx);
            break;
        }
        let effective_timeout = match remaining {
            Some(remaining) => per_artifact_timeout.min(remaining),
            None => per_artifact_timeout,
        };
        match scan_bytes_with_compiled_timeout(target.data, compiled, effective_timeout) {
            Ok(matches) => {
                let mut notes = Vec::new();
                if target.truncated {
                    match target.declared_size {
                        Some(total) => notes.push(format!(
                            "YARA 扫描仅覆盖截断工件的前 {} / {} 字节",
                            target.data.len(),
                            total
                        )),
                        None => notes.push(format!(
                            "YARA 扫描仅覆盖截断工件的前 {} 字节（原始总大小未知）",
                            target.data.len()
                        )),
                    }
                }
                report.results.push(YaraArtifactScanResult {
                    artifact_id: target.artifact_id,
                    matches,
                    scanned_bytes: target.data.len(),
                    truncated: target.truncated,
                    declared_size: target.declared_size,
                    notes,
                });
            }
            Err(err) => {
                let error = err.to_string();
                report.errors.push(YaraArtifactScanError {
                    artifact_id: target.artifact_id,
                    timed_out: is_timeout_error(&error),
                    error,
                });
            }
        }
    }
    Ok(report)
}

/// Convenience wrapper that compiles rules and runs a bounded batch scan.
pub fn scan_batch_with_yara(
    targets: &[YaraScanTarget<'_>],
    rules_src: &str,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<YaraBatchScanReport, CoreError> {
    let compiled = compile_yara_rules(rules_src)?;
    scan_batch_with_compiled(
        targets,
        &compiled,
        DEFAULT_YARA_SCAN_TIMEOUT,
        DEFAULT_YARA_BATCH_TIME_BUDGET,
        cancel,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_rules_compile_and_match_when_enabled() {
        let sample = b"<?php @error_reporting(0); eval(base64_decode($_POST['x'])); ?>";
        #[cfg(feature = "yara")]
        {
            assert!(is_yara_enabled());
            let compiled = compile_yara_rules(DEFAULT_YARA_RULES).unwrap();
            let hits = scan_bytes_with_compiled(sample, &compiled).unwrap();
            let php = hits
                .iter()
                .find(|h| h.rule == "Futilewire_Php_Webshell_Eval")
                .unwrap_or_else(|| panic!("expected PHP webshell rule hit, got {hits:?}"));
            // M10-06: metadata must be plain string, not Debug-wrapped `String("high")`.
            assert_eq!(php.severity.as_deref(), Some("high"));
            assert!(
                php.description
                    .as_deref()
                    .is_some_and(|d| !d.starts_with("String(") && d.contains("PHP")),
                "unexpected description formatting: {:?}",
                php.description
            );

            // Second scan reuses the same compiled ruleset.
            let clean = scan_bytes_with_compiled(b"hello world", &compiled).unwrap();
            assert!(clean.is_empty());

            // Embedded PE/ELF rule must NOT match normal executables starting at offset 0.
            let pe_at_zero = b"\x4d\x5a\x90\x00regular_pe_header";
            let hits_pe0 = scan_bytes_with_compiled(pe_at_zero, &compiled).unwrap();
            assert!(
                !hits_pe0
                    .iter()
                    .any(|h| h.rule == "Futilewire_Embedded_Executable_Payload"),
                "PE at offset 0 should not trigger embedded payload rule: {hits_pe0:?}"
            );
            let polyglot = b"\x89PNG\r\n\x1a\npayload\x4d\x5a\x90\x00embedded";
            let hits_poly = scan_bytes_with_compiled(polyglot, &compiled).unwrap();
            assert!(
                hits_poly
                    .iter()
                    .any(|h| h.rule == "Futilewire_Embedded_Executable_Payload"),
                "embedded PE past offset 0 should trigger rule: {hits_poly:?}"
            );

            // Invalid rules fail fast on compile.
            assert!(compile_yara_rules("rule bad { condition: ??? }").is_err());
        }
        #[cfg(not(feature = "yara"))]
        {
            assert!(!is_yara_enabled());
            assert!(compile_yara_rules(DEFAULT_YARA_RULES).is_err());
            assert!(scan_bytes_with_yara(sample, DEFAULT_YARA_RULES).is_err());
        }
    }

    #[test]
    fn load_yara_rules_file_enforces_size_and_utf8() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fw_yara_loader_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let ok_path = dir.join("ok.yar");
        std::fs::write(&ok_path, "rule ok { condition: true }").unwrap();
        assert!(load_yara_rules_file(&ok_path).unwrap().contains("rule ok"));

        let bad_utf8 = dir.join("bad_utf8.yar");
        std::fs::write(&bad_utf8, [0xFFu8, 0xFE, 0xFD]).unwrap();
        let err = load_yara_rules_file(&bad_utf8).unwrap_err().to_string();
        assert!(err.contains("UTF-8"), "unexpected error: {err}");

        let big_path = dir.join("big.yar");
        std::fs::write(&big_path, vec![b'a'; MAX_YARA_RULE_BYTES + 1]).unwrap();
        let err = load_yara_rules_file(&big_path).unwrap_err().to_string();
        assert!(err.contains("过大"), "unexpected error: {err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_quarantined_artifact_bytes_reads_regular_and_rejects_bad_sha() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fw_yara_qread_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let payload = b"full quarantined payload";
        let sha = hex::encode(Sha256::digest(payload));
        let p = dir.join(format!("{sha}.bin"));
        std::fs::write(&p, payload).unwrap();

        let got = read_quarantined_artifact_bytes(&dir, &sha)
            .unwrap()
            .expect("disk copy");
        assert_eq!(got, b"full quarantined payload");
        assert!(
            read_quarantined_artifact_bytes(&dir, "../etc/passwd")
                .unwrap()
                .is_none()
        );
        assert!(
            read_quarantined_artifact_bytes(&dir, &"cd".repeat(32))
                .unwrap()
                .is_none()
        );

        // Content-hash mismatch must fail closed (never return unverified bytes).
        let wrong_sha = "ef".repeat(32);
        let wrong_path = dir.join(format!("{wrong_sha}.bin"));
        std::fs::write(&wrong_path, payload).unwrap();
        let err = read_quarantined_artifact_bytes(&dir, &wrong_sha)
            .unwrap_err()
            .to_string();
        assert!(err.contains("SHA-256"), "unexpected error: {err}");

        // Oversized quarantine files must be rejected from metadata before bulk reading.
        let big_sha = "ab".repeat(32);
        let big_path = dir.join(format!("{big_sha}.bin"));
        let big_file = std::fs::File::create(&big_path).unwrap();
        big_file
            .set_len(MAX_YARA_DISK_READ_BYTES as u64 + 1)
            .unwrap();
        drop(big_file);
        let err = read_quarantined_artifact_bytes_checked(&dir, &big_sha)
            .unwrap_err()
            .to_string();
        assert!(err.contains("上限"), "unexpected error: {err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compile_yara_rules_rejects_oversized_source() {
        let huge = String::from_utf8(vec![b'a'; MAX_YARA_RULES_TOTAL_BYTES + 1]).unwrap();
        let err = match compile_yara_rules(&huge) {
            Ok(_) => panic!("oversized rule source must be rejected"),
            Err(err) => err.to_string(),
        };
        assert!(err.contains("上限"), "unexpected error: {err}");
    }

    #[cfg(feature = "yara")]
    #[test]
    fn batch_scan_continues_and_tracks_truncation_budget_and_cancel() {
        use std::sync::atomic::AtomicBool;
        use std::time::Duration;

        let compiled = compile_yara_rules(DEFAULT_YARA_RULES).unwrap();
        let sample = b"<?php @error_reporting(0); eval(base64_decode($_POST['x'])); ?>";
        let targets = [
            YaraScanTarget::new(1, sample),
            YaraScanTarget::truncated(2, sample, Some(sample.len() + 128)),
        ];

        // Per-artifact failures/timeouts are recorded per artifact and do not abort the batch.
        let timed_out = scan_batch_with_compiled(
            &targets,
            &compiled,
            Duration::ZERO,
            Duration::from_secs(10),
            None,
        )
        .unwrap();
        assert_eq!(timed_out.errors.len(), targets.len());
        assert!(timed_out.errors.iter().all(|e| e.timed_out));
        assert!(timed_out.results.is_empty());

        let report = scan_batch_with_compiled(
            &targets,
            &compiled,
            DEFAULT_YARA_SCAN_TIMEOUT,
            Duration::from_secs(10),
            None,
        )
        .unwrap();
        assert!(report.errors.is_empty());
        assert_eq!(report.results.len(), 2);
        assert!(!report.results[0].truncated);
        assert_eq!(report.results[0].scanned_bytes, sample.len());
        assert!(report.results[0].notes.is_empty());
        assert!(report.results[1].truncated);
        assert_eq!(report.results[1].scanned_bytes, sample.len());
        assert_eq!(report.results[1].declared_size, Some(sample.len() + 128));
        assert!(
            report.results[1]
                .notes
                .iter()
                .any(|note| note.contains("截断")),
            "truncated coverage note missing: {:?}",
            report.results[1].notes
        );
        assert!(report.results.iter().all(|r| {
            r.matches
                .iter()
                .any(|m| m.rule == "Futilewire_Php_Webshell_Eval")
        }));

        // Zero global budget stops the batch before any artifact is scanned.
        let no_budget = scan_batch_with_compiled(
            &targets,
            &compiled,
            DEFAULT_YARA_SCAN_TIMEOUT,
            Duration::ZERO,
            None,
        )
        .unwrap();
        assert!(no_budget.budget_exhausted);
        assert_eq!(no_budget.unprocessed_artifacts, targets.len());
        assert!(no_budget.results.is_empty());

        // Cancellation flag is checked inside the batch loop.
        let cancel = AtomicBool::new(true);
        let cancelled = scan_batch_with_compiled(
            &targets,
            &compiled,
            DEFAULT_YARA_SCAN_TIMEOUT,
            Duration::from_secs(10),
            Some(&cancel),
        )
        .unwrap();
        assert!(cancelled.cancelled);
        assert_eq!(cancelled.unprocessed_artifacts, targets.len());
        assert!(cancelled.results.is_empty());
    }
}
