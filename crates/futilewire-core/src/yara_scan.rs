//! Optional YARA-X static scanning for extracted artifacts.
//! Enabled with `--features yara` (`yara-x >= 1.19`, zero `protoc`).

use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// Default embedded YARA rule bundle shipped under `rules/default.yar`.
pub const DEFAULT_YARA_RULES: &str = include_str!("../../../rules/default.yar");

/// Maximum allowed size for a custom YARA rules file (4 MiB).
pub const MAX_YARA_RULE_BYTES: usize = 4 * 1024 * 1024;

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

#[cfg(windows)]
fn is_windows_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_windows_reparse_point(_meta: &std::fs::Metadata) -> bool {
    false
}

/// Load a custom YARA rule file from disk using a single bounded read
/// (`MAX_YARA_RULE_BYTES`) to avoid a metadata/read TOCTOU window.
pub fn load_yara_rules_file(path: &Path) -> Result<String, CoreError> {
    let file = std::fs::File::open(path).map_err(|e| {
        CoreError::InvalidArgument(format!("无法打开 YARA 规则 {}：{e}", path.display()))
    })?;
    let mut buf = Vec::new();
    file.take(MAX_YARA_RULE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            CoreError::InvalidArgument(format!("读取 YARA 规则失败 {}：{e}", path.display()))
        })?;
    if buf.len() > MAX_YARA_RULE_BYTES {
        return Err(CoreError::InvalidArgument(format!(
            "YARA 规则文件过大（>{} B 上限）：{}",
            MAX_YARA_RULE_BYTES,
            path.display()
        )));
    }
    String::from_utf8(buf).map_err(|e| {
        CoreError::InvalidArgument(format!("YARA 规则文件非有效 UTF-8 {}：{e}", path.display()))
    })
}

/// Safely re-read a quarantined artifact (`<quarantine_dir>/<sha256>.bin`) from disk
/// using a bounded single-handle non-symlink/non-reparse read (`<= 32 MiB`).
///
/// Returns `Ok(None)` if the quarantined copy does not exist or `sha256` is malformed.
pub fn read_quarantined_artifact_bytes(
    quarantine_dir: &Path,
    sha256: &str,
) -> Result<Option<Vec<u8>>, CoreError> {
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(None);
    }
    let root_meta = match std::fs::symlink_metadata(quarantine_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if root_meta.file_type().is_symlink()
        || is_windows_reparse_point(&root_meta)
        || !root_meta.file_type().is_dir()
    {
        return Err(CoreError::Malformed(
            "安全拒绝：隔离目录不得为符号链接或非目录".to_string(),
        ));
    }
    let root_canon = std::fs::canonicalize(quarantine_dir)?;
    let candidate = quarantine_dir.join(format!("{}.bin", sha256.to_ascii_lowercase()));
    let meta = match std::fs::symlink_metadata(&candidate) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink()
        || is_windows_reparse_point(&meta)
        || !meta.file_type().is_file()
    {
        return Err(CoreError::Malformed(format!(
            "安全拒绝：隔离产物必须是常规非符号链接文件：{}",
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

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // FILE_FLAG_OPEN_REPARSE_POINT (0x0020_0000): do not follow symlinks/junctions.
        opts.custom_flags(0x0020_0000);
    }
    let file = match opts.open(&candidate) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let open_meta = file.metadata()?;
    if open_meta.file_type().is_symlink()
        || is_windows_reparse_point(&open_meta)
        || !open_meta.file_type().is_file()
    {
        return Err(CoreError::Malformed(format!(
            "安全拒绝：打开后的隔离产物为符号链接或非常规文件：{}",
            candidate.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if open_meta.dev() != meta.dev() || open_meta.ino() != meta.ino() {
            return Err(CoreError::Malformed(format!(
                "安全拒绝：隔离产物在校验后发生替换：{}",
                candidate.display()
            )));
        }
    }
    let mut buf = Vec::new();
    file.take(MAX_YARA_DISK_READ_BYTES as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_YARA_DISK_READ_BYTES {
        buf.truncate(MAX_YARA_DISK_READ_BYTES);
    }
    Ok(Some(buf))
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
#[cfg(feature = "yara")]
pub fn compile_yara_rules(rules_src: &str) -> Result<CompiledYaraRules, CoreError> {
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
pub fn compile_yara_rules(_rules_src: &str) -> Result<CompiledYaraRules, CoreError> {
    Err(CoreError::InvalidArgument(
        "未启用 yara feature，请使用 `--features yara` 编译".to_string(),
    ))
}

/// Scan raw bytes using pre-compiled YARA rules.
#[cfg(feature = "yara")]
pub fn scan_bytes_with_compiled(
    data: &[u8],
    compiled: &CompiledYaraRules,
) -> Result<Vec<YaraMatch>, CoreError> {
    let mut scanner = yara_x::Scanner::new(&compiled.rules);
    scanner.set_timeout(DEFAULT_YARA_SCAN_TIMEOUT);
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
pub fn scan_bytes_with_compiled(
    _data: &[u8],
    _compiled: &CompiledYaraRules,
) -> Result<Vec<YaraMatch>, CoreError> {
    Err(CoreError::InvalidArgument(
        "未启用 yara feature，请使用 `--features yara` 编译".to_string(),
    ))
}

/// Convenience wrapper that compiles and scans raw bytes in one call.
pub fn scan_bytes_with_yara(data: &[u8], rules_src: &str) -> Result<Vec<YaraMatch>, CoreError> {
    let compiled = compile_yara_rules(rules_src)?;
    scan_bytes_with_compiled(data, &compiled)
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
        let sha = "ab".repeat(32);
        let p = dir.join(format!("{sha}.bin"));
        std::fs::write(&p, b"full quarantined payload").unwrap();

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

        let _ = std::fs::remove_dir_all(&dir);
    }
}
