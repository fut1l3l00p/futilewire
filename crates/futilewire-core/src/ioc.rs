//! Offline IOC, Suricata EVE JSONL, and declarative Sigma-like rule matching
//! engine (Interface A).
//!
//! Security & memory guarantees:
//! - Strictly read-only, single-handle bounded file loading rejecting symlinks
//!   and Windows reparse points (verifying `(dev, ino)` on Unix).
//! - Pure Rust parsers with zero new external crates, zero regex / ReDoS risk,
//!   and zero dynamic code execution.
//! - Hard caps on file size, rule count, entry count, and match count with
//!   explicit `truncated` reporting.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::dns_deep::DnsDeepReport;
use crate::error::CoreError;
use crate::extract::ExtractedArtifact;
use crate::http::HttpTransaction;
use crate::intel::{
    AttackMapping, MAX_STORYLINE_EVENTS, StorylineEvent, StorylineReport, StorylineStage,
};
use crate::model::{CaptureIndex, proto, sanitize_terminal_inline};
use crate::tls::TlsSummary;
use crate::web_audit::Severity;

/// Maximum bytes allowed per rule / IOC input file (4 MiB).
pub const MAX_IOC_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum IOC / Host timeline entries loaded across one rule set.
pub const MAX_IOC_ENTRIES: usize = 10_000;
/// Maximum declarative Sigma-like rules loaded across one rule set.
pub const MAX_SIGMA_RULES: usize = 512;
/// Maximum Suricata EVE alert events loaded across one rule set.
pub const MAX_EVE_EVENTS: usize = 10_000;
/// Maximum cross-correlation matches emitted in one [`IocMatchReport`].
pub const MAX_IOC_MATCHES: usize = 1_000;
/// Maximum number of rule files accepted in one batch load.
pub const MAX_IOC_RULE_FILES: usize = 32;
/// Maximum stored byte length for any single parsed field string.
const MAX_IOC_FIELD_LEN: usize = 2048;
/// Maximum total lines parsed in CSV or JSONL input.
const MAX_INPUT_LINES: usize = 100_000;
/// Maximum YAML indentation-parser lines per file.
const MAX_YAML_LINES: usize = 16_384;
/// Maximum values retained per Sigma matcher field.
const MAX_SIGMA_VALUES: usize = 256;
/// Maximum detection blocks per Sigma rule.
const MAX_SIGMA_BLOCKS: usize = 16;

// ---------------------------------------------------------------------------
// Data models
// ---------------------------------------------------------------------------

/// Detected offline rule/IOC file format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IocFormat {
    Csv,
    Json,
    SuricataEve,
    SigmaJson,
    SigmaYaml,
}

impl IocFormat {
    pub fn label(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Json => "json",
            Self::SuricataEve => "suricata_eve",
            Self::SigmaJson => "sigma_json",
            Self::SigmaYaml => "sigma_yaml",
        }
    }
}

/// One normalized IOC or host timeline record (Interface A).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IocEntry {
    pub ip: Option<String>,
    pub domain: Option<String>,
    pub sha256: Option<String>,
    pub ja3: Option<String>,
    pub url: Option<String>,
    pub process: Option<String>,
    pub pid: Option<u32>,
    pub ts: Option<String>,
    pub source: Option<String>,
    pub label: Option<String>,
    pub severity: Option<Severity>,
}

/// One extracted Suricata EVE `event_type == "alert"` event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EveAlertEntry {
    pub timestamp: Option<String>,
    pub src_ip: Option<String>,
    pub dest_ip: Option<String>,
    pub dest_port: Option<u16>,
    pub signature: String,
    pub severity: Severity,
    pub hostname: Option<String>,
    pub sni: Option<String>,
    pub rrname: Option<String>,
}

/// String match modifier supported by declarative Sigma-like rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SigmaModifier {
    Exact,
    Contains,
    StartsWith,
    EndsWith,
}

/// One field matcher inside a Sigma detection block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigmaMatcher {
    pub field: String,
    pub modifier: SigmaModifier,
    pub values: Vec<String>,
}

/// Named detection block (`selection`, `filter`, etc.) whose matchers are ANDed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigmaBlock {
    pub name: String,
    pub matchers: Vec<SigmaMatcher>,
}

/// Supported simple boolean condition over detection blocks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SigmaCondition {
    /// Single named block must match (e.g. `selection`).
    Named(String),
    /// All detection blocks must match (`all of them`).
    AllOfThem,
    /// At least one detection block must match (`1 of them`).
    OneOfThem,
    /// `positive` matches and `negative` does not (`selection and not filter`).
    AndNot { positive: String, negative: String },
    /// All blocks matching a name prefix must match (`all of selection*`).
    AllOfPrefix(String),
    /// At least one block matching a name prefix must match (`1 of selection*`).
    OneOfPrefix(String),
}

/// One parsed offline declarative Sigma-like rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigmaRule {
    pub title: String,
    pub id: String,
    pub level: Severity,
    pub description: Option<String>,
    pub tags: Vec<String>,
    pub detection_blocks: Vec<SigmaBlock>,
    pub condition: SigmaCondition,
}

/// Loaded collection of IOC entries, Suricata EVE alerts, and Sigma-like rules.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IocRuleSet {
    pub entries: Vec<IocEntry>,
    pub eve_alerts: Vec<EveAlertEntry>,
    pub sigma_rules: Vec<SigmaRule>,
    pub loaded_files: Vec<String>,
    pub formats: Vec<String>,
    pub truncated: bool,
    pub warnings: Vec<String>,
}

impl IocRuleSet {
    pub fn total_rules(&self) -> usize {
        self.entries
            .len()
            .saturating_add(self.eve_alerts.len())
            .saturating_add(self.sigma_rules.len())
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.eve_alerts.is_empty() && self.sigma_rules.is_empty()
    }

    fn merge_from(&mut self, mut other: Self) {
        let rem_ioc = MAX_IOC_ENTRIES.saturating_sub(self.entries.len());
        if other.entries.len() > rem_ioc {
            other.entries.truncate(rem_ioc);
            self.truncated = true;
            self.warnings
                .push(format!("IOC 条目超过上限 {MAX_IOC_ENTRIES}，已截断"));
        }
        self.entries.extend(other.entries);

        let rem_eve = MAX_EVE_EVENTS.saturating_sub(self.eve_alerts.len());
        if other.eve_alerts.len() > rem_eve {
            other.eve_alerts.truncate(rem_eve);
            self.truncated = true;
            self.warnings.push(format!(
                "Suricata EVE 告警超过上限 {MAX_EVE_EVENTS}，已截断"
            ));
        }
        self.eve_alerts.extend(other.eve_alerts);

        let rem_sig = MAX_SIGMA_RULES.saturating_sub(self.sigma_rules.len());
        if other.sigma_rules.len() > rem_sig {
            other.sigma_rules.truncate(rem_sig);
            self.truncated = true;
            self.warnings
                .push(format!("Sigma 规则超过上限 {MAX_SIGMA_RULES}，已截断"));
        }
        self.sigma_rules.extend(other.sigma_rules);

        self.loaded_files.extend(other.loaded_files);
        for f in other.formats {
            if !self.formats.contains(&f) {
                self.formats.push(f);
            }
        }
        self.truncated |= other.truncated;
        for w in other.warnings {
            if self.warnings.len() < 64 && !self.warnings.contains(&w) {
                self.warnings.push(w);
            }
        }
    }
}

/// Origin rule kind for an [`IocMatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IocMatchKind {
    IocEntry,
    SuricataEve,
    SigmaRule,
}

impl IocMatchKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::IocEntry => "IOC/主机时间线",
            Self::SuricataEve => "Suricata EVE",
            Self::SigmaRule => "Sigma 规则",
        }
    }
}

/// Traffic artifact/entity type that triggered an [`IocMatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IocMatchTarget {
    Endpoint,
    Artifact,
    HttpTxn,
    Tls,
    Dns,
    Stream,
}

impl IocMatchTarget {
    pub fn label(self) -> &'static str {
        match self {
            Self::Endpoint => "端点",
            Self::Artifact => "提取文件",
            Self::HttpTxn => "HTTP",
            Self::Tls => "TLS",
            Self::Dns => "DNS",
            Self::Stream => "流",
        }
    }
}

/// One cross-correlation match between offline rules/IOCs and capture evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IocMatch {
    pub kind: IocMatchKind,
    pub target: IocMatchTarget,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub matched_field: String,
    pub matched_value: String,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub stream_id: Option<u32>,
    pub frame_number: Option<u32>,
    pub artifact_sha256: Option<String>,
    pub host_process: Option<String>,
    pub host_pid: Option<u32>,
    pub host_ts: Option<String>,
    pub host_source: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub detail: String,
}

/// Bounded report returned by [`match_ioc_rules_cancellable`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IocMatchReport {
    pub loaded_files: Vec<String>,
    pub formats: Vec<String>,
    pub total_ioc_entries: usize,
    pub total_eve_alerts: usize,
    pub total_sigma_rules: usize,
    pub matches: Vec<IocMatch>,
    pub total_matches: usize,
    pub truncated: bool,
    pub matched_endpoints: Vec<String>,
    pub matched_artifact_sha256s: Vec<String>,
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// Bounded non-symlink single-handle file loader
// ---------------------------------------------------------------------------

fn read_bounded_rule_file(path: &Path) -> Result<String, CoreError> {
    let link_meta = std::fs::symlink_metadata(path).map_err(|_| {
        CoreError::InvalidArgument(format!("无法访问规则/IOC 文件：{}", path.display()))
    })?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return Err(CoreError::InvalidArgument(format!(
            "规则/IOC 文件必须是普通非符号链接文件：{}",
            path.display()
        )));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if (link_meta.file_attributes() & 0x0400) != 0 {
            return Err(CoreError::InvalidArgument(format!(
                "规则/IOC 文件是重解析点/符号链接，已拒绝：{}",
                path.display()
            )));
        }
    }
    if link_meta.len() > MAX_IOC_FILE_BYTES as u64 {
        return Err(CoreError::InvalidArgument(format!(
            "规则/IOC 文件超过大小上限 {MAX_IOC_FILE_BYTES} B：{}",
            path.display()
        )));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // FILE_FLAG_OPEN_REPARSE_POINT
        opts.custom_flags(0x0020_0000);
    }
    let file = opts.open(path).map_err(|_| {
        CoreError::InvalidArgument(format!("无法打开规则/IOC 文件：{}", path.display()))
    })?;
    let file_meta = file.metadata().map_err(|_| {
        CoreError::InvalidArgument(format!("无法读取规则/IOC 文件元数据：{}", path.display()))
    })?;
    if !file_meta.file_type().is_file() || file_meta.file_type().is_symlink() {
        return Err(CoreError::InvalidArgument(format!(
            "规则/IOC 文件打开后不是普通非符号链接文件：{}",
            path.display()
        )));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        // FILE_ATTRIBUTE_REPARSE_POINT
        if (file_meta.file_attributes() & 0x0400) != 0 {
            return Err(CoreError::InvalidArgument(format!(
                "规则/IOC 文件是重解析点/符号链接，已拒绝：{}",
                path.display()
            )));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if file_meta.dev() != link_meta.dev() || file_meta.ino() != link_meta.ino() {
            return Err(CoreError::InvalidArgument(format!(
                "规则/IOC 文件在读取期间发生替换：{}",
                path.display()
            )));
        }
    }
    let mut buf = Vec::new();
    file.take(MAX_IOC_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| {
            CoreError::InvalidArgument(format!("读取规则/IOC 文件失败：{}", path.display()))
        })?;
    if buf.len() > MAX_IOC_FILE_BYTES {
        return Err(CoreError::InvalidArgument(format!(
            "规则/IOC 文件超出读取上限 {MAX_IOC_FILE_BYTES} B：{}",
            path.display()
        )));
    }
    let text = std::str::from_utf8(&buf).map_err(|_| {
        CoreError::InvalidArgument(format!("规则/IOC 文件不是有效 UTF-8：{}", path.display()))
    })?;
    Ok(text.strip_prefix('\u{feff}').unwrap_or(text).to_string())
}

/// Safely load one or more offline IOC / Suricata EVE / Sigma-like rule files.
pub fn load_ioc_rule_files(paths: &[PathBuf]) -> Result<IocRuleSet, CoreError> {
    if paths.len() > MAX_IOC_RULE_FILES {
        return Err(CoreError::InvalidArgument(format!(
            "规则/IOC 文件数量 {} 超过上限 {MAX_IOC_RULE_FILES}",
            paths.len()
        )));
    }
    let mut combined = IocRuleSet::default();
    for path in paths {
        let content = read_bounded_rule_file(path)?;
        let display = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(sanitize_terminal_inline)
            .unwrap_or_else(|| "rules".to_string());
        let parsed = parse_ioc_str(&content, &display)?;
        combined.merge_from(parsed);
    }
    Ok(combined)
}

// ---------------------------------------------------------------------------
// Normalization & matching helpers
// ---------------------------------------------------------------------------

fn clip_str(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= MAX_IOC_FIELD_LEN {
        return trimmed.to_string();
    }
    let mut end = MAX_IOC_FIELD_LEN;
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_string()
}

fn opt_str(raw: &str) -> Option<String> {
    let s = clip_str(raw);
    (!s.is_empty()).then_some(s)
}

fn parse_severity_str(raw: &str) -> Option<Severity> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" | "crit" | "严重" | "1" => Some(Severity::Critical),
        "high" | "高" | "2" => Some(Severity::High),
        "medium" | "med" | "中" | "3" => Some(Severity::Medium),
        "low" | "info" | "informational" | "低" | "信息" | "4" => Some(Severity::Low),
        _ => None,
    }
}

fn parse_eve_severity(raw: Option<u64>) -> Severity {
    match raw.unwrap_or(3) {
        0 | 1 => Severity::Critical,
        2 => Severity::High,
        3 => Severity::Medium,
        _ => Severity::Low,
    }
}

fn normalize_domain_name(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s.len() > MAX_IOC_FIELD_LEN || s.contains(char::is_whitespace) {
        return None;
    }
    let no_port = if s.starts_with('[') {
        s.find(']').map(|end| &s[1..end]).unwrap_or(&s)
    } else if s.matches(':').count() == 1 {
        s.rsplit_once(':').map(|(h, _)| h).unwrap_or(&s)
    } else {
        &s
    }
    .trim_end_matches('.');
    (!no_port.is_empty()).then(|| no_port.to_string())
}

fn normalize_hash(raw: &str, expected_len: usize) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.len() == expected_len && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(s)
    } else {
        None
    }
}

fn normalize_ts_string(raw: &str) -> Option<String> {
    let s = clip_str(raw);
    if s.is_empty() {
        return None;
    }
    // Accept ISO-8601-ish strings or numeric Unix sec/ms/us timestamps directly.
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return Some(s);
    }
    Some(s)
}

fn parse_pid_val(raw: &str) -> Option<u32> {
    raw.trim().parse::<u32>().ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IpPattern {
    V4 {
        network: u32,
        mask: u32,
    },
    V6 {
        network: u128,
        mask: u128,
        prefix_len: u8,
    },
}

impl IpPattern {
    fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        if let Some((ip_str, prefix_str)) = s.split_once('/') {
            let prefix: u8 = prefix_str.trim().parse().ok()?;
            match ip_str.trim().parse::<IpAddr>().ok()? {
                IpAddr::V4(v4) => {
                    if prefix > 32 {
                        return None;
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix)
                    };
                    Some(Self::V4 {
                        network: u32::from(v4) & mask,
                        mask,
                    })
                }
                IpAddr::V6(v6) => {
                    if prefix > 128 {
                        return None;
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u128::MAX << (128 - prefix)
                    };
                    Some(Self::V6 {
                        network: u128::from(v6) & mask,
                        mask,
                        prefix_len: prefix,
                    })
                }
            }
        } else {
            match s.parse::<IpAddr>().ok()?.to_canonical() {
                IpAddr::V4(v4) => Some(Self::V4 {
                    network: u32::from(v4),
                    mask: u32::MAX,
                }),
                IpAddr::V6(v6) => Some(Self::V6 {
                    network: u128::from(v6),
                    mask: u128::MAX,
                    prefix_len: 128,
                }),
            }
        }
    }

    fn matches(self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        match (self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (
                Self::V6 {
                    network,
                    mask,
                    prefix_len: _,
                },
                IpAddr::V6(v6),
            ) => (u128::from(v6) & mask) == network,
            (Self::V4 { network, mask }, IpAddr::V6(v6)) => v6
                .to_ipv4_mapped()
                .is_some_and(|v4: Ipv4Addr| (u32::from(v4) & mask) == network),
            (
                Self::V6 {
                    network,
                    mask,
                    prefix_len,
                },
                IpAddr::V4(v4),
            ) => {
                if prefix_len < 96 || (network >> 32) != 0xffff {
                    return false;
                }
                let v6: Ipv6Addr = v4.to_ipv6_mapped();
                (u128::from(v6) & mask) == network
            }
        }
    }
}

fn domain_eq_or_sub(pattern: &str, candidate: &str) -> bool {
    let Some(p) = normalize_domain_name(pattern) else {
        return false;
    };
    let Some(c) = normalize_domain_name(candidate) else {
        return false;
    };
    if let Some(suffix) = p.strip_prefix('.') {
        !suffix.is_empty() && (c == suffix || c.ends_with(&format!(".{suffix}")))
    } else {
        c == p || c.ends_with(&format!(".{p}"))
    }
}

fn canonical_ip_string(raw: &str) -> Option<String> {
    raw.trim()
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical().to_string())
}

// ---------------------------------------------------------------------------
// Format auto-detection & parsers
// ---------------------------------------------------------------------------

fn detect_format(text: &str, source_name: &str) -> IocFormat {
    let lower_name = source_name.to_ascii_lowercase();
    let trimmed = text.trim_start();
    if lower_name.ends_with(".yaml") || lower_name.ends_with(".yml") {
        return IocFormat::SigmaYaml;
    }
    if lower_name.ends_with(".csv") {
        return IocFormat::Csv;
    }
    if trimmed.starts_with('[') {
        return IocFormat::Json;
    }
    if trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(obj) = val.as_object() {
                if obj.contains_key("detection") && obj.contains_key("title") {
                    return IocFormat::SigmaJson;
                }
                if obj.contains_key("iocs")
                    || obj.contains_key("items")
                    || obj.contains_key("events")
                {
                    return IocFormat::Json;
                }
                if obj.contains_key("event_type") {
                    return IocFormat::SuricataEve;
                }
                if obj.contains_key("ip")
                    || obj.contains_key("domain")
                    || obj.contains_key("sha256")
                    || obj.contains_key("ja3")
                    || obj.contains_key("url")
                {
                    return IocFormat::Json;
                }
            }
            return IocFormat::Json;
        }
        // Multiple JSON objects separated by newlines -> Suricata EVE JSONL.
        return IocFormat::SuricataEve;
    }
    // Check for YAML Sigma indicators, skipping document markers (`---`).
    let first_non_comment = trimmed
        .lines()
        .map(|l| l.trim())
        .find(|l| !l.is_empty() && !l.starts_with('#') && *l != "---")
        .unwrap_or("");
    if (first_non_comment.starts_with("title:") || first_non_comment.starts_with("id:"))
        && text.contains("\ndetection:")
    {
        return IocFormat::SigmaYaml;
    }
    if first_non_comment.starts_with('{') {
        return IocFormat::SuricataEve;
    }
    IocFormat::Csv
}

/// Parse an offline IOC / Suricata EVE / Sigma-like rule document from UTF-8 text.
pub fn parse_ioc_str(text: &str, source_name: &str) -> Result<IocRuleSet, CoreError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let fmt = detect_format(text, source_name);
    let mut rs = match fmt {
        IocFormat::Csv => parse_csv_iocs(text)?,
        IocFormat::Json => parse_json_iocs(text)?,
        IocFormat::SuricataEve => parse_suricata_eve_jsonl(text)?,
        IocFormat::SigmaJson => parse_sigma_json(text)?,
        IocFormat::SigmaYaml => parse_sigma_yaml(text)?,
    };
    rs.loaded_files.push(sanitize_terminal_inline(source_name));
    let label = fmt.label().to_string();
    if !rs.formats.contains(&label) {
        rs.formats.push(label);
    }
    Ok(rs)
}

/// RFC 4180 quote-aware CSV parser (handles CRLF, BOM, embedded quotes, `#` comment lines).
/// Returns `(records, truncated)`.
fn parse_csv_records(text: &str) -> (Vec<Vec<String>>, bool) {
    let mut records = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let n = bytes.len();

    while i < n && records.len() < MAX_INPUT_LINES {
        // Skip empty lines and `#` comments at record start.
        if bytes[i] == b'\r' || bytes[i] == b'\n' {
            i += 1;
            continue;
        }
        if bytes[i] == b'#' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let mut fields = Vec::new();
        loop {
            if i < n && bytes[i] == b'"' {
                i += 1; // opening quote
                let start = i;
                let mut field = String::new();
                let mut chunk_start = start;
                while i < n {
                    if bytes[i] == b'"' {
                        field.push_str(&text[chunk_start..i]);
                        if i + 1 < n && bytes[i + 1] == b'"' {
                            field.push('"');
                            i += 2;
                            chunk_start = i;
                        } else {
                            i += 1; // closing quote
                            chunk_start = i;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                if chunk_start < i {
                    field.push_str(&text[chunk_start..i]);
                }
                // Consume/skip any trailing garbage after closing quote until delimiter/newline/EOF.
                while i < n && bytes[i] != b',' && bytes[i] != b'\r' && bytes[i] != b'\n' {
                    i += 1;
                }
                fields.push(clip_str(&field));
            } else {
                let start = i;
                while i < n && bytes[i] != b',' && bytes[i] != b'\r' && bytes[i] != b'\n' {
                    i += 1;
                }
                fields.push(clip_str(&text[start..i]));
            }
            if i < n && bytes[i] == b',' {
                i += 1;
                continue;
            }
            if i < n && bytes[i] == b'\r' {
                i += 1;
            }
            if i < n && bytes[i] == b'\n' {
                i += 1;
            }
            break;
        }
        if fields.iter().any(|f| !f.is_empty()) {
            records.push(fields);
        }
    }
    let mut truncated = false;
    if records.len() >= MAX_INPUT_LINES {
        while i < n {
            if bytes[i] == b'\r' || bytes[i] == b'\n' || bytes[i] == b' ' || bytes[i] == b'\t' {
                i += 1;
                continue;
            }
            if bytes[i] == b'#' {
                while i < n && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            truncated = true;
            break;
        }
    }
    (records, truncated)
}

fn parse_csv_iocs(text: &str) -> Result<IocRuleSet, CoreError> {
    let mut rs = IocRuleSet::default();
    let (records, lines_truncated) = parse_csv_records(text);
    if lines_truncated {
        rs.truncated = true;
        rs.warnings
            .push(format!("CSV 行数超过上限 {MAX_INPUT_LINES}，已截断"));
    }
    if records.is_empty() {
        return Ok(rs);
    }
    let header = &records[0];
    let col_names: Vec<String> = header
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let known = [
        "ip", "domain", "sha256", "ja3", "url", "process", "pid", "ts", "source", "label",
        "severity",
    ];
    if !col_names.iter().any(|c| known.contains(&c.as_str())) {
        return Err(CoreError::InvalidArgument(
            "CSV 缺少可识别的 IOC 表头列（至少包含 ip/domain/sha256/ja3/url 之一）".to_string(),
        ));
    }

    for (row_idx, row) in records.iter().skip(1).enumerate() {
        if rs.entries.len() >= MAX_IOC_ENTRIES {
            rs.truncated = true;
            rs.warnings
                .push(format!("CSV IOC 达到上限 {MAX_IOC_ENTRIES}，已截断"));
            break;
        }
        let mut entry = IocEntry::default();
        for (idx, col) in col_names.iter().enumerate() {
            let Some(val) = row.get(idx) else {
                continue;
            };
            if val.is_empty() {
                continue;
            }
            match col.as_str() {
                "ip" => {
                    if let Some(ip) = opt_str(val) {
                        if IpPattern::parse(&ip).is_some() {
                            entry.ip = Some(ip);
                        } else if rs.warnings.len() < 16 {
                            rs.warnings.push(format!(
                                "CSV 第 {} 行跳过无效 IP/CIDR：`{}`",
                                row_idx + 2,
                                sanitize_terminal_inline(&ip)
                            ));
                        }
                    }
                }
                "domain" => entry.domain = normalize_domain_name(val),
                "sha256" => entry.sha256 = normalize_hash(val, 64),
                "ja3" => entry.ja3 = normalize_hash(val, 32),
                "url" => entry.url = opt_str(val),
                "process" => entry.process = opt_str(val),
                "pid" => entry.pid = parse_pid_val(val),
                "ts" => entry.ts = normalize_ts_string(val),
                "source" => entry.source = opt_str(val),
                "label" => entry.label = opt_str(val).map(|s| sanitize_terminal_inline(&s)),
                "severity" => entry.severity = parse_severity_str(val),
                _ => {} // Ignore unknown columns cleanly.
            }
        }
        if has_matchable_ioc(&entry) {
            rs.entries.push(entry);
        }
    }
    Ok(rs)
}

fn has_matchable_ioc(e: &IocEntry) -> bool {
    e.ip.is_some() || e.domain.is_some() || e.sha256.is_some() || e.ja3.is_some() || e.url.is_some()
}

fn json_val_to_string(val: &serde_json::Value) -> Option<String> {
    match val {
        serde_json::Value::String(s) => opt_str(s),
        serde_json::Value::Number(n) => opt_str(&n.to_string()),
        _ => None,
    }
}

fn parse_ioc_json_object(
    obj: &serde_json::Map<String, serde_json::Value>,
    warnings: &mut Vec<String>,
) -> Option<IocEntry> {
    let mut entry = IocEntry::default();
    if let Some(v) = obj.get("ip").and_then(json_val_to_string) {
        if IpPattern::parse(&v).is_some() {
            entry.ip = Some(v);
        } else if warnings.len() < 16 {
            warnings.push(format!(
                "JSON IOC 跳过无效 IP/CIDR：`{}`",
                sanitize_terminal_inline(&v)
            ));
        }
    }
    if let Some(v) = obj.get("domain").and_then(json_val_to_string) {
        entry.domain = normalize_domain_name(&v);
    }
    if let Some(v) = obj.get("sha256").and_then(json_val_to_string) {
        entry.sha256 = normalize_hash(&v, 64);
    }
    if let Some(v) = obj.get("ja3").and_then(json_val_to_string) {
        entry.ja3 = normalize_hash(&v, 32);
    }
    if let Some(v) = obj.get("url").and_then(json_val_to_string) {
        entry.url = Some(v);
    }
    if let Some(v) = obj.get("process").and_then(json_val_to_string) {
        entry.process = Some(v);
    }
    if let Some(v) = obj.get("pid") {
        entry.pid = match v {
            serde_json::Value::Number(n) => n.as_u64().and_then(|u| u32::try_from(u).ok()),
            serde_json::Value::String(s) => parse_pid_val(s),
            _ => None,
        };
    }
    if let Some(v) = obj.get("ts").and_then(json_val_to_string) {
        entry.ts = normalize_ts_string(&v);
    }
    if let Some(v) = obj.get("source").and_then(json_val_to_string) {
        entry.source = Some(v);
    }
    if let Some(v) = obj.get("label").and_then(json_val_to_string) {
        entry.label = Some(sanitize_terminal_inline(&v));
    }
    if let Some(v) = obj.get("severity").and_then(json_val_to_string) {
        entry.severity = parse_severity_str(&v);
    }
    has_matchable_ioc(&entry).then_some(entry)
}

fn parse_json_iocs(text: &str) -> Result<IocRuleSet, CoreError> {
    let val: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| CoreError::InvalidArgument(format!("IOC JSON 解析失败：{e}")))?;
    let mut rs = IocRuleSet::default();
    let arr_opt = match &val {
        serde_json::Value::Array(arr) => Some(arr.as_slice()),
        serde_json::Value::Object(obj) => obj
            .get("iocs")
            .or_else(|| obj.get("items"))
            .or_else(|| obj.get("events"))
            .and_then(|v| v.as_array())
            .map(|v| v.as_slice()),
        _ => None,
    };
    if let Some(arr) = arr_opt {
        for item in arr {
            if rs.entries.len() >= MAX_IOC_ENTRIES {
                rs.truncated = true;
                rs.warnings
                    .push(format!("JSON IOC 达到上限 {MAX_IOC_ENTRIES}，已截断"));
                break;
            }
            if let Some(obj) = item.as_object()
                && let Some(entry) = parse_ioc_json_object(obj, &mut rs.warnings)
            {
                rs.entries.push(entry);
            }
        }
    } else if let Some(obj) = val.as_object() {
        if let Some(entry) = parse_ioc_json_object(obj, &mut rs.warnings) {
            rs.entries.push(entry);
        } else {
            return Err(CoreError::InvalidArgument(
                "JSON IOC 未包含有效数组（iocs/items/events）或可匹配 IOC 字段".to_string(),
            ));
        }
    } else {
        return Err(CoreError::InvalidArgument(
            "JSON IOC 顶层必须为数组或对象".to_string(),
        ));
    }
    Ok(rs)
}

fn parse_suricata_eve_jsonl(text: &str) -> Result<IocRuleSet, CoreError> {
    let mut rs = IocRuleSet::default();
    for (line_no, line) in text.lines().enumerate() {
        if line_no >= MAX_INPUT_LINES {
            rs.truncated = true;
            rs.warnings
                .push(format!("EVE JSONL 超过最大行数 {MAX_INPUT_LINES}，已截断"));
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            if rs.warnings.len() < 16 {
                rs.warnings
                    .push(format!("跳过无效 EVE JSON 行 #{}", line_no + 1));
            }
            continue;
        };
        let Some(obj) = val.as_object() else {
            continue;
        };
        let ev_type = obj.get("event_type").and_then(|v| v.as_str()).unwrap_or("");
        if ev_type != "alert" {
            continue;
        }
        if rs.eve_alerts.len() >= MAX_EVE_EVENTS {
            rs.truncated = true;
            rs.warnings.push(format!(
                "Suricata EVE 告警达到上限 {MAX_EVE_EVENTS}，已截断"
            ));
            break;
        }
        let alert_obj = obj.get("alert").and_then(|v| v.as_object());
        let signature = alert_obj
            .and_then(|a| a.get("signature"))
            .and_then(|v| v.as_str())
            .map(|s| sanitize_terminal_inline(&clip_str(s)))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Suricata Alert".to_string());
        let severity = parse_eve_severity(
            alert_obj
                .and_then(|a| a.get("severity"))
                .and_then(|v| v.as_u64()),
        );
        let src_ip = obj
            .get("src_ip")
            .and_then(|v| v.as_str())
            .and_then(canonical_ip_string);
        let dest_ip = obj
            .get("dest_ip")
            .and_then(|v| v.as_str())
            .and_then(canonical_ip_string);
        let dest_port = obj
            .get("dest_port")
            .and_then(|v| v.as_u64())
            .and_then(|p| u16::try_from(p).ok());
        let timestamp = obj.get("timestamp").and_then(json_val_to_string);
        let hostname = obj
            .get("http")
            .and_then(|h| h.get("hostname"))
            .and_then(|v| v.as_str())
            .and_then(normalize_domain_name);
        let sni = obj
            .get("tls")
            .and_then(|t| t.get("sni"))
            .and_then(|v| v.as_str())
            .and_then(normalize_domain_name);
        let rrname = obj
            .get("dns")
            .and_then(|d| d.get("rrname"))
            .and_then(|v| v.as_str())
            .and_then(normalize_domain_name);
        if src_ip.is_some()
            || dest_ip.is_some()
            || hostname.is_some()
            || sni.is_some()
            || rrname.is_some()
        {
            rs.eve_alerts.push(EveAlertEntry {
                timestamp,
                src_ip,
                dest_ip,
                dest_port,
                signature,
                severity,
                hostname,
                sni,
                rrname,
            });
        }
    }
    Ok(rs)
}

// ---------------------------------------------------------------------------
// Declarative Sigma-like rule parser (JSON + pure-Rust YAML subset)
// ---------------------------------------------------------------------------

fn parse_sigma_field_spec(raw: &str) -> Result<(String, SigmaModifier), CoreError> {
    let lower = raw.trim().to_ascii_lowercase();
    let mut parts = lower.split('|');
    let field = parts.next().unwrap_or("").trim().to_string();
    if field.is_empty() {
        return Err(CoreError::InvalidArgument(format!(
            "Sigma 字段名不能为空：`{}`",
            sanitize_terminal_inline(raw)
        )));
    }
    if !is_supported_sigma_field(&field) {
        return Err(CoreError::InvalidArgument(format!(
            "Sigma 规则包含不受支持的字段：`{}`",
            sanitize_terminal_inline(&field)
        )));
    }
    let modifier = match (parts.next(), parts.next()) {
        (None, None) => SigmaModifier::Exact,
        (Some(m), None) => match m.trim() {
            "contains" => SigmaModifier::Contains,
            "startswith" => SigmaModifier::StartsWith,
            "endswith" => SigmaModifier::EndsWith,
            other => {
                return Err(CoreError::InvalidArgument(format!(
                    "Sigma 规则包含不支持的修饰符：`{}`（来自 `{}`）",
                    sanitize_terminal_inline(other),
                    sanitize_terminal_inline(raw)
                )));
            }
        },
        (Some(_), Some(_)) => {
            return Err(CoreError::InvalidArgument(format!(
                "Sigma 规则不支持链式修饰符：`{}`",
                sanitize_terminal_inline(raw)
            )));
        }
        (None, Some(_)) => unreachable!(),
    };
    Ok((field, modifier))
}

fn is_supported_sigma_field(field: &str) -> bool {
    matches!(
        field,
        "dst_ip"
            | "src_ip"
            | "ip"
            | "domain"
            | "dns.question.name"
            | "tls.sni"
            | "http.host"
            | "url"
            | "http.uri"
            | "http.method"
            | "http.user_agent"
            | "ja3"
            | "dst_port"
            | "sha256"
    )
}

fn is_valid_block_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

fn parse_sigma_condition(raw: &str, blocks: &[SigmaBlock]) -> Result<SigmaCondition, CoreError> {
    if blocks.is_empty() {
        return Err(CoreError::InvalidArgument(
            "Sigma 规则缺少有效 detection 检测块".to_string(),
        ));
    }
    let find_non_empty = |name: &str| {
        blocks
            .iter()
            .any(|b| b.name == name && !b.matchers.is_empty())
    };

    let s = raw.trim();
    if s.is_empty() {
        if blocks.len() == 1 && !blocks[0].matchers.is_empty() {
            return Ok(SigmaCondition::Named(blocks[0].name.clone()));
        }
        return Err(CoreError::InvalidArgument(
            "Sigma 规则含多个 detection 块时必须显式指定 condition".to_string(),
        ));
    }
    let lower = s.to_ascii_lowercase();
    if lower == "all of them" {
        return Ok(SigmaCondition::AllOfThem);
    }
    if lower == "1 of them" || lower == "any of them" {
        return Ok(SigmaCondition::OneOfThem);
    }
    if let Some(pat) = lower.strip_prefix("all of ") {
        let pat_t = pat.trim();
        let prefix = pat_t
            .strip_suffix('*')
            .ok_or_else(|| {
                CoreError::InvalidArgument(format!(
                    "不支持的 Sigma condition 表达式：`{}`",
                    sanitize_terminal_inline(s)
                ))
            })?
            .trim()
            .to_string();
        if !is_valid_block_ident(&prefix)
            || !blocks
                .iter()
                .any(|b| b.name.starts_with(prefix.as_str()) && !b.matchers.is_empty())
        {
            return Err(CoreError::InvalidArgument(format!(
                "Sigma condition `{}` 未匹配到非空检测块",
                sanitize_terminal_inline(s)
            )));
        }
        return Ok(SigmaCondition::AllOfPrefix(prefix));
    }
    if let Some(pat) = lower.strip_prefix("1 of ") {
        let pat_t = pat.trim();
        let prefix = pat_t
            .strip_suffix('*')
            .ok_or_else(|| {
                CoreError::InvalidArgument(format!(
                    "不支持的 Sigma condition 表达式：`{}`",
                    sanitize_terminal_inline(s)
                ))
            })?
            .trim()
            .to_string();
        if !is_valid_block_ident(&prefix)
            || !blocks
                .iter()
                .any(|b| b.name.starts_with(prefix.as_str()) && !b.matchers.is_empty())
        {
            return Err(CoreError::InvalidArgument(format!(
                "Sigma condition `{}` 未匹配到非空检测块",
                sanitize_terminal_inline(s)
            )));
        }
        return Ok(SigmaCondition::OneOfPrefix(prefix));
    }
    if let Some((left, right)) = lower.split_once(" and not ") {
        let pos = left.trim().to_string();
        let neg = right.trim().to_string();
        if !is_valid_block_ident(&pos) || !is_valid_block_ident(&neg) {
            return Err(CoreError::InvalidArgument(format!(
                "不支持的 Sigma condition 表达式：`{}`",
                sanitize_terminal_inline(s)
            )));
        }
        if !find_non_empty(&pos) {
            return Err(CoreError::InvalidArgument(format!(
                "Sigma condition `{}` 引用的正向检测块 `{}` 不存在或为空",
                sanitize_terminal_inline(s),
                sanitize_terminal_inline(&pos)
            )));
        }
        if !find_non_empty(&neg) {
            return Err(CoreError::InvalidArgument(format!(
                "Sigma condition `{}` 引用的排除检测块 `{}` 不存在或为空",
                sanitize_terminal_inline(s),
                sanitize_terminal_inline(&neg)
            )));
        }
        return Ok(SigmaCondition::AndNot {
            positive: pos,
            negative: neg,
        });
    }
    if is_valid_block_ident(&lower) && find_non_empty(&lower) {
        return Ok(SigmaCondition::Named(lower));
    }
    Err(CoreError::InvalidArgument(format!(
        "不支持的 Sigma condition 表达式或引用了不存在/空的检测块：`{}`",
        sanitize_terminal_inline(s)
    )))
}

fn parse_sigma_json_rule(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<SigmaRule, CoreError> {
    let title = obj
        .get("title")
        .and_then(|v| v.as_str())
        .map(|s| sanitize_terminal_inline(&clip_str(s)))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CoreError::InvalidArgument("Sigma JSON 规则缺少 title".to_string()))?;
    let id = obj
        .get("id")
        .and_then(|v| v.as_str())
        .map(|s| sanitize_terminal_inline(&clip_str(s)))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| title.clone());
    let level = obj
        .get("level")
        .and_then(|v| v.as_str())
        .and_then(parse_severity_str)
        .unwrap_or(Severity::Medium);
    let description = obj
        .get("description")
        .and_then(|v| v.as_str())
        .and_then(opt_str)
        .map(|s| sanitize_terminal_inline(&s));
    let tags: Vec<String> = obj
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().and_then(opt_str))
                .take(32)
                .collect()
        })
        .unwrap_or_default();
    let det_obj = obj
        .get("detection")
        .and_then(|v| v.as_object())
        .ok_or_else(|| {
            CoreError::InvalidArgument("Sigma JSON 规则缺少 detection 对象".to_string())
        })?;
    let mut blocks = Vec::new();
    let mut cond_raw = String::new();
    for (k, v) in det_obj {
        if k.eq_ignore_ascii_case("condition") {
            match v.as_str() {
                Some(cs) => cond_raw = cs.to_string(),
                None => {
                    return Err(CoreError::InvalidArgument(format!(
                        "Sigma 规则 `{title}` 的 condition 必须是字符串"
                    )));
                }
            }
            continue;
        }
        if blocks.len() >= MAX_SIGMA_BLOCKS {
            return Err(CoreError::InvalidArgument(format!(
                "Sigma 规则 `{title}` 的 detection 块数量超过上限 {MAX_SIGMA_BLOCKS}"
            )));
        }
        let block_map = v.as_object().ok_or_else(|| {
            CoreError::InvalidArgument(format!(
                "Sigma 规则 `{title}` 的 detection 块 `{}` 必须是对象",
                sanitize_terminal_inline(k)
            ))
        })?;
        let mut matchers = Vec::new();
        for (field_spec, val) in block_map {
            let (field, modifier) = parse_sigma_field_spec(field_spec)?;
            let values: Vec<String> = match val {
                serde_json::Value::Array(arr) => arr
                    .iter()
                    .filter_map(json_val_to_string)
                    .take(MAX_SIGMA_VALUES)
                    .collect(),
                other => json_val_to_string(other).into_iter().collect(),
            };
            if values.is_empty() {
                return Err(CoreError::InvalidArgument(format!(
                    "Sigma 规则 `{title}` 的字段 `{}` 未包含有效匹配值",
                    sanitize_terminal_inline(field_spec)
                )));
            }
            matchers.push(SigmaMatcher {
                field,
                modifier,
                values,
            });
        }
        if matchers.is_empty() {
            return Err(CoreError::InvalidArgument(format!(
                "Sigma 规则 `{title}` 的 detection 块 `{}` 为空",
                sanitize_terminal_inline(k)
            )));
        }
        blocks.push(SigmaBlock {
            name: k.trim().to_ascii_lowercase(),
            matchers,
        });
    }
    if blocks.is_empty() {
        return Err(CoreError::InvalidArgument(format!(
            "Sigma 规则 `{title}` 的 detection 未包含受支持字段"
        )));
    }
    let condition = parse_sigma_condition(&cond_raw, &blocks)?;
    Ok(SigmaRule {
        title,
        id,
        level,
        description,
        tags,
        detection_blocks: blocks,
        condition,
    })
}

fn parse_sigma_json(text: &str) -> Result<IocRuleSet, CoreError> {
    let val: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| CoreError::InvalidArgument(format!("Sigma JSON 解析失败：{e}")))?;
    let mut rs = IocRuleSet::default();
    let Some(obj) = val.as_object() else {
        return Err(CoreError::InvalidArgument(
            "Sigma JSON 顶层必须为对象".to_string(),
        ));
    };
    rs.sigma_rules.push(parse_sigma_json_rule(obj)?);
    Ok(rs)
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let s = strip_yaml_inline_comment(raw).trim();
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return clip_str(&s[1..s.len() - 1].replace("''", "'"));
    }
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        return clip_str(&out);
    }
    clip_str(s)
}

fn strip_yaml_inline_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => {
                let mut bs = 0usize;
                let mut j = i;
                while j > 0 && bytes[j - 1] == b'\\' {
                    bs += 1;
                    j -= 1;
                }
                if bs.is_multiple_of(2) {
                    in_double = !in_double;
                }
            }
            b'#' if !in_single && !in_double && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return &s[..i];
            }
            _ => {}
        }
        i += 1;
    }
    s
}

fn parse_yaml_inline_list(raw: &str) -> Option<Vec<String>> {
    let s = raw.trim();
    if !s.starts_with('[') || !s.ends_with(']') {
        return None;
    }
    let inner = &s[1..s.len() - 1];
    if inner.trim().is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_bs = 0usize;
    for ch in inner.chars() {
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                prev_bs = 0;
                buf.push(ch);
            }
            '"' if !in_single => {
                if !in_double || prev_bs.is_multiple_of(2) {
                    in_double = !in_double;
                }
                prev_bs = 0;
                buf.push(ch);
            }
            '\\' if in_double => {
                prev_bs += 1;
                buf.push(ch);
            }
            ',' if !in_single && !in_double => {
                prev_bs = 0;
                let v = unquote_yaml_scalar(&buf);
                if !v.is_empty() {
                    out.push(v);
                }
                buf.clear();
            }
            _ => {
                prev_bs = 0;
                buf.push(ch);
            }
        }
    }
    let tail = unquote_yaml_scalar(&buf);
    if !tail.is_empty() {
        out.push(tail);
    }
    Some(out)
}

fn split_yaml_key_val(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b':' if !in_single && !in_double => {
                let next_ok = i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace();
                if next_ok {
                    return Some((line[..i].trim(), line[i + 1..].trim()));
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_sigma_yaml_doc(doc: &str) -> Result<SigmaRule, CoreError> {
    let mut title = String::new();
    let mut id = String::new();
    let mut level = Severity::Medium;
    let mut description: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();
    let mut cond_raw = String::new();
    let mut blocks: BTreeMap<String, Vec<SigmaMatcher>> = BTreeMap::new();

    #[derive(PartialEq, Eq)]
    enum Section {
        Top,
        Tags,
        Detection,
    }
    let mut section = Section::Top;
    let mut det_indent: usize = 0;
    let mut cur_block: Option<(String, usize)> = None;
    let mut cur_field: Option<(String, SigmaModifier, usize)> = None;
    let mut cur_field_has_value = false;
    let ensure_cur_field_has_value = |cur_field: &Option<(String, SigmaModifier, usize)>,
                                      has_value: bool|
     -> Result<(), CoreError> {
        if let Some((fname, _, _)) = cur_field
            && !has_value
        {
            return Err(CoreError::InvalidArgument(format!(
                "Sigma YAML 规则字段 `{}` 未包含有效匹配值",
                sanitize_terminal_inline(fname)
            )));
        }
        Ok(())
    };

    for (line_no, raw_line) in doc.lines().enumerate() {
        if line_no >= MAX_YAML_LINES {
            break;
        }
        let no_cr = raw_line.trim_end_matches('\r');
        let trimmed_start = no_cr.trim_start_matches([' ', '\t']);
        if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
            continue;
        }
        let indent = no_cr.len() - trimmed_start.len();
        let line = strip_yaml_inline_comment(trimmed_start).trim();
        if line.is_empty() {
            continue;
        }

        if indent == 0 {
            if section == Section::Tags
                && let Some(item) = line.strip_prefix("- ")
            {
                if tags.len() < 32 {
                    let val = unquote_yaml_scalar(item);
                    if !val.is_empty() {
                        tags.push(val);
                    }
                }
                continue;
            }
            ensure_cur_field_has_value(&cur_field, cur_field_has_value)?;
            cur_block = None;
            cur_field = None;
            cur_field_has_value = false;
            if let Some((k, v)) = split_yaml_key_val(line) {
                match k.to_ascii_lowercase().as_str() {
                    "title" => {
                        title = sanitize_terminal_inline(&unquote_yaml_scalar(v));
                        section = Section::Top;
                    }
                    "id" => {
                        id = sanitize_terminal_inline(&unquote_yaml_scalar(v));
                        section = Section::Top;
                    }
                    "level" => {
                        if let Some(s) = parse_severity_str(&unquote_yaml_scalar(v)) {
                            level = s;
                        }
                        section = Section::Top;
                    }
                    "description" => {
                        description =
                            opt_str(&unquote_yaml_scalar(v)).map(|s| sanitize_terminal_inline(&s));
                        section = Section::Top;
                    }
                    "tags" => {
                        if let Some(list) = parse_yaml_inline_list(v) {
                            tags.extend(list.into_iter().take(32));
                            section = Section::Top;
                        } else {
                            section = Section::Tags;
                        }
                    }
                    "detection" => {
                        section = Section::Detection;
                        det_indent = 0;
                    }
                    _ => {
                        section = Section::Top;
                    }
                }
            }
            continue;
        }

        match section {
            Section::Top => {}
            Section::Tags => {
                if let Some(item) = line.strip_prefix("- ")
                    && tags.len() < 32
                {
                    let val = unquote_yaml_scalar(item);
                    if !val.is_empty() {
                        tags.push(val);
                    }
                }
            }
            Section::Detection => {
                if det_indent == 0 {
                    det_indent = indent;
                }
                if indent <= det_indent {
                    ensure_cur_field_has_value(&cur_field, cur_field_has_value)?;
                    cur_field = None;
                    cur_field_has_value = false;
                    if let Some((k, v)) = split_yaml_key_val(line) {
                        let kl = k.to_ascii_lowercase();
                        if kl == "condition" {
                            cond_raw = unquote_yaml_scalar(v);
                            cur_block = None;
                        } else if blocks.len() < MAX_SIGMA_BLOCKS {
                            blocks.entry(kl.clone()).or_default();
                            cur_block = Some((kl, indent));
                        } else {
                            return Err(CoreError::InvalidArgument(format!(
                                "Sigma YAML 规则 detection 块数量超过上限 {MAX_SIGMA_BLOCKS}"
                            )));
                        }
                    }
                    continue;
                }
                if let Some((ref bname, _)) = cur_block {
                    if let Some(item) = line.strip_prefix("- ") {
                        if let Some((ref fname, modifier, _)) = cur_field {
                            let val = unquote_yaml_scalar(item);
                            if !val.is_empty()
                                && let Some(matchers) = blocks.get_mut(bname)
                            {
                                cur_field_has_value = true;
                                if let Some(m) = matchers
                                    .iter_mut()
                                    .find(|m| m.field == *fname && m.modifier == modifier)
                                {
                                    if m.values.len() < MAX_SIGMA_VALUES {
                                        m.values.push(val);
                                    }
                                } else {
                                    matchers.push(SigmaMatcher {
                                        field: fname.clone(),
                                        modifier,
                                        values: vec![val],
                                    });
                                }
                            }
                        }
                    } else if let Some((k, v)) = split_yaml_key_val(line) {
                        ensure_cur_field_has_value(&cur_field, cur_field_has_value)?;
                        let (fname, modifier) = parse_sigma_field_spec(k)?;
                        if !v.is_empty() {
                            cur_field = None;
                            cur_field_has_value = false;
                            let vals = parse_yaml_inline_list(v).unwrap_or_else(|| {
                                let s = unquote_yaml_scalar(v);
                                if s.is_empty() { Vec::new() } else { vec![s] }
                            });
                            let vals: Vec<String> =
                                vals.into_iter().take(MAX_SIGMA_VALUES).collect();
                            if vals.is_empty() {
                                return Err(CoreError::InvalidArgument(format!(
                                    "Sigma YAML 规则字段 `{}` 未包含有效匹配值",
                                    sanitize_terminal_inline(k)
                                )));
                            }
                            if let Some(matchers) = blocks.get_mut(bname) {
                                matchers.push(SigmaMatcher {
                                    field: fname,
                                    modifier,
                                    values: vals,
                                });
                            }
                        } else {
                            cur_field = Some((fname, modifier, indent));
                            cur_field_has_value = false;
                        }
                    }
                }
            }
        }
    }

    ensure_cur_field_has_value(&cur_field, cur_field_has_value)?;

    if title.is_empty() {
        return Err(CoreError::InvalidArgument(
            "Sigma YAML 规则缺少 title".to_string(),
        ));
    }
    if id.is_empty() {
        id = title.clone();
    }
    for (bname, matchers) in &blocks {
        if matchers.is_empty() {
            return Err(CoreError::InvalidArgument(format!(
                "Sigma YAML 规则 `{title}` 的 detection 块 `{bname}` 为空"
            )));
        }
    }
    let detection_blocks: Vec<SigmaBlock> = blocks
        .into_iter()
        .map(|(name, matchers)| SigmaBlock { name, matchers })
        .collect();
    if detection_blocks.is_empty() {
        return Err(CoreError::InvalidArgument(format!(
            "Sigma YAML 规则 `{title}` 的 detection 未包含受支持字段"
        )));
    }
    let condition = parse_sigma_condition(&cond_raw, &detection_blocks)?;
    Ok(SigmaRule {
        title,
        id,
        level,
        description,
        tags,
        detection_blocks,
        condition,
    })
}

fn parse_sigma_yaml(text: &str) -> Result<IocRuleSet, CoreError> {
    let mut rs = IocRuleSet::default();
    let mut cur = String::new();
    let mut docs = Vec::new();
    for line in text.lines() {
        if line.trim() == "---" {
            if !cur.trim().is_empty() {
                docs.push(std::mem::take(&mut cur));
            }
            continue;
        }
        cur.push_str(line);
        cur.push('\n');
    }
    if !cur.trim().is_empty() {
        docs.push(cur);
    }
    for doc in docs {
        if rs.sigma_rules.len() >= MAX_SIGMA_RULES {
            rs.truncated = true;
            rs.warnings
                .push(format!("Sigma YAML 规则达到上限 {MAX_SIGMA_RULES}，已截断"));
            break;
        }
        rs.sigma_rules.push(parse_sigma_yaml_doc(&doc)?);
    }
    Ok(rs)
}

// ---------------------------------------------------------------------------
// Cross-correlation engine
// ---------------------------------------------------------------------------

type MatchDedupKey = (u8, u8, String, String, String, Option<u32>, Option<u32>);

struct MatchCollector {
    matches: Vec<IocMatch>,
    total_matches: usize,
    truncated: bool,
    seen: HashSet<MatchDedupKey>,
    matched_endpoints: BTreeSet<String>,
    matched_artifacts: BTreeSet<String>,
}

impl MatchCollector {
    fn new() -> Self {
        Self {
            matches: Vec::new(),
            total_matches: 0,
            truncated: false,
            seen: HashSet::new(),
            matched_endpoints: BTreeSet::new(),
            matched_artifacts: BTreeSet::new(),
        }
    }

    fn push(&mut self, m: IocMatch) {
        let key = (
            m.kind as u8,
            m.target as u8,
            m.rule_id.clone(),
            m.matched_field.clone(),
            m.matched_value.clone(),
            m.stream_id,
            m.frame_number,
        );
        if !self.seen.insert(key) {
            return;
        }
        if let Some(ref ip) = m.src_ip {
            self.matched_endpoints.insert(ip.clone());
        }
        if let Some(ref ip) = m.dst_ip {
            self.matched_endpoints.insert(ip.clone());
        }
        if let Some(ref sha) = m.artifact_sha256 {
            self.matched_artifacts.insert(sha.to_ascii_lowercase());
        }
        self.total_matches = self.total_matches.saturating_add(1);
        if self.matches.len() < MAX_IOC_MATCHES {
            self.matches.push(m);
        } else {
            self.truncated = true;
        }
    }
}

fn str_matches_modifier(candidate: &str, pattern: &str, modifier: SigmaModifier) -> bool {
    let c = candidate.to_ascii_lowercase();
    let p = pattern.to_ascii_lowercase();
    match modifier {
        SigmaModifier::Exact => c == p,
        SigmaModifier::Contains => c.contains(&p),
        SigmaModifier::StartsWith => c.starts_with(&p),
        SigmaModifier::EndsWith => c.ends_with(&p),
    }
}

fn get_http_user_agent(txn: &HttpTransaction) -> Option<&str> {
    txn.req_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        .map(|(_, v)| v.as_str())
}

fn full_http_url(txn: &HttpTransaction) -> String {
    if txn.query.is_empty() {
        format!("{}{}", txn.host, txn.path)
    } else {
        format!("{}{}?{}", txn.host, txn.path, txn.query)
    }
}

fn http_uri_with_query(txn: &HttpTransaction) -> String {
    if txn.query.is_empty() {
        txn.path.clone()
    } else {
        format!("{}?{}", txn.path, txn.query)
    }
}

struct SigmaEvalCtx<'a> {
    src_ip: Option<IpAddr>,
    dst_ip: Option<IpAddr>,
    dst_port: Option<u16>,
    domains: Vec<&'a str>,
    dns_qname: Option<&'a str>,
    tls_sni: Option<&'a str>,
    http_host: Option<&'a str>,
    url: Option<&'a str>,
    http_uri: Option<&'a str>,
    http_method: Option<&'a str>,
    http_user_agent: Option<&'a str>,
    ja3: Option<&'a str>,
    sha256: Option<&'a str>,
}

fn eval_sigma_matcher(m: &SigmaMatcher, ctx: &SigmaEvalCtx<'_>) -> Option<(String, String)> {
    match m.field.as_str() {
        "dst_ip" => {
            let ip = ctx.dst_ip?;
            for v in &m.values {
                if let Some(pat) = IpPattern::parse(v)
                    && pat.matches(ip)
                {
                    return Some((m.field.clone(), ip.to_canonical().to_string()));
                }
            }
            None
        }
        "src_ip" => {
            let ip = ctx.src_ip?;
            for v in &m.values {
                if let Some(pat) = IpPattern::parse(v)
                    && pat.matches(ip)
                {
                    return Some((m.field.clone(), ip.to_canonical().to_string()));
                }
            }
            None
        }
        "ip" => {
            for ip in [ctx.src_ip, ctx.dst_ip].into_iter().flatten() {
                for v in &m.values {
                    if let Some(pat) = IpPattern::parse(v)
                        && pat.matches(ip)
                    {
                        return Some((m.field.clone(), ip.to_canonical().to_string()));
                    }
                }
            }
            None
        }
        "domain" => {
            for d in &ctx.domains {
                for v in &m.values {
                    if (m.modifier == SigmaModifier::Exact && domain_eq_or_sub(v, d))
                        || str_matches_modifier(d, v, m.modifier)
                    {
                        return Some((m.field.clone(), (*d).to_string()));
                    }
                }
            }
            None
        }
        "dns.question.name" => {
            let q = ctx.dns_qname?;
            for v in &m.values {
                if (m.modifier == SigmaModifier::Exact && domain_eq_or_sub(v, q))
                    || str_matches_modifier(q, v, m.modifier)
                {
                    return Some((m.field.clone(), q.to_string()));
                }
            }
            None
        }
        "tls.sni" => {
            let sni = ctx.tls_sni?;
            for v in &m.values {
                if (m.modifier == SigmaModifier::Exact && domain_eq_or_sub(v, sni))
                    || str_matches_modifier(sni, v, m.modifier)
                {
                    return Some((m.field.clone(), sni.to_string()));
                }
            }
            None
        }
        "http.host" => {
            let h = ctx.http_host?;
            for v in &m.values {
                if (m.modifier == SigmaModifier::Exact && domain_eq_or_sub(v, h))
                    || str_matches_modifier(h, v, m.modifier)
                {
                    return Some((m.field.clone(), h.to_string()));
                }
            }
            None
        }
        "url" => {
            let u = ctx.url?;
            for v in &m.values {
                if str_matches_modifier(u, v, m.modifier) {
                    return Some((m.field.clone(), clip_str(u)));
                }
            }
            None
        }
        "http.uri" => {
            let u = ctx.http_uri?;
            for v in &m.values {
                if str_matches_modifier(u, v, m.modifier) {
                    return Some((m.field.clone(), clip_str(u)));
                }
            }
            None
        }
        "http.method" => {
            let meth = ctx.http_method?;
            for v in &m.values {
                if str_matches_modifier(meth, v, m.modifier) {
                    return Some((m.field.clone(), meth.to_string()));
                }
            }
            None
        }
        "http.user_agent" => {
            let ua = ctx.http_user_agent?;
            for v in &m.values {
                if str_matches_modifier(ua, v, m.modifier) {
                    return Some((m.field.clone(), clip_str(ua)));
                }
            }
            None
        }
        "ja3" => {
            let j = ctx.ja3?;
            for v in &m.values {
                if str_matches_modifier(j, v, m.modifier) {
                    return Some((m.field.clone(), j.to_string()));
                }
            }
            None
        }
        "dst_port" => {
            let port = ctx.dst_port?;
            let ps = port.to_string();
            for v in &m.values {
                if v.trim() == ps {
                    return Some((m.field.clone(), ps));
                }
            }
            None
        }
        "sha256" => {
            let s = ctx.sha256?;
            for v in &m.values {
                if str_matches_modifier(s, v, m.modifier) {
                    return Some((m.field.clone(), s.to_string()));
                }
            }
            None
        }
        _ => None,
    }
}

fn eval_sigma_block(block: &SigmaBlock, ctx: &SigmaEvalCtx<'_>) -> Option<(String, String)> {
    let mut first_hit = None;
    for matcher in &block.matchers {
        let hit = eval_sigma_matcher(matcher, ctx)?;
        if first_hit.is_none() {
            first_hit = Some(hit);
        }
    }
    first_hit
}

fn eval_sigma_rule(rule: &SigmaRule, ctx: &SigmaEvalCtx<'_>) -> Option<(String, String)> {
    let find_block = |name: &str| rule.detection_blocks.iter().find(|b| b.name == name);
    match &rule.condition {
        SigmaCondition::Named(name) => eval_sigma_block(find_block(name)?, ctx),
        SigmaCondition::AllOfThem => {
            let mut first = None;
            for b in &rule.detection_blocks {
                let hit = eval_sigma_block(b, ctx)?;
                if first.is_none() {
                    first = Some(hit);
                }
            }
            first
        }
        SigmaCondition::OneOfThem => rule
            .detection_blocks
            .iter()
            .find_map(|b| eval_sigma_block(b, ctx)),
        SigmaCondition::AndNot { positive, negative } => {
            let hit = eval_sigma_block(find_block(positive)?, ctx)?;
            if let Some(neg_block) = find_block(negative)
                && eval_sigma_block(neg_block, ctx).is_some()
            {
                return None;
            }
            Some(hit)
        }
        SigmaCondition::AllOfPrefix(prefix) => {
            let mut matched_any = false;
            let mut first = None;
            for b in rule
                .detection_blocks
                .iter()
                .filter(|b| b.name.starts_with(prefix.as_str()))
            {
                matched_any = true;
                let hit = eval_sigma_block(b, ctx)?;
                if first.is_none() {
                    first = Some(hit);
                }
            }
            if matched_any { first } else { None }
        }
        SigmaCondition::OneOfPrefix(prefix) => rule
            .detection_blocks
            .iter()
            .filter(|b| b.name.starts_with(prefix.as_str()))
            .find_map(|b| eval_sigma_block(b, ctx)),
    }
}

/// Cross-correlate an [`IocRuleSet`] against capture index, HTTP transactions,
/// extracted artifacts, TLS summary, and optional deep DNS report.
#[allow(clippy::too_many_arguments)]
pub fn match_ioc_rules_cancellable(
    rules: &IocRuleSet,
    index: &CaptureIndex,
    txns: &[HttpTransaction],
    artifacts: &[ExtractedArtifact],
    tls: &TlsSummary,
    dns_deep: Option<&DnsDeepReport>,
    cancel: Option<&AtomicBool>,
) -> IocMatchReport {
    let mut report = IocMatchReport {
        loaded_files: rules.loaded_files.clone(),
        formats: rules.formats.clone(),
        total_ioc_entries: rules.entries.len(),
        total_eve_alerts: rules.eve_alerts.len(),
        total_sigma_rules: rules.sigma_rules.len(),
        warnings: rules.warnings.clone(),
        truncated: rules.truncated,
        ..Default::default()
    };
    if rules.is_empty() || cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return report;
    }

    let mut collector = MatchCollector::new();

    // Pre-index lookup structures for O(1) exact matching where possible.
    let mut ioc_ips: Vec<(IpPattern, usize)> = Vec::new();
    let mut ioc_domains: Vec<(String, usize)> = Vec::new();
    let mut ioc_sha256: HashMap<String, Vec<usize>> = HashMap::new();
    let mut ioc_ja3: HashMap<String, Vec<usize>> = HashMap::new();
    let mut ioc_urls: Vec<(String, usize)> = Vec::new();

    for (idx, e) in rules.entries.iter().enumerate() {
        if let Some(ref ip) = e.ip
            && let Some(pat) = IpPattern::parse(ip)
        {
            ioc_ips.push((pat, idx));
        }
        if let Some(ref d) = e.domain
            && let Some(nd) = normalize_domain_name(d)
        {
            ioc_domains.push((nd, idx));
        }
        if let Some(ref h) = e.sha256 {
            ioc_sha256
                .entry(h.to_ascii_lowercase())
                .or_default()
                .push(idx);
        }
        if let Some(ref j) = e.ja3 {
            ioc_ja3.entry(j.to_ascii_lowercase()).or_default().push(idx);
        }
        if let Some(ref u) = e.url {
            ioc_urls.push((u.to_ascii_lowercase(), idx));
        }
    }

    let stream_endpoints: HashMap<u32, (IpAddr, IpAddr, u16, u32)> = index
        .streams
        .iter()
        .map(|s| (s.id, (s.src_ip, s.dst_ip, s.dst_port, s.first_pkt)))
        .collect();

    #[derive(Clone, Copy)]
    struct SigmaRuleCaps {
        only_l3_l4: bool,
        references_sha256: bool,
        can_match_l3_l4_only: bool,
    }
    let is_l3_l4_field = |f: &str| matches!(f, "ip" | "src_ip" | "dst_ip" | "dst_port");
    let block_is_l3_l4_only = |b: &SigmaBlock| {
        !b.matchers.is_empty() && b.matchers.iter().all(|m| is_l3_l4_field(&m.field))
    };
    let sigma_caps: Vec<SigmaRuleCaps> = rules
        .sigma_rules
        .iter()
        .map(|rule| {
            let only_l3_l4 = !rule.detection_blocks.is_empty()
                && rule.detection_blocks.iter().all(block_is_l3_l4_only);
            let references_sha256 = rule
                .detection_blocks
                .iter()
                .any(|b| b.matchers.iter().any(|m| m.field == "sha256"));
            let can_match_l3_l4_only = match &rule.condition {
                SigmaCondition::Named(name) => rule
                    .detection_blocks
                    .iter()
                    .find(|b| b.name == *name)
                    .is_some_and(block_is_l3_l4_only),
                SigmaCondition::AndNot { positive, negative } => {
                    rule.detection_blocks
                        .iter()
                        .find(|b| b.name == *positive)
                        .is_some_and(block_is_l3_l4_only)
                        && rule
                            .detection_blocks
                            .iter()
                            .find(|b| b.name == *negative)
                            .is_some_and(block_is_l3_l4_only)
                }
                SigmaCondition::AllOfThem => only_l3_l4,
                SigmaCondition::OneOfThem => rule.detection_blocks.iter().any(block_is_l3_l4_only),
                SigmaCondition::AllOfPrefix(prefix) => {
                    let mut any = false;
                    let all_l3_l4 = rule
                        .detection_blocks
                        .iter()
                        .filter(|b| b.name.starts_with(prefix.as_str()))
                        .all(|b| {
                            any = true;
                            block_is_l3_l4_only(b)
                        });
                    any && all_l3_l4
                }
                SigmaCondition::OneOfPrefix(prefix) => rule
                    .detection_blocks
                    .iter()
                    .filter(|b| b.name.starts_with(prefix.as_str()))
                    .any(block_is_l3_l4_only),
            };
            SigmaRuleCaps {
                only_l3_l4,
                references_sha256,
                can_match_l3_l4_only,
            }
        })
        .collect();

    // 1. Collect unique canonical endpoint IPs with representative (stream_id, frame).
    let mut ep_first_seen: BTreeMap<IpAddr, (Option<u32>, u32)> = BTreeMap::new();
    for st in &index.streams {
        ep_first_seen
            .entry(st.src_ip.to_canonical())
            .or_insert((Some(st.id), st.first_pkt.saturating_add(1)));
        ep_first_seen
            .entry(st.dst_ip.to_canonical())
            .or_insert((Some(st.id), st.first_pkt.saturating_add(1)));
    }

    // Match IOC IPs against endpoints.
    for (ip, (sid, frame)) in &ep_first_seen {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            break;
        }
        let ip_str = ip.to_string();
        for &(pat, idx) in &ioc_ips {
            if pat.matches(*ip) {
                let e = &rules.entries[idx];
                collector.push(IocMatch {
                    kind: IocMatchKind::IocEntry,
                    target: IocMatchTarget::Endpoint,
                    rule_id: format!("ioc-{}", idx + 1),
                    title: e
                        .label
                        .clone()
                        .unwrap_or_else(|| format!("IOC IP 命中：{ip_str}")),
                    severity: e.severity.unwrap_or(Severity::High),
                    matched_field: "ip".to_string(),
                    matched_value: ip_str.clone(),
                    src_ip: Some(ip_str.clone()),
                    dst_ip: None,
                    stream_id: *sid,
                    frame_number: Some(*frame),
                    artifact_sha256: None,
                    host_process: e.process.clone(),
                    host_pid: e.pid,
                    host_ts: e.ts.clone(),
                    host_source: e.source.clone(),
                    tags: Vec::new(),
                    detail: format_ioc_detail(e, "IP", &ip_str),
                });
            }
        }
    }

    // 2. Match IOC SHA-256 & Sigma rules against extracted artifacts.
    for art in artifacts {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            break;
        }
        let sha = art.sha256.to_ascii_lowercase();
        let (src_ip, dst_ip, dst_port, frame_no) = stream_endpoints
            .get(&art.stream_id)
            .map(|(s, d, p, fp)| (Some(*s), Some(*d), Some(*p), Some(fp.saturating_add(1))))
            .unwrap_or((None, None, None, None));

        if let Some(idxs) = ioc_sha256.get(&sha) {
            for &idx in idxs {
                let e = &rules.entries[idx];
                collector.push(IocMatch {
                    kind: IocMatchKind::IocEntry,
                    target: IocMatchTarget::Artifact,
                    rule_id: format!("ioc-{}", idx + 1),
                    title: e
                        .label
                        .clone()
                        .unwrap_or_else(|| format!("IOC SHA-256 命中：{}", art.filename)),
                    severity: e.severity.unwrap_or(Severity::Critical),
                    matched_field: "sha256".to_string(),
                    matched_value: sha.clone(),
                    src_ip: src_ip.map(|ip| ip.to_canonical().to_string()),
                    dst_ip: dst_ip.map(|ip| ip.to_canonical().to_string()),
                    stream_id: Some(art.stream_id),
                    frame_number: frame_no,
                    artifact_sha256: Some(sha.clone()),
                    host_process: e.process.clone(),
                    host_pid: e.pid,
                    host_ts: e.ts.clone(),
                    host_source: e.source.clone(),
                    tags: Vec::new(),
                    detail: format_ioc_detail(e, "SHA-256", &art.filename),
                });
            }
        }

        if !rules.sigma_rules.is_empty() && !sha.is_empty() {
            let ctx = SigmaEvalCtx {
                src_ip,
                dst_ip,
                dst_port,
                domains: Vec::new(),
                dns_qname: None,
                tls_sni: None,
                http_host: None,
                url: None,
                http_uri: None,
                http_method: None,
                http_user_agent: None,
                ja3: None,
                sha256: Some(&sha),
            };
            for (rule, caps) in rules.sigma_rules.iter().zip(&sigma_caps) {
                if !caps.references_sha256 {
                    continue;
                }
                if let Some((field, val)) = eval_sigma_rule(rule, &ctx) {
                    collector.push(IocMatch {
                        kind: IocMatchKind::SigmaRule,
                        target: IocMatchTarget::Artifact,
                        rule_id: rule.id.clone(),
                        title: rule.title.clone(),
                        severity: rule.level,
                        matched_field: field,
                        matched_value: val,
                        src_ip: src_ip.map(|ip| ip.to_canonical().to_string()),
                        dst_ip: dst_ip.map(|ip| ip.to_canonical().to_string()),
                        stream_id: Some(art.stream_id),
                        frame_number: frame_no,
                        artifact_sha256: Some(sha.clone()),
                        host_process: None,
                        host_pid: None,
                        host_ts: None,
                        host_source: None,
                        tags: rule.tags.clone(),
                        detail: format!("提取文件 `{}` 命中规则 `{}`", art.filename, rule.title),
                    });
                }
            }
        }
    }

    // 3. Match HTTP transactions against IOC domains/URLs, EVE hostnames, and Sigma rules.
    for txn in txns {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            break;
        }
        let (src_ip, dst_ip, dst_port) = stream_endpoints
            .get(&txn.stream_id)
            .map(|(s, d, p, _)| (Some(*s), Some(*d), Some(*p)))
            .unwrap_or((None, None, None));
        let frame_no = txn
            .request_frame
            .or(txn.response_frame)
            .map(|f| f.saturating_add(1));
        let url_str = full_http_url(txn);
        let uri_str = http_uri_with_query(txn);
        let url_low = url_str.to_ascii_lowercase();
        let uri_low = uri_str.to_ascii_lowercase();
        let host_norm = normalize_domain_name(&txn.host);
        let ua = get_http_user_agent(txn);

        if let Some(ref h) = host_norm {
            for (pat, idx) in &ioc_domains {
                if domain_eq_or_sub(pat, h) {
                    let e = &rules.entries[*idx];
                    collector.push(IocMatch {
                        kind: IocMatchKind::IocEntry,
                        target: IocMatchTarget::HttpTxn,
                        rule_id: format!("ioc-{}", idx + 1),
                        title: e
                            .label
                            .clone()
                            .unwrap_or_else(|| format!("IOC 域名命中：{h}")),
                        severity: e.severity.unwrap_or(Severity::High),
                        matched_field: "domain".to_string(),
                        matched_value: h.clone(),
                        src_ip: src_ip.map(|ip| ip.to_canonical().to_string()),
                        dst_ip: dst_ip.map(|ip| ip.to_canonical().to_string()),
                        stream_id: Some(txn.stream_id),
                        frame_number: frame_no,
                        artifact_sha256: None,
                        host_process: e.process.clone(),
                        host_pid: e.pid,
                        host_ts: e.ts.clone(),
                        host_source: e.source.clone(),
                        tags: Vec::new(),
                        detail: format_ioc_detail(e, "HTTP Host", h),
                    });
                }
            }
        }

        for (pat, idx) in &ioc_urls {
            if url_low.contains(pat) || uri_low.contains(pat) {
                let e = &rules.entries[*idx];
                collector.push(IocMatch {
                    kind: IocMatchKind::IocEntry,
                    target: IocMatchTarget::HttpTxn,
                    rule_id: format!("ioc-{}", idx + 1),
                    title: e
                        .label
                        .clone()
                        .unwrap_or_else(|| format!("IOC URL 命中：{}", clip_str(&uri_str))),
                    severity: e.severity.unwrap_or(Severity::High),
                    matched_field: "url".to_string(),
                    matched_value: clip_str(&url_str),
                    src_ip: src_ip.map(|ip| ip.to_canonical().to_string()),
                    dst_ip: dst_ip.map(|ip| ip.to_canonical().to_string()),
                    stream_id: Some(txn.stream_id),
                    frame_number: frame_no,
                    artifact_sha256: None,
                    host_process: e.process.clone(),
                    host_pid: e.pid,
                    host_ts: e.ts.clone(),
                    host_source: e.source.clone(),
                    tags: Vec::new(),
                    detail: format_ioc_detail(e, "HTTP URL", &uri_str),
                });
            }
        }

        if !rules.sigma_rules.is_empty() {
            let mut domains = Vec::new();
            if let Some(ref h) = host_norm {
                domains.push(h.as_str());
            }
            let ctx = SigmaEvalCtx {
                src_ip,
                dst_ip,
                dst_port,
                domains,
                dns_qname: None,
                tls_sni: None,
                http_host: host_norm.as_deref(),
                url: Some(&url_str),
                http_uri: Some(&uri_str),
                http_method: (!txn.method.is_empty()).then_some(txn.method.as_str()),
                http_user_agent: ua,
                ja3: None,
                sha256: None,
            };
            for (rule, caps) in rules.sigma_rules.iter().zip(&sigma_caps) {
                if caps.only_l3_l4 {
                    continue;
                }
                if let Some((field, val)) = eval_sigma_rule(rule, &ctx) {
                    collector.push(IocMatch {
                        kind: IocMatchKind::SigmaRule,
                        target: IocMatchTarget::HttpTxn,
                        rule_id: rule.id.clone(),
                        title: rule.title.clone(),
                        severity: rule.level,
                        matched_field: field,
                        matched_value: val,
                        src_ip: src_ip.map(|ip| ip.to_canonical().to_string()),
                        dst_ip: dst_ip.map(|ip| ip.to_canonical().to_string()),
                        stream_id: Some(txn.stream_id),
                        frame_number: frame_no,
                        artifact_sha256: None,
                        host_process: None,
                        host_pid: None,
                        host_ts: None,
                        host_source: None,
                        tags: rule.tags.clone(),
                        detail: format!(
                            "HTTP {} {} 命中规则 `{}`",
                            txn.method,
                            clip_str(&url_str),
                            rule.title
                        ),
                    });
                }
            }
        }
    }

    // 4. Match TLS JA3/JA3S & SNI against IOC entries and Sigma rules.
    for entry in tls.ja3_top.iter().chain(tls.ja3s_top.iter()) {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            break;
        }
        let hash_low = entry.value.to_ascii_lowercase();
        let sid = entry.sample_stream_ids.first().copied();
        let (src_ip, dst_ip, dst_port) = sid
            .and_then(|s| stream_endpoints.get(&s))
            .map(|(s, d, p, _)| (Some(*s), Some(*d), Some(*p)))
            .unwrap_or((None, None, None));

        if let Some(idxs) = ioc_ja3.get(&hash_low) {
            for &idx in idxs {
                let e = &rules.entries[idx];
                collector.push(IocMatch {
                    kind: IocMatchKind::IocEntry,
                    target: IocMatchTarget::Tls,
                    rule_id: format!("ioc-{}", idx + 1),
                    title: e
                        .label
                        .clone()
                        .unwrap_or_else(|| format!("IOC JA3 命中：{hash_low}")),
                    severity: e.severity.unwrap_or(Severity::High),
                    matched_field: "ja3".to_string(),
                    matched_value: hash_low.clone(),
                    src_ip: src_ip.map(|ip| ip.to_canonical().to_string()),
                    dst_ip: dst_ip.map(|ip| ip.to_canonical().to_string()),
                    stream_id: sid,
                    frame_number: Some(entry.first_frame),
                    artifact_sha256: None,
                    host_process: e.process.clone(),
                    host_pid: e.pid,
                    host_ts: e.ts.clone(),
                    host_source: e.source.clone(),
                    tags: Vec::new(),
                    detail: format_ioc_detail(e, "JA3", &hash_low),
                });
            }
        }

        if !rules.sigma_rules.is_empty() {
            let sni_norm = entry.sample_sni.as_deref().and_then(normalize_domain_name);
            let mut domains = Vec::new();
            if let Some(ref sni) = sni_norm {
                domains.push(sni.as_str());
            }
            let ctx = SigmaEvalCtx {
                src_ip,
                dst_ip,
                dst_port,
                domains,
                dns_qname: None,
                tls_sni: sni_norm.as_deref(),
                http_host: None,
                url: None,
                http_uri: None,
                http_method: None,
                http_user_agent: None,
                ja3: Some(&hash_low),
                sha256: None,
            };
            for (rule, caps) in rules.sigma_rules.iter().zip(&sigma_caps) {
                if caps.only_l3_l4 {
                    continue;
                }
                if let Some((field, val)) = eval_sigma_rule(rule, &ctx) {
                    collector.push(IocMatch {
                        kind: IocMatchKind::SigmaRule,
                        target: IocMatchTarget::Tls,
                        rule_id: rule.id.clone(),
                        title: rule.title.clone(),
                        severity: rule.level,
                        matched_field: field,
                        matched_value: val,
                        src_ip: src_ip.map(|ip| ip.to_canonical().to_string()),
                        dst_ip: dst_ip.map(|ip| ip.to_canonical().to_string()),
                        stream_id: sid,
                        frame_number: Some(entry.first_frame),
                        artifact_sha256: None,
                        host_process: None,
                        host_pid: None,
                        host_ts: None,
                        host_source: None,
                        tags: rule.tags.clone(),
                        detail: format!("TLS 指纹 {hash_low} 命中规则 `{}`", rule.title),
                    });
                }
            }
        }
    }

    // 5. Scan sparse packet metadata deterministically for DNS qnames and TLS SNIs.
    let mut seen_dns_domains: HashSet<String> = HashSet::new();
    let mut seen_sni_domains: HashSet<String> = HashSet::new();
    let mut seen_dns_sigma: HashSet<(String, Option<u32>)> = HashSet::new();
    let mut seen_sni_sigma: HashSet<(String, Option<String>, Option<u32>)> = HashSet::new();
    let mut pkt_indices: Vec<u32> = index.meta.keys().copied().collect();
    pkt_indices.sort_unstable();
    for pkt_idx in pkt_indices {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            break;
        }
        let Some(meta) = index.meta.get(&pkt_idx) else {
            continue;
        };
        let rec = match index.packets.get(pkt_idx as usize) {
            Some(r) => r,
            None => continue,
        };
        let frame_no = pkt_idx.saturating_add(1);
        let sid = (rec.stream_id != u32::MAX).then_some(rec.stream_id);
        let (src_ip, dst_ip, dst_port) = sid
            .and_then(|s| stream_endpoints.get(&s))
            .map(|(s, d, p, _)| (Some(*s), Some(*d), Some(*p)))
            .unwrap_or((None, None, None));

        if let Some(ref qraw) = meta.dns_qname
            && let Some(qname) = normalize_domain_name(qraw)
        {
            if seen_dns_domains.insert(qname.clone()) {
                for (pat, idx) in &ioc_domains {
                    if domain_eq_or_sub(pat, &qname) {
                        let e = &rules.entries[*idx];
                        collector.push(IocMatch {
                            kind: IocMatchKind::IocEntry,
                            target: IocMatchTarget::Dns,
                            rule_id: format!("ioc-{}", idx + 1),
                            title: e
                                .label
                                .clone()
                                .unwrap_or_else(|| format!("IOC DNS 命中：{qname}")),
                            severity: e.severity.unwrap_or(Severity::High),
                            matched_field: "domain".to_string(),
                            matched_value: qname.clone(),
                            src_ip: src_ip.map(|ip| ip.to_canonical().to_string()),
                            dst_ip: dst_ip.map(|ip| ip.to_canonical().to_string()),
                            stream_id: sid,
                            frame_number: Some(frame_no),
                            artifact_sha256: None,
                            host_process: e.process.clone(),
                            host_pid: e.pid,
                            host_ts: e.ts.clone(),
                            host_source: e.source.clone(),
                            tags: Vec::new(),
                            detail: format_ioc_detail(e, "DNS", &qname),
                        });
                    }
                }
            }
            if !rules.sigma_rules.is_empty() && seen_dns_sigma.insert((qname.clone(), sid)) {
                let ctx = SigmaEvalCtx {
                    src_ip,
                    dst_ip,
                    dst_port,
                    domains: vec![&qname],
                    dns_qname: Some(&qname),
                    tls_sni: None,
                    http_host: None,
                    url: None,
                    http_uri: None,
                    http_method: None,
                    http_user_agent: None,
                    ja3: None,
                    sha256: None,
                };
                for (rule, caps) in rules.sigma_rules.iter().zip(&sigma_caps) {
                    if caps.only_l3_l4 {
                        continue;
                    }
                    if let Some((field, val)) = eval_sigma_rule(rule, &ctx) {
                        collector.push(IocMatch {
                            kind: IocMatchKind::SigmaRule,
                            target: IocMatchTarget::Dns,
                            rule_id: rule.id.clone(),
                            title: rule.title.clone(),
                            severity: rule.level,
                            matched_field: field,
                            matched_value: val,
                            src_ip: src_ip.map(|ip| ip.to_canonical().to_string()),
                            dst_ip: dst_ip.map(|ip| ip.to_canonical().to_string()),
                            stream_id: sid,
                            frame_number: Some(frame_no),
                            artifact_sha256: None,
                            host_process: None,
                            host_pid: None,
                            host_ts: None,
                            host_source: None,
                            tags: rule.tags.clone(),
                            detail: format!("DNS 查询 `{qname}` 命中规则 `{}`", rule.title),
                        });
                    }
                }
            }
        }

        if let Some(ref sraw) = meta.tls_sni
            && let Some(sni) = normalize_domain_name(sraw)
        {
            if seen_sni_domains.insert(sni.clone()) {
                for (pat, idx) in &ioc_domains {
                    if domain_eq_or_sub(pat, &sni) {
                        let e = &rules.entries[*idx];
                        collector.push(IocMatch {
                            kind: IocMatchKind::IocEntry,
                            target: IocMatchTarget::Tls,
                            rule_id: format!("ioc-{}", idx + 1),
                            title: e
                                .label
                                .clone()
                                .unwrap_or_else(|| format!("IOC SNI 命中：{sni}")),
                            severity: e.severity.unwrap_or(Severity::High),
                            matched_field: "domain".to_string(),
                            matched_value: sni.clone(),
                            src_ip: src_ip.map(|ip| ip.to_canonical().to_string()),
                            dst_ip: dst_ip.map(|ip| ip.to_canonical().to_string()),
                            stream_id: sid,
                            frame_number: Some(frame_no),
                            artifact_sha256: None,
                            host_process: e.process.clone(),
                            host_pid: e.pid,
                            host_ts: e.ts.clone(),
                            host_source: e.source.clone(),
                            tags: Vec::new(),
                            detail: format_ioc_detail(e, "TLS SNI", &sni),
                        });
                    }
                }
            }
            let ja3_low = meta.tls_ja3.as_deref().map(|j| j.to_ascii_lowercase());
            if !rules.sigma_rules.is_empty()
                && (rec.proto_flags & proto::TLS) != 0
                && seen_sni_sigma.insert((sni.clone(), ja3_low.clone(), sid))
            {
                let ctx = SigmaEvalCtx {
                    src_ip,
                    dst_ip,
                    dst_port,
                    domains: vec![&sni],
                    dns_qname: None,
                    tls_sni: Some(&sni),
                    http_host: None,
                    url: None,
                    http_uri: None,
                    http_method: None,
                    http_user_agent: None,
                    ja3: ja3_low.as_deref(),
                    sha256: None,
                };
                for (rule, caps) in rules.sigma_rules.iter().zip(&sigma_caps) {
                    if caps.only_l3_l4 {
                        continue;
                    }
                    if let Some((field, val)) = eval_sigma_rule(rule, &ctx) {
                        collector.push(IocMatch {
                            kind: IocMatchKind::SigmaRule,
                            target: IocMatchTarget::Tls,
                            rule_id: rule.id.clone(),
                            title: rule.title.clone(),
                            severity: rule.level,
                            matched_field: field,
                            matched_value: val,
                            src_ip: src_ip.map(|ip| ip.to_canonical().to_string()),
                            dst_ip: dst_ip.map(|ip| ip.to_canonical().to_string()),
                            stream_id: sid,
                            frame_number: Some(frame_no),
                            artifact_sha256: None,
                            host_process: None,
                            host_pid: None,
                            host_ts: None,
                            host_source: None,
                            tags: rule.tags.clone(),
                            detail: format!("TLS SNI `{sni}` 命中规则 `{}`", rule.title),
                        });
                    }
                }
            }
        }
    }

    // 6. Include deep DNS report domains (DGA / Fast-Flux) if provided.
    if let Some(dns) = dns_deep {
        for cand in &dns.dga_candidates {
            if let Some(d) = normalize_domain_name(&cand.domain)
                && seen_dns_domains.insert(d.clone())
            {
                for (pat, idx) in &ioc_domains {
                    if domain_eq_or_sub(pat, &d) {
                        let e = &rules.entries[*idx];
                        collector.push(IocMatch {
                            kind: IocMatchKind::IocEntry,
                            target: IocMatchTarget::Dns,
                            rule_id: format!("ioc-{}", idx + 1),
                            title: e
                                .label
                                .clone()
                                .unwrap_or_else(|| format!("IOC DNS 命中：{d}")),
                            severity: e.severity.unwrap_or(Severity::High),
                            matched_field: "domain".to_string(),
                            matched_value: d.clone(),
                            src_ip: None,
                            dst_ip: None,
                            stream_id: None,
                            frame_number: Some(cand.first_frame),
                            artifact_sha256: None,
                            host_process: e.process.clone(),
                            host_pid: e.pid,
                            host_ts: e.ts.clone(),
                            host_source: e.source.clone(),
                            tags: Vec::new(),
                            detail: format_ioc_detail(e, "DNS DGA", &d),
                        });
                    }
                }
            }
        }
    }

    // 7. Match stream-level Sigma rules (src_ip/dst_ip/dst_port) & Suricata EVE alerts.
    if !rules.sigma_rules.is_empty() {
        for st in &index.streams {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                break;
            }
            let ctx = SigmaEvalCtx {
                src_ip: Some(st.src_ip),
                dst_ip: Some(st.dst_ip),
                dst_port: Some(st.dst_port),
                domains: Vec::new(),
                dns_qname: None,
                tls_sni: None,
                http_host: None,
                url: None,
                http_uri: None,
                http_method: None,
                http_user_agent: None,
                ja3: None,
                sha256: None,
            };
            for (rule, caps) in rules.sigma_rules.iter().zip(&sigma_caps) {
                if !caps.can_match_l3_l4_only {
                    continue;
                }
                if let Some((field, val)) = eval_sigma_rule(rule, &ctx) {
                    collector.push(IocMatch {
                        kind: IocMatchKind::SigmaRule,
                        target: IocMatchTarget::Stream,
                        rule_id: rule.id.clone(),
                        title: rule.title.clone(),
                        severity: rule.level,
                        matched_field: field,
                        matched_value: val,
                        src_ip: Some(st.src_ip.to_canonical().to_string()),
                        dst_ip: Some(st.dst_ip.to_canonical().to_string()),
                        stream_id: Some(st.id),
                        frame_number: Some(st.first_pkt.saturating_add(1)),
                        artifact_sha256: None,
                        host_process: None,
                        host_pid: None,
                        host_ts: None,
                        host_source: None,
                        tags: rule.tags.clone(),
                        detail: format!(
                            "流 {}:{} -> {}:{} 命中规则 `{}`",
                            st.src_ip, st.src_port, st.dst_ip, st.dst_port, rule.title
                        ),
                    });
                }
            }
        }
    }

    // Suricata EVE cross-correlation against streams, HTTP hosts, TLS SNIs, DNS qnames.
    if !rules.eve_alerts.is_empty() {
        let mut all_hosts: BTreeSet<String> = BTreeSet::new();
        for txn in txns {
            if let Some(h) = normalize_domain_name(&txn.host) {
                all_hosts.insert(h);
            }
        }
        all_hosts.extend(seen_sni_domains.iter().cloned());
        all_hosts.extend(seen_dns_domains.iter().cloned());

        for (eve_idx, eve) in rules.eve_alerts.iter().enumerate() {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                break;
            }
            let eve_src = eve
                .src_ip
                .as_deref()
                .and_then(|s| s.parse::<IpAddr>().ok())
                .map(|ip| ip.to_canonical());
            let eve_dst = eve
                .dest_ip
                .as_deref()
                .and_then(|s| s.parse::<IpAddr>().ok())
                .map(|ip| ip.to_canonical());
            let mut matched = false;

            // Exact stream tuple match (src, dst, optional dest_port).
            if let (Some(es), Some(ed)) = (eve_src, eve_dst) {
                for st in &index.streams {
                    let s_canon = st.src_ip.to_canonical();
                    let d_canon = st.dst_ip.to_canonical();
                    let port_ok = eve
                        .dest_port
                        .is_none_or(|p| p == st.dst_port || p == st.src_port);
                    let dir_ok =
                        (s_canon == es && d_canon == ed) || (s_canon == ed && d_canon == es);
                    if dir_ok && port_ok {
                        collector.push(IocMatch {
                            kind: IocMatchKind::SuricataEve,
                            target: IocMatchTarget::Stream,
                            rule_id: format!("eve-{}", eve_idx + 1),
                            title: eve.signature.clone(),
                            severity: eve.severity,
                            matched_field: "flow".to_string(),
                            matched_value: format!(
                                "{es} -> {ed}{}",
                                eve.dest_port.map(|p| format!(":{p}")).unwrap_or_default()
                            ),
                            src_ip: Some(es.to_string()),
                            dst_ip: Some(ed.to_string()),
                            stream_id: Some(st.id),
                            frame_number: Some(st.first_pkt.saturating_add(1)),
                            artifact_sha256: None,
                            host_process: None,
                            host_pid: None,
                            host_ts: eve.timestamp.clone(),
                            host_source: Some("Suricata EVE".to_string()),
                            tags: Vec::new(),
                            detail: format!(
                                "Suricata 告警 `{}` 与流 #{} 双向匹配",
                                eve.signature, st.id
                            ),
                        });
                        matched = true;
                        break;
                    }
                }
            }

            if !matched {
                for (dom_field, dom_opt) in [
                    ("http.hostname", eve.hostname.as_deref()),
                    ("tls.sni", eve.sni.as_deref()),
                    ("dns.rrname", eve.rrname.as_deref()),
                ] {
                    if let Some(d) = dom_opt
                        && all_hosts.iter().any(|h| domain_eq_or_sub(d, h))
                    {
                        collector.push(IocMatch {
                            kind: IocMatchKind::SuricataEve,
                            target: match dom_field {
                                "http.hostname" => IocMatchTarget::HttpTxn,
                                "tls.sni" => IocMatchTarget::Tls,
                                _ => IocMatchTarget::Dns,
                            },
                            rule_id: format!("eve-{}", eve_idx + 1),
                            title: eve.signature.clone(),
                            severity: eve.severity,
                            matched_field: dom_field.to_string(),
                            matched_value: d.to_string(),
                            src_ip: eve.src_ip.clone(),
                            dst_ip: eve.dest_ip.clone(),
                            stream_id: None,
                            frame_number: None,
                            artifact_sha256: None,
                            host_process: None,
                            host_pid: None,
                            host_ts: eve.timestamp.clone(),
                            host_source: Some("Suricata EVE".to_string()),
                            tags: Vec::new(),
                            detail: format!(
                                "Suricata 告警 `{}` 与域名 `{d}` 关联命中",
                                eve.signature
                            ),
                        });
                        matched = true;
                        break;
                    }
                }
            }

            if !matched {
                for ip_opt in [eve_src, eve_dst].into_iter().flatten() {
                    if let Some((sid, frame)) = ep_first_seen.get(&ip_opt) {
                        let ip_str = ip_opt.to_string();
                        collector.push(IocMatch {
                            kind: IocMatchKind::SuricataEve,
                            target: IocMatchTarget::Endpoint,
                            rule_id: format!("eve-{}", eve_idx + 1),
                            title: eve.signature.clone(),
                            severity: eve.severity,
                            matched_field: "ip".to_string(),
                            matched_value: ip_str.clone(),
                            src_ip: eve.src_ip.clone().or(Some(ip_str.clone())),
                            dst_ip: eve.dest_ip.clone(),
                            stream_id: *sid,
                            frame_number: Some(*frame),
                            artifact_sha256: None,
                            host_process: None,
                            host_pid: None,
                            host_ts: eve.timestamp.clone(),
                            host_source: Some("Suricata EVE".to_string()),
                            tags: Vec::new(),
                            detail: format!("Suricata 告警 `{}` 命中端点 {ip_str}", eve.signature),
                        });
                        break;
                    }
                }
            }
        }
    }

    // Sort highest severity first, then deterministic frame/rule order.
    let mut matches = collector.matches;
    matches.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| {
                a.frame_number
                    .unwrap_or(u32::MAX)
                    .cmp(&b.frame_number.unwrap_or(u32::MAX))
            })
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.matched_value.cmp(&b.matched_value))
    });

    report.matches = matches;
    report.total_matches = collector.total_matches;
    report.truncated |= collector.truncated;
    report.matched_endpoints = collector.matched_endpoints.into_iter().collect();
    report.matched_artifact_sha256s = collector.matched_artifacts.into_iter().collect();
    report
}

fn format_ioc_detail(e: &IocEntry, kind_label: &str, matched: &str) -> String {
    let mut parts = vec![format!(
        "{kind_label}={}",
        sanitize_terminal_inline(matched)
    )];
    if let Some(ref proc_name) = e.process {
        let pid_part = e.pid.map(|p| format!(" (PID {p})")).unwrap_or_default();
        parts.push(format!(
            "进程={}{pid_part}",
            sanitize_terminal_inline(proc_name)
        ));
    } else if let Some(pid) = e.pid {
        parts.push(format!("PID={pid}"));
    }
    if let Some(ref ts) = e.ts {
        parts.push(format!("时间={}", sanitize_terminal_inline(ts)));
    }
    if let Some(ref src) = e.source {
        parts.push(format!("来源={}", sanitize_terminal_inline(src)));
    }
    parts.join(" | ")
}

fn lookup_attack_tactic(tech_id: &str) -> (&'static str, &'static str) {
    let base = tech_id.split('.').next().unwrap_or(tech_id);
    match base {
        "T1595" | "T1592" | "T1590" | "T1046" => ("TA0043", "Reconnaissance"),
        "T1190" | "T1566" | "T1078" | "T1133" => ("TA0001", "Initial Access"),
        "T1059" | "T1203" | "T1047" => ("TA0002", "Execution"),
        "T1505" | "T1543" | "T1053" | "T1547" => ("TA0003", "Persistence"),
        "T1110" | "T1555" | "T1003" => ("TA0006", "Credential Access"),
        "T1021" | "T1570" => ("TA0008", "Lateral Movement"),
        "T1071" | "T1090" | "T1095" | "T1105" | "T1572" | "T1573" | "T1001" => {
            ("TA0011", "Command and Control")
        }
        "T1041" | "T1048" | "T1567" => ("TA0010", "Exfiltration"),
        _ => ("", "IOC/Sigma 规则标签"),
    }
}

fn extract_attack_mappings_from_tags(tags: &[String], evidence: &str) -> Vec<AttackMapping> {
    let mut out = Vec::new();
    for tag in tags {
        let lower = tag.trim().to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("attack.t")
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        {
            let tech_id = format!("T{rest}");
            let (tactic_id, tactic) = lookup_attack_tactic(&tech_id);
            out.push(AttackMapping {
                tactic: tactic.to_string(),
                tactic_id: tactic_id.to_string(),
                technique_id: tech_id.clone(),
                technique_name: format!("Sigma 标签 {tech_id}"),
                confidence: "中".to_string(),
                evidence: clip_str(&sanitize_terminal_inline(evidence)),
            });
        }
    }
    out
}

fn strip_ioc_summary_suffix(summary: &mut String) {
    const MARKER: &str = " 附加 IOC/规则交叉命中 ";
    while let Some(pos) = summary.rfind(MARKER) {
        let tail = &summary[pos + MARKER.len()..];
        let digits_len = tail.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_len > 0 && tail[digits_len..].starts_with(" 条。") {
            let end = pos + MARKER.len() + digits_len + " 条。".len();
            if end == summary.len() {
                summary.truncate(pos);
                continue;
            }
        }
        break;
    }
}

/// Merge bounded, deduplicated IOC / Host / EVE / Sigma cross-hits into a [`StorylineReport`].
/// Idempotent: removes any previous `ioc:*` events and summary suffix before applying `report`.
pub fn extend_storyline_with_ioc(storyline: &mut StorylineReport, report: &IocMatchReport) {
    let before_len = storyline.events.len();
    storyline
        .events
        .retain(|e| !e.source_module.starts_with("ioc:"));
    let removed = before_len.saturating_sub(storyline.events.len());
    if removed > 0 {
        storyline.total_events = storyline.total_events.saturating_sub(removed);
    }
    strip_ioc_summary_suffix(&mut storyline.summary);

    if report.matches.is_empty() {
        for (i, ev) in storyline.events.iter_mut().enumerate() {
            ev.id = i + 1;
        }
        return;
    }

    let mut added_keys: HashSet<(String, String, Option<u32>)> = HashSet::new();
    let mut added = 0usize;
    for m in &report.matches {
        let title = sanitize_terminal_inline(&format!("[{}] {}", m.kind.label(), m.title));
        let detail = sanitize_terminal_inline(&m.detail);
        if !added_keys.insert((title.clone(), detail.clone(), m.frame_number)) {
            continue;
        }
        let stage = match m.target {
            IocMatchTarget::Artifact => StorylineStage::Persistence,
            IocMatchTarget::HttpTxn => StorylineStage::InitialAccess,
            IocMatchTarget::Tls | IocMatchTarget::Dns | IocMatchTarget::Stream => {
                StorylineStage::C2
            }
            IocMatchTarget::Endpoint => StorylineStage::Clue,
        };
        let attack_mappings = extract_attack_mappings_from_tags(&m.tags, &detail);
        storyline.events.push(StorylineEvent {
            id: 0,
            stage,
            severity: m.severity,
            title,
            detail,
            src_ip: m.src_ip.clone(),
            dst_ip: m.dst_ip.clone(),
            stream_id: m.stream_id,
            frame_number: m.frame_number,
            ts_rel_ms: None,
            source_module: format!("ioc:{}", m.rule_id),
            attack_mappings,
        });
        added += 1;
    }
    storyline.events.sort_by(|a, b| {
        a.frame_number
            .unwrap_or(u32::MAX)
            .cmp(&b.frame_number.unwrap_or(u32::MAX))
            .then_with(|| a.stage.cmp(&b.stage))
            .then_with(|| {
                a.stream_id
                    .unwrap_or(u32::MAX)
                    .cmp(&b.stream_id.unwrap_or(u32::MAX))
            })
    });
    storyline.total_events = storyline.total_events.saturating_add(added);
    if storyline.events.len() > MAX_STORYLINE_EVENTS {
        storyline.events.truncate(MAX_STORYLINE_EVENTS);
        storyline.truncated = true;
    }
    for (i, ev) in storyline.events.iter_mut().enumerate() {
        ev.id = i + 1;
    }
    if added > 0 {
        storyline
            .summary
            .push_str(&format!(" 附加 IOC/规则交叉命中 {added} 条。"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extract::ArtifactSource;
    use crate::model::{
        CaptureFormat, CaptureStats, PacketMeta, PacketRecord, StreamSummary, TransportProto,
    };
    use crate::tls::TlsCountEntry;

    fn mk_ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn mk_test_capture() -> (
        CaptureIndex,
        Vec<HttpTransaction>,
        Vec<ExtractedArtifact>,
        TlsSummary,
    ) {
        let packets = vec![
            PacketRecord {
                file_offset: 0,
                ts_rel_us: 1_000_000,
                caplen: 100,
                origlen: 100,
                stream_id: 0,
                proto_flags: proto::IPV4 | proto::TCP | proto::HTTP,
                link_type: 1,
            },
            PacketRecord {
                file_offset: 0,
                ts_rel_us: 2_000_000,
                caplen: 120,
                origlen: 120,
                stream_id: 1,
                proto_flags: proto::IPV4 | proto::TCP | proto::TLS,
                link_type: 1,
            },
        ];
        let streams = vec![
            StreamSummary {
                id: 0,
                proto_stream_ord: 0,
                proto: TransportProto::Tcp,
                src_ip: mk_ip(10, 0, 0, 5),
                dst_ip: mk_ip(198, 51, 100, 23),
                src_port: 50000,
                dst_port: 8080,
                packet_count: 1,
                bytes_a2b: 100,
                bytes_b2a: 200,
                first_pkt: 0,
                last_pkt: 0,
                truncated: false,
                app_proto: Some("HTTP".to_string()),
            },
            StreamSummary {
                id: 1,
                proto_stream_ord: 1,
                proto: TransportProto::Tcp,
                src_ip: mk_ip(10, 0, 0, 5),
                dst_ip: mk_ip(203, 0, 113, 9),
                src_port: 50001,
                dst_port: 443,
                packet_count: 1,
                bytes_a2b: 120,
                bytes_b2a: 300,
                first_pkt: 1,
                last_pkt: 1,
                truncated: false,
                app_proto: Some("TLS".to_string()),
            },
        ];
        let mut meta = HashMap::new();
        meta.insert(
            0,
            PacketMeta {
                dns_qname: Some("c2.example.test.".to_string()),
                ..Default::default()
            },
        );
        meta.insert(
            1,
            PacketMeta {
                tls_sni: Some("beacon.example.test".to_string()),
                tls_ja3: Some("0123456789abcdef0123456789abcdef".to_string()),
                ..Default::default()
            },
        );
        let index = CaptureIndex {
            path: PathBuf::from("synthetic.pcap"),
            format: CaptureFormat::Pcap,
            base_ts_us: 0,
            dir_b2a: vec![0u8; 1],
            stream_packets: vec![vec![0], vec![1]],
            ts_missing: vec![0u8; 1],
            reassembled_frags: HashMap::new(),
            non_stream_endpoints: HashMap::new(),
            tcp_flags_per_pkt: vec![0x18, 0x18],
            btsnoop_datalink: 0,
            btsnoop_flags: Vec::new(),
            max_global_bytes: 64 * 1024 * 1024,
            packets,
            meta,
            streams,
            secrets: Vec::new(),
            stats: CaptureStats::default(),
        };
        let txns = vec![HttpTransaction {
            stream_id: 0,
            host: "c2.example.test".to_string(),
            method: "POST".to_string(),
            path: "/gate/checkin".to_string(),
            query: "id=42".to_string(),
            status: Some(200),
            req_headers: vec![("User-Agent".to_string(), "CustomAgent/1.0".to_string())],
            request_frame: Some(0),
            ..Default::default()
        }];
        let artifacts = vec![ExtractedArtifact {
            id: 0,
            parent_id: None,
            stream_id: 0,
            source: ArtifactSource::HttpResponse,
            filename: "sample.bin".to_string(),
            declared_mime: "application/octet-stream".to_string(),
            detected_mime: "application/octet-stream".to_string(),
            detected_ext: "bin".to_string(),
            size: 4,
            sha256: "a".repeat(64),
            md5: "b".repeat(32),
            entropy: 1.0,
            risks: Vec::new(),
            notes: Vec::new(),
            tail_offset: None,
            truncated: false,
            content_retained: true,
            data: b"test".to_vec(),
        }];
        let tls = TlsSummary {
            ja3_top: vec![TlsCountEntry {
                value: "0123456789abcdef0123456789abcdef".to_string(),
                count: 1,
                sample_raw: None,
                sample_sni: Some("beacon.example.test".to_string()),
                first_frame: 2,
                sample_stream_ids: vec![1],
                sample_ips: vec!["203.0.113.9".to_string()],
                sample_snis: vec!["beacon.example.test".to_string()],
            }],
            ..Default::default()
        };
        (index, txns, artifacts, tls)
    }

    #[test]
    fn parses_csv_with_bom_crlf_quotes_comments_and_unknown_cols() {
        let csv = "\u{feff}# comment line\r\nip,domain,sha256,ja3,url,process,pid,ts,source,label,severity,extra_col\r\n198.51.100.0/24,c2.example.test,\"\",\"\",\"/gate/\",\"agent,exe\",1234,2026-01-01T00:00:00Z,mem,\"Test, Hit\",high,ignored\r\n";
        let rs = parse_ioc_str(csv, "iocs.csv").expect("csv parse");
        assert_eq!(rs.entries.len(), 1);
        let e = &rs.entries[0];
        assert_eq!(e.ip.as_deref(), Some("198.51.100.0/24"));
        assert_eq!(e.process.as_deref(), Some("agent,exe"));
        assert_eq!(e.pid, Some(1234));
        assert_eq!(e.label.as_deref(), Some("Test, Hit"));
        assert_eq!(e.severity, Some(Severity::High));
    }

    #[test]
    fn parses_json_and_suricata_eve_and_sigma_yaml_and_matches_all() {
        let (index, txns, artifacts, tls) = mk_test_capture();
        let mut rules = IocRuleSet::default();

        let json_iocs = format!(
            r#"{{"iocs":[{{"sha256":"{}","process":"svc.exe","pid":77,"ts":"1700000000","source":"edr","label":"Artifact Hit","severity":"critical"}},{{"ja3":"0123456789abcdef0123456789abcdef","label":"JA3 Hit"}}]}}"#,
            "A".repeat(64)
        );
        rules.merge_from(parse_ioc_str(&json_iocs, "iocs.json").expect("json parse"));

        let eve = r#"{"event_type":"dns","dns":{"rrname":"ignore.example"}}
{"event_type":"alert","timestamp":"2026-01-01T00:00:01Z","src_ip":"10.0.0.5","dest_ip":"198.51.100.23","dest_port":8080,"alert":{"signature":"Test Suricata Alert","severity":2},"http":{"hostname":"c2.example.test"}}"#;
        rules.merge_from(parse_ioc_str(eve, "eve.json").expect("eve parse"));

        let sigma_yaml = r#"title: Benign CustomAgent Checkin
id: fw-test-001
level: high
description: Test Sigma rule
tags:
  - attack.t1071
detection:
  selection:
    http.user_agent|contains:
      - CustomAgent
    http.uri|startswith: /gate/
  filter:
    http.method: GET
  condition: selection and not filter
"#;
        rules.merge_from(parse_ioc_str(sigma_yaml, "rule.yml").expect("sigma yaml parse"));

        let report =
            match_ioc_rules_cancellable(&rules, &index, &txns, &artifacts, &tls, None, None);
        assert!(
            report
                .matches
                .iter()
                .any(|m| m.target == IocMatchTarget::Artifact && m.host_pid == Some(77))
        );
        assert!(
            report
                .matches
                .iter()
                .any(|m| m.target == IocMatchTarget::Tls && m.matched_field == "ja3")
        );
        assert!(
            report
                .matches
                .iter()
                .any(|m| m.kind == IocMatchKind::SuricataEve && m.title == "Test Suricata Alert")
        );
        assert!(
            report
                .matches
                .iter()
                .any(|m| m.kind == IocMatchKind::SigmaRule && m.rule_id == "fw-test-001")
        );
        assert!(
            report
                .matched_endpoints
                .contains(&"198.51.100.23".to_string())
        );
        assert!(report.matched_artifact_sha256s.contains(&"a".repeat(64)));

        let mut sl = StorylineReport {
            file: "synthetic.pcap".to_string(),
            format: "Pcap".to_string(),
            stats: CaptureStats::default(),
            summary: "init".to_string(),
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
        };
        extend_storyline_with_ioc(&mut sl, &report);
        assert!(!sl.events.is_empty());
        assert!(
            sl.events
                .iter()
                .any(|e| e.attack_mappings.iter().any(|a| a.technique_id == "T1071"))
        );
    }

    #[test]
    fn sigma_condition_and_not_excludes_filtered_match() {
        let (index, txns, artifacts, tls) = mk_test_capture();
        let sigma_json = r#"{
            "title": "Exclude POST",
            "id": "fw-test-002",
            "level": "medium",
            "detection": {
                "selection": { "http.uri|contains": "checkin" },
                "filter": { "http.method": "POST" },
                "condition": "selection and not filter"
            }
        }"#;
        let rules = parse_ioc_str(sigma_json, "rule.json").expect("sigma json");
        let rep = match_ioc_rules_cancellable(&rules, &index, &txns, &artifacts, &tls, None, None);
        assert!(rep.matches.is_empty(), "filter should exclude POST");
    }

    #[test]
    fn rejects_oversized_and_symlink_rule_files() {
        let base = std::env::temp_dir().join(format!("fw_ioc_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let big = base.join("big.csv");
        std::fs::write(&big, vec![b'a'; MAX_IOC_FILE_BYTES + 1]).unwrap();
        assert!(load_ioc_rule_files(&[big]).is_err());

        #[cfg(unix)]
        {
            let tgt = base.join("real.csv");
            let sym = base.join("link.csv");
            std::fs::write(&tgt, "ip\n10.0.0.1\n").unwrap();
            std::os::unix::fs::symlink(&tgt, &sym).unwrap();
            assert!(load_ioc_rule_files(&[sym]).is_err());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn ipv4_mapped_ipv6_cidr_matches_ipv4() {
        let pat = IpPattern::parse("::ffff:198.51.100.0/120").expect("valid mapped v6 cidr");
        assert!(pat.matches(mk_ip(198, 51, 100, 42)));
        assert!(!pat.matches(mk_ip(198, 51, 101, 1)));
    }

    #[test]
    fn sigma_prefix_and_all_of_them_conditions_work() {
        let (index, txns, artifacts, tls) = mk_test_capture();
        let all_of_sel = r#"title: All Of Selection
id: sig-all-sel
detection:
  selection_ua:
    http.user_agent|contains: CustomAgent
  selection_uri:
    http.uri|startswith: /gate/
  condition: all of selection*
"#;
        let rs = parse_ioc_str(all_of_sel, "r1.yml").expect("all of selection*");
        let rep = match_ioc_rules_cancellable(&rs, &index, &txns, &artifacts, &tls, None, None);
        assert!(rep.matches.iter().any(|m| m.rule_id == "sig-all-sel"));

        let one_of_sel = r#"title: One Of Selection
id: sig-one-sel
detection:
  selection_miss:
    http.method: DELETE
  selection_hit:
    http.method: POST
  condition: 1 of selection*
"#;
        let rs2 = parse_ioc_str(one_of_sel, "r2.yml").expect("1 of selection*");
        let rep2 = match_ioc_rules_cancellable(&rs2, &index, &txns, &artifacts, &tls, None, None);
        assert!(rep2.matches.iter().any(|m| m.rule_id == "sig-one-sel"));

        let all_them = r#"title: All Of Them
id: sig-all-them
detection:
  a:
    http.method: POST
  b:
    http.host: c2.example.test
  condition: all of them
"#;
        let rs3 = parse_ioc_str(all_them, "r3.yml").expect("all of them");
        let rep3 = match_ioc_rules_cancellable(&rs3, &index, &txns, &artifacts, &tls, None, None);
        assert!(rep3.matches.iter().any(|m| m.rule_id == "sig-all-them"));
    }

    #[test]
    fn yaml_doc_marker_zero_indent_tags_and_escaped_backslash_comment() {
        let yaml = "---\ntitle: Marker Rule\nid: sig-marker\nlevel: high\ntags:\n- attack.t1190\ndetection:\n  selection:\n    http.uri|contains: \"C:\\\\\" # trailing comment\n  condition: selection\n";
        let rs = parse_ioc_str(yaml, "extensionless_rule").expect("yaml detected via ---");
        assert_eq!(rs.sigma_rules.len(), 1);
        let r = &rs.sigma_rules[0];
        assert_eq!(r.tags, vec!["attack.t1190"]);
        assert_eq!(r.detection_blocks[0].matchers[0].values, vec!["C:\\"]);
        let maps = extract_attack_mappings_from_tags(&r.tags, "ev");
        assert_eq!(maps[0].tactic_id, "TA0001");
        let unknown_maps = extract_attack_mappings_from_tags(&["attack.t9999".to_string()], "ev");
        assert_eq!(unknown_maps[0].tactic_id, "");
        assert_eq!(unknown_maps[0].tactic, "IOC/Sigma 规则标签");
    }

    #[test]
    fn rejects_unsupported_sigma_fields_modifiers_conditions_and_missing_filter() {
        // Unsupported field
        let bad_field = "title: Bad Field\ndetection:\n  selection:\n    http.method: GET\n    unknown.field: abc\n  condition: selection\n";
        assert!(parse_ioc_str(bad_field, "bad1.yml").is_err());

        // Unsupported modifier
        let bad_mod = "title: Bad Mod\ndetection:\n  selection:\n    http.uri|re: foo.*\n  condition: selection\n";
        assert!(parse_ioc_str(bad_mod, "bad2.yml").is_err());

        // Chained modifier
        let bad_chain = "title: Bad Chain\ndetection:\n  selection:\n    http.uri|base64|contains: foo\n  condition: selection\n";
        assert!(parse_ioc_str(bad_chain, "bad3.yml").is_err());

        // Unsupported boolean condition
        let bad_cond = "title: Bad Cond\ndetection:\n  s1:\n    http.method: GET\n  s2:\n    http.uri|contains: /a\n  condition: s1 and s2\n";
        assert!(parse_ioc_str(bad_cond, "bad4.yml").is_err());

        // Missing filter in `and not filter`
        let missing_filter = "title: Missing Filter\ndetection:\n  selection:\n    http.method: POST\n  condition: selection and not filter\n";
        assert!(parse_ioc_str(missing_filter, "bad5.yml").is_err());

        // JSON unsupported modifier & missing filter
        let json_bad = r#"{"title":"Bad","detection":{"selection":{"http.uri|re":"x"},"condition":"selection"}}"#;
        assert!(parse_ioc_str(json_bad, "bad.json").is_err());
    }

    #[test]
    fn l3_l4_rule_does_not_pollute_artifacts_and_mixed_one_of_them_matches_stream() {
        let (mut index, txns, artifacts, tls) = mk_test_capture();
        // Add a non-HTTP stream with a different IP and verify mixed `1 of them` matches it.
        index.streams.push(StreamSummary {
            id: 2,
            proto_stream_ord: 2,
            proto: TransportProto::Tcp,
            src_ip: mk_ip(10, 0, 0, 9),
            dst_ip: mk_ip(192, 0, 2, 55),
            src_port: 40000,
            dst_port: 9001,
            packet_count: 1,
            bytes_a2b: 10,
            bytes_b2a: 10,
            first_pkt: 0,
            last_pkt: 0,
            truncated: false,
            app_proto: None,
        });

        let l3_only = "title: IP Only\nid: sig-ip\ndetection:\n  selection:\n    dst_ip: 198.51.100.23\n  condition: selection\n";
        let rs_l3 = parse_ioc_str(l3_only, "ip.yml").unwrap();
        let rep_l3 =
            match_ioc_rules_cancellable(&rs_l3, &index, &txns, &artifacts, &tls, None, None);
        assert!(
            rep_l3.matched_artifact_sha256s.is_empty(),
            "L3/L4-only rule must not pollute matched_artifact_sha256s"
        );
        assert!(
            rep_l3
                .matches
                .iter()
                .all(|m| m.target == IocMatchTarget::Stream)
        );

        let mixed = "title: Mixed\nid: sig-mixed\ndetection:\n  sel_ip:\n    dst_ip: 192.0.2.55\n  sel_http:\n    http.uri|contains: /nope\n  condition: 1 of them\n";
        let rs_mix = parse_ioc_str(mixed, "mix.yml").unwrap();
        let rep_mix =
            match_ioc_rules_cancellable(&rs_mix, &index, &txns, &artifacts, &tls, None, None);
        assert!(
            rep_mix
                .matches
                .iter()
                .any(|m| m.target == IocMatchTarget::Stream && m.stream_id == Some(2))
        );
    }

    #[test]
    fn multi_host_dns_and_sni_sigma_matching_is_deterministic() {
        let (mut index, txns, artifacts, tls) = mk_test_capture();
        index.packets.push(PacketRecord {
            file_offset: 0,
            ts_rel_us: 3_000_000,
            caplen: 100,
            origlen: 100,
            stream_id: 1,
            proto_flags: proto::IPV4 | proto::UDP | proto::DNS,
            link_type: 1,
        });
        index.meta.insert(
            2,
            PacketMeta {
                dns_qname: Some("c2.example.test".to_string()),
                ..Default::default()
            },
        );
        let rs = parse_ioc_str(
            "title: DNS Match\nid: sig-dns\ndetection:\n  selection:\n    dns.question.name: c2.example.test\n  condition: selection\n",
            "dns.yml",
        )
        .unwrap();
        let rep = match_ioc_rules_cancellable(&rs, &index, &txns, &artifacts, &tls, None, None);
        let dns_hits: Vec<_> = rep
            .matches
            .iter()
            .filter(|m| m.target == IocMatchTarget::Dns)
            .collect();
        assert_eq!(
            dns_hits.len(),
            2,
            "both streams querying same domain must match"
        );
        assert_eq!(dns_hits[0].frame_number, Some(1));
        assert_eq!(dns_hits[1].frame_number, Some(3));
    }

    #[test]
    fn csv_trailing_garbage_and_invalid_ip_are_handled_cleanly() {
        let csv = "ip,label\n\"198.51.100.1\"GARBAGE,\"ok\"\nnot-an-ip,dead\n";
        let rs = parse_ioc_str(csv, "iocs.csv").expect("csv parses");
        assert_eq!(rs.entries.len(), 1);
        assert_eq!(rs.entries[0].ip.as_deref(), Some("198.51.100.1"));
        assert_eq!(rs.entries[0].label.as_deref(), Some("ok"));
        assert!(rs.warnings.iter().any(|w| w.contains("无效 IP")));
    }

    #[test]
    fn extend_storyline_with_ioc_is_idempotent_and_sanitizes_control_chars() {
        let mut sl = StorylineReport {
            file: "synthetic.pcap".to_string(),
            format: "Pcap".to_string(),
            stats: CaptureStats::default(),
            summary: "基础总结。".to_string(),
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
        };
        let rep = IocMatchReport {
            matches: vec![IocMatch {
                kind: IocMatchKind::SigmaRule,
                target: IocMatchTarget::HttpTxn,
                rule_id: "r1".to_string(),
                title: "Bad\x1b[31m\r\nTitle".to_string(),
                severity: Severity::High,
                matched_field: "url".to_string(),
                matched_value: "/x".to_string(),
                src_ip: None,
                dst_ip: None,
                stream_id: Some(0),
                frame_number: Some(1),
                artifact_sha256: None,
                host_process: None,
                host_pid: None,
                host_ts: None,
                host_source: None,
                tags: vec!["attack.t1071".to_string()],
                detail: "line1\r\n\x1b[0mline2".to_string(),
            }],
            total_matches: 1,
            ..Default::default()
        };
        extend_storyline_with_ioc(&mut sl, &rep);
        extend_storyline_with_ioc(&mut sl, &rep);
        assert_eq!(sl.events.len(), 1);
        assert_eq!(sl.total_events, 1);
        assert!(!sl.events[0].title.contains('\x1b'));
        assert!(!sl.events[0].title.contains('\r'));
        assert!(!sl.events[0].detail.contains('\n'));
        assert_eq!(sl.summary, "基础总结。 附加 IOC/规则交叉命中 1 条。");

        // Clearing with empty report strips previous ioc:* events and summary suffix.
        extend_storyline_with_ioc(&mut sl, &IocMatchReport::default());
        assert!(sl.events.is_empty());
        assert_eq!(sl.total_events, 0);
        assert_eq!(sl.summary, "基础总结。");
    }

    #[test]
    fn sigma_and_not_with_l7_filter_does_not_bypass_via_stream_eval() {
        let (mut index, mut txns, artifacts, tls) = mk_test_capture();
        index.meta.remove(&0);
        txns[0].path = "/health".to_string();
        txns[0].query.clear();

        let yaml = r#"title: Exclude Health Check
id: sig-and-not-l7-filter
detection:
  selection:
    dst_ip: 198.51.100.23
  filter:
    http.uri|contains: /health
  condition: selection and not filter
"#;
        let rules = parse_ioc_str(yaml, "rule.yml").expect("valid sigma rule");
        let rep = match_ioc_rules_cancellable(&rules, &index, &txns, &artifacts, &tls, None, None);
        assert!(
            rep.matches.is_empty(),
            "L3/L4 selection with L7 filter must not bypass filter at Stream step: {:?}",
            rep.matches
        );
    }

    #[test]
    fn rejects_yaml_block_style_empty_field_declarations() {
        let before_next_field = r#"title: Empty Before Field
detection:
  selection:
    http.uri|contains:
    http.method: GET
  condition: selection
"#;
        assert!(parse_ioc_str(before_next_field, "e1.yml").is_err());

        let before_next_block = r#"title: Empty Before Block
detection:
  selection:
    http.uri|contains:
  condition: selection
"#;
        assert!(parse_ioc_str(before_next_block, "e2.yml").is_err());

        let before_eof = r#"title: Empty Before EOF
detection:
  condition: selection
  selection:
    http.method: GET
    http.uri|contains:
"#;
        assert!(parse_ioc_str(before_eof, "e3.yml").is_err());

        let before_top_level = r#"title: Empty Before Top Level
detection:
  selection:
    http.uri|contains:
level: high
"#;
        assert!(parse_ioc_str(before_top_level, "e4.yml").is_err());
    }
}
