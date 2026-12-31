//! Strictly read-only batch directory triage scanner (`triage-dir`).
//!
//! Safety & memory guarantees:
//! - Never follows symlinks or Windows reparse points on directories or files.
//! - Opens candidate captures through `fs_safe` single-handle identity checks and
//!   verifies canonical paths stay inside the canonical scan root before and
//!   after indexing, rejecting replacement races that escape the root.
//! - Hard bounds on file count (`1..=1024`), traversal depth (`16`), and per-file
//!   wall-clock timeout (enforced via cooperative `AtomicBool` cancel flag).
//! - Deterministic risk scoring (`0..=100`) and descending sort by
//!   `(risk_score, total_alerts)` then ascending sanitized relative path.
//! - Atomic output writer refuses writing inside the scanned directory tree,
//!   rejects symlinks/reparse points, and refuses overwriting existing files.

use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::auth_lateral::analyze_auth_lateral;
use crate::dns_deep::analyze_dns_deep_cancellable;
use crate::error::CoreError;
use crate::extract::{extract_artifacts_cancellable, try_is_same_or_inside_dir};
use crate::http::extract_http_transactions_budgeted_cancellable;
use crate::ioc::{IocRuleSet, match_ioc_rules_cancellable};
use crate::lan_anomaly::analyze_lan_anomalies;
use crate::model::{ReassemblyConfig, sanitize_terminal_inline};
use crate::reader::index_capture_cancellable;
use crate::tls::analyze_tls_summary_cancellable;
use crate::web_audit::{Severity, audit_http_transactions_cancellable};
use crate::webshell::{
    WebshellKeyConfig, analyze_proxy_tunnels_cancellable, analyze_webshells_cancellable,
};

/// Default maximum capture files processed in one batch triage run.
pub const DEFAULT_TRIAGE_MAX_FILES: usize = 128;
/// Hard maximum capture files allowed in one batch triage run.
pub const MAX_TRIAGE_MAX_FILES: usize = 1_024;
/// Hard maximum directory recursion depth.
pub const MAX_TRIAGE_DIR_DEPTH: usize = 16;
/// Default per-file analysis timeout in seconds.
pub const DEFAULT_TRIAGE_TIMEOUT_SECS: u64 = 60;
/// Hard maximum per-file timeout in seconds.
pub const MAX_TRIAGE_TIMEOUT_SECS: u64 = 600;
/// Maximum highlight strings retained per triaged file entry.
const MAX_TRIAGE_HIGHLIGHTS: usize = 8;
/// Hard maximum directory entries visited during one triage traversal.
const MAX_TRIAGE_TRAVERSAL_ENTRIES: usize = 100_000;
/// Hard maximum directories visited during one triage traversal.
const MAX_TRIAGE_TRAVERSAL_DIRS: usize = 4_096;
/// Hard maximum pending directory stack length during one triage traversal.
const MAX_TRIAGE_TRAVERSAL_STACK: usize = 4_096;

static TRIAGE_TMP_SERIAL: AtomicU64 = AtomicU64::new(0);

/// Options governing a batch directory triage scan.
#[derive(Clone, Debug)]
pub struct TriageDirOptions {
    pub recursive: bool,
    pub max_files: usize,
    pub timeout_per_file_secs: u64,
}

impl Default for TriageDirOptions {
    fn default() -> Self {
        Self {
            recursive: false,
            max_files: DEFAULT_TRIAGE_MAX_FILES,
            timeout_per_file_secs: DEFAULT_TRIAGE_TIMEOUT_SECS,
        }
    }
}

/// Summary metrics and risk score for one triaged capture file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageDirEntry {
    pub relative_path: String,
    pub format: String,
    pub file_size: u64,
    pub packet_count: u64,
    pub stream_count: usize,
    pub risk_score: u8,
    pub risk_level: String,
    pub total_alerts: usize,
    pub web_alerts: usize,
    pub webshell_alerts: usize,
    pub tunnel_alerts: usize,
    pub auth_lateral_alerts: usize,
    pub lan_alerts: usize,
    pub dns_alerts: usize,
    pub ioc_matches: usize,
    pub highlights: Vec<String>,
}

/// Record of one skipped/failed capture file during batch triage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageDirError {
    pub relative_path: String,
    pub reason: String,
}

/// Complete batch directory triage report.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TriageDirReport {
    pub scanned_dir_name: String,
    pub recursive: bool,
    pub max_files: usize,
    pub timeout_per_file_secs: u64,
    pub files_analyzed: usize,
    pub skipped_symlinks: usize,
    pub skipped_errors: Vec<TriageDirError>,
    pub truncated: bool,
    pub ioc_rules_loaded: usize,
    pub entries: Vec<TriageDirEntry>,
}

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

fn dns_risk_component(nx_cnt: usize, flux_cnt: usize, dga_cnt: usize, doh_cnt: usize) -> u32 {
    (nx_cnt as u32)
        .saturating_add((flux_cnt as u32).saturating_mul(8))
        .saturating_add((dga_cnt as u32).saturating_mul(5))
        .saturating_add((doh_cnt as u32).saturating_mul(3))
}

fn risk_level_label(score: u8) -> &'static str {
    if score >= 80 {
        "严重"
    } else if score >= 55 {
        "高"
    } else if score >= 30 {
        "中"
    } else if score >= 10 {
        "低"
    } else {
        "正常"
    }
}

fn sanitize_relative_path(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let mut parts = Vec::new();
    for comp in rel.components() {
        let s = comp.as_os_str().to_string_lossy();
        parts.push(sanitize_terminal_inline(&s));
    }
    if parts.is_empty() {
        path.file_name()
            .and_then(|n| n.to_str())
            .map(sanitize_terminal_inline)
            .unwrap_or_else(|| "capture".to_string())
    } else {
        parts.join("/")
    }
}

fn is_btsnoop_magic(path: &Path, link_meta: &std::fs::Metadata) -> bool {
    if link_meta.len() < 8 {
        return false;
    }
    // Lightweight magic sniff: a single read-only open plus an 8-byte header
    // read. Full `fs_safe` canonical/identity verification happens only for
    // actual capture candidates before analysis.
    let Ok(mut file) = OpenOptions::new().read(true).open(path) else {
        return false;
    };
    let Ok(opened_meta) = file.metadata() else {
        return false;
    };
    if !opened_meta.is_file() || opened_meta.len() < 8 {
        return false;
    }
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic).is_ok() && &magic == b"btsnoop\0"
}

fn is_capture_candidate(path: &Path, link_meta: &std::fs::Metadata, allow_magic: bool) -> bool {
    let name_low = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if name_low.ends_with(".pcap") || name_low.ends_with(".pcapng") || name_low.ends_with(".cap") {
        return true;
    }
    if name_low.starts_with("btsnoop") && name_low.ends_with(".log") {
        return true;
    }
    allow_magic && is_btsnoop_magic(path, link_meta)
}

struct CandidateCollection {
    candidates: Vec<(PathBuf, String, u64)>,
    skipped_symlinks: usize,
    skipped_errors: Vec<TriageDirError>,
    truncated: bool,
}

#[derive(Clone, Copy)]
struct TriageTraversalLimits {
    max_entries: usize,
    max_dirs: usize,
    max_stack: usize,
}

const TRIAGE_TRAVERSAL_LIMITS: TriageTraversalLimits = TriageTraversalLimits {
    max_entries: MAX_TRIAGE_TRAVERSAL_ENTRIES,
    max_dirs: MAX_TRIAGE_TRAVERSAL_DIRS,
    max_stack: MAX_TRIAGE_TRAVERSAL_STACK,
};

fn collect_candidates(
    root: &Path,
    opts: &TriageDirOptions,
    max_files: usize,
) -> Result<CandidateCollection, CoreError> {
    collect_candidates_with_limits(root, opts, max_files, TRIAGE_TRAVERSAL_LIMITS)
}

fn collect_candidates_with_limits(
    root: &Path,
    opts: &TriageDirOptions,
    max_files: usize,
    limits: TriageTraversalLimits,
) -> Result<CandidateCollection, CoreError> {
    let mut candidates = Vec::new();
    let mut skipped_symlinks = 0usize;
    let mut skipped_errors = Vec::new();
    let mut truncated = false;
    let root_canon = std::fs::canonicalize(root).map_err(|err| {
        CoreError::Malformed(format!("无法规范化待分诊目录 {}：{err}", root.display()))
    })?;
    let mut stack: Vec<(PathBuf, usize)> = vec![(root_canon.clone(), 0)];
    let mut visited_entries = 0usize;
    let mut visited_dirs = 0usize;
    let mut limit_warning: Option<(String, PathBuf)> = None;

    'traverse: while let Some((dir, depth)) = stack.pop() {
        if visited_dirs >= limits.max_dirs {
            limit_warning = Some((
                format!("遍历截断：已访问目录数达到上限 {}", limits.max_dirs),
                dir,
            ));
            break;
        }
        visited_dirs = visited_dirs.saturating_add(1);
        let dir_meta = match std::fs::symlink_metadata(&dir) {
            Ok(meta) => meta,
            Err(err) => {
                skipped_errors.push(TriageDirError {
                    relative_path: sanitize_relative_path(&root_canon, &dir),
                    reason: sanitize_terminal_inline(&format!("无法读取目录元数据：{err}")),
                });
                continue;
            }
        };
        if is_symlink_or_reparse(&dir_meta) {
            skipped_symlinks += 1;
            continue;
        }
        if !dir_meta.file_type().is_dir() {
            skipped_errors.push(TriageDirError {
                relative_path: sanitize_relative_path(&root_canon, &dir),
                reason: "安全拒绝：遍历目标不是普通目录".to_string(),
            });
            continue;
        }
        match std::fs::canonicalize(&dir) {
            Ok(canon) if canon.starts_with(&root_canon) => {}
            Ok(_) => {
                skipped_errors.push(TriageDirError {
                    relative_path: sanitize_relative_path(&root_canon, &dir),
                    reason: "安全拒绝：目录规范路径越出扫描根目录".to_string(),
                });
                continue;
            }
            Err(err) => {
                skipped_errors.push(TriageDirError {
                    relative_path: sanitize_relative_path(&root_canon, &dir),
                    reason: sanitize_terminal_inline(&format!("无法规范化目录路径：{err}")),
                });
                continue;
            }
        }
        let read_dir = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) => {
                skipped_errors.push(TriageDirError {
                    relative_path: sanitize_relative_path(&root_canon, &dir),
                    reason: sanitize_terminal_inline(&format!("无法读取目录：{err}")),
                });
                continue;
            }
        };
        // Stream directory entries instead of collecting an unbounded Vec.
        for entry_res in read_dir {
            if visited_entries >= limits.max_entries {
                limit_warning = Some((
                    format!("遍历截断：已访问条目数达到上限 {}", limits.max_entries),
                    dir.clone(),
                ));
                break 'traverse;
            }
            visited_entries = visited_entries.saturating_add(1);
            let entry = match entry_res {
                Ok(entry) => entry,
                Err(err) => {
                    skipped_errors.push(TriageDirError {
                        relative_path: sanitize_relative_path(&root_canon, &dir),
                        reason: sanitize_terminal_inline(&format!("读取目录项失败：{err}")),
                    });
                    continue;
                }
            };
            let path = entry.path();
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(err) => {
                    skipped_errors.push(TriageDirError {
                        relative_path: sanitize_relative_path(&root_canon, &path),
                        reason: sanitize_terminal_inline(&format!("读取元数据失败：{err}")),
                    });
                    continue;
                }
            };
            if is_symlink_or_reparse(&meta) {
                skipped_symlinks += 1;
                continue;
            }
            if meta.file_type().is_dir() {
                if opts.recursive {
                    if depth < MAX_TRIAGE_DIR_DEPTH {
                        if stack.len() >= limits.max_stack {
                            limit_warning = Some((
                                format!("遍历截断：待遍历目录栈长度达到上限 {}", limits.max_stack),
                                path,
                            ));
                            break 'traverse;
                        }
                        stack.push((path, depth + 1));
                    } else {
                        truncated = true;
                    }
                }
                continue;
            }
            if !meta.file_type().is_file() {
                continue;
            }
            let allow_magic = candidates.len() < max_files;
            if !is_capture_candidate(&path, &meta, allow_magic) {
                continue;
            }
            let canonical_path = match std::fs::canonicalize(&path) {
                Ok(canon) => canon,
                Err(err) => {
                    skipped_errors.push(TriageDirError {
                        relative_path: sanitize_relative_path(&root_canon, &path),
                        reason: sanitize_terminal_inline(&format!("无法规范化抓包路径：{err}")),
                    });
                    continue;
                }
            };
            if !canonical_path.starts_with(&root_canon) {
                skipped_errors.push(TriageDirError {
                    relative_path: sanitize_relative_path(&root_canon, &path),
                    reason: "安全拒绝：抓包文件规范路径越出扫描根目录".to_string(),
                });
                continue;
            }
            if candidates.len() >= max_files {
                truncated = true;
                return Ok(CandidateCollection {
                    candidates,
                    skipped_symlinks,
                    skipped_errors,
                    truncated,
                });
            }
            let rel = sanitize_relative_path(&root_canon, &canonical_path);
            candidates.push((canonical_path, rel, meta.len()));
        }
    }
    if let Some((reason, dir)) = limit_warning {
        truncated = true;
        skipped_errors.push(TriageDirError {
            relative_path: sanitize_relative_path(&root_canon, &dir),
            reason: sanitize_terminal_inline(&reason),
        });
    }
    Ok(CandidateCollection {
        candidates,
        skipped_symlinks,
        skipped_errors,
        truncated,
    })
}

fn triage_single_file(
    path: &Path,
    rel_path: &str,
    file_size: u64,
    root_canon: &Path,
    ioc_rules: Option<&IocRuleSet>,
    cancel: &AtomicBool,
) -> Result<TriageDirEntry, String> {
    // Preflight through fs_safe before indexing so a symlink/reparse swap after
    // directory collection cannot make index_capture read outside the root.
    let preflight = crate::fs_safe::open_readonly_regular_no_follow(path, None, "抓包文件")
        .map_err(|e| format!("无法安全打开抓包文件：{e}"))?;
    let canonical_path =
        std::fs::canonicalize(path).map_err(|e| format!("无法规范化抓包文件路径：{e}"))?;
    if !canonical_path.starts_with(root_canon) {
        return Err("安全拒绝：抓包文件规范路径越出扫描根目录".to_string());
    }
    drop(preflight);

    let index = index_capture_cancellable(
        &canonical_path,
        &ReassemblyConfig::default(),
        Some(cancel),
        |_| {},
    )
    .map_err(|e| e.to_string())?;
    if cancel.load(Ordering::Relaxed) {
        return Err("已超时或被取消".to_string());
    }
    let identity_record = index
        .capture_identity
        .as_ref()
        .ok_or_else(|| "抓包索引缺少文件身份记录".to_string())?;
    if identity_record.canonical != canonical_path
        || !identity_record.canonical.starts_with(root_canon)
    {
        return Err("安全拒绝：抓包文件在索引期间被替换或越出扫描根目录".to_string());
    }

    let txns = extract_http_transactions_budgeted_cancellable(
        &index,
        8 * 1024 * 1024,
        32 * 1024 * 1024,
        Some(cancel),
    );
    if cancel.load(Ordering::Relaxed) {
        return Err("已超时或被取消".to_string());
    }

    let web_findings = if txns.is_empty() {
        Vec::new()
    } else {
        audit_http_transactions_cancellable(&txns, 200, Some(cancel))
    };
    let webshell_findings = if txns.is_empty() {
        Vec::new()
    } else {
        analyze_webshells_cancellable(&txns, &WebshellKeyConfig::default(), Some(cancel))
    };
    let tunnel_findings = analyze_proxy_tunnels_cancellable(&index, &txns, Some(cancel));
    let auth_rep = analyze_auth_lateral(&index, &txns, Some(cancel));
    let lan_rep = analyze_lan_anomalies(&index, Some(cancel));
    let dns_rep = analyze_dns_deep_cancellable(&index, &txns, Some(cancel));
    let tls_rep = analyze_tls_summary_cancellable(&index, Some(cancel));

    let ioc_rep = if let Some(rules) = ioc_rules
        && !rules.is_empty()
    {
        let (artifacts, _) =
            extract_artifacts_cancellable(&index, &txns, 16 * 1024 * 1024, Some(cancel));
        if cancel.load(Ordering::Relaxed) {
            return Err("已超时或被取消".to_string());
        }
        Some(match_ioc_rules_cancellable(
            rules,
            &index,
            &txns,
            &artifacts,
            &tls_rep,
            Some(&dns_rep),
            Some(cancel),
        ))
    } else {
        None
    };

    if cancel.load(Ordering::Relaxed) {
        return Err("已超时或被取消".to_string());
    }

    let web_crit = web_findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let web_high = web_findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();
    let web_med = web_findings
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();
    let web_alerts = web_findings.len();
    let webshell_alerts = webshell_findings.len();
    let tunnel_alerts = tunnel_findings.len();

    let brute_or_comp = auth_rep
        .groups
        .iter()
        .filter(|g| g.is_bruteforce || g.compromised_suspected)
        .count();
    let lateral_cnt = auth_rep.lateral_hints.len();
    let auth_lateral_alerts = brute_or_comp.saturating_add(lateral_cnt);

    let arp_cnt = lan_rep.arp_anomalies.len();
    let rogue_dhcp = usize::from(lan_rep.rogue_dhcp_suspected);
    let redir_cnt = lan_rep.icmp_redirects.len();
    let dhcpv6_cnt = lan_rep.dhcpv6_servers.len();
    let rogue_dhcpv6 = usize::from(lan_rep.rogue_dhcpv6_suspected);
    let redir6_cnt = lan_rep.icmpv6_redirects.len();
    let lan_alerts = arp_cnt
        .saturating_add(rogue_dhcp)
        .saturating_add(redir_cnt)
        .saturating_add(dhcpv6_cnt)
        .saturating_add(rogue_dhcpv6)
        .saturating_add(redir6_cnt);

    let nx_cnt = dns_rep.nxdomain_bursts.len();
    let dga_cnt = dns_rep.dga_candidates.len();
    let flux_cnt = dns_rep.fast_flux_domains.len();
    let doh_cnt = dns_rep.doh_dot_endpoints.len();
    let dns_alerts = nx_cnt
        .saturating_add(dga_cnt)
        .saturating_add(flux_cnt)
        .saturating_add(doh_cnt);

    let (ioc_matches, ioc_score) = if let Some(ref rep) = ioc_rep {
        let mut s = 0u32;
        for m in &rep.matches {
            s = s.saturating_add(match m.severity {
                Severity::Critical => 40,
                Severity::High => 25,
                Severity::Medium => 12,
                Severity::Low => 5,
            });
        }
        (rep.total_matches, s.min(60))
    } else {
        (0, 0)
    };

    let mut score = 0u32;
    score = score.saturating_add((web_crit as u32).saturating_mul(25).min(40));
    score = score.saturating_add((web_high as u32).saturating_mul(12).min(30));
    score = score.saturating_add((web_med as u32).saturating_mul(4).min(12));
    if webshell_alerts > 0 {
        let ws_s = 35u32.saturating_add(((webshell_alerts - 1) as u32).saturating_mul(15));
        score = score.saturating_add(ws_s.min(60));
    }
    score = score.saturating_add((tunnel_alerts as u32).saturating_mul(20).min(40));
    score = score.saturating_add((brute_or_comp as u32).saturating_mul(15).min(30));
    score = score.saturating_add((lateral_cnt as u32).saturating_mul(12).min(25));
    let lan_s = (rogue_dhcp as u32)
        .saturating_mul(15)
        .saturating_add((arp_cnt as u32).saturating_mul(10))
        .saturating_add((redir_cnt as u32).saturating_mul(6))
        .saturating_add((rogue_dhcpv6 as u32).saturating_mul(15))
        .saturating_add((dhcpv6_cnt as u32).saturating_mul(10))
        .saturating_add((redir6_cnt as u32).saturating_mul(6));
    score = score.saturating_add(lan_s.min(25));
    let dns_s = dns_risk_component(nx_cnt, flux_cnt, dga_cnt, doh_cnt);
    score = score.saturating_add(dns_s.min(20));
    score = score.saturating_add(ioc_score);

    let risk_score = score.min(100) as u8;
    let total_alerts = web_alerts
        .saturating_add(webshell_alerts)
        .saturating_add(tunnel_alerts)
        .saturating_add(auth_lateral_alerts)
        .saturating_add(lan_alerts)
        .saturating_add(dns_alerts)
        .saturating_add(ioc_matches);

    let mut highlights = Vec::new();
    if ioc_matches > 0 {
        highlights.push(format!("IOC/规则命中 {ioc_matches}"));
    }
    if webshell_alerts > 0 {
        highlights.push(format!("Webshell {webshell_alerts}"));
    }
    if tunnel_alerts > 0 {
        highlights.push(format!("代理隧道 {tunnel_alerts}"));
    }
    if web_crit > 0 || web_high > 0 {
        highlights.push(format!("高危/严重 Web {}/{}", web_crit, web_high));
    } else if web_alerts > 0 {
        highlights.push(format!("Web 告警 {web_alerts}"));
    }
    if auth_lateral_alerts > 0 {
        highlights.push(format!("认证/横向 {auth_lateral_alerts}"));
    }
    if lan_alerts > 0 {
        highlights.push(format!("内网异常 {lan_alerts}"));
    }
    if dns_alerts > 0 {
        highlights.push(format!("DNS 异常 {dns_alerts}"));
    }
    highlights.truncate(MAX_TRIAGE_HIGHLIGHTS);

    Ok(TriageDirEntry {
        relative_path: rel_path.to_string(),
        format: format!("{:?}", index.format),
        file_size,
        packet_count: index.stats.packet_count,
        stream_count: index.streams.len(),
        risk_score,
        risk_level: risk_level_label(risk_score).to_string(),
        total_alerts,
        web_alerts,
        webshell_alerts,
        tunnel_alerts,
        auth_lateral_alerts,
        lan_alerts,
        dns_alerts,
        ioc_matches,
        highlights,
    })
}

enum TriageFileOutcome {
    Entry(TriageDirEntry),
    Skipped(TriageDirError),
    Cancelled,
}

fn triage_file_with_timeout(
    path: &Path,
    rel: &str,
    size: u64,
    root_canon: &Path,
    ioc_rules: Option<&IocRuleSet>,
    timeout_secs: u64,
    global_cancel: Option<&AtomicBool>,
) -> TriageFileOutcome {
    let file_cancel = Arc::new(AtomicBool::new(false));
    let timed_out = Arc::new(AtomicBool::new(false));
    let (done_tx, done_rx) = mpsc::sync_channel::<()>(1);
    let cancel_clone = file_cancel.clone();
    let timeout_clone = timed_out.clone();
    let res = std::thread::scope(|scope| {
        let watch_handle = scope.spawn(move || {
            let start = std::time::Instant::now();
            let timeout = Duration::from_secs(timeout_secs);
            loop {
                match done_rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if global_cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                            cancel_clone.store(true, Ordering::Relaxed);
                            break;
                        }
                        if start.elapsed() >= timeout {
                            timeout_clone.store(true, Ordering::Relaxed);
                            cancel_clone.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                }
            }
        });

        let r = triage_single_file(path, rel, size, root_canon, ioc_rules, &file_cancel);
        let _ = done_tx.send(());
        let _ = watch_handle.join();
        r
    });

    if global_cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return TriageFileOutcome::Cancelled;
    }
    if timed_out.load(Ordering::Relaxed) {
        return TriageFileOutcome::Skipped(TriageDirError {
            relative_path: rel.to_string(),
            reason: format!("单文件分析超时（>{timeout_secs}s）"),
        });
    }
    match res {
        Ok(entry) => TriageFileOutcome::Entry(entry),
        Err(reason) => TriageFileOutcome::Skipped(TriageDirError {
            relative_path: rel.to_string(),
            reason: sanitize_terminal_inline(&reason),
        }),
    }
}

/// Run a strictly read-only, bounded batch triage across captures inside `dir`.
pub fn triage_directory_cancellable(
    dir: &Path,
    opts: &TriageDirOptions,
    ioc_rules: Option<&IocRuleSet>,
    global_cancel: Option<&AtomicBool>,
) -> Result<TriageDirReport, CoreError> {
    crate::fs_safe::validate_ancestors_real_dirs(dir, "待分诊目录")?;
    let meta = std::fs::symlink_metadata(dir).map_err(|_| {
        CoreError::InvalidArgument(format!("无法访问待分诊目录：{}", dir.display()))
    })?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
        return Err(CoreError::InvalidArgument(format!(
            "安全拒绝：待分诊路径必须是普通非符号链接目录：{}",
            dir.display()
        )));
    }

    let root_canon = std::fs::canonicalize(dir).map_err(|err| {
        CoreError::Malformed(format!("无法规范化待分诊目录 {}：{err}", dir.display()))
    })?;
    let max_files = opts.max_files.clamp(1, MAX_TRIAGE_MAX_FILES);
    let timeout_secs = opts.timeout_per_file_secs.clamp(1, MAX_TRIAGE_TIMEOUT_SECS);
    let CandidateCollection {
        mut candidates,
        skipped_symlinks,
        skipped_errors,
        truncated,
    } = collect_candidates(dir, opts, max_files)?;
    candidates.sort_by(|a, b| a.1.cmp(&b.1));

    let mut report = TriageDirReport {
        scanned_dir_name: dir
            .file_name()
            .and_then(|n| n.to_str())
            .map(sanitize_terminal_inline)
            .unwrap_or_else(|| "captures".to_string()),
        recursive: opts.recursive,
        max_files,
        timeout_per_file_secs: timeout_secs,
        skipped_symlinks,
        skipped_errors,
        truncated,
        ioc_rules_loaded: ioc_rules.map(|r| r.total_rules()).unwrap_or(0),
        ..Default::default()
    };

    if !candidates.is_empty() {
        let worker_count = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(4)
            .min(candidates.len())
            .max(1);
        let next_idx = AtomicUsize::new(0);
        let cancelled = AtomicBool::new(false);
        let results: Mutex<Vec<(usize, TriageFileOutcome)>> =
            Mutex::new(Vec::with_capacity(candidates.len()));
        std::thread::scope(|scope| {
            for _ in 0..worker_count {
                scope.spawn(|| {
                    loop {
                        if global_cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                            cancelled.store(true, Ordering::Relaxed);
                            break;
                        }
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        let Some((path, rel, size)) = candidates.get(idx) else {
                            break;
                        };
                        let outcome = triage_file_with_timeout(
                            path,
                            rel,
                            *size,
                            &root_canon,
                            ioc_rules,
                            timeout_secs,
                            global_cancel,
                        );
                        let is_cancel = matches!(outcome, TriageFileOutcome::Cancelled);
                        results
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .push((idx, outcome));
                        if is_cancel {
                            cancelled.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                });
            }
        });
        let mut ordered = results
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ordered.sort_by_key(|(idx, _)| *idx);
        for (_, outcome) in ordered {
            match outcome {
                TriageFileOutcome::Entry(entry) => report.entries.push(entry),
                TriageFileOutcome::Skipped(err) => report.skipped_errors.push(err),
                TriageFileOutcome::Cancelled => report.truncated = true,
            }
        }
        if cancelled.load(Ordering::Relaxed) {
            report.truncated = true;
        }
    }

    report.files_analyzed = report.entries.len();
    report.entries.sort_by(|a, b| {
        b.risk_score
            .cmp(&a.risk_score)
            .then_with(|| b.total_alerts.cmp(&a.total_alerts))
            .then_with(|| a.relative_path.cmp(&b.relative_path))
    });
    report.skipped_errors.sort_by(|a, b| {
        a.relative_path
            .cmp(&b.relative_path)
            .then_with(|| a.reason.cmp(&b.reason))
    });
    Ok(report)
}

/// Render a concise Chinese terminal table report for [`TriageDirReport`].
pub fn render_triage_dir_text(report: &TriageDirReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "批量目录分诊：{}（递归={}，已分析 {} 个，跳过符号链接 {} 个，跳过错误 {} 个{}）\n",
        report.scanned_dir_name,
        if report.recursive { "是" } else { "否" },
        report.files_analyzed,
        report.skipped_symlinks,
        report.skipped_errors.len(),
        if report.truncated {
            "，已达上限截断"
        } else {
            ""
        }
    ));
    if report.ioc_rules_loaded > 0 {
        out.push_str(&format!(
            "已启用离线 IOC/规则集：{} 条\n",
            report.ioc_rules_loaded
        ));
    }
    if report.entries.is_empty() {
        out.push_str("未发现可分析的抓包文件。\n");
        return out;
    }
    for (idx, e) in report.entries.iter().enumerate() {
        let hl = if e.highlights.is_empty() {
            "—".to_string()
        } else {
            e.highlights.join(" / ")
        };
        out.push_str(&format!(
            "  {:>2}. [{} {:>3}] {} | {} 包 | 告警 {} | {}\n",
            idx + 1,
            e.risk_level,
            e.risk_score,
            e.relative_path,
            e.packet_count,
            e.total_alerts,
            hl
        ));
    }
    if !report.skipped_errors.is_empty() {
        out.push_str("跳过/错误文件：\n");
        for err in &report.skipped_errors {
            out.push_str(&format!("  - {}：{}\n", err.relative_path, err.reason));
        }
    }
    out
}

fn escape_markdown_inline(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '`' | '|' | '<' | '>' | '[' | ']' => {
                out.push('\\');
                out.push(ch);
            }
            c if c.is_control() => {
                out.push_str(&format!("\\u{{{:04X}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Render a Chinese Markdown summary table for [`TriageDirReport`].
pub fn render_triage_dir_markdown(report: &TriageDirReport) -> String {
    let mut out = String::new();
    out.push_str("# futilewire 批量目录分诊报告\n\n");
    out.push_str(&format!(
        "- 目录：{}\n",
        escape_markdown_inline(&report.scanned_dir_name)
    ));
    out.push_str(&format!(
        "- 递归：{}\n- 已分析：{} 个\n- 跳过符号链接：{} 个\n- 跳过错误：{} 个\n- 截断：{}\n",
        if report.recursive { "是" } else { "否" },
        report.files_analyzed,
        report.skipped_symlinks,
        report.skipped_errors.len(),
        if report.truncated { "是" } else { "否" }
    ));
    if report.ioc_rules_loaded > 0 {
        out.push_str(&format!("- 离线规则/IOC：{} 条\n", report.ioc_rules_loaded));
    }
    out.push('\n');
    out.push_str("| 排名 | 风险分 | 等级 | 相对路径 | 包数 | 告警数 | 重点线索 |\n");
    out.push_str("|---:|---:|---|---|---:|---:|---|\n");
    for (idx, e) in report.entries.iter().enumerate() {
        let rel = escape_markdown_inline(&e.relative_path);
        let hl = if e.highlights.is_empty() {
            "—".to_string()
        } else {
            e.highlights
                .iter()
                .map(|h| escape_markdown_inline(h))
                .collect::<Vec<_>>()
                .join("；")
        };
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} |\n",
            idx + 1,
            e.risk_score,
            escape_markdown_inline(&e.risk_level),
            rel,
            e.packet_count,
            e.total_alerts,
            hl
        ));
    }
    if !report.skipped_errors.is_empty() {
        out.push_str("\n## 跳过/错误文件\n\n");
        for err in &report.skipped_errors {
            out.push_str(&format!(
                "- {}：{}\n",
                escape_markdown_inline(&err.relative_path),
                escape_markdown_inline(&err.reason)
            ));
        }
    }
    out
}

/// Pre-validate that `out_path` is outside `scan_dir`, has non-symlink/reparse
/// ancestors, and does not already exist. Does not create any files or directories.
pub fn validate_triage_dir_output_path(scan_dir: &Path, out_path: &Path) -> Result<(), CoreError> {
    if out_path.as_os_str().is_empty() {
        return Err(CoreError::InvalidArgument("输出路径不能为空".to_string()));
    }
    let out_parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    crate::fs_safe::validate_ancestors_real_dirs(out_path, "triage-dir 输出")?;
    if try_is_same_or_inside_dir(scan_dir, out_parent)? {
        return Err(CoreError::Malformed(
            "安全拒绝：triage-dir 输出文件不能位于被扫描目录及其子目录内".to_string(),
        ));
    }
    match std::fs::symlink_metadata(out_path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(CoreError::Malformed(format!(
                    "安全拒绝：输出路径是符号链接或重解析点：{}",
                    out_path.display()
                )));
            }
            return Err(CoreError::Malformed(format!(
                "安全拒绝：输出文件已存在（禁止覆盖）：{}",
                out_path.display()
            )));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

/// Atomically write `triage-dir` report output outside `scan_dir`, rejecting
/// symlinks/reparse points and refusing to overwrite existing files.
struct TempOutputGuard {
    tmp_path: PathBuf,
    committed: bool,
}

impl Drop for TempOutputGuard {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_file(&self.tmp_path);
        }
    }
}

pub fn write_triage_dir_output(
    scan_dir: &Path,
    out_path: &Path,
    bytes: &[u8],
) -> Result<(), CoreError> {
    validate_triage_dir_output_path(scan_dir, out_path)?;
    let out_parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !out_parent.exists() {
        std::fs::create_dir_all(out_parent)?;
        crate::fs_safe::validate_ancestors_real_dirs(out_path, "triage-dir 输出")?;
    }
    if try_is_same_or_inside_dir(scan_dir, out_parent)? {
        return Err(CoreError::Malformed(
            "安全拒绝：triage-dir 输出文件不能位于被扫描目录及其子目录内".to_string(),
        ));
    }

    let serial = TRIAGE_TMP_SERIAL.fetch_add(1, Ordering::Relaxed);
    let tmp = out_parent.join(format!(
        ".fw_triage_dir.tmp.{}.{}",
        std::process::id(),
        serial
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    let mut guard = TempOutputGuard {
        tmp_path: tmp.clone(),
        committed: false,
    };
    let write_res = file
        .write_all(bytes)
        .and_then(|_| file.flush())
        .and_then(|_| file.sync_all());
    drop(file);
    write_res?;

    crate::fs_safe::commit_temp_file_no_overwrite(&tmp, out_path).map_err(|err| {
        if err.kind() == io::ErrorKind::AlreadyExists {
            CoreError::Malformed(format!(
                "安全拒绝：输出文件已存在（禁止覆盖）：{}",
                out_path.display()
            ))
        } else {
            err.into()
        }
    })?;
    guard.committed = true;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_tmp(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fw_triage_dir_test_{}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
            label
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_min_pcap_with_http(path: &Path, dst_ip: [u8; 4], req: &[u8]) {
        let mut buf = Vec::new();
        // Global header (LE, microsec, snaplen=65535, linktype=1 Ethernet)
        buf.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&4u16.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&65535u32.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());

        // Build Eth + IPv4 + TCP + HTTP payload
        let tcp_len = 20 + req.len();
        let ip_len = 20 + tcp_len;
        let mut frame = Vec::with_capacity(14 + ip_len);
        frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.push(0x45);
        frame.push(0x00);
        frame.extend_from_slice(&(ip_len as u16).to_be_bytes());
        frame.extend_from_slice(&1u16.to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.push(64);
        frame.push(6); // TCP
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(&[10, 0, 0, 5]);
        frame.extend_from_slice(&dst_ip);
        // TCP
        frame.extend_from_slice(&50000u16.to_be_bytes());
        frame.extend_from_slice(&80u16.to_be_bytes());
        frame.extend_from_slice(&1u32.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes());
        frame.push(0x50);
        frame.push(0x18); // PSH+ACK
        frame.extend_from_slice(&65535u16.to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(req);

        buf.extend_from_slice(&1700000000u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        buf.extend_from_slice(&frame);
        std::fs::write(path, buf).unwrap();
    }

    #[test]
    fn triages_directory_ranks_by_risk_and_skips_corrupt_and_inside_output() {
        let dir = mk_tmp("scan");
        let benign = dir.join("benign.pcap");
        let ioc_hit = dir.join("alerted.pcap");
        let corrupt = dir.join("broken.pcap");

        write_min_pcap_with_http(
            &benign,
            [192, 0, 2, 10],
            b"GET /hello HTTP/1.1\r\nHost: ok.example\r\n\r\n",
        );
        write_min_pcap_with_http(
            &ioc_hit,
            [198, 51, 100, 99],
            b"GET /check HTTP/1.1\r\nHost: hit.example\r\n\r\n",
        );
        std::fs::write(&corrupt, b"not a real pcap").unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&benign, dir.join("sym.pcap")).unwrap();
        }

        let rules = crate::ioc::parse_ioc_str(
            "ip,severity,label\n198.51.100.99,critical,C2 Match\n",
            "rules.csv",
        )
        .unwrap();

        let rep =
            triage_directory_cancellable(&dir, &TriageDirOptions::default(), Some(&rules), None)
                .expect("triage ok");
        assert_eq!(rep.files_analyzed, 2);
        assert_eq!(rep.skipped_errors.len(), 1);
        assert_eq!(rep.entries[0].relative_path, "alerted.pcap");
        assert!(rep.entries[0].risk_score > rep.entries[1].risk_score);
        assert_eq!(rep.entries[0].ioc_matches, 1);
        #[cfg(unix)]
        assert_eq!(rep.skipped_symlinks, 1);

        // Must refuse writing report inside scanned directory.
        assert!(write_triage_dir_output(&dir, &dir.join("out.json"), b"{}").is_err());

        // Safe write outside scanned directory works and refuses overwrite.
        let out_dir = mk_tmp("out");
        let out_file = out_dir.join("triage.md");
        let md = render_triage_dir_markdown(&rep);
        write_triage_dir_output(&dir, &out_file, md.as_bytes()).expect("write ok");
        assert!(out_file.is_file());
        assert!(write_triage_dir_output(&dir, &out_file, b"dup").is_err());

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn sniffs_extensionless_btsnoop_magic_and_marks_depth_limit_truncated() {
        let dir = mk_tmp("btsnoop_depth");
        // Minimal valid btsnoop v1 header (H4 UART datalink=1002) with zero records.
        let mut bs = Vec::new();
        bs.extend_from_slice(b"btsnoop\0");
        bs.extend_from_slice(&1u32.to_be_bytes());
        bs.extend_from_slice(&1002u32.to_be_bytes());
        std::fs::write(dir.join("captured_bt_noext"), &bs).unwrap();

        // Build directory chain deeper than MAX_TRIAGE_DIR_DEPTH.
        let mut cur = dir.clone();
        for i in 0..=(MAX_TRIAGE_DIR_DEPTH + 1) {
            cur = cur.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&cur).unwrap();

        let opts = TriageDirOptions {
            recursive: true,
            max_files: 32,
            timeout_per_file_secs: 15,
        };
        let rep = triage_directory_cancellable(&dir, &opts, None, None).expect("triage ok");
        assert_eq!(rep.files_analyzed, 1);
        assert_eq!(rep.entries[0].relative_path, "captured_bt_noext");
        assert!(
            rep.truncated,
            "exceeding MAX_TRIAGE_DIR_DEPTH must set truncated = true"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn traversal_limits_stream_and_record_truncation_warning() {
        let dir = mk_tmp("limits");
        for i in 0..4 {
            std::fs::write(dir.join(format!("f{i}.pcap")), b"x").unwrap();
        }
        let sub = dir.join("sub");
        let sub2 = dir.join("sub2");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(&sub2).unwrap();
        for i in 0..3 {
            std::fs::write(sub.join(format!("n{i}.pcap")), b"x").unwrap();
        }
        let opts = TriageDirOptions {
            recursive: true,
            max_files: 100,
            timeout_per_file_secs: 15,
        };

        // Entry count limit: warning recorded and collection stops safely.
        let col = collect_candidates_with_limits(
            &dir,
            &opts,
            100,
            TriageTraversalLimits {
                max_entries: 2,
                max_dirs: 100,
                max_stack: 100,
            },
        )
        .unwrap();
        assert!(col.truncated);
        assert_eq!(col.skipped_errors.len(), 1);
        assert!(
            col.skipped_errors[0].reason.contains("条目数"),
            "reason={}",
            col.skipped_errors[0].reason
        );
        assert!(col.candidates.len() <= 2);

        // Directory count limit.
        let col = collect_candidates_with_limits(
            &dir,
            &opts,
            100,
            TriageTraversalLimits {
                max_entries: 1_000,
                max_dirs: 1,
                max_stack: 100,
            },
        )
        .unwrap();
        assert!(col.truncated);
        assert_eq!(col.skipped_errors.len(), 1);
        assert!(
            col.skipped_errors[0].reason.contains("目录数"),
            "reason={}",
            col.skipped_errors[0].reason
        );

        // Pending directory stack length limit.
        let col = collect_candidates_with_limits(
            &dir,
            &opts,
            100,
            TriageTraversalLimits {
                max_entries: 1_000,
                max_dirs: 100,
                max_stack: 1,
            },
        )
        .unwrap();
        assert!(col.truncated);
        assert_eq!(col.skipped_errors.len(), 1);
        assert!(
            col.skipped_errors[0].reason.contains("栈长度"),
            "reason={}",
            col.skipped_errors[0].reason
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dns_risk_score_does_not_multiply_nxdomain_by_eight() {
        assert_eq!(dns_risk_component(3, 0, 0, 0), 3);
        assert_eq!(dns_risk_component(0, 1, 0, 0), 8);
        assert_eq!(dns_risk_component(1, 1, 0, 0), 9);
        assert_eq!(dns_risk_component(0, 0, 1, 0), 5);
        assert_eq!(dns_risk_component(0, 0, 0, 1), 3);
    }

    #[test]
    fn markdown_report_escapes_meta_and_control_chars() {
        let report = TriageDirReport {
            scanned_dir_name: "dir`|<>[]\u{0007}name".to_string(),
            entries: vec![TriageDirEntry {
                relative_path: "a`b|c<d>e[f]\u{0001}.pcap".to_string(),
                format: "Pcap".to_string(),
                file_size: 1,
                packet_count: 1,
                stream_count: 0,
                risk_score: 0,
                risk_level: "正常".to_string(),
                total_alerts: 0,
                web_alerts: 0,
                webshell_alerts: 0,
                tunnel_alerts: 0,
                auth_lateral_alerts: 0,
                lan_alerts: 0,
                dns_alerts: 0,
                ioc_matches: 0,
                highlights: vec!["h|`<x>".to_string()],
            }],
            skipped_errors: vec![TriageDirError {
                relative_path: "`bad|<>[]`".to_string(),
                reason: "err `|< >` \u{0002}".to_string(),
            }],
            ..Default::default()
        };
        let md = render_triage_dir_markdown(&report);
        assert!(md.contains("dir\\`\\|\\<\\>\\[\\]\\u{0007}name"), "md={md}");
        assert!(
            md.contains("a\\`b\\|c\\<d\\>e\\[f\\]\\u{0001}.pcap"),
            "md={md}"
        );
        assert!(md.contains("h\\|\\`\\<x\\>"), "md={md}");
        assert!(md.contains("\\`bad\\|\\<\\>\\[\\]\\`"), "md={md}");
        assert!(md.contains("\\u{0002}"), "md={md}");
        assert!(!md.contains('\u{0001}'));
        assert!(!md.contains('\u{0002}'));
        assert!(!md.contains('\u{0007}'));
        assert!(md.chars().all(|c| !c.is_control() || c == '\n'));
    }
}
