//! Read-only dual-capture baseline comparison (`diff-pcap`).

use std::cmp::Ordering as CmpOrdering;
use std::collections::{BTreeMap, BinaryHeap};
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::auth_lateral::analyze_auth_lateral;
use crate::dns_deep::analyze_dns_deep_cancellable;
use crate::error::CoreError;
use crate::http::extract_http_transactions_budgeted_cancellable;
use crate::lan_anomaly::analyze_lan_anomalies;
use crate::model::{ReassemblyConfig, TransportProto, proto, sanitize_terminal_inline};
use crate::reader::index_capture_cancellable;
use crate::tls::analyze_tls_summary_cancellable;
use crate::web_audit::{Severity, audit_http_transactions_cancellable};
use crate::webshell::{
    WebshellConfidence, WebshellKeyConfig, analyze_proxy_tunnels_cancellable,
    analyze_webshells_cancellable,
};

/// Hard maximum added/removed items returned per section.
pub const MAX_DIFF_ITEMS: usize = 500;
/// Hard cap on distinct raw keys collected per capture per category.
pub const MAX_DIFF_RAW_KEYS: usize = 100_000;
const MAX_DIFF_HTTP_BYTES: usize = 16 * 1024 * 1024;
const MAX_DIFF_WEB_FINDINGS: usize = 2_000;

/// Compact overview metrics for one side of a diff.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffCaptureOverview {
    pub path: String,
    pub format: String,
    pub file_size: u64,
    pub packet_count: u64,
    pub total_wire_bytes: u64,
    pub stream_count: usize,
    pub duration_ms: u64,
    pub malformed_count: u64,
    pub truncated_count: u64,
    pub tcp_packets: u64,
    pub udp_packets: u64,
    pub icmp_packets: u64,
    pub arp_packets: u64,
    pub http_packets: u64,
    pub dns_packets: u64,
    pub tls_packets: u64,
    pub ftp_packets: u64,
    pub smtp_packets: u64,
}

/// Signed deltas (`target - baseline`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffOverviewDelta {
    pub packets_delta: i64,
    pub bytes_delta: i64,
    pub streams_delta: i64,
    pub duration_ms_delta: i64,
    pub tcp_delta: i64,
    pub udp_delta: i64,
    pub icmp_delta: i64,
    pub arp_delta: i64,
    pub http_delta: i64,
    pub dns_delta: i64,
    pub tls_delta: i64,
    pub ftp_delta: i64,
    pub smtp_delta: i64,
}

/// Endpoint entry in a diff section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffEndpointItem {
    pub ip: String,
    pub packets: u64,
    pub bytes: u64,
}

/// Destination `(proto, port)` entry in a diff section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffPortItem {
    pub proto: String,
    pub port: u16,
    pub stream_count: u64,
    pub packets: u64,
    pub bytes: u64,
}

/// Generic string entity entry (domain, JA3, JA3S).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffStringItem {
    pub value: String,
    pub count: u64,
}

/// Bounded added/removed section with exact pre-truncation totals.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffSection<T> {
    pub added: Vec<T>,
    pub removed: Vec<T>,
    pub total_added: usize,
    pub total_removed: usize,
    pub truncated: bool,
}

/// Count delta for one security analysis category.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffAlertCategoryDelta {
    pub category: String,
    pub baseline_count: usize,
    pub target_count: usize,
    pub delta: i64,
}

/// Newly introduced high-severity alert summary present in target but not baseline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffNewAlert {
    pub category: String,
    pub severity: String,
    pub summary: String,
}

/// Complete dual-capture diff report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcapDiffReport {
    pub baseline: DiffCaptureOverview,
    pub target: DiffCaptureOverview,
    pub delta: DiffOverviewDelta,
    pub endpoints: DiffSection<DiffEndpointItem>,
    pub domains: DiffSection<DiffStringItem>,
    pub ja3: DiffSection<DiffStringItem>,
    pub ja3s: DiffSection<DiffStringItem>,
    pub ports: DiffSection<DiffPortItem>,
    pub alert_deltas: Vec<DiffAlertCategoryDelta>,
    pub new_high_alerts: Vec<DiffNewAlert>,
    pub new_high_alerts_truncated: bool,
    pub raw_keys_truncated: bool,
    pub notes: Vec<String>,
}

struct CaptureSnapshot {
    overview: DiffCaptureOverview,
    endpoints: BTreeMap<IpAddr, (u64, u64)>,
    domains: BTreeMap<String, u64>,
    ja3: BTreeMap<String, u64>,
    ja3s: BTreeMap<String, u64>,
    ports: BTreeMap<(String, u16), (u64, u64, u64)>,
    alert_counts: BTreeMap<&'static str, usize>,
    high_alerts: BTreeMap<String, DiffNewAlert>,
    raw_truncated: bool,
    high_alerts_truncated: bool,
}

fn signed_delta(target: u64, baseline: u64) -> i64 {
    ((target as i128) - (baseline as i128)).clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

fn check_cancelled(cancel: Option<&AtomicBool>) -> Result<(), CoreError> {
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err(CoreError::Malformed("双包对比已取消".to_string()));
    }
    Ok(())
}

fn bounded_insert_u64(map: &mut BTreeMap<String, u64>, key: String, inc: u64, trunc: &mut bool) {
    if let Some(v) = map.get_mut(&key) {
        *v = v.saturating_add(inc);
        return;
    }
    if map.len() >= MAX_DIFF_RAW_KEYS {
        *trunc = true;
        return;
    }
    map.insert(key, inc);
}

fn bounded_reconcile_u64(
    map: &mut BTreeMap<String, u64>,
    key: String,
    count: u64,
    trunc: &mut bool,
) {
    if let Some(v) = map.get_mut(&key) {
        *v = (*v).max(count);
        return;
    }
    if map.len() >= MAX_DIFF_RAW_KEYS {
        *trunc = true;
        return;
    }
    map.insert(key, count);
}

fn bounded_insert_high_alert(
    high_alerts: &mut BTreeMap<String, DiffNewAlert>,
    category: &str,
    severity: &str,
    summary: String,
    high_alerts_truncated: &mut bool,
) {
    let clean = sanitize_terminal_inline(&summary);
    let key = format!("{category}|{severity}|{clean}");
    if high_alerts.contains_key(&key) {
        return;
    }
    if high_alerts.len() >= MAX_DIFF_RAW_KEYS {
        *high_alerts_truncated = true;
        return;
    }
    high_alerts.insert(
        key,
        DiffNewAlert {
            category: category.to_string(),
            severity: severity.to_string(),
            summary: clean,
        },
    );
}

fn severity_priority(severity: &str) -> u8 {
    match severity {
        "危急" | "确认" | "Critical" | "Confirmed" => 4,
        "高" | "High" => 3,
        "中" | "Medium" => 2,
        "低" | "Low" => 1,
        _ => 0,
    }
}

fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    let without_port = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split_once(']').map(|(inner, _)| inner).unwrap_or(rest)
    } else if let Some((host, port)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && !port.is_empty()
        && port.parse::<u16>().is_ok()
    {
        host
    } else {
        trimmed
    };
    let s = sanitize_terminal_inline(without_port)
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if s.is_empty() || s.len() > 253 || s.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(s)
}

fn collect_snapshot(
    path: &Path,
    limits: &ReassemblyConfig,
    cancel: Option<&AtomicBool>,
) -> Result<CaptureSnapshot, CoreError> {
    check_cancelled(cancel)?;
    let index = index_capture_cancellable(path, limits, cancel, |_| {})?;
    check_cancelled(cancel)?;

    let mut overview = DiffCaptureOverview {
        path: sanitize_terminal_inline(&path.display().to_string()),
        format: format!("{:?}", index.format),
        file_size: index.stats.file_size,
        packet_count: index.stats.packet_count,
        total_wire_bytes: 0,
        stream_count: index.streams.len(),
        duration_ms: index.stats.duration_ms,
        malformed_count: index.stats.malformed_count,
        truncated_count: index.stats.truncated_count,
        ..DiffCaptureOverview::default()
    };

    let mut endpoints: BTreeMap<IpAddr, (u64, u64)> = BTreeMap::new();
    let mut domains: BTreeMap<String, u64> = BTreeMap::new();
    let mut ja3: BTreeMap<String, u64> = BTreeMap::new();
    let mut ja3s: BTreeMap<String, u64> = BTreeMap::new();
    let mut ports: BTreeMap<(String, u16), (u64, u64, u64)> = BTreeMap::new();
    let mut raw_truncated = false;

    for (i, rec) in index.packets.iter().enumerate() {
        if i & 4095 == 0 {
            check_cancelled(cancel)?;
        }
        let b = rec.origlen as u64;
        overview.total_wire_bytes = overview.total_wire_bytes.saturating_add(b);
        let f = rec.proto_flags;
        if f & proto::TCP != 0 {
            overview.tcp_packets = overview.tcp_packets.saturating_add(1);
        }
        if f & proto::UDP != 0 {
            overview.udp_packets = overview.udp_packets.saturating_add(1);
        }
        if f & proto::ICMP != 0 {
            overview.icmp_packets = overview.icmp_packets.saturating_add(1);
        }
        if f & proto::ARP != 0 {
            overview.arp_packets = overview.arp_packets.saturating_add(1);
        }
        if f & proto::HTTP != 0 {
            overview.http_packets = overview.http_packets.saturating_add(1);
        }
        if f & proto::DNS != 0 {
            overview.dns_packets = overview.dns_packets.saturating_add(1);
        }
        if f & proto::TLS != 0 {
            overview.tls_packets = overview.tls_packets.saturating_add(1);
        }
        if f & proto::FTP != 0 {
            overview.ftp_packets = overview.ftp_packets.saturating_add(1);
        }
        if f & proto::SMTP != 0 {
            overview.smtp_packets = overview.smtp_packets.saturating_add(1);
        }

        if let Some((src, dst)) = index.packet_endpoints_with_fallback(i) {
            for ip in [src, dst] {
                if let Some(entry) = endpoints.get_mut(&ip) {
                    entry.0 = entry.0.saturating_add(1);
                    entry.1 = entry.1.saturating_add(b);
                } else if endpoints.len() < MAX_DIFF_RAW_KEYS {
                    endpoints.insert(ip, (1, b));
                } else {
                    raw_truncated = true;
                }
            }
        }
    }

    for s in &index.streams {
        if matches!(s.proto, TransportProto::Tcp | TransportProto::Udp) {
            let proto_name = match s.proto {
                TransportProto::Tcp => "TCP",
                TransportProto::Udp => "UDP",
                _ => continue,
            };
            let dst_port = if s.dst_port >= 49152 && s.src_port > 0 && s.src_port < 1024 {
                s.src_port
            } else if s.dst_port > 0 {
                s.dst_port
            } else {
                s.src_port
            };
            if dst_port == 0 {
                continue;
            }
            let bytes = s.bytes_a2b.saturating_add(s.bytes_b2a);
            let key = (proto_name.to_string(), dst_port);
            if let Some(entry) = ports.get_mut(&key) {
                entry.0 = entry.0.saturating_add(1);
                entry.1 = entry.1.saturating_add(s.packet_count as u64);
                entry.2 = entry.2.saturating_add(bytes);
            } else if ports.len() < MAX_DIFF_RAW_KEYS {
                ports.insert(key, (1, s.packet_count as u64, bytes));
            } else {
                raw_truncated = true;
            }
        }
    }

    for meta in index.meta.values() {
        if let Some(ref h) = meta.http_host
            && let Some(dom) = normalize_domain(h)
        {
            bounded_insert_u64(&mut domains, dom, 1, &mut raw_truncated);
        }
        if let Some(ref q) = meta.dns_qname
            && let Some(dom) = normalize_domain(q)
        {
            bounded_insert_u64(&mut domains, dom, 1, &mut raw_truncated);
        }
        if let Some(ref sni) = meta.tls_sni
            && let Some(dom) = normalize_domain(sni)
        {
            bounded_insert_u64(&mut domains, dom, 1, &mut raw_truncated);
        }
        if let Some(ref j) = meta.tls_ja3 {
            bounded_insert_u64(&mut ja3, j.to_ascii_lowercase(), 1, &mut raw_truncated);
        }
        if let Some(ref j) = meta.tls_ja3s {
            bounded_insert_u64(&mut ja3s, j.to_ascii_lowercase(), 1, &mut raw_truncated);
        }
    }

    let tls_summary = analyze_tls_summary_cancellable(&index, cancel);
    for entry in &tls_summary.sni_top {
        if let Some(dom) = normalize_domain(&entry.value) {
            bounded_reconcile_u64(&mut domains, dom, entry.count, &mut raw_truncated);
        }
    }
    for entry in &tls_summary.ja3_top {
        bounded_reconcile_u64(
            &mut ja3,
            entry.value.to_ascii_lowercase(),
            entry.count,
            &mut raw_truncated,
        );
    }
    for entry in &tls_summary.ja3s_top {
        bounded_reconcile_u64(
            &mut ja3s,
            entry.value.to_ascii_lowercase(),
            entry.count,
            &mut raw_truncated,
        );
    }

    // Security analysis snapshots
    check_cancelled(cancel)?;
    let txns = extract_http_transactions_budgeted_cancellable(
        &index,
        MAX_DIFF_HTTP_BYTES,
        MAX_DIFF_HTTP_BYTES * 2,
        cancel,
    );
    let web_findings = audit_http_transactions_cancellable(&txns, MAX_DIFF_WEB_FINDINGS, cancel);
    let ws_cfg = WebshellKeyConfig::default();
    let webshell_findings = analyze_webshells_cancellable(&txns, &ws_cfg, cancel);
    let tunnel_findings = analyze_proxy_tunnels_cancellable(&index, &txns, cancel);
    let auth_report = analyze_auth_lateral(&index, &txns, cancel);
    let lan_report = analyze_lan_anomalies(&index, cancel);
    let dns_deep = analyze_dns_deep_cancellable(&index, &txns, cancel);

    let auth_alert_count = auth_report
        .groups
        .iter()
        .filter(|g| g.is_bruteforce || g.compromised_suspected)
        .count()
        .saturating_add(auth_report.lateral_hints.len());
    let lan_alert_count = lan_report
        .arp_spoof_count
        .saturating_add(usize::from(lan_report.rogue_dhcp_suspected))
        .saturating_add(usize::from(lan_report.rogue_dhcpv6_suspected))
        .saturating_add(lan_report.icmp_redirects.len())
        .saturating_add(lan_report.icmpv6_redirects.len());
    let dns_alert_count = dns_deep
        .nxdomain_bursts
        .len()
        .saturating_add(dns_deep.dga_candidates.len())
        .saturating_add(dns_deep.doh_dot_endpoints.len())
        .saturating_add(dns_deep.fast_flux_domains.len());

    let mut alert_counts = BTreeMap::new();
    alert_counts.insert("WebAudit", web_findings.len());
    alert_counts.insert("Webshell", webshell_findings.len());
    alert_counts.insert("Tunnel", tunnel_findings.len());
    alert_counts.insert("Auth/Lateral", auth_alert_count);
    alert_counts.insert("LAN", lan_alert_count);
    alert_counts.insert("Deep DNS", dns_alert_count);

    let mut high_alerts: BTreeMap<String, DiffNewAlert> = BTreeMap::new();
    let mut high_alerts_truncated = false;
    let mut record_high = |category: &str, severity: &str, summary: String| {
        bounded_insert_high_alert(
            &mut high_alerts,
            category,
            severity,
            summary,
            &mut high_alerts_truncated,
        );
    };

    for f in &web_findings {
        if matches!(f.severity, Severity::High | Severity::Critical) {
            record_high(
                "WebAudit",
                f.severity.label(),
                format!("{} {} {}", f.rule, f.method, f.path),
            );
        }
    }
    for f in &webshell_findings {
        if matches!(
            f.confidence,
            WebshellConfidence::High | WebshellConfidence::Confirmed
        ) {
            record_high(
                "Webshell",
                f.confidence.label(),
                format!("{} {} {}", f.family.label(), f.host, f.path),
            );
        }
    }
    for f in &tunnel_findings {
        if matches!(
            f.confidence,
            WebshellConfidence::High | WebshellConfidence::Confirmed
        ) {
            record_high(
                "Tunnel",
                f.confidence.label(),
                format!("{} {}", f.kind.label(), f.endpoint),
            );
        }
    }
    for g in &auth_report.groups {
        if g.compromised_suspected || g.is_bruteforce {
            let sev = if g.compromised_suspected {
                "危急"
            } else {
                "高"
            };
            record_high(
                "Auth/Lateral",
                sev,
                format!(
                    "{} {} -> {}:{} user={}",
                    g.protocol, g.src_ip, g.dst_ip, g.dst_port, g.username
                ),
            );
        }
    }
    for h in &auth_report.lateral_hints {
        record_high(
            "Auth/Lateral",
            "高",
            format!("横向移动 {} -> {} 目标", h.src_ip, h.targets.len()),
        );
    }
    for a in &lan_report.arp_anomalies {
        if a.is_spoof_suspected {
            record_high("LAN", "高", format!("ARP 欺骗/漂移 {}", a.ip));
        }
    }
    if lan_report.rogue_dhcp_suspected {
        record_high(
            "LAN",
            "高",
            format!("多 DHCP 服务器 ({} 台)", lan_report.dhcp_servers.len()),
        );
    }
    if lan_report.rogue_dhcpv6_suspected {
        record_high(
            "LAN",
            "高",
            format!("多 DHCPv6 服务器 ({} 台)", lan_report.dhcpv6_servers.len()),
        );
    }
    for r in &lan_report.icmpv6_redirects {
        record_high(
            "LAN",
            "高",
            format!(
                "ICMPv6 重定向 {} -> {} via {}",
                r.src_ip, r.dst_ip, r.target_ip
            ),
        );
    }
    for nx in &dns_deep.nxdomain_bursts {
        record_high(
            "Deep DNS",
            "高",
            format!(
                "NXDOMAIN 爆破 {} -> {} ({})",
                nx.src_ip, nx.parent_domain, nx.nxdomain_count
            ),
        );
    }
    for dga in &dns_deep.dga_candidates {
        record_high("Deep DNS", "高", format!("DGA 疑似域名 {}", dga.domain));
    }
    for ff in &dns_deep.fast_flux_domains {
        record_high(
            "Deep DNS",
            "高",
            format!("Fast-Flux {} ({} IPs)", ff.domain, ff.distinct_ip_count),
        );
    }

    drop(index);

    Ok(CaptureSnapshot {
        overview,
        endpoints,
        domains,
        ja3,
        ja3s,
        ports,
        alert_counts,
        high_alerts,
        raw_truncated,
        high_alerts_truncated,
    })
}

/// Bounded Top-K selector: items use "worse compares greater" ordering so the
/// `BinaryHeap` exposes the current worst retained item at `peek()`.
struct TopK<T> {
    limit: usize,
    heap: BinaryHeap<T>,
}

impl<T: Ord> TopK<T> {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            heap: BinaryHeap::new(),
        }
    }

    fn push(&mut self, item: T) {
        if self.heap.len() < self.limit {
            self.heap.push(item);
        } else {
            let replace = self
                .heap
                .peek()
                .is_some_and(|worst| item.cmp(worst) == CmpOrdering::Less);
            if replace {
                self.heap.pop();
                self.heap.push(item);
            }
        }
    }

    fn into_sorted_vec(self) -> Vec<T> {
        self.heap.into_sorted_vec()
    }
}

/// Ranking wrapper for bounded Top-K selection: a "worse" item compares greater
/// so that `BinaryHeap` exposes the current worst retained item at `peek()`.
struct EndpointRank {
    ip: IpAddr,
    packets: u64,
    bytes: u64,
}

impl PartialEq for EndpointRank {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == CmpOrdering::Equal
    }
}

impl Eq for EndpointRank {}

impl PartialOrd for EndpointRank {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl Ord for EndpointRank {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        other
            .bytes
            .cmp(&self.bytes)
            .then_with(|| self.ip.cmp(&other.ip))
    }
}

struct StringRank<'a> {
    value: &'a str,
    count: u64,
}

impl PartialEq for StringRank<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == CmpOrdering::Equal
    }
}

impl Eq for StringRank<'_> {}

impl PartialOrd for StringRank<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl Ord for StringRank<'_> {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        other
            .count
            .cmp(&self.count)
            .then_with(|| self.value.cmp(other.value))
    }
}

struct PortRank<'a> {
    proto: &'a str,
    port: u16,
    stream_count: u64,
    packets: u64,
    bytes: u64,
}

impl PartialEq for PortRank<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == CmpOrdering::Equal
    }
}

impl Eq for PortRank<'_> {}

impl PartialOrd for PortRank<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl Ord for PortRank<'_> {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        other
            .bytes
            .cmp(&self.bytes)
            .then_with(|| self.proto.cmp(other.proto))
            .then_with(|| self.port.cmp(&other.port))
    }
}

fn diff_endpoints(
    base: &BTreeMap<IpAddr, (u64, u64)>,
    target: &BTreeMap<IpAddr, (u64, u64)>,
    limit: usize,
) -> DiffSection<DiffEndpointItem> {
    let mut added = TopK::new(limit);
    let mut total_added = 0usize;
    for (&ip, &(packets, bytes)) in target {
        if base.contains_key(&ip) {
            continue;
        }
        total_added += 1;
        added.push(EndpointRank { ip, packets, bytes });
    }
    let added: Vec<DiffEndpointItem> = added
        .into_sorted_vec()
        .into_iter()
        .map(|r| DiffEndpointItem {
            ip: r.ip.to_string(),
            packets: r.packets,
            bytes: r.bytes,
        })
        .collect();

    let mut removed = TopK::new(limit);
    let mut total_removed = 0usize;
    for (&ip, &(packets, bytes)) in base {
        if target.contains_key(&ip) {
            continue;
        }
        total_removed += 1;
        removed.push(EndpointRank { ip, packets, bytes });
    }
    let removed: Vec<DiffEndpointItem> = removed
        .into_sorted_vec()
        .into_iter()
        .map(|r| DiffEndpointItem {
            ip: r.ip.to_string(),
            packets: r.packets,
            bytes: r.bytes,
        })
        .collect();

    let truncated = total_added > limit || total_removed > limit;
    DiffSection {
        added,
        removed,
        total_added,
        total_removed,
        truncated,
    }
}

fn diff_strings(
    base: &BTreeMap<String, u64>,
    target: &BTreeMap<String, u64>,
    limit: usize,
) -> DiffSection<DiffStringItem> {
    let mut added = TopK::new(limit);
    let mut total_added = 0usize;
    for (value, &count) in target {
        if base.contains_key(value) {
            continue;
        }
        total_added += 1;
        added.push(StringRank {
            value: value.as_str(),
            count,
        });
    }
    let added: Vec<DiffStringItem> = added
        .into_sorted_vec()
        .into_iter()
        .map(|r| DiffStringItem {
            value: r.value.to_string(),
            count: r.count,
        })
        .collect();

    let mut removed = TopK::new(limit);
    let mut total_removed = 0usize;
    for (value, &count) in base {
        if target.contains_key(value) {
            continue;
        }
        total_removed += 1;
        removed.push(StringRank {
            value: value.as_str(),
            count,
        });
    }
    let removed: Vec<DiffStringItem> = removed
        .into_sorted_vec()
        .into_iter()
        .map(|r| DiffStringItem {
            value: r.value.to_string(),
            count: r.count,
        })
        .collect();

    let truncated = total_added > limit || total_removed > limit;
    DiffSection {
        added,
        removed,
        total_added,
        total_removed,
        truncated,
    }
}

fn diff_ports(
    base: &BTreeMap<(String, u16), (u64, u64, u64)>,
    target: &BTreeMap<(String, u16), (u64, u64, u64)>,
    limit: usize,
) -> DiffSection<DiffPortItem> {
    let mut added = TopK::new(limit);
    let mut total_added = 0usize;
    let mut base_keys = base.keys().peekable();
    for ((proto, port), &(stream_count, packets, bytes)) in target {
        let probe = (proto.as_str(), *port);
        let mut exists_in_base = false;
        while let Some(&base_key) = base_keys.peek() {
            match (base_key.0.as_str(), base_key.1).cmp(&probe) {
                CmpOrdering::Less => {
                    base_keys.next();
                }
                CmpOrdering::Equal => {
                    exists_in_base = true;
                    base_keys.next();
                    break;
                }
                CmpOrdering::Greater => break,
            }
        }
        if exists_in_base {
            continue;
        }
        total_added += 1;
        added.push(PortRank {
            proto: proto.as_str(),
            port: *port,
            stream_count,
            packets,
            bytes,
        });
    }
    let added: Vec<DiffPortItem> = added
        .into_sorted_vec()
        .into_iter()
        .map(|r| DiffPortItem {
            proto: r.proto.to_string(),
            port: r.port,
            stream_count: r.stream_count,
            packets: r.packets,
            bytes: r.bytes,
        })
        .collect();

    let mut removed = TopK::new(limit);
    let mut total_removed = 0usize;
    let mut target_keys = target.keys().peekable();
    for (key, &(stream_count, packets, bytes)) in base {
        let probe = (key.0.as_str(), key.1);
        let mut exists_in_target = false;
        while let Some(&target_key) = target_keys.peek() {
            match (target_key.0.as_str(), target_key.1).cmp(&probe) {
                CmpOrdering::Less => {
                    target_keys.next();
                }
                CmpOrdering::Equal => {
                    exists_in_target = true;
                    target_keys.next();
                    break;
                }
                CmpOrdering::Greater => break,
            }
        }
        if exists_in_target {
            continue;
        }
        total_removed += 1;
        removed.push(PortRank {
            proto: key.0.as_str(),
            port: key.1,
            stream_count,
            packets,
            bytes,
        });
    }
    let removed: Vec<DiffPortItem> = removed
        .into_sorted_vec()
        .into_iter()
        .map(|r| DiffPortItem {
            proto: r.proto.to_string(),
            port: r.port,
            stream_count: r.stream_count,
            packets: r.packets,
            bytes: r.bytes,
        })
        .collect();

    let truncated = total_added > limit || total_removed > limit;
    DiffSection {
        added,
        removed,
        total_added,
        total_removed,
        truncated,
    }
}

/// Strictly read-only streaming comparison of two capture files (`baseline` vs `target`).
pub fn diff_captures_cancellable(
    baseline: &Path,
    target: &Path,
    limits: &ReassemblyConfig,
    limit: usize,
    cancel: Option<&AtomicBool>,
) -> Result<PcapDiffReport, CoreError> {
    let clamped_limit = limit.clamp(1, MAX_DIFF_ITEMS);
    let base = collect_snapshot(baseline, limits, cancel)?;
    let tgt = collect_snapshot(target, limits, cancel)?;

    let delta = DiffOverviewDelta {
        packets_delta: signed_delta(tgt.overview.packet_count, base.overview.packet_count),
        bytes_delta: signed_delta(
            tgt.overview.total_wire_bytes,
            base.overview.total_wire_bytes,
        ),
        streams_delta: signed_delta(
            tgt.overview.stream_count as u64,
            base.overview.stream_count as u64,
        ),
        duration_ms_delta: signed_delta(tgt.overview.duration_ms, base.overview.duration_ms),
        tcp_delta: signed_delta(tgt.overview.tcp_packets, base.overview.tcp_packets),
        udp_delta: signed_delta(tgt.overview.udp_packets, base.overview.udp_packets),
        icmp_delta: signed_delta(tgt.overview.icmp_packets, base.overview.icmp_packets),
        arp_delta: signed_delta(tgt.overview.arp_packets, base.overview.arp_packets),
        http_delta: signed_delta(tgt.overview.http_packets, base.overview.http_packets),
        dns_delta: signed_delta(tgt.overview.dns_packets, base.overview.dns_packets),
        tls_delta: signed_delta(tgt.overview.tls_packets, base.overview.tls_packets),
        ftp_delta: signed_delta(tgt.overview.ftp_packets, base.overview.ftp_packets),
        smtp_delta: signed_delta(tgt.overview.smtp_packets, base.overview.smtp_packets),
    };

    let categories = [
        "WebAudit",
        "Webshell",
        "Tunnel",
        "Auth/Lateral",
        "LAN",
        "Deep DNS",
    ];
    let alert_deltas = categories
        .iter()
        .map(|&cat| {
            let b = base.alert_counts.get(cat).copied().unwrap_or(0);
            let t = tgt.alert_counts.get(cat).copied().unwrap_or(0);
            DiffAlertCategoryDelta {
                category: cat.to_string(),
                baseline_count: b,
                target_count: t,
                delta: signed_delta(t as u64, b as u64),
            }
        })
        .collect();

    let mut new_high_alerts: Vec<DiffNewAlert> = tgt
        .high_alerts
        .into_iter()
        .filter(|(key, _)| !base.high_alerts.contains_key(key))
        .map(|(_, alert)| alert)
        .collect();
    let new_high_total = new_high_alerts.len();
    new_high_alerts.sort_by(|a, b| {
        severity_priority(&b.severity)
            .cmp(&severity_priority(&a.severity))
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.severity.cmp(&b.severity))
            .then_with(|| a.summary.cmp(&b.summary))
    });
    if new_high_alerts.len() > clamped_limit {
        new_high_alerts.truncate(clamped_limit);
    }
    let new_high_alerts_truncated =
        new_high_total > clamped_limit || base.high_alerts_truncated || tgt.high_alerts_truncated;

    let raw_keys_truncated = base.raw_truncated || tgt.raw_truncated;
    let mut notes = Vec::new();
    if raw_keys_truncated {
        notes.push(format!(
            "单包唯一键超过 {MAX_DIFF_RAW_KEYS} 上限，差异统计可能存在截断"
        ));
    }

    Ok(PcapDiffReport {
        baseline: base.overview,
        target: tgt.overview,
        delta,
        endpoints: diff_endpoints(&base.endpoints, &tgt.endpoints, clamped_limit),
        domains: diff_strings(&base.domains, &tgt.domains, clamped_limit),
        ja3: diff_strings(&base.ja3, &tgt.ja3, clamped_limit),
        ja3s: diff_strings(&base.ja3s, &tgt.ja3s, clamped_limit),
        ports: diff_ports(&base.ports, &tgt.ports, clamped_limit),
        alert_deltas,
        new_high_alerts,
        new_high_alerts_truncated,
        raw_keys_truncated,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::Ipv4Addr;

    use super::*;

    fn write_pcap_file(path: &Path, frames: &[(u32, Vec<u8>)]) {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&4u16.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&65535u32.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        for (ts_sec, data) in frames {
            buf.extend_from_slice(&ts_sec.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
            buf.extend_from_slice(data);
        }
        fs::write(path, buf).unwrap();
    }

    fn eth_ipv4_tcp(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let ip_len = (20 + 20 + payload.len()) as u16;
        let mut pkt = vec![0u8; 14 + 20 + 20];
        pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        pkt[14] = 0x45;
        pkt[16..18].copy_from_slice(&ip_len.to_be_bytes());
        pkt[22] = 64;
        pkt[23] = 6;
        pkt[26..30].copy_from_slice(&src.octets());
        pkt[30..34].copy_from_slice(&dst.octets());
        pkt[34..36].copy_from_slice(&sport.to_be_bytes());
        pkt[36..38].copy_from_slice(&dport.to_be_bytes());
        pkt[46] = 0x50;
        pkt[47] = 0x18;
        pkt.extend_from_slice(payload);
        pkt
    }

    #[test]
    fn diff_detects_added_endpoint_domain_port_and_alert_delta() {
        let tmp = std::env::temp_dir().join(format!("fw_diff_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let base_p = tmp.join("base.pcap");
        let tgt_p = tmp.join("target.pcap");

        let base_frames = vec![(
            100,
            eth_ipv4_tcp(
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(10, 0, 0, 2),
                40000,
                80,
                b"GET /ok HTTP/1.1\r\nHost: baseline.example\r\n\r\n",
            ),
        )];
        let tgt_frames = vec![
            (
                200,
                eth_ipv4_tcp(
                    Ipv4Addr::new(10, 0, 0, 1),
                    Ipv4Addr::new(10, 0, 0, 2),
                    40000,
                    80,
                    b"GET /ok HTTP/1.1\r\nHost: baseline.example\r\n\r\n",
                ),
            ),
            (
                205,
                eth_ipv4_tcp(
                    Ipv4Addr::new(10, 0, 0, 99),
                    Ipv4Addr::new(10, 0, 0, 50),
                    51234,
                    8080,
                    b"GET /search?q=1'+UNION+SELECT+1,2,3 HTTP/1.1\r\nHost: added.example\r\n\r\n",
                ),
            ),
        ];
        write_pcap_file(&base_p, &base_frames);
        write_pcap_file(&tgt_p, &tgt_frames);

        let rep =
            diff_captures_cancellable(&base_p, &tgt_p, &ReassemblyConfig::default(), 50, None)
                .unwrap();
        assert_eq!(rep.delta.packets_delta, 1);
        assert!(rep.endpoints.added.iter().any(|e| e.ip == "10.0.0.99"));
        assert!(rep.domains.added.iter().any(|d| d.value == "added.example"));
        assert!(rep.ports.added.iter().any(|p| p.port == 8080));
        let web_delta = rep
            .alert_deltas
            .iter()
            .find(|a| a.category == "WebAudit")
            .unwrap();
        assert!(web_delta.delta > 0);
        assert!(!rep.new_high_alerts.is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn normalize_domain_strips_ports_ipv6_and_control_chars() {
        assert_eq!(
            normalize_domain("Example.COM:8080."),
            Some("example.com".to_string())
        );
        assert_eq!(normalize_domain("10.0.0.1:8080"), None);
        assert_eq!(normalize_domain("[::1]:8080"), None);
        assert_eq!(normalize_domain("192.168.1.5"), None);
        assert_eq!(normalize_domain("  "), None);
        let sanitized = normalize_domain("bad.example\x1b[31m:443").unwrap();
        assert!(!sanitized.contains('\x1b'));
        assert!(sanitized.starts_with("bad.example"));
    }

    #[test]
    fn diff_excludes_medium_icmp_redirect_from_new_high_alerts_and_keeps_service_port() {
        let tmp = std::env::temp_dir().join(format!("fw_diff_icmp_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let base_p = tmp.join("base.pcap");
        let tgt_p = tmp.join("target.pcap");

        write_pcap_file(
            &base_p,
            &[(
                100,
                eth_ipv4_tcp(
                    Ipv4Addr::new(10, 0, 0, 1),
                    Ipv4Addr::new(10, 0, 0, 2),
                    40000,
                    80,
                    b"GET /ok HTTP/1.1\r\nHost: 10.0.0.2:80\r\n\r\n",
                ),
            )],
        );

        // Build Ethernet + IPv4 + ICMP Redirect (type=5, code=1)
        let mut icmp_pkt = vec![0u8; 14 + 20 + 8 + 20 + 8];
        icmp_pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        icmp_pkt[14] = 0x45;
        let ip_total = (20 + 8 + 20 + 8) as u16;
        icmp_pkt[16..18].copy_from_slice(&ip_total.to_be_bytes());
        icmp_pkt[22] = 64;
        icmp_pkt[23] = 1; // ICMP
        icmp_pkt[26..30].copy_from_slice(&[10, 0, 0, 254]);
        icmp_pkt[30..34].copy_from_slice(&[10, 0, 0, 10]);
        icmp_pkt[34] = 5; // Redirect
        icmp_pkt[35] = 1; // Redirect for host
        icmp_pkt[38..42].copy_from_slice(&[10, 0, 0, 253]); // new gateway

        write_pcap_file(
            &tgt_p,
            &[
                (
                    100,
                    eth_ipv4_tcp(
                        Ipv4Addr::new(10, 0, 0, 1),
                        Ipv4Addr::new(10, 0, 0, 2),
                        40000,
                        80,
                        b"GET /ok HTTP/1.1\r\nHost: 10.0.0.2:80\r\n\r\n",
                    ),
                ),
                (
                    101,
                    eth_ipv4_tcp(
                        Ipv4Addr::new(10, 0, 0, 3),
                        Ipv4Addr::new(10, 0, 0, 4),
                        40000,
                        49152,
                        b"PING",
                    ),
                ),
                (102, icmp_pkt),
            ],
        );

        let rep =
            diff_captures_cancellable(&base_p, &tgt_p, &ReassemblyConfig::default(), 50, None)
                .unwrap();
        // IP:port Host must NOT appear as a domain.
        assert!(rep.domains.added.is_empty());
        assert!(rep.domains.removed.is_empty());
        // Service port heuristic: client:40000 -> server:49152 records 49152, not 40000.
        assert!(rep.ports.added.iter().any(|p| p.port == 49152));
        assert!(!rep.ports.added.iter().any(|p| p.port == 40000));
        // ICMP Redirect counted in LAN alert_deltas, excluded from new_high_alerts.
        let lan_delta = rep
            .alert_deltas
            .iter()
            .find(|a| a.category == "LAN")
            .unwrap();
        assert!(lan_delta.delta >= 1);
        assert!(
            !rep.new_high_alerts
                .iter()
                .any(|a| a.summary.contains("ICMP Redirect"))
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn duplicate_high_alert_at_capacity_does_not_mark_truncated() {
        let mut high_alerts = BTreeMap::new();
        let mut high_alerts_truncated = false;

        for i in 0..MAX_DIFF_RAW_KEYS {
            bounded_insert_high_alert(
                &mut high_alerts,
                "WebAudit",
                "High",
                format!("rule-{i}"),
                &mut high_alerts_truncated,
            );
        }
        assert_eq!(high_alerts.len(), MAX_DIFF_RAW_KEYS);
        assert!(!high_alerts_truncated);

        // Duplicate existing key at capacity must not set the truncation flag.
        bounded_insert_high_alert(
            &mut high_alerts,
            "WebAudit",
            "High",
            "rule-0".to_string(),
            &mut high_alerts_truncated,
        );
        assert_eq!(high_alerts.len(), MAX_DIFF_RAW_KEYS);
        assert!(!high_alerts_truncated);

        // A genuinely new key at capacity must set the truncation flag.
        bounded_insert_high_alert(
            &mut high_alerts,
            "WebAudit",
            "High",
            "rule-overflow".to_string(),
            &mut high_alerts_truncated,
        );
        assert_eq!(high_alerts.len(), MAX_DIFF_RAW_KEYS);
        assert!(high_alerts_truncated);
    }
}
