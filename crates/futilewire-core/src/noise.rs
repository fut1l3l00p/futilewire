//! Custom noise-reduction whitelist rules with mandatory safety exemption.
//!
//! Security invariant: matching a whitelist rule MUST NEVER suppress any
//! transaction, path node, stream, or endpoint that carries a security anomaly
//! signal (spoofed magic/MIME, polyglot/trailing payload, suspicious HTTP method,
//! high-severity alert, or anomalous high-entropy oversized response).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::http::{HttpPathNode, HttpTransaction};

/// Maximum JSON size allowed when loading a noise whitelist file (1 MiB).
pub const MAX_NOISE_RULE_FILE_BYTES: usize = 1024 * 1024;
/// Maximum total rules across all categories in one whitelist configuration.
pub const MAX_NOISE_RULES_TOTAL: usize = 2048;
/// Maximum length of any single whitelist pattern string.
pub const MAX_NOISE_RULE_STR_LEN: usize = 512;

/// User-configured noise-reduction whitelist.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoiseWhitelistConfig {
    /// Exact domains (`cdn.example.com`) or suffix rules (`.example.com`).
    #[serde(default)]
    pub domains: Vec<String>,
    /// Bare IPv4/IPv6 addresses or CIDR blocks (`10.0.0.0/8`, `2001:db8::/32`).
    #[serde(default)]
    pub cidrs: Vec<String>,
    /// Case-insensitive HTTP URL path prefixes (`/static/`, `/assets/`).
    #[serde(default)]
    pub url_prefixes: Vec<String>,
    /// Lowercase 32-hex JA3 fingerprints.
    #[serde(default)]
    pub ja3: Vec<String>,
}

/// Evaluation outcome of applying a noise whitelist rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NoiseDecision {
    /// Did not match any whitelist rule; keep visible normally.
    Keep,
    /// Matched a whitelist rule with no safety anomaly signals; safe to fold/hide.
    Suppress { matched_rule: String },
    /// Matched a whitelist rule, BUT a safety anomaly forced exemption!
    Exempt {
        matched_rule: String,
        reason: String,
    },
}

impl NoiseDecision {
    pub fn is_suppressed(&self) -> bool {
        matches!(self, Self::Suppress { .. })
    }

    pub fn is_exempt(&self) -> bool {
        matches!(self, Self::Exempt { .. })
    }

    pub fn matched_rule(&self) -> Option<&str> {
        match self {
            Self::Keep => None,
            Self::Suppress { matched_rule } | Self::Exempt { matched_rule, .. } => {
                Some(matched_rule.as_str())
            }
        }
    }
}

/// Safety signals that unconditionally override noise-whitelist suppression.
#[derive(Clone, Debug, Default)]
pub struct NoiseSafetySignals {
    pub spoof_exempt: bool,
    pub spoof_reason: Option<String>,
    pub suspicious_method: Option<String>,
    pub high_severity_alert: Option<String>,
    pub polyglot_or_trailing: bool,
    pub anomalous_response: Option<String>,
}

/// Returns true when a URL path or query contains traversal sequences (`..`,
/// `%2e`, `\`, `%5c`), including up to 4 rounds of nested percent-encoding.
pub fn has_path_traversal(input: &str) -> bool {
    let mut buf = input.as_bytes().to_vec();
    for _ in 0..=4 {
        if bytes_have_traversal_signal(&buf) {
            return true;
        }
        let Some((decoded_len, truncated)) = percent_decode_in_place_bounded(&mut buf, 8192) else {
            break;
        };
        if truncated {
            // Fail-safe: oversized percent-encoded path/query is conservatively treated as suspicious.
            return true;
        }
        buf.truncate(decoded_len);
    }
    false
}

fn bytes_have_traversal_signal(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'.' if bytes.get(i + 1) == Some(&b'.') => return true,
            b'\\' => return true,
            b'%' => {
                if let (Some(&a), Some(&b)) = (bytes.get(i + 1), bytes.get(i + 2)) {
                    let a = a.to_ascii_lowercase();
                    let b = b.to_ascii_lowercase();
                    if matches!((a, b), (b'2', b'e') | (b'5', b'c')) {
                        return true;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// In-place bounded single-pass percent decoder; returns `(decoded_len, truncated)`.
fn percent_decode_in_place_bounded(buf: &mut [u8], max_bytes: usize) -> Option<(usize, bool)> {
    if !buf.contains(&b'%') {
        return None;
    }
    let len = buf.len();
    let mut i = 0usize;
    let mut out = 0usize;
    let mut changed = false;
    while i < len && out < max_bytes {
        let b = buf[i];
        if b == b'%'
            && i + 2 < len
            && let (Some(hi), Some(lo)) = (hex_nibble(buf[i + 1]), hex_nibble(buf[i + 2]))
        {
            buf[out] = (hi << 4) | lo;
            out += 1;
            i += 3;
            changed = true;
            continue;
        }
        buf[out] = b;
        out += 1;
        i += 1;
    }
    let truncated = i < len;
    (changed || truncated).then_some((out, truncated))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

impl NoiseSafetySignals {
    /// Return the first active safety exemption reason, if any.
    pub fn exemption_reason(&self) -> Option<String> {
        if self.spoof_exempt {
            return Some(
                self.spoof_reason
                    .clone()
                    .unwrap_or_else(|| "魔数/MIME 伪装异常".to_string()),
            );
        }
        if self.polyglot_or_trailing {
            return Some("检测到图种/尾随夹带载荷".to_string());
        }
        if let Some(ref m) = self.suspicious_method {
            return Some(format!("异常 HTTP 方法 ({m})"));
        }
        if let Some(ref alert) = self.high_severity_alert {
            return Some(format!("命中高危告警 ({alert})"));
        }
        if let Some(ref resp) = self.anomalous_response {
            return Some(resp.clone());
        }
        None
    }

    /// Derive safety signals from one [`HttpTransaction`] and optional alert flag.
    pub fn from_http_txn(txn: &HttpTransaction, high_alert: Option<&str>) -> Self {
        let method_upper = txn.method.trim().to_ascii_uppercase();
        let suspicious_method = if !method_upper.is_empty()
            && !matches!(method_upper.as_str(), "GET" | "HEAD" | "OPTIONS")
        {
            Some(method_upper)
        } else {
            None
        };

        let mut anomalous_response = None;
        if txn.resp_body.len() > 64 * 1024 {
            let ct = txn.content_type.to_ascii_lowercase();
            let looks_text_or_script = ct.contains("text/")
                || ct.contains("javascript")
                || ct.contains("json")
                || ct.contains("xml")
                || ct.contains("css");
            let entropy = crate::extract::shannon_entropy(&txn.resp_body);
            if looks_text_or_script && entropy > 7.5 {
                anomalous_response = Some(format!(
                    "异常高熵超大响应 ({} B, 熵 {:.2})",
                    txn.resp_body.len(),
                    entropy
                ));
            }
        }

        let alert = high_alert.map(|s| s.to_string()).or_else(|| {
            (has_path_traversal(&txn.path) || has_path_traversal(&txn.query))
                .then(|| "路径遍历特征".to_string())
        });

        Self {
            spoof_exempt: txn.spoof_exempt,
            spoof_reason: txn.spoof_reason.clone(),
            suspicious_method,
            high_severity_alert: alert,
            polyglot_or_trailing: false,
            anomalous_response,
        }
    }

    /// Derive safety signals from one [`HttpPathNode`].
    pub fn from_http_path_node(node: &HttpPathNode) -> Self {
        Self {
            spoof_exempt: node.spoof_exempt,
            spoof_reason: if node.spoof_reasons.is_empty() {
                None
            } else {
                Some(node.spoof_reasons.join("; "))
            },
            high_severity_alert: has_path_traversal(&node.path).then(|| "路径遍历特征".to_string()),
            ..Self::default()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IpNet {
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

impl IpNet {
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
            match s.parse::<IpAddr>().ok()? {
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

    fn contains(self, ip: IpAddr) -> bool {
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
            // Match IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) against IPv4 CIDRs cleanly.
            (Self::V4 { network, mask }, IpAddr::V6(v6)) => v6
                .to_ipv4_mapped()
                .is_some_and(|v4: Ipv4Addr| (u32::from(v4) & mask) == network),
            // Only match IPv4 against an IPv6 CIDR that specifically targets `::ffff:0:0/96`.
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

fn normalize_domain(raw: &str) -> Option<String> {
    let s = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() || s.len() > MAX_NOISE_RULE_STR_LEN || s.contains(char::is_whitespace) {
        return None;
    }
    let check = s.strip_prefix('.').unwrap_or(&s);
    if check.is_empty()
        || check.starts_with('.')
        || check.contains("..")
        || check.split('.').any(|lbl| lbl.is_empty())
    {
        return None;
    }
    Some(s)
}

fn normalize_host_for_match(host: &str) -> String {
    let host_clean = host.trim().to_ascii_lowercase();
    // Strip optional port from IPv4/domain Host header (leave bracketed IPv6 intact).
    let host_no_port = if host_clean.starts_with('[') {
        host_clean
            .find(']')
            .map(|end| &host_clean[1..end])
            .unwrap_or(&host_clean)
    } else if host_clean.matches(':').count() == 1 {
        host_clean
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(&host_clean)
    } else {
        &host_clean
    };
    host_no_port.trim_end_matches('.').to_string()
}

/// Match a normalized lowercase rule against a host already normalized by
/// [`normalize_host_for_match`].
fn domain_matches(rule: &str, host_clean: &str) -> bool {
    if host_clean.is_empty() {
        return false;
    }
    if let Some(suffix) = rule.strip_prefix('.') {
        !suffix.is_empty()
            && (host_clean == suffix
                || host_clean
                    .strip_suffix(suffix)
                    .is_some_and(|prefix| prefix.ends_with('.')))
    } else {
        host_clean == rule
    }
}

fn normalize_ja3(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(s)
    } else {
        None
    }
}

fn normalize_url_prefix(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s.len() > MAX_NOISE_RULE_STR_LEN {
        return None;
    }
    Some(s)
}

impl NoiseWhitelistConfig {
    /// Returns true if no rules are configured.
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
            && self.cidrs.is_empty()
            && self.url_prefixes.is_empty()
            && self.ja3.is_empty()
    }

    /// Total configured rule entries across all categories.
    pub fn rule_count(&self) -> usize {
        self.domains.len() + self.cidrs.len() + self.url_prefixes.len() + self.ja3.len()
    }

    /// Normalize, deduplicate, drop invalid entries, and enforce [`MAX_NOISE_RULES_TOTAL`].
    pub fn normalized(&self) -> Self {
        let mut out = Self::default();
        let mut budget = MAX_NOISE_RULES_TOTAL;
        let mut seen_d = std::collections::HashSet::new();
        for d in &self.domains {
            if budget == 0 {
                break;
            }
            if let Some(nd) = normalize_domain(d)
                && seen_d.insert(nd.clone())
            {
                out.domains.push(nd);
                budget -= 1;
            }
        }
        let mut seen_c = std::collections::HashSet::new();
        for c in &self.cidrs {
            if budget == 0 {
                break;
            }
            let trimmed = c.trim();
            if IpNet::parse(trimmed).is_some() && seen_c.insert(trimmed.to_ascii_lowercase()) {
                out.cidrs.push(trimmed.to_string());
                budget -= 1;
            }
        }
        let mut seen_u = std::collections::HashSet::new();
        for u in &self.url_prefixes {
            if budget == 0 {
                break;
            }
            if let Some(nu) = normalize_url_prefix(u)
                && seen_u.insert(nu.clone())
            {
                out.url_prefixes.push(nu);
                budget -= 1;
            }
        }
        let mut seen_j = std::collections::HashSet::new();
        for j in &self.ja3 {
            if budget == 0 {
                break;
            }
            if let Some(nj) = normalize_ja3(j)
                && seen_j.insert(nj.clone())
            {
                out.ja3.push(nj);
                budget -= 1;
            }
        }
        out
    }

    /// Find the first matching whitelist rule description, ignoring safety signals.
    pub fn first_match(
        &self,
        domain: Option<&str>,
        ips: &[IpAddr],
        path: Option<&str>,
        ja3: Option<&str>,
    ) -> Option<String> {
        if let Some(d) = domain {
            let host_clean = normalize_host_for_match(d);
            if !host_clean.is_empty() {
                for rule in &self.domains {
                    if let Some(nr) = normalize_domain(rule)
                        && domain_matches(&nr, &host_clean)
                    {
                        return Some(format!("domain:{nr}"));
                    }
                }
            }
        }
        if !ips.is_empty() && !self.cidrs.is_empty() {
            for c in &self.cidrs {
                if let Some(net) = IpNet::parse(c)
                    && ips.iter().any(|ip| net.contains(*ip))
                {
                    return Some(format!("cidr:{}", c.trim()));
                }
            }
        }
        if let Some(p) = path
            && !has_path_traversal(p)
        {
            let pl = p.trim().to_ascii_lowercase();
            for prefix in &self.url_prefixes {
                if let Some(np) = normalize_url_prefix(prefix)
                    && pl.starts_with(&np)
                {
                    return Some(format!("url_prefix:{np}"));
                }
            }
        }
        if let Some(j) = ja3 {
            let jl = j.trim().to_ascii_lowercase();
            for rule in &self.ja3 {
                if let Some(nj) = normalize_ja3(rule)
                    && jl == nj
                {
                    return Some(format!("ja3:{nj}"));
                }
            }
        }
        None
    }

    /// Evaluate whitelist matching with mandatory safety exemption.
    pub fn evaluate(
        &self,
        domain: Option<&str>,
        ips: &[IpAddr],
        path: Option<&str>,
        ja3: Option<&str>,
        signals: &NoiseSafetySignals,
    ) -> NoiseDecision {
        let Some(matched_rule) = self.first_match(domain, ips, path, ja3) else {
            return NoiseDecision::Keep;
        };
        if let Some(reason) = signals.exemption_reason() {
            NoiseDecision::Exempt {
                matched_rule,
                reason,
            }
        } else {
            NoiseDecision::Suppress { matched_rule }
        }
    }

    /// Convenience helper for one [`HttpTransaction`].
    pub fn evaluate_http_txn(
        &self,
        txn: &HttpTransaction,
        src_ip: Option<IpAddr>,
        dst_ip: Option<IpAddr>,
        high_alert: Option<&str>,
    ) -> NoiseDecision {
        let mut ips = Vec::with_capacity(2);
        if let Some(ip) = src_ip {
            ips.push(ip);
        }
        if let Some(ip) = dst_ip {
            ips.push(ip);
        }
        let signals = NoiseSafetySignals::from_http_txn(txn, high_alert);
        let domain = (!txn.host.is_empty()).then_some(txn.host.as_str());
        let path = (!txn.path.is_empty()).then_some(txn.path.as_str());
        self.evaluate(domain, &ips, path, None, &signals)
    }

    /// Convenience helper for one aggregated [`HttpPathNode`].
    pub fn evaluate_http_path(&self, node: &HttpPathNode) -> NoiseDecision {
        let signals = NoiseSafetySignals::from_http_path_node(node);
        let domain = (!node.host.is_empty()).then_some(node.host.as_str());
        let path = (!node.path.is_empty()).then_some(node.path.as_str());
        self.evaluate(domain, &[], path, None, &signals)
    }

    /// Convenience helper for one JA3 TLS fingerprint entry.
    pub fn evaluate_ja3(
        &self,
        ja3: &str,
        sni: Option<&str>,
        ips: &[IpAddr],
        high_alert: Option<&str>,
    ) -> NoiseDecision {
        let signals = NoiseSafetySignals {
            high_severity_alert: high_alert.map(|s| s.to_string()),
            ..NoiseSafetySignals::default()
        };
        self.evaluate(sni, ips, None, Some(ja3), &signals)
    }
}

/// High-severity alert index used to enforce safety exemptions on JA3 rows.
#[derive(Clone, Debug, Default)]
pub struct Ja3AlertContext {
    pub stream_alerts: std::collections::HashMap<u32, String>,
    pub ip_alerts: std::collections::HashMap<IpAddr, String>,
    pub sni_alerts: std::collections::HashMap<String, String>,
}

fn normalize_alert_host(host: &str) -> Option<String> {
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty() {
        return None;
    }
    let no_port = if h.starts_with('[') {
        h.find(']').map(|end| &h[1..end]).unwrap_or(&h)
    } else if h.matches(':').count() == 1 {
        h.rsplit_once(':').map(|(p, _)| p).unwrap_or(&h)
    } else {
        &h
    }
    .trim_end_matches('.');
    (!no_port.is_empty()).then(|| no_port.to_string())
}

impl Ja3AlertContext {
    /// Build an alert lookup context from WebAudit, Webshell, Tunnel, and Intel reports.
    pub fn from_reports(
        web_findings: &[crate::web_audit::WebFinding],
        webshell_findings: &[crate::webshell::WebshellFinding],
        tunnel_findings: &[crate::webshell::TunnelFinding],
        intel_report: Option<&crate::intel::IntelReport>,
    ) -> Self {
        let mut ctx = Self::default();
        for f in web_findings {
            if matches!(
                f.severity,
                crate::web_audit::Severity::High | crate::web_audit::Severity::Critical
            ) {
                ctx.insert_stream_alert(f.stream_id, format!("{}: {}", f.category.label(), f.rule));
            }
        }
        for f in webshell_findings {
            let label = format!("Webshell ({})", f.family.label());
            ctx.insert_stream_alert(f.stream_id, label.clone());
            if !f.host.is_empty() {
                ctx.insert_sni_alert(&f.host, label);
            }
        }
        for f in tunnel_findings {
            if matches!(
                f.confidence,
                crate::webshell::WebshellConfidence::High
                    | crate::webshell::WebshellConfidence::Confirmed
            ) {
                ctx.insert_stream_alert(f.stream_id, format!("隧道 ({})", f.kind.label()));
            }
        }
        if let Some(intel) = intel_report {
            for b in &intel.beacons {
                if matches!(
                    b.severity,
                    crate::web_audit::Severity::High | crate::web_audit::Severity::Critical
                ) {
                    let label = format!("Beacon 信标 ({})", b.bucket.label());
                    ctx.insert_stream_alert(b.sample_stream_id, label.clone());
                    ctx.insert_ip_alert(&b.src_ip, label.clone());
                    ctx.insert_ip_alert(&b.dst_ip, label);
                }
            }
            for e in &intel.endpoints {
                if matches!(
                    e.risk_level,
                    crate::web_audit::Severity::High | crate::web_audit::Severity::Critical
                ) {
                    ctx.insert_ip_alert(&e.ip, format!("高危端点 (风险分 {})", e.risk_score));
                }
            }
        }
        ctx
    }

    pub fn insert_stream_alert(&mut self, stream_id: u32, label: String) {
        self.stream_alerts.entry(stream_id).or_insert(label);
    }

    pub fn insert_ip_alert(&mut self, ip: &str, label: String) {
        if let Ok(addr) = ip.trim().parse::<IpAddr>() {
            self.ip_alerts.entry(addr.to_canonical()).or_insert(label);
        }
    }

    pub fn insert_sni_alert(&mut self, sni: &str, label: String) {
        if let Some(norm) = normalize_alert_host(sni) {
            self.sni_alerts.entry(norm).or_insert(label);
        }
    }

    /// Return the first matching high-severity alert label for a JA3 summary entry.
    pub fn match_tls_entry(&self, entry: &crate::tls::TlsCountEntry) -> Option<&str> {
        for &sid in &entry.sample_stream_ids {
            if let Some(label) = self.stream_alerts.get(&sid) {
                return Some(label.as_str());
            }
        }
        for ip_str in &entry.sample_ips {
            if let Ok(ip) = ip_str.parse::<IpAddr>()
                && let Some(label) = self.ip_alerts.get(&ip.to_canonical())
            {
                return Some(label.as_str());
            }
        }
        if let Some(ref sni) = entry.sample_sni
            && let Some(norm) = normalize_alert_host(sni)
            && let Some(label) = self.sni_alerts.get(&norm)
        {
            return Some(label.as_str());
        }
        for sni in &entry.sample_snis {
            if let Some(norm) = normalize_alert_host(sni)
                && let Some(label) = self.sni_alerts.get(&norm)
            {
                return Some(label.as_str());
            }
        }
        None
    }

    /// Evaluate a [`crate::tls::TlsCountEntry`] against `whitelist` using its
    /// associated stream IPs, SNIs, and any matching high-severity alert.
    ///
    /// Explicit `ja3:` rules match directly on `entry.value`. Because a JA3
    /// fingerprint can be shared across benign and malicious destinations,
    /// `domain:` and `cidr:` rules suppress an entry only when every sampled
    /// SNI (non-empty and below [`crate::tls::MAX_TLS_ENTRY_SAMPLES`]) matches
    /// a domain rule, or every sampled IP (non-empty and below
    /// [`crate::tls::MAX_TLS_ENTRY_SAMPLES`]) matches a CIDR rule.
    pub fn evaluate_tls_entry(
        &self,
        whitelist: &NoiseWhitelistConfig,
        entry: &crate::tls::TlsCountEntry,
    ) -> NoiseDecision {
        let domain_match = if !whitelist.domains.is_empty()
            && !entry.sample_snis.is_empty()
            && entry.sample_snis.len() < crate::tls::MAX_TLS_ENTRY_SAMPLES
        {
            let norm_domains: Vec<String> = whitelist
                .domains
                .iter()
                .filter_map(|rule| normalize_domain(rule))
                .collect();
            let mut first_rule: Option<String> = None;
            let mut all_match = true;
            for sni in &entry.sample_snis {
                let host_clean = normalize_host_for_match(sni);
                let matched = norm_domains
                    .iter()
                    .find(|nr| domain_matches(nr, &host_clean))
                    .map(|nr| format!("domain:{nr}"));
                match matched {
                    Some(r) => {
                        if first_rule.is_none() {
                            first_rule = Some(r);
                        }
                    }
                    None => {
                        all_match = false;
                        break;
                    }
                }
            }
            if all_match { first_rule } else { None }
        } else {
            None
        };

        let cidr_match = if !whitelist.cidrs.is_empty()
            && !entry.sample_ips.is_empty()
            && entry.sample_ips.len() < crate::tls::MAX_TLS_ENTRY_SAMPLES
        {
            let parsed_nets: Vec<(&str, IpNet)> = whitelist
                .cidrs
                .iter()
                .filter_map(|c| {
                    let trimmed = c.trim();
                    IpNet::parse(trimmed).map(|net| (trimmed, net))
                })
                .collect();
            let mut first_rule: Option<String> = None;
            let mut all_match = true;
            for ip_str in &entry.sample_ips {
                let matched = ip_str.parse::<IpAddr>().ok().and_then(|ip| {
                    parsed_nets
                        .iter()
                        .find(|(_, net)| net.contains(ip))
                        .map(|(trimmed, _)| format!("cidr:{trimmed}"))
                });
                match matched {
                    Some(r) => {
                        if first_rule.is_none() {
                            first_rule = Some(r);
                        }
                    }
                    None => {
                        all_match = false;
                        break;
                    }
                }
            }
            if all_match { first_rule } else { None }
        } else {
            None
        };

        let ja3_match = {
            let jl = entry.value.trim().to_ascii_lowercase();
            whitelist.ja3.iter().find_map(|rule| {
                let nj = normalize_ja3(rule)?;
                (jl == nj).then(|| format!("ja3:{nj}"))
            })
        };

        let Some(matched_rule) = domain_match.or(cidr_match).or(ja3_match) else {
            return NoiseDecision::Keep;
        };
        if let Some(alert) = self.match_tls_entry(entry) {
            NoiseDecision::Exempt {
                matched_rule,
                reason: format!("命中高危告警 ({alert})"),
            }
        } else {
            NoiseDecision::Suppress { matched_rule }
        }
    }
}

/// Load a JSON noise whitelist configuration from disk safely.
///
/// Rejects symlinks and non-regular files, verifies `(dev, ino)` on Unix,
/// enforces [`MAX_NOISE_RULE_FILE_BYTES`] (1 MiB) via a single-handle bounded
/// read, and enforces [`MAX_NOISE_RULES_TOTAL`] (2048).
pub fn load_noise_whitelist_file(path: &Path) -> Result<NoiseWhitelistConfig, CoreError> {
    let buf = crate::fs_safe::read_bounded_regular_file(
        path,
        MAX_NOISE_RULE_FILE_BYTES,
        "降噪白名单文件",
    )
    .map_err(|e| match e {
        CoreError::Malformed(msg) => CoreError::InvalidArgument(msg),
        CoreError::Io(io_err) => CoreError::InvalidArgument(format!(
            "无法读取降噪白名单文件 {}：{io_err}",
            path.display()
        )),
        other => other,
    })?;
    let text = std::str::from_utf8(&buf).map_err(|_| {
        CoreError::InvalidArgument(format!("降噪白名单文件不是有效 UTF-8：{}", path.display()))
    })?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let raw: NoiseWhitelistConfig = serde_json::from_str(text)
        .map_err(|e| CoreError::InvalidArgument(format!("降噪白名单 JSON 解析失败：{e}")))?;
    if raw.rule_count() > MAX_NOISE_RULES_TOTAL {
        return Err(CoreError::InvalidArgument(format!(
            "降噪白名单规则总数 {} 超过上限 {MAX_NOISE_RULES_TOTAL}",
            raw.rule_count()
        )));
    }
    Ok(raw.normalized())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn tmp_path(label: &str) -> std::path::PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "fw_noise_test_{}_{}_{}.json",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
            label
        ))
    }

    #[test]
    fn matches_domains_cidrs_prefixes_and_ja3() {
        let cfg = NoiseWhitelistConfig {
            domains: vec!["CDN.Example.COM.".into(), ".static.test".into()],
            cidrs: vec![
                "10.10.0.0/16".into(),
                "2001:db8::/32".into(),
                "192.0.2.5".into(),
            ],
            url_prefixes: vec!["/assets/".into()],
            ja3: vec!["A".repeat(32)],
        }
        .normalized();

        assert!(
            cfg.evaluate(
                Some("cdn.example.com"),
                &[],
                None,
                None,
                &NoiseSafetySignals::default()
            )
            .is_suppressed()
        );
        assert!(
            cfg.evaluate(
                Some("img.static.test:443"),
                &[],
                None,
                None,
                &NoiseSafetySignals::default()
            )
            .is_suppressed()
        );
        assert!(
            cfg.evaluate(
                None,
                &["10.10.5.9".parse().unwrap()],
                None,
                None,
                &NoiseSafetySignals::default()
            )
            .is_suppressed()
        );
        assert!(
            cfg.evaluate(
                None,
                &["2001:db8::42".parse().unwrap()],
                None,
                None,
                &NoiseSafetySignals::default()
            )
            .is_suppressed()
        );
        assert!(
            cfg.evaluate(
                None,
                &["192.0.2.5".parse().unwrap()],
                None,
                None,
                &NoiseSafetySignals::default()
            )
            .is_suppressed()
        );
        assert!(
            cfg.evaluate(
                None,
                &[],
                Some("/ASSETS/app.js"),
                None,
                &NoiseSafetySignals::default()
            )
            .is_suppressed()
        );
        assert!(
            cfg.evaluate(
                None,
                &[],
                None,
                Some(&"a".repeat(32)),
                &NoiseSafetySignals::default()
            )
            .is_suppressed()
        );
        assert_eq!(
            cfg.evaluate(
                Some("evil.example"),
                &[],
                Some("/api"),
                None,
                &NoiseSafetySignals::default()
            ),
            NoiseDecision::Keep
        );
    }

    #[test]
    fn safety_exemption_cannot_be_bypassed() {
        let cfg = NoiseWhitelistConfig {
            domains: vec!["cdn.example.com".into()],
            url_prefixes: vec!["/static/".into()],
            ..Default::default()
        };
        let mut txn = HttpTransaction {
            host: "cdn.example.com".into(),
            method: "POST".into(),
            path: "/static/logo.png".into(),
            spoof_exempt: true,
            spoof_reason: Some("PNG 魔数实为 PHP".into()),
            ..Default::default()
        };
        let d = cfg.evaluate_http_txn(&txn, None, None, None);
        assert!(d.is_exempt());

        // Even without spoof_exempt, POST on whitelisted URL is exempt.
        txn.spoof_exempt = false;
        txn.spoof_reason = None;
        let d2 = cfg.evaluate_http_txn(&txn, None, None, None);
        assert!(d2.is_exempt());

        // High severity alert forces exemption even for GET.
        txn.method = "GET".into();
        let d3 = cfg.evaluate_http_txn(&txn, None, None, Some("Webshell"));
        assert!(d3.is_exempt());

        // Polyglot forces exemption.
        let sig = NoiseSafetySignals {
            polyglot_or_trailing: true,
            ..Default::default()
        };
        let d4 = cfg.evaluate(Some("cdn.example.com"), &[], None, None, &sig);
        assert!(d4.is_exempt());

        // Benign GET is suppressed.
        let d5 = cfg.evaluate_http_txn(&txn, None, None, None);
        assert!(d5.is_suppressed());
    }

    #[test]
    fn load_noise_whitelist_file_validates_bounds_and_symlinks() {
        let p = tmp_path("ok");
        std::fs::write(
            &p,
            r#"{"domains":["cdn.test"],"cidrs":["10.0.0.0/8"],"url_prefixes":["/static/"],"ja3":[]}"#,
        )
        .unwrap();
        let loaded = load_noise_whitelist_file(&p).expect("load ok");
        assert_eq!(loaded.rule_count(), 3);
        let _ = std::fs::remove_file(&p);

        let big = tmp_path("big");
        std::fs::write(&big, vec![b' '; MAX_NOISE_RULE_FILE_BYTES + 1]).unwrap();
        assert!(load_noise_whitelist_file(&big).is_err());
        let _ = std::fs::remove_file(&big);

        #[cfg(unix)]
        {
            let target = tmp_path("target");
            let link = tmp_path("link");
            std::fs::write(&target, "{}").unwrap();
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(load_noise_whitelist_file(&link).is_err());
            let _ = std::fs::remove_file(&link);
            let _ = std::fs::remove_file(&target);
        }
    }

    #[test]
    fn ipv6_cidr_does_not_overmatch_ipv4_and_domain_edge_cases() {
        let cfg = NoiseWhitelistConfig {
            domains: vec![
                "cdn.example.com.".into(),
                "..example.com".into(),
                "a..b.com".into(),
            ],
            cidrs: vec!["::/64".into(), "::/0".into(), "::ffff:192.0.2.0/120".into()],
            url_prefixes: vec!["/static/".into()],
            ja3: vec![],
        }
        .normalized();

        // Malformed domains with empty labels must be rejected.
        assert_eq!(cfg.domains, vec!["cdn.example.com"]);

        // Trailing dot before :port still matches normalized domain.
        assert!(
            cfg.evaluate(
                Some("cdn.example.com.:443"),
                &[],
                None,
                None,
                &NoiseSafetySignals::default()
            )
            .is_suppressed()
        );

        // ::/64 and ::/0 must NOT match arbitrary IPv4.
        let v4_other: IpAddr = "198.51.100.7".parse().unwrap();
        assert_eq!(
            cfg.evaluate(
                None,
                &[v4_other],
                None,
                None,
                &NoiseSafetySignals::default()
            ),
            NoiseDecision::Keep
        );
        // ::ffff:192.0.2.0/120 MUST match 192.0.2.5.
        let v4_mapped: IpAddr = "192.0.2.5".parse().unwrap();
        assert!(
            cfg.evaluate(
                None,
                &[v4_mapped],
                None,
                None,
                &NoiseSafetySignals::default()
            )
            .is_suppressed()
        );

        // Path traversal must NOT be suppressed by /static/ whitelist.
        assert_eq!(
            cfg.evaluate(
                None,
                &[],
                Some("/static/../admin/secret"),
                None,
                &NoiseSafetySignals::default()
            ),
            NoiseDecision::Keep
        );
        assert_eq!(
            cfg.evaluate(
                None,
                &[],
                Some("/static/%2e%2e/admin"),
                None,
                &NoiseSafetySignals::default()
            ),
            NoiseDecision::Keep
        );
        assert_eq!(
            cfg.evaluate(
                None,
                &[],
                Some("/static/..\\admin"),
                None,
                &NoiseSafetySignals::default()
            ),
            NoiseDecision::Keep
        );
        assert_eq!(
            cfg.evaluate(
                None,
                &[],
                Some("/static/a%5cb"),
                None,
                &NoiseSafetySignals::default()
            ),
            NoiseDecision::Keep
        );
        assert_eq!(
            cfg.evaluate(
                None,
                &[],
                Some("/static/a%5Cb"),
                None,
                &NoiseSafetySignals::default()
            ),
            NoiseDecision::Keep
        );
    }

    #[test]
    fn ja3_alert_context_exempts_high_severity_and_matches_cidr_via_stream_ips() {
        let ja3 = "a".repeat(32);
        let cfg = NoiseWhitelistConfig {
            ja3: vec![ja3.clone()],
            cidrs: vec!["10.20.0.0/16".into()],
            ..Default::default()
        }
        .normalized();

        let entry_alerted = crate::tls::TlsCountEntry {
            value: ja3.clone(),
            count: 3,
            sample_raw: None,
            sample_sni: Some("cdn.example.com".into()),
            first_frame: 1,
            sample_stream_ids: vec![7],
            sample_ips: vec!["10.20.1.5".into()],
            sample_snis: vec!["cdn.example.com".into()],
        };
        let mut ctx = Ja3AlertContext::default();
        ctx.insert_stream_alert(7, "Beacon 信标".into());
        let d_exempt = ctx.evaluate_tls_entry(&cfg, &entry_alerted);
        assert!(d_exempt.is_exempt(), "expected Exempt, got {d_exempt:?}");

        // Non-whitelisted JA3 matching CIDR via stream IPs is suppressed when no alert exists.
        let other_ja3 = "b".repeat(32);
        let entry_cidr = crate::tls::TlsCountEntry {
            value: other_ja3,
            count: 1,
            sample_raw: None,
            sample_sni: Some("internal.local".into()),
            first_frame: 2,
            sample_stream_ids: vec![99],
            sample_ips: vec!["10.20.2.8".into()],
            sample_snis: vec!["internal.local".into()],
        };
        let d_cidr = ctx.evaluate_tls_entry(&cfg, &entry_cidr);
        assert!(
            matches!(d_cidr, NoiseDecision::Suppress { ref matched_rule } if matched_rule == "cidr:10.20.0.0/16"),
            "expected CIDR suppress, got {d_cidr:?}"
        );
    }

    #[test]
    fn shared_ja3_mixed_or_saturated_samples_do_not_over_suppress() {
        let cfg = NoiseWhitelistConfig {
            domains: vec!["cdn.example.com".into()],
            cidrs: vec!["10.20.0.0/16".into()],
            ..Default::default()
        }
        .normalized();
        let ctx = Ja3AlertContext::default();

        // Mixed SNIs (1 whitelisted + 1 un-whitelisted) must stay Keep.
        let mixed_sni = crate::tls::TlsCountEntry {
            value: "c".repeat(32),
            count: 2,
            sample_raw: None,
            sample_sni: Some("cdn.example.com".into()),
            first_frame: 1,
            sample_stream_ids: vec![1, 2],
            sample_ips: vec!["198.51.100.1".into(), "198.51.100.2".into()],
            sample_snis: vec!["cdn.example.com".into(), "evil.example".into()],
        };
        assert_eq!(
            ctx.evaluate_tls_entry(&cfg, &mixed_sni),
            NoiseDecision::Keep
        );

        // Mixed IPs (1 whitelisted + 1 un-whitelisted) must stay Keep.
        let mixed_ip = crate::tls::TlsCountEntry {
            value: "d".repeat(32),
            count: 2,
            sample_raw: None,
            sample_sni: Some("other.example".into()),
            first_frame: 2,
            sample_stream_ids: vec![3, 4],
            sample_ips: vec!["10.20.1.5".into(), "198.51.100.9".into()],
            sample_snis: vec!["other.example".into()],
        };
        assert_eq!(ctx.evaluate_tls_entry(&cfg, &mixed_ip), NoiseDecision::Keep);

        // All (< MAX_TLS_ENTRY_SAMPLES) sampled SNIs matching must Suppress.
        let all_sni = crate::tls::TlsCountEntry {
            value: "e".repeat(32),
            count: 2,
            sample_raw: None,
            sample_sni: Some("cdn.example.com".into()),
            first_frame: 3,
            sample_stream_ids: vec![5],
            sample_ips: vec!["198.51.100.3".into()],
            sample_snis: vec!["cdn.example.com".into()],
        };
        assert!(
            matches!(ctx.evaluate_tls_entry(&cfg, &all_sni), NoiseDecision::Suppress { ref matched_rule } if matched_rule == "domain:cdn.example.com")
        );

        // With a high alert, all-matched domain rule must Exempt (not Suppress).
        let mut alerted_ctx = Ja3AlertContext::default();
        alerted_ctx.insert_stream_alert(5, "Webshell".into());
        assert!(alerted_ctx.evaluate_tls_entry(&cfg, &all_sni).is_exempt());

        // Saturated sample_snis/sample_ips (len == MAX_TLS_ENTRY_SAMPLES) must stay Keep without explicit ja3 rule.
        let saturated = crate::tls::TlsCountEntry {
            value: "f".repeat(32),
            count: 100,
            sample_raw: None,
            sample_sni: Some("cdn.example.com".into()),
            first_frame: 4,
            sample_stream_ids: vec![],
            sample_ips: vec!["10.20.1.5".into(); crate::tls::MAX_TLS_ENTRY_SAMPLES],
            sample_snis: vec!["cdn.example.com".into(); crate::tls::MAX_TLS_ENTRY_SAMPLES],
        };
        assert_eq!(
            ctx.evaluate_tls_entry(&cfg, &saturated),
            NoiseDecision::Keep
        );
    }

    #[test]
    fn ja3_alert_context_canonicalizes_ipv4_mapped_ipv6() {
        let mut ctx = Ja3AlertContext::default();
        ctx.insert_ip_alert("::ffff:198.51.100.7", "高危端点".into());

        let entry = crate::tls::TlsCountEntry {
            value: "1".repeat(32),
            count: 1,
            sample_raw: None,
            sample_sni: None,
            first_frame: 1,
            sample_stream_ids: vec![],
            sample_ips: vec!["198.51.100.7".into()],
            sample_snis: vec![],
        };
        assert_eq!(ctx.match_tls_entry(&entry), Some("高危端点"));

        let mut ctx_v4 = Ja3AlertContext::default();
        ctx_v4.insert_ip_alert("198.51.100.7", "Beacon".into());
        let entry_v6_mapped = crate::tls::TlsCountEntry {
            sample_ips: vec!["::ffff:198.51.100.7".into()],
            ..entry
        };
        assert_eq!(ctx_v4.match_tls_entry(&entry_v6_mapped), Some("Beacon"));
    }
}
