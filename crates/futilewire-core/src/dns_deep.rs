//! Pure-Rust deep DNS forensics: NXDOMAIN bursts, DGA screening, DoH/DoT
//! detection, and Fast-Flux multi-IP churn with strict bounded memory caps.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::http::HttpTransaction;
use crate::model::{CaptureIndex, TransportProto, proto, sanitize_terminal_inline};
use crate::protocols::parse_packet;

/// Global hard cap on tracked distinct domains for Fast-Flux / DGA evaluation.
pub const MAX_DNS_TRACKED_DOMAINS: usize = 32_768;
/// Hard cap on `(src_ip, parent_domain)` NXDOMAIN aggregation buckets.
pub const MAX_DNS_NX_GROUPS: usize = 4_096;
/// Hard cap on distinct failed subdomains kept per NXDOMAIN bucket.
pub const MAX_DNS_SUBDOMAINS_PER_GROUP: usize = 256;
/// Hard cap on distinct IPs tracked per domain for Fast-Flux detection.
pub const MAX_DNS_IPS_PER_DOMAIN: usize = 64;
/// Hard cap on findings returned in each list (NXDOMAIN, DGA, Fast-Flux).
pub const MAX_DNS_FINDINGS: usize = 200;
/// Hard cap on DoH/DoT endpoint entries returned.
pub const MAX_DNS_DOH_ENDPOINTS: usize = 256;
/// Maximum DNS records parsed per packet section (safety guard against malformed counts).
const MAX_DNS_RECORDS_PER_SECTION: usize = 64;
/// TTL threshold (seconds) for Fast-Flux suspicion.
pub const DNS_FAST_FLUX_TTL_SECS: u32 = 300;
/// Minimum distinct resolved IPs required to flag Fast-Flux.
pub const DNS_FAST_FLUX_MIN_IPS: usize = 5;

const KNOWN_DOH_SNIS: &[&str] = &[
    "dns.google",
    "dns64.dns.google",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "dns9.quad9.net",
    "doh.opendns.com",
    "dns.adguard.com",
    "dns.adguard-dns.com",
    "dns.alidns.com",
    "doh.pub",
    "dns.nextdns.io",
    "doh.cleanbrowsing.org",
];

const KNOWN_DOH_IPS: &[&str] = &[
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "149.112.112.112",
    "223.5.5.5",
    "223.6.6.6",
    "119.29.29.29",
    "1.12.12.12",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
];

const BENIGN_SLD_ALLOWLIST: &[&str] = &[
    "localhost",
    "googleapis",
    "googleusercontent",
    "cloudfront",
    "cloudflare",
    "amazonaws",
    "microsoft",
    "windowsupdate",
    "github",
    "githubusercontent",
    "digicert",
    "letsencrypt",
    "akamaiedge",
    "akadns",
];

const TWO_PART_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "com.cn", "org.cn", "net.cn", "gov.cn", "edu.cn", "co.jp",
    "com.au", "com.br", "co.kr",
];

/// Detected NXDOMAIN burst for one `(src_ip, parent_domain)`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NxdomainBurst {
    pub src_ip: String,
    pub parent_domain: String,
    pub total_queries: u64,
    pub nxdomain_count: u64,
    pub unique_failed_subdomains: usize,
    pub failure_ratio: f32,
    pub first_frame: u32,
    pub last_frame: u32,
    pub reason: String,
}

/// DGA domain candidate ranked by composite heuristic score.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DgaCandidate {
    pub domain: String,
    pub label: String,
    pub score: f32,
    pub entropy: f32,
    pub consonant_ratio: f32,
    pub digit_ratio: f32,
    pub transitions: usize,
    pub query_count: u64,
    pub first_frame: u32,
    pub reason: String,
}

/// Identified DoH or DoT encrypted DNS endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DohDotEndpoint {
    /// `"DoT"` or `"DoH"`.
    pub kind: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub indicator: String,
    pub hit_count: u64,
    pub first_frame: u32,
    pub last_frame: u32,
    pub stream_id: Option<u32>,
}

/// Fast-Flux domain exhibiting short TTL and high IP/subnet churn.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FastFluxDomain {
    pub domain: String,
    pub min_ttl: u32,
    pub max_ttl: u32,
    pub distinct_ip_count: usize,
    pub distinct_subnet_count: usize,
    pub sample_ips: Vec<String>,
    pub answer_count: u64,
    pub first_frame: u32,
    pub last_frame: u32,
    pub reason: String,
}

/// Complete bounded deep DNS analysis report.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DnsDeepReport {
    pub total_dns_packets: u64,
    pub total_queries: u64,
    pub total_responses: u64,
    pub total_nxdomain: u64,
    pub nxdomain_bursts: Vec<NxdomainBurst>,
    pub dga_candidates: Vec<DgaCandidate>,
    pub doh_dot_endpoints: Vec<DohDotEndpoint>,
    pub fast_flux_domains: Vec<FastFluxDomain>,
    pub domains_truncated: bool,
    pub nx_truncated: bool,
    pub doh_truncated: bool,
    pub truncated: bool,
    pub notes: Vec<String>,
}

struct ParsedDnsMessage {
    is_response: bool,
    rcode: u8,
    qname: String,
    answers: Vec<ParsedDnsAnswer>,
}

struct ParsedDnsAnswer {
    ttl: u32,
    ip: Option<IpAddr>,
}

fn be16(buf: &[u8], off: usize) -> Option<u16> {
    let b = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

fn be32(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// Safe DNS wire name decoder with strict compression-pointer loop & depth guards.
fn parse_dns_name_at(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut labels = Vec::new();
    let mut jumps = 0usize;
    let mut steps = 0usize;
    let mut next_pos: Option<usize> = None;

    loop {
        steps += 1;
        if steps > 128 || pos >= msg.len() {
            return None;
        }
        let len = msg[pos];
        if len == 0 {
            pos += 1;
            break;
        }
        match len & 0xc0 {
            0xc0 => {
                if pos + 1 >= msg.len() {
                    return None;
                }
                let ptr = (((len & 0x3f) as usize) << 8) | msg[pos + 1] as usize;
                if next_pos.is_none() {
                    next_pos = Some(pos + 2);
                }
                jumps += 1;
                if jumps > 16 || ptr >= msg.len() {
                    return None;
                }
                pos = ptr;
            }
            0x00 => {
                let l = len as usize;
                if l > 63 || pos + 1 + l > msg.len() {
                    return None;
                }
                let raw = &msg[pos + 1..pos + 1 + l];
                let mut label = String::with_capacity(l);
                for &b in raw {
                    if b.is_ascii_graphic() && b != b'.' {
                        label.push(b.to_ascii_lowercase() as char);
                    } else {
                        return None;
                    }
                }
                labels.push(label);
                let total_len: usize = labels.iter().map(|s| s.len() + 1).sum();
                if total_len > 255 {
                    return None;
                }
                pos += 1 + l;
            }
            _ => return None,
        }
    }
    let after = next_pos.unwrap_or(pos);
    Some((labels.join("."), after))
}

fn parse_dns_wire(msg: &[u8]) -> Option<ParsedDnsMessage> {
    if msg.len() < 12 {
        return None;
    }
    let flags = be16(msg, 2)?;
    let qdcount = be16(msg, 4)?;
    let ancount = be16(msg, 6)?;
    if qdcount == 0 || qdcount > 16 {
        return None;
    }
    let is_response = (flags & 0x8000) != 0;
    let rcode = (flags & 0x000f) as u8;

    let (qname, mut pos) = parse_dns_name_at(msg, 12)?;
    if qname.is_empty() || pos + 4 > msg.len() {
        return None;
    }
    pos += 4; // QTYPE + QCLASS

    // Skip extra questions (rare, bounded).
    for _ in 1..qdcount {
        let (_, next) = parse_dns_name_at(msg, pos)?;
        if next + 4 > msg.len() {
            return None;
        }
        pos = next + 4;
    }

    let mut answers = Vec::new();
    let take_an = (ancount as usize).min(MAX_DNS_RECORDS_PER_SECTION);
    for _ in 0..take_an {
        if pos >= msg.len() {
            break;
        }
        let Some((_, after_name)) = parse_dns_name_at(msg, pos) else {
            break;
        };
        if after_name + 10 > msg.len() {
            break;
        }
        let rtype = be16(msg, after_name)?;
        let ttl = be32(msg, after_name + 4)?;
        let rdlen = be16(msg, after_name + 8)? as usize;
        let rdata_start = after_name + 10;
        let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
            break;
        };
        if rdata_end > msg.len() {
            break;
        }
        let rdata = &msg[rdata_start..rdata_end];
        let mut ip = None;
        match (rtype, rdata.len()) {
            (1, 4) => {
                ip = Some(IpAddr::V4(Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                )));
            }
            (28, 16) => {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(rdata);
                ip = Some(IpAddr::V6(Ipv6Addr::from(arr)).to_canonical());
            }
            _ => {}
        }
        answers.push(ParsedDnsAnswer { ttl, ip });
        pos = rdata_end;
    }

    Some(ParsedDnsMessage {
        is_response,
        rcode,
        qname,
        answers,
    })
}

fn parent_domain(qname: &str) -> String {
    let clean = qname.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = clean.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() <= 2 {
        return clean;
    }
    let last2 = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if TWO_PART_SUFFIXES.contains(&last2.as_str()) && labels.len() >= 3 {
        format!("{}.{}", labels[labels.len() - 3], last2)
    } else {
        last2
    }
}

fn registered_label(qname: &str) -> Option<&str> {
    let clean = qname.trim_end_matches('.');
    let labels: Vec<&str> = clean.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() < 2 {
        return None;
    }
    let last2 = format!(
        "{}.{}",
        labels[labels.len() - 2].to_ascii_lowercase(),
        labels[labels.len() - 1].to_ascii_lowercase()
    );
    if TWO_PART_SUFFIXES.contains(&last2.as_str()) && labels.len() >= 3 {
        Some(labels[labels.len() - 3])
    } else {
        Some(labels[labels.len() - 2])
    }
}

fn shannon_entropy_str(s: &str) -> f32 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in s.as_bytes() {
        counts[b as usize] += 1;
    }
    let len = s.len() as f32;
    let mut entropy = 0.0f32;
    for &c in &counts {
        if c > 0 {
            let p = c as f32 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn evaluate_dga_label(domain: &str, label: &str) -> Option<(f32, f32, f32, f32, usize, String)> {
    let lower = label.to_ascii_lowercase();
    if lower.len() < 7 || BENIGN_SLD_ALLOWLIST.contains(&lower.as_str()) {
        return None;
    }
    // Ignore punycode prefix as a raw entropy bias and skip reverse DNS arpa labels.
    if lower.starts_with("xn--") || domain.ends_with(".arpa") || domain.ends_with(".local") {
        return None;
    }
    let entropy = shannon_entropy_str(&lower);
    let mut vowels = 0usize;
    let mut consonants = 0usize;
    let mut digits = 0usize;
    let mut transitions = 0usize;
    let mut prev_is_digit: Option<bool> = None;

    for b in lower.bytes() {
        if b.is_ascii_digit() {
            digits += 1;
            if prev_is_digit == Some(false) {
                transitions += 1;
            }
            prev_is_digit = Some(true);
        } else if b.is_ascii_lowercase() {
            if matches!(b, b'a' | b'e' | b'i' | b'o' | b'u') {
                vowels += 1;
            } else {
                consonants += 1;
            }
            if prev_is_digit == Some(true) {
                transitions += 1;
            }
            prev_is_digit = Some(false);
        }
    }
    let total = lower.len().max(1) as f32;
    let letters = (vowels + consonants).max(1) as f32;
    let consonant_ratio = consonants as f32 / letters;
    let digit_ratio = digits as f32 / total;

    let mut score = 0.0f32;
    let mut reasons = Vec::new();
    if entropy >= 3.3 {
        score += ((entropy - 3.0) / 1.5).clamp(0.0, 0.40);
        reasons.push(format!("高熵 {entropy:.2}"));
    }
    if lower.len() >= 12 {
        score += ((lower.len() - 10) as f32 / 20.0).clamp(0.0, 0.25);
        reasons.push(format!("长标签 {} 字符", lower.len()));
    }
    if consonant_ratio >= 0.78 {
        score += 0.20;
        reasons.push(format!("高辅音比 {:.0}%", consonant_ratio * 100.0));
    }
    if digit_ratio >= 0.25 {
        score += 0.15;
        reasons.push(format!("高数字比 {:.0}%", digit_ratio * 100.0));
    }
    if transitions >= 3 {
        score += 0.15;
        reasons.push(format!("字母数字切换 {transitions} 次"));
    }

    let score = score.clamp(0.0, 1.0);
    if score >= 0.58 {
        Some((
            score,
            entropy,
            consonant_ratio,
            digit_ratio,
            transitions,
            reasons.join("，"),
        ))
    } else {
        None
    }
}

fn ip_subnet_key(ip: IpAddr) -> u64 {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            u32::from_be_bytes([o[0], o[1], o[2], 0]) as u64
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            // /48 prefix
            ((o[0] as u64) << 40)
                | ((o[1] as u64) << 32)
                | ((o[2] as u64) << 24)
                | ((o[3] as u64) << 16)
                | ((o[4] as u64) << 8)
                | (o[5] as u64)
        }
    }
}

struct NxBucket {
    total_queries: u64,
    nxdomain_count: u64,
    failed_subdomains: HashSet<String>,
    first_frame: u32,
    last_frame: u32,
}

struct DomainStat {
    query_count: u64,
    answer_count: u64,
    min_ttl: u32,
    max_ttl: u32,
    ips: BTreeSet<IpAddr>,
    subnets: BTreeSet<u64>,
    first_frame: u32,
    last_frame: u32,
}

impl Default for DomainStat {
    fn default() -> Self {
        Self {
            query_count: 0,
            answer_count: 0,
            min_ttl: u32::MAX,
            max_ttl: 0,
            ips: BTreeSet::new(),
            subnets: BTreeSet::new(),
            first_frame: u32::MAX,
            last_frame: 0,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_doh_dot(
    map: &mut HashMap<(String, String, u16, &'static str, String), DohDotEndpoint>,
    doh_truncated: &mut bool,
    kind: &'static str,
    src_ip: String,
    dst_ip: String,
    dst_port: u16,
    indicator: String,
    frame: u32,
    stream_id: Option<u32>,
) {
    let key = (
        src_ip.clone(),
        dst_ip.clone(),
        dst_port,
        kind,
        indicator.clone(),
    );
    if let Some(entry) = map.get_mut(&key) {
        entry.hit_count = entry.hit_count.saturating_add(1);
        entry.first_frame = entry.first_frame.min(frame);
        entry.last_frame = entry.last_frame.max(frame);
        return;
    }
    if map.len() >= MAX_DNS_DOH_ENDPOINTS {
        *doh_truncated = true;
        return;
    }
    map.insert(
        key,
        DohDotEndpoint {
            kind: kind.to_string(),
            src_ip,
            dst_ip,
            dst_port,
            indicator,
            hit_count: 1,
            first_frame: frame,
            last_frame: frame,
            stream_id,
        },
    );
}

fn push_note_once(notes: &mut Vec<String>, msg: &str) {
    if notes.len() < 8 && !notes.iter().any(|n| n == msg) {
        notes.push(msg.to_string());
    }
}

/// Run deep DNS forensics on a capture index and extracted HTTP transactions.
pub fn analyze_dns_deep(index: &CaptureIndex, txns: &[HttpTransaction]) -> DnsDeepReport {
    analyze_dns_deep_cancellable(index, txns, None)
}

/// Cancellable variant of [`analyze_dns_deep`].
pub fn analyze_dns_deep_cancellable(
    index: &CaptureIndex,
    txns: &[HttpTransaction],
    cancel: Option<&AtomicBool>,
) -> DnsDeepReport {
    let mut report = DnsDeepReport::default();
    let mut nx_map: HashMap<(String, String), NxBucket> = HashMap::new();
    let mut domain_map: HashMap<String, DomainStat> = HashMap::new();
    let mut doh_map: HashMap<(String, String, u16, &'static str, String), DohDotEndpoint> =
        HashMap::new();

    let known_doh_ips: HashSet<IpAddr> = KNOWN_DOH_IPS
        .iter()
        .filter_map(|s| s.parse::<IpAddr>().ok().map(|ip| ip.to_canonical()))
        .collect();

    // 1. Detect DoT / known DoH SNI/IP from indexed streams and sparse packet metadata.
    for stream in &index.streams {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            break;
        }
        if stream.proto != TransportProto::Tcp {
            continue;
        }
        let frame = stream.first_pkt.saturating_add(1);
        let dst_ip = stream.dst_ip.to_canonical();
        let src_ip = stream.src_ip.to_canonical();
        if stream.dst_port == 853 {
            record_doh_dot(
                &mut doh_map,
                &mut report.doh_truncated,
                "DoT",
                src_ip.to_string(),
                dst_ip.to_string(),
                stream.dst_port,
                "TCP/853".to_string(),
                frame,
                Some(stream.id),
            );
        } else if stream.src_port == 853 {
            record_doh_dot(
                &mut doh_map,
                &mut report.doh_truncated,
                "DoT",
                dst_ip.to_string(),
                src_ip.to_string(),
                stream.src_port,
                "TCP/853".to_string(),
                frame,
                Some(stream.id),
            );
        } else if stream.dst_port == 443 && known_doh_ips.contains(&dst_ip) {
            record_doh_dot(
                &mut doh_map,
                &mut report.doh_truncated,
                "DoH",
                src_ip.to_string(),
                dst_ip.to_string(),
                stream.dst_port,
                format!("已知 DoH IP {dst_ip}"),
                frame,
                Some(stream.id),
            );
        } else if stream.src_port == 443 && known_doh_ips.contains(&src_ip) {
            record_doh_dot(
                &mut doh_map,
                &mut report.doh_truncated,
                "DoH",
                dst_ip.to_string(),
                src_ip.to_string(),
                stream.src_port,
                format!("已知 DoH IP {src_ip}"),
                frame,
                Some(stream.id),
            );
        }
    }

    for (&pkt_idx, meta) in &index.meta {
        if let Some(ref sni) = meta.tls_sni {
            let sl = sni.trim().trim_end_matches('.').to_ascii_lowercase();
            if KNOWN_DOH_SNIS.contains(&sl.as_str()) {
                let (src, dst) = index.packet_endpoints_fast(pkt_idx as usize);
                let sid = index
                    .packets
                    .get(pkt_idx as usize)
                    .map(|p| p.stream_id)
                    .filter(|&id| id != crate::model::NO_STREAM);
                let dst_port = sid
                    .and_then(|id| index.streams.get(id as usize))
                    .map(|s| s.dst_port)
                    .unwrap_or(443);
                record_doh_dot(
                    &mut doh_map,
                    &mut report.doh_truncated,
                    "DoH",
                    src,
                    dst,
                    dst_port,
                    format!("SNI {sl}"),
                    pkt_idx.saturating_add(1),
                    sid,
                );
            }
        }
    }

    // 2. Detect plaintext DoH via HTTP transactions (`/dns-query` or `application/dns-message`).
    for txn in txns {
        let pl = txn.path.to_ascii_lowercase();
        let req_ct = txn.req_content_type.to_ascii_lowercase();
        let resp_ct = txn.content_type.to_ascii_lowercase();
        let is_doh = pl.contains("/dns-query")
            || req_ct.contains("application/dns-message")
            || resp_ct.contains("application/dns-message")
            || resp_ct.contains("application/dns-json");
        if is_doh {
            let stream = index.streams.get(txn.stream_id as usize);
            let src = stream.map(|s| s.src_ip.to_string()).unwrap_or_default();
            let dst = stream.map(|s| s.dst_ip.to_string()).unwrap_or_default();
            let dst_port = stream.map(|s| s.dst_port).unwrap_or(80);
            let frame = txn
                .request_frame
                .or(txn.response_frame)
                .map(|f| f.saturating_add(1))
                .unwrap_or(1);
            let indicator = sanitize_terminal_inline(&if pl.contains("/dns-query") {
                format!("HTTP {}", txn.path)
            } else {
                "application/dns-message".to_string()
            });
            record_doh_dot(
                &mut doh_map,
                &mut report.doh_truncated,
                "DoH",
                src,
                dst,
                dst_port,
                indicator,
                frame,
                Some(txn.stream_id),
            );
        }
    }

    // 3. Stream DNS packets from disk (single read-only handle).
    let mut file = match File::open(&index.path) {
        Ok(f) => Some(f),
        Err(_) => {
            report.truncated = true;
            push_note_once(
                &mut report.notes,
                "无法打开抓包文件以解析 DNS 报文，仅保留流/TLS/HTTP 元数据检测结果",
            );
            None
        }
    };
    for (idx, rec) in index.packets.iter().enumerate() {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            break;
        }
        if rec.proto_flags & proto::DNS == 0 {
            continue;
        }
        let Some(ref mut f) = file else {
            break;
        };
        let Ok(raw) = index.read_packet_bytes_from(f, idx) else {
            continue;
        };
        let pkt_idx_u32 = idx as u32;
        let mut parsed_pkt = parse_packet(&raw, rec.link_type);
        let reasm = index.reassembled_frags.get(&pkt_idx_u32);
        if let Some((proto_num, full)) = reasm {
            crate::protocols::reparse_reassembled(&mut parsed_pkt, *proto_num, full);
        }
        let l4: &[u8] = if let Some((_, full)) = reasm {
            let start = parsed_pkt.l4_payload_offset.min(full.len());
            let end = start
                .saturating_add(parsed_pkt.l4_payload_len)
                .min(full.len());
            &full[start..end]
        } else {
            parsed_pkt.l4_payload(&raw)
        };
        let mut dns_slices: Vec<&[u8]> = Vec::new();
        match parsed_pkt.transport {
            Some(TransportProto::Tcp) => {
                let mut offset = 0usize;
                while offset + 2 <= l4.len() && dns_slices.len() < 64 {
                    let tcp_len = u16::from_be_bytes([l4[offset], l4[offset + 1]]) as usize;
                    let Some(end) = offset.checked_add(2).and_then(|s| s.checked_add(tcp_len))
                    else {
                        break;
                    };
                    if tcp_len < 12 || end > l4.len() {
                        break;
                    }
                    dns_slices.push(&l4[offset + 2..end]);
                    offset = end;
                }
            }
            Some(TransportProto::Udp) => {
                if !l4.is_empty() {
                    dns_slices.push(l4);
                }
            }
            _ => continue,
        }
        if dns_slices.is_empty() {
            continue;
        }
        let frame = pkt_idx_u32.saturating_add(1);
        let src_ip = parsed_pkt
            .src_ip
            .map(|ip| ip.to_canonical().to_string())
            .unwrap_or_default();
        let dst_ip = parsed_pkt
            .dst_ip
            .map(|ip| ip.to_canonical().to_string())
            .unwrap_or_default();

        for dns_msg_slice in dns_slices {
            let Some(dns) = parse_dns_wire(dns_msg_slice) else {
                continue;
            };

            report.total_dns_packets = report.total_dns_packets.saturating_add(1);
            if dns.is_response {
                report.total_responses = report.total_responses.saturating_add(1);
            } else {
                report.total_queries = report.total_queries.saturating_add(1);
            }

            // Update domain tracking (bounded at MAX_DNS_TRACKED_DOMAINS).
            if let Some(st) = domain_map.get_mut(&dns.qname) {
                if !dns.is_response {
                    st.query_count = st.query_count.saturating_add(1);
                }
                st.first_frame = st.first_frame.min(frame);
                st.last_frame = st.last_frame.max(frame);
                for ans in &dns.answers {
                    if let Some(ip) = ans.ip {
                        let ip = ip.to_canonical();
                        st.answer_count = st.answer_count.saturating_add(1);
                        st.min_ttl = st.min_ttl.min(ans.ttl);
                        st.max_ttl = st.max_ttl.max(ans.ttl);
                        if st.ips.contains(&ip) {
                            continue;
                        }
                        if st.ips.len() < MAX_DNS_IPS_PER_DOMAIN {
                            st.ips.insert(ip);
                            st.subnets.insert(ip_subnet_key(ip));
                        } else {
                            report.domains_truncated = true;
                        }
                    }
                }
            } else if domain_map.len() < MAX_DNS_TRACKED_DOMAINS {
                let mut st = DomainStat {
                    query_count: u64::from(!dns.is_response),
                    first_frame: frame,
                    last_frame: frame,
                    ..DomainStat::default()
                };
                for ans in &dns.answers {
                    if let Some(ip) = ans.ip {
                        let ip = ip.to_canonical();
                        st.answer_count = st.answer_count.saturating_add(1);
                        st.min_ttl = st.min_ttl.min(ans.ttl);
                        st.max_ttl = st.max_ttl.max(ans.ttl);
                        if st.ips.contains(&ip) {
                            continue;
                        }
                        if st.ips.len() < MAX_DNS_IPS_PER_DOMAIN {
                            st.ips.insert(ip);
                            st.subnets.insert(ip_subnet_key(ip));
                        } else {
                            report.domains_truncated = true;
                        }
                    }
                }
                domain_map.insert(dns.qname.clone(), st);
            } else {
                report.domains_truncated = true;
            }

            // Update NXDOMAIN aggregation: attribute NXDOMAIN responses to the queried client (`dst_ip`).
            let parent = parent_domain(&dns.qname);
            if !dns.is_response {
                let key = (src_ip.clone(), parent);
                if let Some(b) = nx_map.get_mut(&key) {
                    b.total_queries = b.total_queries.saturating_add(1);
                    b.last_frame = b.last_frame.max(frame);
                } else if nx_map.len() < MAX_DNS_NX_GROUPS {
                    nx_map.insert(
                        key,
                        NxBucket {
                            total_queries: 1,
                            nxdomain_count: 0,
                            failed_subdomains: HashSet::new(),
                            first_frame: frame,
                            last_frame: frame,
                        },
                    );
                } else {
                    report.nx_truncated = true;
                }
            } else if dns.rcode == 3 {
                report.total_nxdomain = report.total_nxdomain.saturating_add(1);
                let key = (dst_ip.clone(), parent);
                if let Some(b) = nx_map.get_mut(&key) {
                    b.nxdomain_count = b.nxdomain_count.saturating_add(1);
                    b.last_frame = b.last_frame.max(frame);
                    if !b.failed_subdomains.contains(&dns.qname) {
                        if b.failed_subdomains.len() < MAX_DNS_SUBDOMAINS_PER_GROUP {
                            b.failed_subdomains.insert(dns.qname.clone());
                        } else {
                            report.nx_truncated = true;
                        }
                    }
                } else if nx_map.len() < MAX_DNS_NX_GROUPS {
                    let mut set = HashSet::new();
                    set.insert(dns.qname.clone());
                    nx_map.insert(
                        key,
                        NxBucket {
                            total_queries: 1,
                            nxdomain_count: 1,
                            failed_subdomains: set,
                            first_frame: frame,
                            last_frame: frame,
                        },
                    );
                } else {
                    report.nx_truncated = true;
                }
            }
        }
    }

    // 4. Finalize NXDOMAIN bursts.
    for ((src_ip, parent), b) in nx_map {
        let denom = b.total_queries.max(b.nxdomain_count).max(1) as f32;
        let ratio = (b.nxdomain_count as f32 / denom).clamp(0.0, 1.0);
        let is_burst = (b.nxdomain_count >= 10 && b.failed_subdomains.len() >= 3)
            || (b.nxdomain_count >= 5 && ratio >= 0.6 && b.failed_subdomains.len() >= 3);
        if is_burst {
            let reason = format!(
                "NXDOMAIN 响应 {} 次（占比 {:.0}%，不同失败子域 {} 个）",
                b.nxdomain_count,
                ratio * 100.0,
                b.failed_subdomains.len()
            );
            report.nxdomain_bursts.push(NxdomainBurst {
                src_ip,
                parent_domain: parent,
                total_queries: b.total_queries,
                nxdomain_count: b.nxdomain_count,
                unique_failed_subdomains: b.failed_subdomains.len(),
                failure_ratio: ratio,
                first_frame: b.first_frame,
                last_frame: b.last_frame,
                reason,
            });
        }
    }
    report
        .nxdomain_bursts
        .sort_by_key(|a| std::cmp::Reverse(a.nxdomain_count));
    if report.nxdomain_bursts.len() > MAX_DNS_FINDINGS {
        report.nxdomain_bursts.truncate(MAX_DNS_FINDINGS);
        report.nx_truncated = true;
    }

    // 5. Finalize DGA candidates and Fast-Flux domains.
    for (domain, st) in domain_map {
        if let Some(label) = registered_label(&domain)
            && let Some((score, entropy, cr, dr, trans, reason)) =
                evaluate_dga_label(&domain, label)
        {
            report.dga_candidates.push(DgaCandidate {
                domain: domain.clone(),
                label: label.to_string(),
                score,
                entropy,
                consonant_ratio: cr,
                digit_ratio: dr,
                transitions: trans,
                query_count: st.query_count.max(1),
                first_frame: st.first_frame,
                reason,
            });
        }

        if st.min_ttl <= DNS_FAST_FLUX_TTL_SECS && st.ips.len() >= DNS_FAST_FLUX_MIN_IPS {
            let sample_ips: Vec<String> = st.ips.iter().take(12).map(|ip| ip.to_string()).collect();
            let reason = format!(
                "短 TTL ({}s) 且解析 IP 频繁抖动（{} 个 IP，{} 个子网）",
                st.min_ttl,
                st.ips.len(),
                st.subnets.len()
            );
            report.fast_flux_domains.push(FastFluxDomain {
                domain,
                min_ttl: st.min_ttl,
                max_ttl: st.max_ttl,
                distinct_ip_count: st.ips.len(),
                distinct_subnet_count: st.subnets.len(),
                sample_ips,
                answer_count: st.answer_count,
                first_frame: st.first_frame,
                last_frame: st.last_frame,
                reason,
            });
        }
    }

    report.dga_candidates.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.query_count.cmp(&a.query_count))
    });
    if report.dga_candidates.len() > MAX_DNS_FINDINGS {
        report.dga_candidates.truncate(MAX_DNS_FINDINGS);
        report.domains_truncated = true;
    }

    report
        .fast_flux_domains
        .sort_by_key(|a| std::cmp::Reverse(a.distinct_ip_count));
    if report.fast_flux_domains.len() > MAX_DNS_FINDINGS {
        report.fast_flux_domains.truncate(MAX_DNS_FINDINGS);
        report.domains_truncated = true;
    }

    report.doh_dot_endpoints = doh_map.into_values().collect();
    report
        .doh_dot_endpoints
        .sort_by_key(|a| std::cmp::Reverse(a.hit_count));

    report.truncated = report.domains_truncated || report.nx_truncated || report.doh_truncated;
    if report.domains_truncated {
        push_note_once(
            &mut report.notes,
            "DNS 跟踪域名数已达上限 (32768)，部分 DGA/Fast-Flux 结果已截断",
        );
    }
    if report.nx_truncated {
        push_note_once(
            &mut report.notes,
            "NXDOMAIN 聚合桶或结果列表已达上限，部分结果已截断",
        );
    }
    if report.doh_truncated {
        push_note_once(
            &mut report.notes,
            "DoH/DoT 端点记录已达上限 (256)，部分结果已截断",
        );
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_dns_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    #[test]
    fn parses_dns_response_with_compression_and_guards_loops() {
        let mut msg = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        msg.extend(encode_dns_name("flux.example.test"));
        msg.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE A, QCLASS IN
        msg.extend_from_slice(&[0xc0, 0x0c]); // pointer to offset 12
        msg.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A IN
        msg.extend_from_slice(&60u32.to_be_bytes()); // TTL 60
        msg.extend_from_slice(&4u16.to_be_bytes());
        msg.extend_from_slice(&[198, 51, 100, 7]);

        let parsed = parse_dns_wire(&msg).expect("valid dns");
        assert!(parsed.is_response);
        assert_eq!(parsed.qname, "flux.example.test");
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(parsed.answers[0].ttl, 60);
        assert_eq!(
            parsed.answers[0].ip,
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
        );

        // Pointer loop must return None cleanly.
        let looped = vec![
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c,
        ];
        assert!(parse_dns_wire(&looped).is_none());
    }

    #[test]
    fn flags_dga_candidate_and_skips_benign_labels() {
        assert!(evaluate_dga_label("www.example.com", "example").is_none());
        assert!(evaluate_dga_label("api.googleapis.com", "googleapis").is_none());
        let dga = evaluate_dga_label("x9k7m2q8p4z6w3r1.biz", "x9k7m2q8p4z6w3r1")
            .expect("should flag random label");
        assert!(dga.0 >= 0.58);
        assert!(dga.1 > 3.3);
    }

    #[test]
    fn canonicalizes_ipv4_mapped_ipv6_for_subnets_and_doh_lookup() {
        let v4: IpAddr = "198.51.100.7".parse().unwrap();
        let v4_mapped: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
        assert_eq!(ip_subnet_key(v4), ip_subnet_key(v4_mapped));
        assert_eq!(v4_mapped.to_canonical(), v4);

        let doh_v6_mapped: IpAddr = "::ffff:1.1.1.1".parse().unwrap();
        assert_eq!(
            doh_v6_mapped.to_canonical(),
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))
        );
    }
}
