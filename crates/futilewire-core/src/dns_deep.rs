//! Pure-Rust deep DNS forensics: NXDOMAIN bursts, DGA screening, DoH/DoT
//! detection, and Fast-Flux multi-IP churn with strict bounded memory caps.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, HashMap, HashSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::http::HttpTransaction;
use crate::model::{
    CaptureIndex, NO_STREAM, StreamSummary, TransportProto, proto, sanitize_terminal_inline,
};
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
/// Global estimated byte budget for DNS tracking maps (domains + NXDOMAIN buckets).
const MAX_DNS_TRACKED_BYTES: usize = 64 * 1024 * 1024;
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
    // United Kingdom / Ireland
    "ac.uk",
    "co.uk",
    "gov.uk",
    "ltd.uk",
    "me.uk",
    "mod.uk",
    "net.uk",
    "nhs.uk",
    "org.uk",
    "plc.uk",
    "police.uk",
    "sch.uk",
    // Greater China
    "ac.cn",
    "com.cn",
    "edu.cn",
    "gov.cn",
    "mil.cn",
    "net.cn",
    "org.cn",
    "com.hk",
    "edu.hk",
    "gov.hk",
    "net.hk",
    "org.hk",
    "com.mo",
    "edu.mo",
    "gov.mo",
    "net.mo",
    "org.mo",
    "com.tw",
    "edu.tw",
    "gov.tw",
    "idv.tw",
    "net.tw",
    "org.tw",
    // Japan / Korea
    "ac.jp",
    "co.jp",
    "ed.jp",
    "go.jp",
    "gr.jp",
    "lg.jp",
    "ne.jp",
    "or.jp",
    "ac.kr",
    "co.kr",
    "go.kr",
    "ne.kr",
    "or.kr",
    "re.kr",
    // Australia / New Zealand
    "asn.au",
    "com.au",
    "edu.au",
    "gov.au",
    "id.au",
    "net.au",
    "org.au",
    "ac.nz",
    "co.nz",
    "geek.nz",
    "govt.nz",
    "iwi.nz",
    "kiwi.nz",
    "maori.nz",
    "net.nz",
    "org.nz",
    "school.nz",
    // Latin America / Caribbean
    "com.br",
    "edu.br",
    "gov.br",
    "net.br",
    "org.br",
    "com.ar",
    "edu.ar",
    "gob.ar",
    "gov.ar",
    "net.ar",
    "org.ar",
    "com.mx",
    "edu.mx",
    "gob.mx",
    "net.mx",
    "org.mx",
    "com.co",
    "edu.co",
    "gov.co",
    "net.co",
    "org.co",
    "com.pe",
    "edu.pe",
    "gob.pe",
    "net.pe",
    "org.pe",
    "com.ve",
    "co.ve",
    "edu.ve",
    "gob.ve",
    "net.ve",
    "org.ve",
    "com.uy",
    "edu.uy",
    "gub.uy",
    "net.uy",
    "org.uy",
    "com.py",
    "edu.py",
    "gov.py",
    "net.py",
    "org.py",
    "com.bo",
    "edu.bo",
    "gob.bo",
    "net.bo",
    "org.bo",
    "com.ec",
    "edu.ec",
    "gob.ec",
    "net.ec",
    "org.ec",
    "com.gt",
    "edu.gt",
    "gob.gt",
    "net.gt",
    "org.gt",
    "com.sv",
    "edu.sv",
    "gob.sv",
    "net.sv",
    "org.sv",
    "com.hn",
    "edu.hn",
    "gob.hn",
    "net.hn",
    "org.hn",
    "com.ni",
    "edu.ni",
    "gob.ni",
    "net.ni",
    "org.ni",
    "com.pa",
    "edu.pa",
    "gob.pa",
    "net.pa",
    "org.pa",
    "com.do",
    "edu.do",
    "gob.do",
    "net.do",
    "org.do",
    "com.pr",
    "edu.pr",
    "gov.pr",
    "net.pr",
    "org.pr",
    "com.cu",
    "edu.cu",
    "gob.cu",
    "inf.cu",
    "net.cu",
    "org.cu",
    "com.jm",
    "edu.jm",
    "gov.jm",
    "net.jm",
    "org.jm",
    "co.tt",
    "com.tt",
    "edu.tt",
    "gov.tt",
    "net.tt",
    "org.tt",
    "com.bz",
    "edu.bz",
    "gov.bz",
    "net.bz",
    "org.bz",
    "co.ag",
    "com.ag",
    "edu.ag",
    "gov.ag",
    "net.ag",
    "org.ag",
    // Southeast Asia / South Asia / Middle East / Africa
    "com.sg",
    "edu.sg",
    "gov.sg",
    "net.sg",
    "org.sg",
    "com.my",
    "edu.my",
    "gov.my",
    "mil.my",
    "net.my",
    "org.my",
    "ac.tr",
    "com.tr",
    "edu.tr",
    "gov.tr",
    "k12.tr",
    "net.tr",
    "org.tr",
    "ac.in",
    "co.in",
    "edu.in",
    "gov.in",
    "net.in",
    "org.in",
    "res.in",
    "ac.th",
    "co.th",
    "go.th",
    "in.th",
    "mi.th",
    "net.th",
    "or.th",
    "com.vn",
    "edu.vn",
    "gov.vn",
    "int.vn",
    "net.vn",
    "org.vn",
    "ac.id",
    "co.id",
    "go.id",
    "mil.id",
    "net.id",
    "or.id",
    "sch.id",
    "web.id",
    "com.ph",
    "edu.ph",
    "gov.ph",
    "net.ph",
    "org.ph",
    "com.pk",
    "edu.pk",
    "gov.pk",
    "net.pk",
    "org.pk",
    "ac.bd",
    "com.bd",
    "edu.bd",
    "gov.bd",
    "net.bd",
    "org.bd",
    "com.lk",
    "edu.lk",
    "gov.lk",
    "net.lk",
    "org.lk",
    "com.np",
    "edu.np",
    "gov.np",
    "net.np",
    "org.np",
    "com.mm",
    "edu.mm",
    "gov.mm",
    "net.mm",
    "org.mm",
    "com.kh",
    "edu.kh",
    "gov.kh",
    "net.kh",
    "org.kh",
    "com.sa",
    "edu.sa",
    "gov.sa",
    "net.sa",
    "org.sa",
    "ac.ae",
    "co.ae",
    "gov.ae",
    "net.ae",
    "org.ae",
    "com.eg",
    "edu.eg",
    "gov.eg",
    "net.eg",
    "org.eg",
    "com.ng",
    "edu.ng",
    "gov.ng",
    "net.ng",
    "org.ng",
    "ac.za",
    "co.za",
    "edu.za",
    "gov.za",
    "net.za",
    "org.za",
    "web.za",
    "ac.ke",
    "co.ke",
    "go.ke",
    "or.ke",
    "ac.tz",
    "co.tz",
    "go.tz",
    "ac.ug",
    "co.ug",
    "go.ug",
    "co.zm",
    "com.zm",
    "ac.zw",
    "co.zw",
    "gov.zw",
    "org.zw",
    "ac.ma",
    "co.ma",
    "gov.ma",
    "net.ma",
    "org.ma",
    "com.gh",
    "edu.gh",
    "gov.gh",
    "org.gh",
    "com.et",
    "edu.et",
    "gov.et",
    "org.et",
    "com.sn",
    "edu.sn",
    "gov.sn",
    "org.sn",
    "co.ci",
    "com.ci",
    "net.ci",
    "org.ci",
    // Europe / Israel
    "ac.il",
    "co.il",
    "gov.il",
    "muni.il",
    "net.il",
    "org.il",
    "com.ua",
    "edu.ua",
    "gov.ua",
    "net.ua",
    "org.ua",
    "com.ru",
    "net.ru",
    "org.ru",
    "pp.ru",
    "com.pl",
    "net.pl",
    "org.pl",
    "com.ro",
    "org.ro",
    "com.gr",
    "edu.gr",
    "gov.gr",
    "net.gr",
    "org.gr",
    "com.pt",
    "edu.pt",
    "gov.pt",
    "net.pt",
    "org.pt",
    "com.es",
    "edu.es",
    "gob.es",
    "nom.es",
    "org.es",
    "com.it",
    "edu.it",
    "gov.it",
    "net.it",
    "org.it",
    "asso.fr",
    "com.fr",
    "nom.fr",
    "prd.fr",
    "tm.fr",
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
    #[serde(default)]
    pub read_errors: u64,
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

struct RawDnsRecord {
    owner: String,
    rtype: u16,
    ttl: u32,
    ip: Option<IpAddr>,
    cname: Option<String>,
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
    let mut name = String::with_capacity(64);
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
                if !name.is_empty() {
                    if name.len() + 1 > 255 {
                        return None;
                    }
                    name.push('.');
                }
                if name.len() + l > 255 {
                    return None;
                }
                let raw = &msg[pos + 1..pos + 1 + l];
                for &b in raw {
                    if b.is_ascii_graphic() && b != b'.' {
                        name.push(b.to_ascii_lowercase() as char);
                    } else {
                        return None;
                    }
                }
                pos += 1 + l;
            }
            _ => return None,
        }
    }
    let after = next_pos.unwrap_or(pos);
    Some((name, after))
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

    let mut records: Vec<RawDnsRecord> = Vec::new();
    let take_an = (ancount as usize).min(MAX_DNS_RECORDS_PER_SECTION);
    for _ in 0..take_an {
        if pos >= msg.len() {
            break;
        }
        let Some((owner, after_name)) = parse_dns_name_at(msg, pos) else {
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
        let mut cname = None;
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
            (5, _) => {
                if let Some((target, name_end)) = parse_dns_name_at(msg, rdata_start)
                    && name_end <= rdata_end
                    && !target.is_empty()
                {
                    cname = Some(target);
                }
            }
            _ => {}
        }
        records.push(RawDnsRecord {
            owner,
            rtype,
            ttl,
            ip,
            cname,
        });
        pos = rdata_end;
    }

    // Attribute address records only to the queried owner name and any CNAME
    // chain reachable from it; ignore unrelated/bailiwick-foreign answer owners.
    let mut answers = Vec::new();
    if is_response {
        let mut current = qname.clone();
        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(current.clone());
        for _ in 0..16 {
            let mut next_cname: Option<String> = None;
            for rec in &records {
                if rec.owner != current {
                    continue;
                }
                match rec.rtype {
                    1 | 28 => {
                        if let Some(ip) = rec.ip {
                            answers.push(ParsedDnsAnswer {
                                ttl: rec.ttl,
                                ip: Some(ip),
                            });
                        }
                    }
                    5 => {
                        if let Some(target) = &rec.cname
                            && next_cname.is_none()
                        {
                            next_cname = Some(target.clone());
                        }
                    }
                    _ => {}
                }
            }
            let Some(target) = next_cname else {
                break;
            };
            if !visited.insert(target.clone()) {
                break;
            }
            current = target;
        }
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

#[derive(Clone, Copy)]
struct DgaMetrics {
    score: f32,
    entropy: f32,
    consonant_ratio: f32,
    digit_ratio: f32,
    transitions: usize,
    label_len: usize,
}

fn score_dga_label(domain: &str, label: &str) -> Option<DgaMetrics> {
    let lower_cow: Cow<'_, str> = if label.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(label.to_ascii_lowercase())
    } else {
        Cow::Borrowed(label)
    };
    let lower: &str = &lower_cow;
    if lower.len() < 7 || BENIGN_SLD_ALLOWLIST.contains(&lower) {
        return None;
    }
    // Ignore punycode prefix as a raw entropy bias and skip reverse DNS arpa labels.
    if lower.starts_with("xn--") || domain.ends_with(".arpa") || domain.ends_with(".local") {
        return None;
    }
    let entropy = shannon_entropy_str(lower);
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
    let label_len = lower.len();
    let total = label_len.max(1) as f32;
    let letters = (vowels + consonants).max(1) as f32;
    let consonant_ratio = consonants as f32 / letters;
    let digit_ratio = digits as f32 / total;

    let mut score = 0.0f32;
    if entropy >= 3.3 {
        score += ((entropy - 3.0) / 1.5).clamp(0.0, 0.40);
    }
    if label_len >= 12 {
        score += ((label_len - 10) as f32 / 20.0).clamp(0.0, 0.25);
    }
    if consonant_ratio >= 0.78 {
        score += 0.20;
    }
    if digit_ratio >= 0.25 {
        score += 0.15;
    }
    if transitions >= 3 {
        score += 0.15;
    }

    let score = score.clamp(0.0, 1.0);
    if score >= 0.58 {
        Some(DgaMetrics {
            score,
            entropy,
            consonant_ratio,
            digit_ratio,
            transitions,
            label_len,
        })
    } else {
        None
    }
}

fn format_dga_reason(m: &DgaMetrics) -> String {
    let mut reason = String::new();
    let mut has_prev = false;
    let push_sep = |reason: &mut String, has_prev: &mut bool| {
        if *has_prev {
            reason.push('，');
        }
        *has_prev = true;
    };
    if m.entropy >= 3.3 {
        push_sep(&mut reason, &mut has_prev);
        let _ = write!(reason, "高熵 {:.2}", m.entropy);
    }
    if m.label_len >= 12 {
        push_sep(&mut reason, &mut has_prev);
        let _ = write!(reason, "长标签 {} 字符", m.label_len);
    }
    if m.consonant_ratio >= 0.78 {
        push_sep(&mut reason, &mut has_prev);
        let _ = write!(reason, "高辅音比 {:.0}%", m.consonant_ratio * 100.0);
    }
    if m.digit_ratio >= 0.25 {
        push_sep(&mut reason, &mut has_prev);
        let _ = write!(reason, "高数字比 {:.0}%", m.digit_ratio * 100.0);
    }
    if m.transitions >= 3 {
        push_sep(&mut reason, &mut has_prev);
        let _ = write!(reason, "字母数字切换 {} 次", m.transitions);
    }
    reason
}

#[cfg(test)]
fn evaluate_dga_label(domain: &str, label: &str) -> Option<(f32, f32, f32, f32, usize, String)> {
    let m = score_dga_label(domain, label)?;
    Some((
        m.score,
        m.entropy,
        m.consonant_ratio,
        m.digit_ratio,
        m.transitions,
        format_dga_reason(&m),
    ))
}

struct Ranked<T> {
    primary: u64,
    secondary: u64,
    item: T,
}

impl<T> PartialEq for Ranked<T> {
    fn eq(&self, other: &Self) -> bool {
        self.primary == other.primary && self.secondary == other.secondary
    }
}

impl<T> Eq for Ranked<T> {}

impl<T> PartialOrd for Ranked<T> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<T> Ord for Ranked<T> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.primary
            .cmp(&other.primary)
            .then_with(|| self.secondary.cmp(&other.secondary))
    }
}

fn topk_accepts<T>(
    heap: &BinaryHeap<Reverse<Ranked<T>>>,
    limit: usize,
    primary: u64,
    secondary: u64,
) -> bool {
    if limit == 0 {
        return false;
    }
    if heap.len() < limit {
        return true;
    }
    match heap.peek() {
        Some(Reverse(worst)) => (primary, secondary) > (worst.primary, worst.secondary),
        None => true,
    }
}

fn topk_push<T>(
    heap: &mut BinaryHeap<Reverse<Ranked<T>>>,
    limit: usize,
    primary: u64,
    secondary: u64,
    item: T,
) {
    if limit == 0 {
        return;
    }
    if heap.len() < limit {
        heap.push(Reverse(Ranked {
            primary,
            secondary,
            item,
        }));
        return;
    }
    let should_replace = heap
        .peek()
        .is_none_or(|Reverse(worst)| (primary, secondary) > (worst.primary, worst.secondary));
    if should_replace {
        heap.pop();
        heap.push(Reverse(Ranked {
            primary,
            secondary,
            item,
        }));
    }
}

fn score_key(score: f32) -> u64 {
    if score.is_finite() && score > 0.0 {
        u64::from(score.to_bits())
    } else {
        0
    }
}

fn lookup_stream(index: &CaptureIndex, id: u32) -> Option<&StreamSummary> {
    if let Some(s) = index.streams.get(id as usize)
        && s.id == id
    {
        return Some(s);
    }
    index.streams.iter().find(|s| s.id == id)
}

fn endpoint_host(endpoint: &str) -> String {
    if let Some(rest) = endpoint.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
    } else if let Some((host, _port)) = endpoint.rsplit_once(':')
        && host.parse::<Ipv4Addr>().is_ok()
    {
        return host.to_string();
    }
    endpoint.to_string()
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
    let mut tracked_bytes = 0usize;
    let mut cancelled = false;

    let known_doh_ips: HashSet<IpAddr> = KNOWN_DOH_IPS
        .iter()
        .filter_map(|s| s.parse::<IpAddr>().ok().map(|ip| ip.to_canonical()))
        .collect();

    // 1. Detect DoT / known DoH SNI/IP from indexed streams and sparse packet metadata.
    for stream in &index.streams {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            cancelled = true;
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
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            cancelled = true;
            break;
        }
        if let Some(ref sni) = meta.tls_sni {
            let sl = sni.trim().trim_end_matches('.').to_ascii_lowercase();
            if KNOWN_DOH_SNIS.contains(&sl.as_str()) {
                let pkt_usize = pkt_idx as usize;
                let sid = index
                    .packets
                    .get(pkt_usize)
                    .map(|p| p.stream_id)
                    .filter(|&id| id != NO_STREAM);
                let (src, dst, dst_port) = if let Some(id) = sid
                    && let Some(stream) = lookup_stream(index, id)
                {
                    let b2a = index.packet_is_b2a_fast(pkt_usize);
                    let (src_ip, dst_ip, dst_port) = if b2a {
                        (stream.dst_ip, stream.src_ip, stream.src_port)
                    } else {
                        (stream.src_ip, stream.dst_ip, stream.dst_port)
                    };
                    (
                        src_ip.to_canonical().to_string(),
                        dst_ip.to_canonical().to_string(),
                        dst_port,
                    )
                } else {
                    let (src, dst) = index.packet_endpoints_fast(pkt_usize);
                    (endpoint_host(&src), endpoint_host(&dst), 443)
                };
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
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            cancelled = true;
            break;
        }
        let pl = txn.path.to_ascii_lowercase();
        let req_ct = txn.req_content_type.to_ascii_lowercase();
        let resp_ct = txn.content_type.to_ascii_lowercase();
        let is_doh = pl.contains("/dns-query")
            || req_ct.contains("application/dns-message")
            || resp_ct.contains("application/dns-message")
            || resp_ct.contains("application/dns-json");
        if is_doh {
            let stream = lookup_stream(index, txn.stream_id);
            let src = stream
                .map(|s| s.src_ip.to_canonical().to_string())
                .unwrap_or_default();
            let dst = stream
                .map(|s| s.dst_ip.to_canonical().to_string())
                .unwrap_or_default();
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

    // 3. Stream DNS packets from disk (single verified read-only handle).
    let mut file = if cancelled {
        None
    } else {
        match index.open_verified_capture_file() {
            Ok(f) => Some(f),
            Err(_) => {
                report.read_errors = report.read_errors.saturating_add(1);
                report.truncated = true;
                push_note_once(
                    &mut report.notes,
                    "无法打开抓包文件以解析 DNS 报文，仅保留流/TLS/HTTP 元数据检测结果",
                );
                None
            }
        }
    };
    let mut scratch = Vec::new();
    for (idx, rec) in index.packets.iter().enumerate() {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            cancelled = true;
            break;
        }
        if rec.proto_flags & proto::DNS == 0 {
            continue;
        }
        let Some(ref mut f) = file else {
            break;
        };
        if index.read_packet_bytes_into(f, idx, &mut scratch).is_err() {
            report.read_errors = report.read_errors.saturating_add(1);
            report.truncated = true;
            continue;
        }
        let pkt_idx_u32 = idx as u32;
        let normalized = index.normalize_btsnoop_bytes(idx, rec, scratch.as_slice());
        let mut parsed_pkt = parse_packet(normalized.as_ref(), rec.link_type);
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
            parsed_pkt.l4_payload(normalized.as_ref())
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
            } else if domain_map.len() < MAX_DNS_TRACKED_DOMAINS
                && tracked_bytes.saturating_add(dns.qname.len().saturating_add(128))
                    <= MAX_DNS_TRACKED_BYTES
            {
                tracked_bytes = tracked_bytes.saturating_add(dns.qname.len().saturating_add(128));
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
            if !dns.is_response {
                let parent = parent_domain(&dns.qname);
                let key = (src_ip.clone(), parent);
                if let Some(b) = nx_map.get_mut(&key) {
                    b.total_queries = b.total_queries.saturating_add(1);
                    b.last_frame = b.last_frame.max(frame);
                } else if nx_map.len() < MAX_DNS_NX_GROUPS {
                    let cost = key.0.len().saturating_add(key.1.len()).saturating_add(192);
                    if tracked_bytes.saturating_add(cost) <= MAX_DNS_TRACKED_BYTES {
                        tracked_bytes = tracked_bytes.saturating_add(cost);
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
                } else {
                    report.nx_truncated = true;
                }
            } else if dns.rcode == 3 {
                report.total_nxdomain = report.total_nxdomain.saturating_add(1);
                let parent = parent_domain(&dns.qname);
                let key = (dst_ip.clone(), parent);
                if let Some(b) = nx_map.get_mut(&key) {
                    b.nxdomain_count = b.nxdomain_count.saturating_add(1);
                    b.last_frame = b.last_frame.max(frame);
                    if !b.failed_subdomains.contains(&dns.qname)
                        && b.failed_subdomains.len() < MAX_DNS_SUBDOMAINS_PER_GROUP
                    {
                        let cost = dns.qname.len().saturating_add(48);
                        if tracked_bytes.saturating_add(cost) <= MAX_DNS_TRACKED_BYTES {
                            tracked_bytes = tracked_bytes.saturating_add(cost);
                            b.failed_subdomains.insert(dns.qname.clone());
                        } else {
                            report.nx_truncated = true;
                        }
                    } else if !b.failed_subdomains.contains(&dns.qname) {
                        report.nx_truncated = true;
                    }
                } else if nx_map.len() < MAX_DNS_NX_GROUPS {
                    let cost = key
                        .0
                        .len()
                        .saturating_add(key.1.len())
                        .saturating_add(dns.qname.len())
                        .saturating_add(240);
                    if tracked_bytes.saturating_add(cost) <= MAX_DNS_TRACKED_BYTES {
                        tracked_bytes = tracked_bytes.saturating_add(cost);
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
                } else {
                    report.nx_truncated = true;
                }
            }
        }
    }

    // 4. Finalize NXDOMAIN bursts with a bounded Top-K heap.
    let mut nx_heap: BinaryHeap<Reverse<Ranked<NxdomainBurst>>> = BinaryHeap::new();
    for ((src_ip, parent), b) in nx_map {
        let denom = b.total_queries.max(b.nxdomain_count).max(1) as f32;
        let ratio = (b.nxdomain_count as f32 / denom).clamp(0.0, 1.0);
        let is_burst = (b.nxdomain_count >= 10 && b.failed_subdomains.len() >= 3)
            || (b.nxdomain_count >= 5 && ratio >= 0.6 && b.failed_subdomains.len() >= 3);
        if is_burst {
            let primary = b.nxdomain_count;
            let accepted = topk_accepts(&nx_heap, MAX_DNS_FINDINGS, primary, 0);
            if nx_heap.len() >= MAX_DNS_FINDINGS {
                report.nx_truncated = true;
            }
            if accepted {
                let reason = format!(
                    "NXDOMAIN 响应 {} 次（占比 {:.0}%，不同失败子域 {} 个）",
                    b.nxdomain_count,
                    ratio * 100.0,
                    b.failed_subdomains.len()
                );
                let item = NxdomainBurst {
                    src_ip,
                    parent_domain: parent,
                    total_queries: b.total_queries,
                    nxdomain_count: b.nxdomain_count,
                    unique_failed_subdomains: b.failed_subdomains.len(),
                    failure_ratio: ratio,
                    first_frame: b.first_frame,
                    last_frame: b.last_frame,
                    reason,
                };
                topk_push(&mut nx_heap, MAX_DNS_FINDINGS, primary, 0, item);
            }
        }
    }
    report.nxdomain_bursts = nx_heap
        .into_iter()
        .map(|Reverse(ranked)| ranked.item)
        .collect();
    report
        .nxdomain_bursts
        .sort_by_key(|a| Reverse(a.nxdomain_count));

    // 5. Finalize DGA candidates and Fast-Flux domains with bounded Top-K heaps.
    let mut dga_heap: BinaryHeap<Reverse<Ranked<DgaCandidate>>> = BinaryHeap::new();
    let mut ff_heap: BinaryHeap<Reverse<Ranked<FastFluxDomain>>> = BinaryHeap::new();
    for (domain, st) in domain_map {
        if let Some(label) = registered_label(&domain)
            && let Some(metrics) = score_dga_label(&domain, label)
        {
            let query_count = st.query_count.max(1);
            let primary = score_key(metrics.score);
            let accepted = topk_accepts(&dga_heap, MAX_DNS_FINDINGS, primary, query_count);
            if dga_heap.len() >= MAX_DNS_FINDINGS {
                report.domains_truncated = true;
            }
            if accepted {
                let item = DgaCandidate {
                    domain: domain.clone(),
                    label: label.to_string(),
                    score: metrics.score,
                    entropy: metrics.entropy,
                    consonant_ratio: metrics.consonant_ratio,
                    digit_ratio: metrics.digit_ratio,
                    transitions: metrics.transitions,
                    query_count,
                    first_frame: st.first_frame,
                    reason: format_dga_reason(&metrics),
                };
                topk_push(&mut dga_heap, MAX_DNS_FINDINGS, primary, query_count, item);
            }
        }

        if st.min_ttl <= DNS_FAST_FLUX_TTL_SECS && st.ips.len() >= DNS_FAST_FLUX_MIN_IPS {
            let primary = st.ips.len() as u64;
            let accepted = topk_accepts(&ff_heap, MAX_DNS_FINDINGS, primary, 0);
            if ff_heap.len() >= MAX_DNS_FINDINGS {
                report.domains_truncated = true;
            }
            if accepted {
                let sample_ips: Vec<String> =
                    st.ips.iter().take(12).map(|ip| ip.to_string()).collect();
                let reason = format!(
                    "短 TTL ({}s) 且解析 IP 频繁抖动（{} 个 IP，{} 个子网）",
                    st.min_ttl,
                    st.ips.len(),
                    st.subnets.len()
                );
                let item = FastFluxDomain {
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
                };
                topk_push(&mut ff_heap, MAX_DNS_FINDINGS, primary, 0, item);
            }
        }
    }

    report.dga_candidates = dga_heap
        .into_iter()
        .map(|Reverse(ranked)| ranked.item)
        .collect();
    report.dga_candidates.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.query_count.cmp(&a.query_count))
    });

    report.fast_flux_domains = ff_heap
        .into_iter()
        .map(|Reverse(ranked)| ranked.item)
        .collect();
    report
        .fast_flux_domains
        .sort_by_key(|a| Reverse(a.distinct_ip_count));

    report.doh_dot_endpoints = doh_map.into_values().collect();
    report
        .doh_dot_endpoints
        .sort_by_key(|a| Reverse(a.hit_count));

    report.truncated |= cancelled
        || report.domains_truncated
        || report.nx_truncated
        || report.doh_truncated
        || report.read_errors > 0;
    if cancelled {
        push_note_once(&mut report.notes, "分析已取消，返回部分结果。");
    }
    if report.read_errors > 0 {
        let msg = format!(
            "DNS 报文读取过程中发生 {} 次 I/O 错误，结果可能不完整。",
            report.read_errors
        );
        push_note_once(&mut report.notes, &msg);
    }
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
