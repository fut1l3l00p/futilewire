//! CTF specialty analyzers: SQL boolean/time blind injection recovery,
//! DNS covert channel extraction, ICMP covert channel extraction, and
//! USB HID keyboard & mouse trajectory decoding.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::decode::{
    base32_decode_lenient, base64_decode_lenient, hex_decode_lenient, url_decode_bytes,
};
use crate::http::HttpTransaction;
use crate::model::{CaptureIndex, TransportProto, proto};
use crate::protocols::{parse_dns_qname, parse_packet};

pub const MAX_DNS_ENTRIES: usize = 16_000;
pub const MAX_DNS_CONCAT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_ICMP_SAMPLES: usize = 20_000;
pub const MAX_ICMP_SAMPLE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ICMP_CONCAT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_USB_REPORTS: usize = 200_000;
pub const MAX_USB_SCANNED_PACKETS: usize = 1_000_000;
pub const MAX_USB_MOUSE_POINTS: usize = 200_000;
pub const MAX_USB_KBD_BYTES: usize = 1024 * 1024;
pub const MAX_USB_ENDPOINTS: usize = 1024;
pub const MAX_SQL_BLIND_PROBES: usize = 50_000;
pub const MAX_SQL_BLIND_GROUPS: usize = 2_048;

// ---------------------------------------------------------------------------
// 1. SQL Blind Injection Recovery
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SqlBlindChar {
    pub position: usize,
    pub value: u8,
    pub ch: String,
    pub operator: String,
    pub confidence: String,
    pub frame_number: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SqlBlindResult {
    pub host: String,
    pub path: String,
    pub method: String,
    /// `"boolean"` or `"time"`.
    pub kind: String,
    pub true_baseline: String,
    pub recovered: String,
    pub positions: Vec<SqlBlindChar>,
    pub probe_count: usize,
    pub notes: Vec<String>,
    /// Global stream ID of the first matching HTTP transaction (if known).
    #[serde(default)]
    pub stream_id: Option<u32>,
    /// 1-based packet frame number of the first matching request (if known).
    #[serde(default)]
    pub first_frame: Option<u32>,
}

struct BlindProbe {
    pos: usize,
    op: String,
    val: u8,
    resp_len: usize,
    /// `None` when request/response timestamps are unavailable (unknown delay, not zero).
    delta_us: Option<i64>,
    is_time_based: bool,
    stream_id: u32,
    frame_number: Option<u32>,
}

fn parse_blind_predicate(raw_text: &str) -> Option<(String, usize, String, u8, bool)> {
    static ASCII_SUBSTR_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static CHAR_SUBSTR_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let ascii_re = ASCII_SUBSTR_RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:ascii|ord|unicode)\s*\(\s*(?:substr|substring|mid)\s*\((.+),\s*(\d+)\s*,\s*1\s*\)\s*\)\s*(>=|<=|!=|<>|==|=|>|<)\s*(\d{1,3})",
        )
        .ok()
    });
    let char_re = CHAR_SUBSTR_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:substr|substring|mid)\s*\((.+),\s*(\d+)\s*,\s*1\s*\)\s*(>=|<=|!=|<>|==|=|>|<|like)\s*(?:'([^']{1,4})'|"([^"]{1,4})"|0x([0-9a-fA-F]{2}))"#,
        )
        .ok()
    });

    let mut decoded = raw_text.to_string();
    for _ in 0..3 {
        let next_b = url_decode_bytes(decoded.as_bytes());
        let next = String::from_utf8_lossy(&next_b).into_owned();
        if next == decoded {
            break;
        }
        decoded = next;
    }
    let lower = decoded.to_ascii_lowercase();
    let is_time = lower.contains("sleep(")
        || lower.contains("pg_sleep(")
        || lower.contains("benchmark(")
        || lower.contains("waitfor delay");

    if let Some(cap) = ascii_re.as_ref().and_then(|re| re.captures(&decoded)) {
        let expr = cap.get(1)?.as_str().trim().to_string();
        let pos = cap.get(2)?.as_str().parse::<usize>().ok()?;
        let op = cap.get(3)?.as_str().to_string();
        let val = cap.get(4)?.as_str().parse::<u16>().ok()?;
        if val <= 127 {
            return Some((expr, pos, op, val as u8, is_time));
        }
    }
    if let Some(cap) = char_re.as_ref().and_then(|re| re.captures(&decoded)) {
        let expr = cap.get(1)?.as_str().trim().to_string();
        let pos = cap.get(2)?.as_str().parse::<usize>().ok()?;
        let op = cap.get(3)?.as_str().to_ascii_lowercase();
        let ch_val = if let Some(m) = cap.get(4).or_else(|| cap.get(5)) {
            let s = m.as_str().trim_matches('%');
            s.as_bytes().first().copied()?
        } else {
            let hx = cap.get(6)?;
            u8::from_str_radix(hx.as_str(), 16).ok()?
        };
        if ch_val <= 127 {
            return Some((expr, pos, op, ch_val, is_time));
        }
    }
    None
}

fn packet_delta_us(
    index: &CaptureIndex,
    req_frame: Option<u32>,
    resp_frame: Option<u32>,
) -> Option<i64> {
    let (Some(rq), Some(rs)) = (req_frame, resp_frame) else {
        return None;
    };
    let (Some(p_req), Some(p_resp)) = (
        index.packets.get(rq as usize),
        index.packets.get(rs as usize),
    ) else {
        return None;
    };
    if !index.packet_has_timestamp(rq as usize) || !index.packet_has_timestamp(rs as usize) {
        return None;
    }
    Some(p_resp.ts_rel_us.saturating_sub(p_req.ts_rel_us).max(0))
}

fn infer_char_for_position(preds: &[(&BlindProbe, Option<bool>)]) -> Option<SqlBlindChar> {
    if preds.is_empty() {
        return None;
    }
    let pos = preds[0].0.pos;
    let last_frame = preds.last().and_then(|(p, _)| p.frame_number);

    // 1. Direct equality hit (`= val` evaluated true).
    if let Some((p, _)) = preds.iter().rev().find(|(p, is_true)| {
        matches!(*is_true, Some(true)) && matches!(p.op.as_str(), "=" | "==" | "like")
    }) {
        return Some(SqlBlindChar {
            position: pos,
            value: p.val,
            ch: display_byte(p.val),
            operator: p.op.clone(),
            confidence: "exact".to_string(),
            frame_number: p.frame_number,
        });
    }

    // 2. Narrow `[lo, hi]` interval from binary search predicates.
    // Unknown (`None`) evaluations contribute no constraint, never a fabricated `false`.
    let mut lo: i32 = 1;
    let mut hi: i32 = 127;
    let mut saw_known = false;
    for (p, is_true) in preds {
        let Some(truth) = *is_true else {
            continue;
        };
        saw_known = true;
        let v = p.val as i32;
        match (p.op.as_str(), truth) {
            (">", true) => lo = lo.max(v + 1),
            (">", false) => hi = hi.min(v),
            (">=", true) => lo = lo.max(v),
            (">=", false) => hi = hi.min(v - 1),
            ("<", true) => hi = hi.min(v - 1),
            ("<", false) => lo = lo.max(v),
            ("<=", true) => hi = hi.min(v),
            ("<=", false) => lo = lo.max(v + 1),
            ("!=", false) | ("<>", false) => {
                lo = lo.max(v);
                hi = hi.min(v);
            }
            _ => {}
        }
    }
    if saw_known && lo == hi && (1..=127).contains(&lo) {
        let b = lo as u8;
        return Some(SqlBlindChar {
            position: pos,
            value: b,
            ch: display_byte(b),
            operator: "interval".to_string(),
            confidence: "exact".to_string(),
            frame_number: last_frame,
        });
    }
    if saw_known && lo < hi && hi - lo <= 2 && (32..=126).contains(&lo) {
        let b = lo as u8;
        return Some(SqlBlindChar {
            position: pos,
            value: b,
            ch: display_byte(b),
            operator: format!("[{lo},{hi}]"),
            confidence: "narrow".to_string(),
            frame_number: last_frame,
        });
    }
    // Fallback: last true `>` + 1 or last true `>=` when binary search terminated on upper bound.
    if let Some((p, _)) = preds
        .iter()
        .rev()
        .find(|(p, is_true)| matches!(*is_true, Some(true)) && matches!(p.op.as_str(), ">" | ">="))
    {
        let b = if p.op == ">" {
            p.val.saturating_add(1)
        } else {
            p.val
        };
        if (32..=126).contains(&b) {
            return Some(SqlBlindChar {
                position: pos,
                value: b,
                ch: display_byte(b),
                operator: p.op.clone(),
                confidence: "approx".to_string(),
                frame_number: p.frame_number,
            });
        }
    }
    None
}

fn display_byte(b: u8) -> String {
    if (32..=126).contains(&b) {
        (b as char).to_string()
    } else {
        format!("\\x{b:02x}")
    }
}

fn ascii_contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
}

fn sql_blind_byte_prefilter(parts: &[&[u8]]) -> bool {
    const NEEDLES: &[&[u8]] = &[
        b"substr",
        b"substring",
        b"mid",
        b"ascii",
        b"ord",
        b"like",
        b"sleep",
    ];
    parts
        .iter()
        .any(|part| NEEDLES.iter().any(|needle| ascii_contains_ci(part, needle)))
}

/// Detect and recover SQL boolean-based and time-based blind injection strings.
pub fn analyze_sql_blind(index: &CaptureIndex, txns: &[HttpTransaction]) -> Vec<SqlBlindResult> {
    analyze_sql_blind_cancellable(index, txns, None)
}

/// Cancellable variant of [`analyze_sql_blind`].
pub fn analyze_sql_blind_cancellable(
    index: &CaptureIndex,
    txns: &[HttpTransaction],
    cancel: Option<&AtomicBool>,
) -> Vec<SqlBlindResult> {
    let mut groups: BTreeMap<(String, String, String, String), Vec<BlindProbe>> = BTreeMap::new();
    let mut total_probes = 0usize;

    for txn in txns {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Vec::new();
        }
        if total_probes >= MAX_SQL_BLIND_PROBES {
            break;
        }
        if !sql_blind_byte_prefilter(&[
            txn.path.as_bytes(),
            txn.query.as_bytes(),
            txn.req_body.as_slice(),
        ]) {
            continue;
        }
        let body_text = if txn.req_body.is_empty() {
            String::new()
        } else {
            String::from_utf8_lossy(&txn.req_body).into_owned()
        };
        let combined = format!("{} {} {}", txn.path, txn.query, body_text);
        let Some((expr, pos, op, val, is_time)) = parse_blind_predicate(&combined) else {
            continue;
        };
        let key = (txn.host.clone(), txn.path.clone(), txn.method.clone(), expr);
        if !groups.contains_key(&key) && groups.len() >= MAX_SQL_BLIND_GROUPS {
            continue;
        }
        groups.entry(key).or_default().push(BlindProbe {
            pos,
            op,
            val,
            resp_len: txn.resp_body.len(),
            delta_us: packet_delta_us(index, txn.request_frame, txn.response_frame),
            is_time_based: is_time,
            stream_id: txn.stream_id,
            frame_number: txn.request_frame.map(|f| f.saturating_add(1)),
        });
        total_probes += 1;
    }

    let mut results = Vec::new();
    for ((host, path, method, expr), probes) in groups {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Vec::new();
        }
        if probes.len() < 3 {
            continue;
        }
        let time_count = probes.iter().filter(|p| p.is_time_based).count();
        let is_time = time_count * 2 >= probes.len();
        let mut notes = vec![format!("表达式：{expr}")];

        let (kind, baseline_desc, evaluated): (&str, String, Vec<(&BlindProbe, Option<bool>)>) =
            if is_time {
                let mut deltas: Vec<i64> = probes.iter().filter_map(|p| p.delta_us).collect();
                deltas.sort_unstable();
                let Some(&min_d) = deltas.first() else {
                    notes.push(
                        "缺少可用的请求/响应时间戳，无法区分时间盲注真假；结果保留位置空洞"
                            .to_string(),
                    );
                    continue;
                };
                let max_d = deltas.last().copied().unwrap_or(min_d);
                let clear_gap = max_d.saturating_sub(min_d) >= 150_000
                    && max_d >= min_d.saturating_mul(3).max(150_000);
                let floor_us = if clear_gap { 150_000 } else { 400_000 };
                let thresh = (min_d + (max_d - min_d) / 2).max(floor_us);
                if thresh < 400_000 {
                    notes.push("低延迟阈值（<400ms），结果可能受网络抖动影响".to_string());
                }
                if probes.iter().any(|p| p.delta_us.is_none()) {
                    notes.push("部分探针缺少时间戳，对应位置保留为空洞".to_string());
                }
                let eval: Vec<(&BlindProbe, Option<bool>)> = probes
                    .iter()
                    .map(|p| (p, p.delta_us.map(|d| d >= thresh)))
                    .collect();
                ("time", format!("延迟 >= {} ms", thresh / 1000), eval)
            } else {
                // Cluster response lengths to determine true vs false.
                let mut len_counts: BTreeMap<usize, usize> = BTreeMap::new();
                for p in &probes {
                    *len_counts.entry(p.resp_len).or_insert(0) += 1;
                }
                let min_len = len_counts.keys().next().copied().unwrap_or(0);
                let max_len = len_counts.keys().next_back().copied().unwrap_or(0);
                if max_len == min_len {
                    notes.push("所有响应长度相同，无法自动区分真假".to_string());
                    continue;
                }
                let mid = min_len + (max_len - min_len) / 2;
                let low_count: usize = probes.iter().filter(|p| p.resp_len <= mid).count();
                let high_count: usize = probes.len() - low_count;
                // In typical equality probing, false responses outnumber true responses.
                // In binary search, counts are balanced — prefer longer body (true page content).
                let eq_probes = probes
                    .iter()
                    .filter(|p| matches!(p.op.as_str(), "=" | "==" | "like"))
                    .count();
                let true_is_high = if eq_probes * 2 >= probes.len() {
                    high_count <= low_count
                } else {
                    true
                };
                let eval: Vec<(&BlindProbe, Option<bool>)> = probes
                    .iter()
                    .map(|p| {
                        let is_high = p.resp_len > mid;
                        (p, Some(is_high == true_is_high))
                    })
                    .collect();
                let desc = if true_is_high {
                    format!("响应长度 > {mid} B (最高 {max_len} B)")
                } else {
                    format!("响应长度 <= {mid} B (最低 {min_len} B)")
                };
                ("boolean", desc, eval)
            };

        let mut by_pos: BTreeMap<usize, Vec<(&BlindProbe, Option<bool>)>> = BTreeMap::new();
        for (p, is_true) in evaluated {
            by_pos.entry(p.pos).or_default().push((p, is_true));
        }

        let mut positions = Vec::new();
        for (_, preds) in by_pos {
            if let Some(ch) = infer_char_for_position(&preds) {
                positions.push(ch);
            }
        }
        positions.sort_by_key(|c| c.position);

        // Preserve position holes with `?` and distinguish approximate characters from
        // confirmed exact/narrow ones instead of compacting the string and losing gaps.
        let max_pos = positions.iter().map(|c| c.position).max().unwrap_or(0);
        let mut recovered = String::new();
        let mut approx_positions = Vec::new();
        for pos in 1..=max_pos {
            if let Some(ch) = positions.iter().find(|c| c.position == pos) {
                if (32..=126).contains(&ch.value) && ch.confidence != "approx" {
                    recovered.push(ch.value as char);
                } else {
                    recovered.push('?');
                    if ch.confidence == "approx" {
                        approx_positions.push(format!("{pos}≈{}", display_byte(ch.value)));
                    }
                }
            } else {
                recovered.push('?');
            }
        }
        if !approx_positions.is_empty() {
            notes.push(format!(
                "近似推断位置（非确定字符，已用 ? 占位）：{}",
                approx_positions.join(", ")
            ));
        }
        if !positions.is_empty() {
            let stream_id = probes.first().map(|p| p.stream_id);
            let first_frame = probes
                .iter()
                .filter_map(|p| p.frame_number)
                .min()
                .or_else(|| positions.first().and_then(|c| c.frame_number));
            results.push(SqlBlindResult {
                host,
                path,
                method,
                kind: kind.to_string(),
                true_baseline: baseline_desc,
                recovered,
                positions,
                probe_count: probes.len(),
                notes,
                stream_id,
                first_frame,
            });
        }
    }

    results.sort_by_key(|a| std::cmp::Reverse(a.recovered.len()));
    results
}

// ---------------------------------------------------------------------------
// 2. DNS Covert Channel
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsCovertChannel {
    pub base_domain: String,
    pub query_count: usize,
    pub unique_labels: usize,
    pub avg_entropy: f32,
    pub encoding_guess: String,
    pub raw_concat: String,
    pub decoded_preview: String,
    pub detected_mime: Option<String>,
    pub first_frame: Option<u32>,
    #[serde(default)]
    pub alt_candidates: Vec<String>,
    #[serde(default)]
    pub payload_truncated: bool,
    /// Full bounded concatenated subdomain bytes (up to `MAX_DNS_CONCAT_BYTES`).
    #[serde(skip)]
    pub raw_bytes: Vec<u8>,
}

fn shannon_entropy_str(s: &str) -> f32 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f32;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f32 / n;
            -p * p.log2()
        })
        .sum()
}

fn parse_dns_query_qname(transport: Option<TransportProto>, l4_payload: &[u8]) -> Option<String> {
    let msg = if transport == Some(TransportProto::Tcp) {
        if l4_payload.len() < 15 {
            return None;
        }
        let msg_len = u16::from_be_bytes([l4_payload[0], l4_payload[1]]) as usize;
        let end = 2usize.checked_add(msg_len)?.min(l4_payload.len());
        &l4_payload[2..end]
    } else {
        l4_payload
    };
    if msg.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    // Only queries (QR == 0); never include DNS responses (QR == 1).
    if (flags & 0x8000) != 0 {
        return None;
    }
    parse_dns_qname(msg).map(|(qname, _)| qname)
}

fn is_plausible_decoded(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if infer::get(bytes).is_some()
        || (bytes.len() >= 2 && bytes[0] == 0x78 && matches!(bytes[1], 0x01 | 0x5e | 0x9c | 0xda))
        || (bytes.len() >= 4 && &bytes[..4] == b"\x28\xb5\x2f\xfd")
    {
        return true;
    }
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut total = 0usize;
    let mut printable = 0usize;
    for ch in s.chars() {
        total += 1;
        if !ch.is_control() || matches!(ch, '\n' | '\r' | '\t') {
            printable += 1;
        }
    }
    total > 0 && printable * 20 >= total * 17
}

fn try_decode_covert_with_alts(concat: &str) -> (&'static str, Vec<u8>, Vec<String>) {
    let cleaned: String = concat
        .trim_end_matches('\0')
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '.')
        .collect();
    let bytes = cleaned.as_bytes();
    let mut alts = Vec::new();

    let hex_syntax = bytes.len() >= 8
        && bytes.len().is_multiple_of(2)
        && bytes.iter().all(|b| b.is_ascii_hexdigit());
    let b32_has_padding = cleaned.ends_with('=');
    let b32_has_digit = bytes.iter().any(|b| matches!(b, b'2'..=b'7'));
    let b32_syntax = bytes.len() >= 16
        && bytes
            .iter()
            .all(|b| matches!(b.to_ascii_uppercase(), b'A'..=b'Z' | b'2'..=b'7' | b'='))
        && (b32_has_padding || (bytes.len().is_multiple_of(8) && b32_has_digit));
    let b64_syntax = bytes.len() >= 12
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'='));

    // Decode in priority order, only attempting lower-priority encodings when needed.
    if hex_syntax && let Ok(decoded) = hex_decode_lenient(bytes) {
        if is_plausible_decoded(&decoded) {
            return ("hex", decoded, alts);
        }
        // Decoded hex is neither known file magic nor readable UTF-8; keep it as an alternative
        // so ASCII hex-looking words like "deadbeefcafebabe" stay `raw` unless another encoding fits.
        alts.push(format!("hex: {}", bytes_preview(&decoded)));
    }
    if b32_syntax
        && let Ok(decoded) = base32_decode_lenient(bytes)
        && is_plausible_decoded(&decoded)
    {
        return ("base32", decoded, alts);
    }
    if b64_syntax
        && let Ok(decoded) = base64_decode_lenient(bytes)
        && is_plausible_decoded(&decoded)
    {
        return ("base64", decoded, alts);
    }
    ("raw", cleaned.into_bytes(), alts)
}

fn bytes_preview(data: &[u8]) -> String {
    let shown = data.len().min(200);
    let printable = data[..shown]
        .iter()
        .filter(|&&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        .count();
    if shown > 0 && printable * 10 >= shown * 7 {
        String::from_utf8_lossy(&data[..shown]).replace(['\r', '\n'], " ")
    } else {
        hex::encode(&data[..shown.min(64)])
    }
}

/// Bounded DNS covert-channel analysis report with explicit I/O diagnostics.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DnsCovertReport {
    pub channels: Vec<DnsCovertChannel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_error: Option<String>,
    #[serde(default)]
    pub read_errors: u64,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl DnsCovertReport {
    fn diagnostic_channel(&self) -> Option<DnsCovertChannel> {
        let mut notes = self.notes.clone();
        if self.io_error.is_none() && self.read_errors == 0 {
            return None;
        }
        let mut text = String::new();
        if let Some(err) = &self.io_error {
            text.push_str(&format!("无法打开原始抓包文件：{err}"));
        }
        if self.read_errors > 0 {
            if !text.is_empty() {
                text.push('；');
            }
            text.push_str(&format!(
                "扫描期间发生 {} 次数据包读取失败",
                self.read_errors
            ));
        }
        notes.push(text.clone());
        Some(DnsCovertChannel {
            base_domain: "[扫描诊断]".to_string(),
            query_count: 0,
            unique_labels: 0,
            avg_entropy: 0.0,
            encoding_guess: "error".to_string(),
            raw_concat: text.chars().take(240).collect(),
            decoded_preview: text,
            detected_mime: None,
            first_frame: None,
            alt_candidates: notes,
            payload_truncated: true,
            raw_bytes: Vec::new(),
        })
    }
}

/// Detect potential DNS covert/exfiltration channels from subdomain queries.
pub fn analyze_dns_covert(index: &CaptureIndex) -> Vec<DnsCovertChannel> {
    analyze_dns_covert_cancellable(index, None)
}

/// Cancellable variant of [`analyze_dns_covert`] with entry and concat byte limits.
pub fn analyze_dns_covert_cancellable(
    index: &CaptureIndex,
    cancel: Option<&AtomicBool>,
) -> Vec<DnsCovertChannel> {
    let report = analyze_dns_covert_report_cancellable(index, cancel);
    let diag = report.diagnostic_channel();
    let mut out = report.channels;
    if let Some(diag) = diag {
        out.push(diag);
    }
    out
}

/// Cancellable DNS covert analysis returning a diagnostic report.
pub fn analyze_dns_covert_report(index: &CaptureIndex) -> DnsCovertReport {
    analyze_dns_covert_report_cancellable(index, None)
}

/// Cancellable variant of [`analyze_dns_covert_report`].
pub fn analyze_dns_covert_report_cancellable(
    index: &CaptureIndex,
    cancel: Option<&AtomicBool>,
) -> DnsCovertReport {
    let mut report = DnsCovertReport::default();
    let mut file = match index.open_verified_capture_file() {
        Ok(file) => file,
        Err(e) => {
            report.io_error = Some(e.to_string());
            report.truncated = true;
            report.notes.push(format!(
                "无法打开原始抓包文件（{}），DNS 隐蔽信道分析不可用：{e}",
                index.path.display()
            ));
            return report;
        }
    };
    let mut scratch: Vec<u8> = Vec::new();
    let mut by_domain: HashMap<String, Vec<(u32, String)>> = HashMap::new();
    let mut total_entries = 0usize;
    for (idx, rec) in index.packets.iter().enumerate() {
        if idx & 4095 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            report.truncated = true;
            report
                .notes
                .push("DNS 隐蔽信道扫描已按请求中断，结果可能不完整".to_string());
            return report;
        }
        if rec.proto_flags & proto::DNS == 0 {
            continue;
        }
        if total_entries >= MAX_DNS_ENTRIES {
            report.truncated = true;
            report.notes.push(format!(
                "DNS 查询条目达到上限（{MAX_DNS_ENTRIES}），后续条目已截断"
            ));
            break;
        }
        scratch.clear();
        if index
            .read_packet_bytes_into(&mut file, idx, &mut scratch)
            .is_err()
        {
            report.read_errors = report.read_errors.saturating_add(1);
            continue;
        }
        let parsed = parse_packet(&scratch, rec.link_type);
        let Some(qname) = parse_dns_query_qname(parsed.transport, parsed.l4_payload(&scratch))
        else {
            continue;
        };
        let parts: Vec<&str> = qname.trim_end_matches('.').split('.').collect();
        if parts.len() < 3 {
            continue;
        }
        let base =
            format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]).to_ascii_lowercase();
        let sub = parts[..parts.len() - 2].join("");
        if sub.is_empty() {
            continue;
        }
        by_domain
            .entry(base)
            .or_default()
            .push((idx as u32 + 1, sub));
        total_entries += 1;
    }
    if report.read_errors > 0 {
        report.truncated = true;
        report.notes.push(format!(
            "DNS 隐蔽信道扫描期间发生 {} 次数据包读取失败，结果可能不完整",
            report.read_errors
        ));
    }

    let mut out = Vec::new();
    for (domain, entries) in by_domain {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            report.truncated = true;
            report
                .notes
                .push("DNS 隐蔽信道扫描已按请求中断，结果可能不完整".to_string());
            return report;
        }
        let mut unique = BTreeSet::new();
        let mut ordered = Vec::new();
        let mut prev = String::new();
        let mut concat_len = 0usize;
        let mut payload_truncated = false;
        for (_, sub) in &entries {
            unique.insert(sub.clone());
            if *sub != prev {
                if concat_len < MAX_DNS_CONCAT_BYTES {
                    let take = (MAX_DNS_CONCAT_BYTES - concat_len).min(sub.len());
                    if take < sub.len() {
                        payload_truncated = true;
                    }
                    let mut end = take;
                    while end > 0 && !sub.is_char_boundary(end) {
                        end -= 1;
                    }
                    ordered.push(sub[..end].to_string());
                    concat_len = concat_len.saturating_add(end);
                } else {
                    payload_truncated = true;
                }
                prev = sub.clone();
            }
        }
        if unique.len() < 3 {
            continue;
        }
        let avg_len: f32 =
            ordered.iter().map(|s| s.len() as f32).sum::<f32>() / ordered.len().max(1) as f32;
        let avg_entropy: f32 = ordered.iter().map(|s| shannon_entropy_str(s)).sum::<f32>()
            / ordered.len().max(1) as f32;
        if avg_len < 6.0 && avg_entropy < 2.8 {
            continue;
        }
        let concat = ordered.join("");
        let (enc, decoded, alts) = try_decode_covert_with_alts(&concat);
        let mime = infer::get(&decoded).map(|k| k.mime_type().to_string());
        let raw_concat: String = concat.chars().take(240).collect();
        out.push(DnsCovertChannel {
            base_domain: domain,
            query_count: entries.len(),
            unique_labels: unique.len(),
            avg_entropy,
            encoding_guess: enc.to_string(),
            raw_concat,
            decoded_preview: bytes_preview(&decoded),
            detected_mime: mime,
            first_frame: entries.first().map(|(f, _)| *f),
            alt_candidates: alts,
            payload_truncated,
            raw_bytes: concat.into_bytes(),
        });
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.unique_labels));
    report.channels = out;
    report
}

// ---------------------------------------------------------------------------
// 3. ICMP Covert Channel
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IcmpCovertResult {
    /// Extraction mode: `payload_concat` | `payload_last_byte` | `payload_len` | `ttl_channel`.
    pub mode: String,
    pub packet_count: usize,
    pub encoding_guess: String,
    pub raw_len: usize,
    pub decoded_preview: String,
    pub detected_mime: Option<String>,
    #[serde(default)]
    pub alt_candidates: Vec<String>,
    #[serde(default)]
    pub payload_truncated: bool,
    #[serde(default)]
    pub src_ip: Option<String>,
    #[serde(default)]
    pub dst_ip: Option<String>,
    #[serde(default)]
    pub first_frame: Option<u32>,
    #[serde(skip)]
    pub decoded_bytes: Vec<u8>,
}

struct IcmpSample {
    frame_idx: usize,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    icmp_id: u16,
    icmp_seq: u16,
    icmp_type: u8,
    ttl: u8,
    payload_len: usize,
    last_byte: Option<u8>,
    is_std_fill: bool,
    all_zero: bool,
    /// FNV-1a 64-bit digest over the full ICMP payload (not just a short prefix).
    payload_hash: u64,
    payload_prefix: Vec<u8>,
}

fn parse_ipv4_icmp(
    frame_idx: usize,
    raw: &[u8],
    link_type: u16,
    sample_bytes_remaining: &mut usize,
    sample_budget_hit: &mut bool,
) -> Option<IcmpSample> {
    let l3_off = match link_type {
        1 => {
            if raw.len() < 14 {
                return None;
            }
            let mut eth = u16::from_be_bytes([raw[12], raw[13]]);
            let mut off = 14usize;
            while matches!(eth, 0x8100 | 0x88a8) && raw.len() >= off + 4 {
                eth = u16::from_be_bytes([raw[off + 2], raw[off + 3]]);
                off += 4;
            }
            if eth != 0x0800 {
                return None;
            }
            off
        }
        113 => 16, // Linux SLL
        276 => 20, // Linux SLL2
        101 => 0,  // Raw IP
        _ => return None,
    };
    if raw.len() < l3_off + 28 {
        return None;
    }
    let ip = &raw[l3_off..];
    if (ip[0] >> 4) != 4 || ip[9] != 1 {
        return None;
    }
    let ihl = ((ip[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ip.len() < ihl + 8 {
        return None;
    }
    let ttl = ip[8];
    let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
    let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    let ip_end = if total_len >= ihl + 8 && total_len <= ip.len() {
        total_len
    } else {
        ip.len()
    };
    let icmp = &ip[ihl..ip_end];
    let icmp_type = icmp[0];
    if !matches!(icmp_type, 0 | 8) {
        return None;
    }
    let icmp_id = u16::from_be_bytes([icmp[4], icmp[5]]);
    let icmp_seq = u16::from_be_bytes([icmp[6], icmp[7]]);
    let payload = &icmp[8..];
    // Inspect the full payload (not just a 4 KiB prefix) so data hidden after the prefix
    // is neither misclassified as standard ping fill nor as all-zero.
    let is_std_fill = is_standard_ping_fill(payload);
    let all_zero = payload.iter().all(|&b| b == 0);
    let mut payload_hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in payload {
        payload_hash ^= u64::from(b);
        payload_hash = payload_hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let payload_prefix = if is_std_fill || all_zero || payload.is_empty() {
        Vec::new()
    } else {
        let take = (*sample_bytes_remaining).min(payload.len());
        if take < payload.len() {
            *sample_budget_hit = true;
        }
        *sample_bytes_remaining -= take;
        payload[..take].to_vec()
    };
    Some(IcmpSample {
        frame_idx,
        src_ip,
        dst_ip,
        icmp_id,
        icmp_seq,
        icmp_type,
        ttl,
        payload_len: payload.len(),
        last_byte: payload.last().copied(),
        is_std_fill,
        all_zero,
        payload_hash,
        payload_prefix,
    })
}

fn is_standard_ping_fill(payload: &[u8]) -> bool {
    if payload.len() < 8 {
        return false;
    }
    // Windows ping fill: prefix or repeating 32-byte `abcdef...uvwabcdefghi` pattern
    // (covers default `-l 32` as well as `-l 16`, `-l 64`, `-l 128`, etc.).
    let win_pat = b"abcdefghijklmnopqrstuvwabcdefghi";
    if payload
        .iter()
        .enumerate()
        .all(|(i, &b)| b == win_pat[i % win_pat.len()])
    {
        return true;
    }
    // Linux/BSD ping: bytes 0x10..=0x17 at fixed timestamp offsets (8, 16, or 24 bytes).
    let linux_seq = b"\x10\x11\x12\x13\x14\x15\x16\x17";
    payload.len() >= 24
        && (payload[8..].starts_with(linux_seq)
            || payload[16..].starts_with(linux_seq)
            || (payload.len() >= 32 && payload[24..].starts_with(linux_seq)))
}

fn analyze_icmp_direction(
    samples: Vec<IcmpSample>,
    dir_suffix: &str,
    global_concat_remaining: &mut usize,
    sample_count_hit: bool,
    sample_bytes_hit: bool,
    results: &mut Vec<IcmpCovertResult>,
) {
    if samples.is_empty() {
        return;
    }
    let win_pat = b"abcdefghijklmnopqrstuvwabcdefghi";
    // Group by (src_ip, dst_ip) so interleaved multi-host pings never scramble payloads.
    let mut by_pair: BTreeMap<(Ipv4Addr, Ipv4Addr), Vec<IcmpSample>> = BTreeMap::new();
    for s in samples {
        by_pair.entry((s.src_ip, s.dst_ip)).or_default().push(s);
    }
    let multi_pair = by_pair.len() > 1;
    for ((src, dst), pair_samples) in by_pair {
        let pair_suffix = if multi_pair {
            format!("{dir_suffix} [{src}->{dst}]")
        } else {
            dir_suffix.to_string()
        };
        // Deduplicate identical retransmits using a hash over the FULL payload (not only the
        // first 16 captured bytes) so payloads differing after byte 16 are never collapsed.
        type IcmpDedupKey = (u16, u16, usize, Option<u8>, u64);
        let mut dedup_seen: BTreeSet<IcmpDedupKey> = BTreeSet::new();
        let mut unique_samples: Vec<IcmpSample> = Vec::with_capacity(pair_samples.len());
        for s in pair_samples {
            if dedup_seen.insert((
                s.icmp_id,
                s.icmp_seq,
                s.payload_len,
                s.last_byte,
                s.payload_hash,
            )) {
                unique_samples.push(s);
            }
        }
        // Split sessions per icmp_id only when the current session has already seen `s.icmp_seq`
        // (i.e. a restarted ping reusing seq 1, 2, ... with different payload), preserving
        // out-of-order arrivals (e.g. seq=2 before seq=1) within the same session.
        let mut id_sessions: HashMap<u16, (u32, usize, std::collections::HashSet<u16>)> =
            HashMap::new();
        let mut tagged: Vec<(usize, u16, u32, &IcmpSample)> =
            Vec::with_capacity(unique_samples.len());
        for s in &unique_samples {
            let entry = id_sessions
                .entry(s.icmp_id)
                .or_insert_with(|| (0, s.frame_idx, std::collections::HashSet::new()));
            if entry.2.contains(&s.icmp_seq) {
                entry.0 = entry.0.saturating_add(1);
                entry.1 = s.frame_idx;
                entry.2.clear();
            }
            entry.2.insert(s.icmp_seq);
            tagged.push((entry.1, s.icmp_id, entry.0, s));
        }
        tagged.sort_by_key(|(sess_first_frame, id, sess_idx, s)| {
            (*sess_first_frame, *id, *sess_idx, s.icmp_seq, s.frame_idx)
        });
        let ordered: Vec<&IcmpSample> = tagged.into_iter().map(|(_, _, _, s)| s).collect();
        let count = ordered.len();

        // Filter out multi-packet Windows `ping -l 1..7` short prefixes (`a`, `ab`, `abcd`, ...).
        let short_win_fill_pair = {
            let cand: Vec<&&IcmpSample> = ordered
                .iter()
                .filter(|s| s.payload_len > 0 && !s.is_std_fill && !s.all_zero)
                .collect();
            cand.len() >= 2
                && cand.iter().all(|s| {
                    s.payload_len < 8
                        && s.payload_prefix.len() == s.payload_len
                        && win_pat.starts_with(&s.payload_prefix)
                })
        };

        // Mode 1: full payload concat (skipping standard OS ping fill & all-zero payloads).
        let non_std: Vec<&&IcmpSample> = if short_win_fill_pair {
            Vec::new()
        } else {
            ordered
                .iter()
                .filter(|s| s.payload_len > 0 && !s.is_std_fill && !s.all_zero)
                .collect()
        };
        if !non_std.is_empty() {
            let mut concat = Vec::new();
            let mut payload_truncated = sample_count_hit || sample_bytes_hit;
            for s in &non_std {
                if s.payload_prefix.len() < s.payload_len {
                    payload_truncated = true;
                }
                if *global_concat_remaining == 0 {
                    payload_truncated = true;
                    break;
                }
                let take = (*global_concat_remaining).min(s.payload_prefix.len());
                if take < s.payload_prefix.len() {
                    payload_truncated = true;
                }
                concat.extend_from_slice(&s.payload_prefix[..take]);
                *global_concat_remaining -= take;
            }
            // Skip empty candidates created solely because the sample/concat budget ran out.
            if !concat.is_empty() || !payload_truncated {
                let (enc, decoded, alts) = if let Ok(s) = std::str::from_utf8(&concat) {
                    let (e, b, a) = try_decode_covert_with_alts(s);
                    if e != "raw" {
                        (e, b, a)
                    } else {
                        ("raw", concat.clone(), a)
                    }
                } else {
                    ("raw", concat.clone(), Vec::new())
                };
                let mime = infer::get(&decoded).map(|k| k.mime_type().to_string());
                let first_frame = non_std
                    .iter()
                    .map(|s| (s.frame_idx as u32).saturating_add(1))
                    .min();
                results.push(IcmpCovertResult {
                    mode: format!("payload_concat{pair_suffix}"),
                    packet_count: non_std.len(),
                    encoding_guess: enc.to_string(),
                    raw_len: concat.len(),
                    decoded_preview: bytes_preview(&decoded),
                    detected_mime: mime,
                    alt_candidates: alts,
                    payload_truncated,
                    src_ip: Some(src.to_string()),
                    dst_ip: Some(dst.to_string()),
                    first_frame,
                    decoded_bytes: decoded,
                });
            }
        }

        // Mode 2: last byte of each non-standard Echo payload (require >= 2 distinct bytes).
        // Metadata-only mode: only `sample_count_hit` (not payload prefix truncation) affects it.
        if non_std.len() >= 4 {
            let last_bytes: Vec<u8> = non_std.iter().filter_map(|s| s.last_byte).collect();
            let distinct: BTreeSet<u8> = last_bytes.iter().copied().collect();
            let printable = last_bytes
                .iter()
                .filter(|&&b| (32..=126).contains(&b))
                .count();
            if last_bytes.len() >= 4
                && distinct.len() >= 2
                && printable * 10 >= last_bytes.len() * 8
            {
                let first_frame = non_std
                    .iter()
                    .map(|s| (s.frame_idx as u32).saturating_add(1))
                    .min();
                results.push(IcmpCovertResult {
                    mode: format!("payload_last_byte{pair_suffix}"),
                    packet_count: last_bytes.len(),
                    encoding_guess: "ascii".to_string(),
                    raw_len: last_bytes.len(),
                    decoded_preview: bytes_preview(&last_bytes),
                    detected_mime: None,
                    alt_candidates: Vec::new(),
                    payload_truncated: sample_count_hit,
                    src_ip: Some(src.to_string()),
                    dst_ip: Some(dst.to_string()),
                    first_frame,
                    decoded_bytes: last_bytes,
                });
            }
        }

        // Mode 3: payload length encoding (ASCII values). Metadata-only mode.
        if count >= 4 {
            let lens: Vec<usize> = ordered.iter().map(|s| s.payload_len).collect();
            let distinct: BTreeSet<usize> = lens.iter().copied().collect();
            if distinct.len() >= 3 && lens.iter().all(|&l| (32..=126).contains(&l)) {
                let bytes: Vec<u8> = lens.into_iter().map(|l| l as u8).collect();
                let first_frame = ordered
                    .iter()
                    .map(|s| (s.frame_idx as u32).saturating_add(1))
                    .min();
                results.push(IcmpCovertResult {
                    mode: format!("payload_len{pair_suffix}"),
                    packet_count: bytes.len(),
                    encoding_guess: "ascii".to_string(),
                    raw_len: bytes.len(),
                    decoded_preview: bytes_preview(&bytes),
                    detected_mime: None,
                    alt_candidates: Vec::new(),
                    payload_truncated: sample_count_hit,
                    src_ip: Some(src.to_string()),
                    dst_ip: Some(dst.to_string()),
                    first_frame,
                    decoded_bytes: bytes,
                });
            }
        }

        // Mode 4: IPv4 TTL covert channel (distinct varying TTLs). Metadata-only mode.
        if count >= 8 {
            let ttls: Vec<u8> = ordered.iter().map(|s| s.ttl).collect();
            let distinct: BTreeSet<u8> = ttls.iter().copied().collect();
            if distinct.len() == 2 {
                let mut vals: Vec<u8> = distinct.iter().copied().collect();
                vals.sort_unstable();
                if (vals[1] - vals[0]) >= 32 {
                    let high = vals[1];
                    let mut bits_out = Vec::new();
                    for chunk in ttls.chunks(8) {
                        if chunk.len() == 8 {
                            let mut byte = 0u8;
                            for (i, &t) in chunk.iter().enumerate() {
                                if t == high {
                                    byte |= 1 << (7 - i);
                                }
                            }
                            bits_out.push(byte);
                        }
                    }
                    if !bits_out.is_empty() {
                        let first_frame = ordered
                            .iter()
                            .map(|s| (s.frame_idx as u32).saturating_add(1))
                            .min();
                        results.push(IcmpCovertResult {
                            mode: format!("ttl_channel{pair_suffix}"),
                            packet_count: ttls.len(),
                            encoding_guess: "ttl-binary".to_string(),
                            raw_len: bits_out.len(),
                            decoded_preview: bytes_preview(&bits_out),
                            detected_mime: infer::get(&bits_out).map(|k| k.mime_type().to_string()),
                            alt_candidates: Vec::new(),
                            payload_truncated: sample_count_hit,
                            src_ip: Some(src.to_string()),
                            dst_ip: Some(dst.to_string()),
                            first_frame,
                            decoded_bytes: bits_out,
                        });
                    }
                }
            }
        }
    }
}

/// Bounded ICMP covert-channel analysis report with explicit I/O diagnostics.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IcmpCovertReport {
    pub results: Vec<IcmpCovertResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_error: Option<String>,
    #[serde(default)]
    pub read_errors: u64,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl IcmpCovertReport {
    fn diagnostic_result(&self) -> Option<IcmpCovertResult> {
        if self.io_error.is_none() && self.read_errors == 0 {
            return None;
        }
        let mut text = String::new();
        if let Some(err) = &self.io_error {
            text.push_str(&format!("无法打开原始抓包文件：{err}"));
        }
        if self.read_errors > 0 {
            if !text.is_empty() {
                text.push('；');
            }
            text.push_str(&format!(
                "扫描期间发生 {} 次数据包读取失败",
                self.read_errors
            ));
        }
        let mut alt = self.notes.clone();
        alt.push(text.clone());
        Some(IcmpCovertResult {
            mode: if self.io_error.is_some() {
                "io_error".to_string()
            } else {
                "read_error".to_string()
            },
            packet_count: 0,
            encoding_guess: "error".to_string(),
            raw_len: 0,
            decoded_preview: text,
            detected_mime: None,
            alt_candidates: alt,
            payload_truncated: true,
            src_ip: None,
            dst_ip: None,
            first_frame: None,
            decoded_bytes: Vec::new(),
        })
    }
}

/// Analyze ICMP Echo Request and Echo Reply packets separately for covert channels
/// (payload concat skipping all-zero/standard fill, last-byte stego, length encoding, and TTL variation).
pub fn analyze_icmp_covert(index: &CaptureIndex) -> Vec<IcmpCovertResult> {
    analyze_icmp_covert_cancellable(index, None)
}

/// Cancellable variant of [`analyze_icmp_covert`] with sample count, sample byte, and shared concat byte caps.
pub fn analyze_icmp_covert_cancellable(
    index: &CaptureIndex,
    cancel: Option<&AtomicBool>,
) -> Vec<IcmpCovertResult> {
    let report = analyze_icmp_covert_report_cancellable(index, cancel);
    let diag = report.diagnostic_result();
    let mut out = report.results;
    if let Some(diag) = diag {
        out.push(diag);
    }
    out
}

/// Cancellable ICMP covert analysis returning a diagnostic report.
pub fn analyze_icmp_covert_report(index: &CaptureIndex) -> IcmpCovertReport {
    analyze_icmp_covert_report_cancellable(index, None)
}

/// Cancellable variant of [`analyze_icmp_covert_report`].
pub fn analyze_icmp_covert_report_cancellable(
    index: &CaptureIndex,
    cancel: Option<&AtomicBool>,
) -> IcmpCovertReport {
    let mut report = IcmpCovertReport::default();
    let mut file = match index.open_verified_capture_file() {
        Ok(file) => file,
        Err(e) => {
            report.io_error = Some(e.to_string());
            report.truncated = true;
            report.notes.push(format!(
                "无法打开原始抓包文件（{}），ICMP 隐蔽信道分析不可用：{e}",
                index.path.display()
            ));
            return report;
        }
    };
    let mut scratch: Vec<u8> = Vec::new();
    let mut requests = Vec::new();
    let mut replies = Vec::new();
    let mut total_samples = 0usize;
    let mut sample_bytes_remaining = MAX_ICMP_SAMPLE_BYTES;
    let mut sample_count_hit = false;
    let mut sample_bytes_hit = false;
    let mut cancelled = false;
    for (idx, rec) in index.packets.iter().enumerate() {
        if idx & 4095 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            cancelled = true;
            break;
        }
        if rec.proto_flags & proto::ICMP == 0 {
            continue;
        }
        if total_samples >= MAX_ICMP_SAMPLES {
            sample_count_hit = true;
            break;
        }
        scratch.clear();
        if index
            .read_packet_bytes_into(&mut file, idx, &mut scratch)
            .is_err()
        {
            report.read_errors = report.read_errors.saturating_add(1);
            continue;
        }
        if let Some(sample) = parse_ipv4_icmp(
            idx,
            &scratch,
            rec.link_type,
            &mut sample_bytes_remaining,
            &mut sample_bytes_hit,
        ) {
            if sample.icmp_type == 8 {
                requests.push(sample);
            } else {
                replies.push(sample);
            }
            total_samples += 1;
        }
    }
    if cancelled {
        report.truncated = true;
        report
            .notes
            .push("ICMP 隐蔽信道扫描已按请求中断，结果可能不完整".to_string());
    }
    if report.read_errors > 0 {
        report.truncated = true;
        report.notes.push(format!(
            "ICMP 隐蔽信道扫描期间发生 {} 次数据包读取失败，结果可能不完整",
            report.read_errors
        ));
    }
    if sample_count_hit {
        report.truncated = true;
        report.notes.push(format!(
            "ICMP 采样包数达到上限（{MAX_ICMP_SAMPLES}），后续样本已截断"
        ));
    }
    if sample_bytes_hit {
        report.truncated = true;
        report
            .notes
            .push("ICMP 采样载荷字节达到上限，部分样本载荷已截断".to_string());
    }
    if cancelled {
        return report;
    }
    let mut global_concat_remaining = MAX_ICMP_CONCAT_BYTES;
    let mut results = Vec::new();
    analyze_icmp_direction(
        requests,
        "",
        &mut global_concat_remaining,
        sample_count_hit,
        sample_bytes_hit,
        &mut results,
    );
    analyze_icmp_direction(
        replies,
        "(reply)",
        &mut global_concat_remaining,
        sample_count_hit,
        sample_bytes_hit,
        &mut results,
    );
    report.truncated |= results.iter().any(|r| r.payload_truncated);
    report.results = results;
    report
}

// ---------------------------------------------------------------------------
// 4. USB HID Keyboard & Mouse Recovery
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct MousePoint {
    pub x: i32,
    pub y: i32,
    /// Bit 0: left button, bit 1: right button, bit 2: middle button.
    pub buttons: u8,
    /// Index into `UsbHidResult::mouse_endpoints`.
    #[serde(default)]
    pub endpoint_idx: u16,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UsbHidResult {
    pub hid_packet_count: usize,
    pub keyboard_text: String,
    pub keyboard_raw_reports: usize,
    #[serde(default)]
    pub usb_endpoints: Vec<String>,
    #[serde(default)]
    pub keyboard_endpoints: Vec<String>,
    #[serde(default)]
    pub mouse_endpoints: Vec<String>,
    #[serde(default)]
    pub endpoints_truncated: bool,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub read_errors: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    pub mouse_points: Vec<MousePoint>,
    pub mouse_min_x: i32,
    pub mouse_max_x: i32,
    pub mouse_min_y: i32,
    pub mouse_max_y: i32,
}

type UsbEndpointKey = (u16, u16, u8);

/// Extract `(endpoint_key, payload, payload_truncated)` from a USB capture packet.
/// Validates HID interrupt-IN direction/transfer type/status fields for each link type.
fn hid_payload_from_usb(raw: &[u8], link_type: u16) -> Option<(UsbEndpointKey, &[u8], bool)> {
    match link_type {
        // Windows USBPcap
        249 => {
            if raw.len() < 27 {
                return None;
            }
            let header_len = u16::from_le_bytes([raw[0], raw[1]]) as usize;
            let status = u32::from_le_bytes([raw[10], raw[11], raw[12], raw[13]]);
            let bus = u16::from_le_bytes([raw[17], raw[18]]);
            let device = u16::from_le_bytes([raw[19], raw[20]]);
            let endpoint = raw[21];
            let transfer = raw[22];
            let data_len = u32::from_le_bytes([raw[23], raw[24], raw[25], raw[26]]) as usize;
            // STATUS_SUCCESS only, INTERRUPT transfer (1), device-to-host IN endpoint.
            if status != 0 || transfer != 1 || (endpoint & 0x80) == 0 {
                return None;
            }
            if data_len == 0 || header_len < 27 || header_len > raw.len() {
                return None;
            }
            let declared_end = header_len.checked_add(data_len)?;
            let truncated = declared_end > raw.len();
            let end = declared_end.min(raw.len());
            (end > header_len).then_some((
                (bus, device, endpoint),
                &raw[header_len..end],
                truncated,
            ))
        }
        // Linux usbmon (64-byte mon_bin_hdr: len_cap at offset 36..40)
        220 => {
            if raw.len() < 64 {
                return None;
            }
            let event_type = raw[8];
            let xfer_type = raw[9];
            let epnum = raw[10];
            let devnum = raw[11] as u16;
            let busnum = u16::from_le_bytes([raw[12], raw[13]]);
            let status = i32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);
            let len_cap = u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]) as usize;
            // Complete event ('C'), INTERRUPT transfer, IN endpoint, success status.
            if event_type != b'C' || xfer_type != 1 || (epnum & 0x80) == 0 || status != 0 {
                return None;
            }
            if len_cap == 0 {
                return None;
            }
            let declared_end = 64usize.checked_add(len_cap)?;
            let truncated = declared_end > raw.len();
            let end = declared_end.min(raw.len());
            (end > 64).then_some(((busnum, devnum, epnum), &raw[64..end], truncated))
        }
        // Linux usbmon legacy (48-byte header)
        189 => {
            if raw.len() <= 48 {
                return None;
            }
            let event_type = raw[8];
            let xfer_type = raw[9];
            let epnum = raw[10];
            let devnum = raw[11] as u16;
            let busnum = u16::from_le_bytes([raw[12], raw[13]]);
            let status = i32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);
            let declared_len = u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]) as usize;
            if event_type != b'C' || xfer_type != 1 || (epnum & 0x80) == 0 || status != 0 {
                return None;
            }
            let captured = raw.len() - 48;
            let take = if declared_len == 0 {
                captured
            } else {
                declared_len.min(captured)
            };
            let truncated = declared_len > captured;
            (take > 0).then_some(((busnum, devnum, epnum), &raw[48..48 + take], truncated))
        }
        _ => None,
    }
}

fn hid_keycode_to_char(code: u8, shift: bool, caps: bool) -> Option<char> {
    if (0x04..=0x1D).contains(&code) {
        let base = b'a' + (code - 0x04);
        let upper = shift ^ caps;
        return Some(if upper {
            base.to_ascii_uppercase() as char
        } else {
            base as char
        });
    }
    let ch = match (code, shift) {
        (0x1E, false) => '1',
        (0x1E, true) => '!',
        (0x1F, false) => '2',
        (0x1F, true) => '@',
        (0x20, false) => '3',
        (0x20, true) => '#',
        (0x21, false) => '4',
        (0x21, true) => '$',
        (0x22, false) => '5',
        (0x22, true) => '%',
        (0x23, false) => '6',
        (0x23, true) => '^',
        (0x24, false) => '7',
        (0x24, true) => '&',
        (0x25, false) => '8',
        (0x25, true) => '*',
        (0x26, false) => '9',
        (0x26, true) => '(',
        (0x27, false) => '0',
        (0x27, true) => ')',
        (0x28, _) => '\n',
        (0x2B, _) => '\t',
        (0x2C, _) => ' ',
        (0x2D, false) => '-',
        (0x2D, true) => '_',
        (0x2E, false) => '=',
        (0x2E, true) => '+',
        (0x2F, false) => '[',
        (0x2F, true) => '{',
        (0x30, false) => ']',
        (0x30, true) => '}',
        (0x31, false) => '\\',
        (0x31, true) => '|',
        (0x33, false) => ';',
        (0x33, true) => ':',
        (0x34, false) => '\'',
        (0x34, true) => '"',
        (0x35, false) => '`',
        (0x35, true) => '~',
        (0x36, false) => ',',
        (0x36, true) => '<',
        (0x37, false) => '.',
        (0x37, true) => '>',
        (0x38, false) => '/',
        (0x38, true) => '?',
        (0x54, _) => '/',
        (0x55, _) => '*',
        (0x56, _) => '-',
        (0x57, _) => '+',
        (0x58, _) => '\n',
        (0x59, _) => '1',
        (0x5A, _) => '2',
        (0x5B, _) => '3',
        (0x5C, _) => '4',
        (0x5D, _) => '5',
        (0x5E, _) => '6',
        (0x5F, _) => '7',
        (0x60, _) => '8',
        (0x61, _) => '9',
        (0x62, _) => '0',
        (0x63, _) => '.',
        _ => return None,
    };
    Some(ch)
}

/// Decode USB HID keyboard keystrokes and mouse movement trajectories from
/// Linux usbmon (`189`/`220`) or Windows USBPcap (`249`) captures.
pub fn analyze_usb_hid(index: &CaptureIndex) -> UsbHidResult {
    analyze_usb_hid_cancellable(index, None)
}

/// Cancellable variant of [`analyze_usb_hid`] tracking keyboard/mouse state per endpoint with bounds.
pub fn analyze_usb_hid_cancellable(
    index: &CaptureIndex,
    cancel: Option<&AtomicBool>,
) -> UsbHidResult {
    let mut res = UsbHidResult::default();
    let mut file = match index.open_verified_capture_file() {
        Ok(file) => file,
        Err(e) => {
            res.io_error = Some(e.to_string());
            res.truncated = true;
            res.notes.push(format!(
                "无法打开原始抓包文件（{}），USB HID 分析不可用：{e}",
                index.path.display()
            ));
            return res;
        }
    };
    let mut scratch: Vec<u8> = Vec::new();
    let mut kbd_state: HashMap<UsbEndpointKey, (bool, [u8; 6])> = HashMap::new();
    let mut mouse_pos: HashMap<UsbEndpointKey, (i32, i32)> = HashMap::new();
    let mut kbd_ep_set: BTreeSet<UsbEndpointKey> = BTreeSet::new();
    let mut mouse_ep_index: HashMap<UsbEndpointKey, u16> = HashMap::new();
    let mut hid_ep_set: BTreeSet<UsbEndpointKey> = BTreeSet::new();
    let mut scanned_usb_packets = 0usize;

    for (idx, rec) in index.packets.iter().enumerate() {
        if idx & 4095 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            res.truncated = true;
            res.notes
                .push("USB HID 扫描已按请求中断，结果可能不完整".to_string());
            return res;
        }
        if !matches!(rec.link_type, 189 | 220 | 249) {
            continue;
        }
        if res.hid_packet_count >= MAX_USB_REPORTS || scanned_usb_packets >= MAX_USB_SCANNED_PACKETS
        {
            res.truncated = true;
            res.notes.push(format!(
                "USB 报告/扫描包数达到上限（报告 {MAX_USB_REPORTS}，扫描 {MAX_USB_SCANNED_PACKETS}），后续数据已截断"
            ));
            break;
        }
        scanned_usb_packets += 1;
        scratch.clear();
        if index
            .read_packet_bytes_into(&mut file, idx, &mut scratch)
            .is_err()
        {
            res.read_errors = res.read_errors.saturating_add(1);
            res.truncated = true;
            continue;
        }
        let Some((ep_key, hid, payload_truncated)) = hid_payload_from_usb(&scratch, rec.link_type)
        else {
            continue;
        };
        if payload_truncated {
            res.truncated = true;
        }
        match hid.len() {
            // Boot keyboard report: [modifier, reserved(0x00), k1..k6]
            // Genuine boot keyboard reports pack active keycodes left-to-right from k1 (`hid[2]`);
            // non-keyboard 8-byte HID reports often carry counters at hid[4]/hid[6] with hid[2..4] == 0.
            8 if hid[1] == 0x00 => {
                if hid[2] == 0 && hid[3..8].iter().any(|&b| b != 0) {
                    continue;
                }
                if !kbd_ep_set.contains(&ep_key) {
                    if res.keyboard_endpoints.len() >= MAX_USB_ENDPOINTS
                        || (!hid_ep_set.contains(&ep_key)
                            && res.usb_endpoints.len() >= MAX_USB_ENDPOINTS)
                    {
                        res.endpoints_truncated = true;
                        res.truncated = true;
                        continue;
                    }
                    let label = format!("{}:{}:0x{:02x}", ep_key.0, ep_key.1, ep_key.2);
                    kbd_ep_set.insert(ep_key);
                    res.keyboard_endpoints.push(label.clone());
                    if hid_ep_set.insert(ep_key) {
                        res.usb_endpoints.push(label);
                    }
                }
                res.hid_packet_count += 1;
                res.keyboard_raw_reports += 1;
                let (caps, prev_keys) = kbd_state.entry(ep_key).or_insert((false, [0u8; 6]));
                let shift = (hid[0] & 0x22) != 0;
                let mut cur_keys = [0u8; 6];
                cur_keys.copy_from_slice(&hid[2..8]);
                for &code in &cur_keys {
                    if code == 0 || prev_keys.contains(&code) {
                        continue;
                    }
                    if code == 0x39 {
                        *caps = !*caps;
                    } else if code == 0x2A {
                        res.keyboard_text.pop();
                    } else if res.keyboard_text.len() < MAX_USB_KBD_BYTES
                        && let Some(ch) = hid_keycode_to_char(code, shift, *caps)
                    {
                        res.keyboard_text.push(ch);
                    }
                }
                *prev_keys = cur_keys;
            }
            // Standard mouse report: [buttons, dx, dy] or [buttons, dx, dy, wheel]
            3 | 4 if (hid[0] & 0xF8) == 0 && res.mouse_points.len() < MAX_USB_MOUSE_POINTS => {
                let ep_idx = if let Some(&idx) = mouse_ep_index.get(&ep_key) {
                    idx
                } else {
                    if res.mouse_endpoints.len() >= MAX_USB_ENDPOINTS
                        || (!hid_ep_set.contains(&ep_key)
                            && res.usb_endpoints.len() >= MAX_USB_ENDPOINTS)
                    {
                        res.endpoints_truncated = true;
                        res.truncated = true;
                        continue;
                    }
                    let label = format!("{}:{}:0x{:02x}", ep_key.0, ep_key.1, ep_key.2);
                    let next = res.mouse_endpoints.len() as u16;
                    res.mouse_endpoints.push(label.clone());
                    mouse_ep_index.insert(ep_key, next);
                    if hid_ep_set.insert(ep_key) {
                        res.usb_endpoints.push(label);
                    }
                    next
                };
                res.hid_packet_count += 1;
                let buttons = hid[0] & 0x07;
                let dx = hid[1] as i8 as i32;
                let dy = hid[2] as i8 as i32;
                let (x, y) = mouse_pos.entry(ep_key).or_insert((0, 0));
                *x = x.saturating_add(dx);
                *y = y.saturating_add(dy);
                if res.mouse_points.is_empty() {
                    res.mouse_min_x = *x;
                    res.mouse_max_x = *x;
                    res.mouse_min_y = *y;
                    res.mouse_max_y = *y;
                } else {
                    res.mouse_min_x = res.mouse_min_x.min(*x);
                    res.mouse_max_x = res.mouse_max_x.max(*x);
                    res.mouse_min_y = res.mouse_min_y.min(*y);
                    res.mouse_max_y = res.mouse_max_y.max(*y);
                }
                res.mouse_points.push(MousePoint {
                    x: *x,
                    y: *y,
                    buttons,
                    endpoint_idx: ep_idx,
                });
            }
            _ => {}
        }
    }
    if res.read_errors > 0 {
        res.notes.push(format!(
            "USB HID 扫描期间发生 {} 次数据包读取失败，结果可能不完整",
            res.read_errors
        ));
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CaptureFormat, CaptureStats, NO_STREAM, PacketRecord};

    fn mk_raw_index(link_type: u16, flags: u16, pkts: Vec<Vec<u8>>) -> CaptureIndex {
        static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir();
        let path = dir.join(format!("fw_ctf_test_{}_{seq}.bin", std::process::id()));
        let mut buf = Vec::new();
        let mut records = Vec::new();
        for (i, p) in pkts.iter().enumerate() {
            records.push(PacketRecord {
                file_offset: buf.len() as u64,
                ts_rel_us: (i as i64) * 1000,
                caplen: p.len() as u32,
                origlen: p.len() as u32,
                stream_id: NO_STREAM,
                proto_flags: flags,
                link_type,
            });
            buf.extend_from_slice(p);
        }
        let _ = std::fs::write(&path, &buf);
        CaptureIndex {
            path,
            format: CaptureFormat::Pcap,
            stats: CaptureStats::default(),
            packets: records,
            streams: Vec::new(),
            meta: HashMap::new(),
            dir_b2a: Vec::new(),
            secrets: Vec::new(),
            stream_packets: Vec::new(),
            ts_missing: Vec::new(),
            reassembled_frags: HashMap::new(),
            non_stream_endpoints: HashMap::new(),
            tcp_flags_per_pkt: Vec::new(),
            btsnoop_datalink: 0,
            btsnoop_flags: Vec::new(),
            max_global_bytes: 64 * 1024 * 1024,
            base_ts_us: 0,
            capture_identity: None,
        }
    }

    #[test]
    fn sql_blind_recovers_boolean_exact_and_interval() {
        let index = mk_raw_index(1, 0, vec![]);
        let mut txns = Vec::new();
        // Exact probes for "OK"
        for (pos, ch) in [(1, b'O'), (2, b'K')] {
            for guess in [b'A', ch, b'Z'] {
                txns.push(HttpTransaction {
                    stream_id: pos as u32,
                    host: "lab".to_string(),
                    method: "GET".to_string(),
                    path: "/login".to_string(),
                    query: format!("id=1' AND ascii(substr(flag,{pos},1))={guess}--"),
                    resp_body: if guess == ch {
                        b"welcome admin user!".to_vec()
                    } else {
                        b"no".to_vec()
                    },
                    request_frame: Some(pos as u32),
                    ..HttpTransaction::default()
                });
            }
        }
        let res = analyze_sql_blind(&index, &txns);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].kind, "boolean");
        assert_eq!(res[0].recovered, "OK");
        let _ = std::fs::remove_file(&index.path);
    }

    #[test]
    fn icmp_covert_recovers_payload_and_last_byte() {
        let mut pkts = Vec::new();
        for (seq, ch) in b"flag{icmp_ok}".iter().enumerate() {
            let mut f = vec![0u8; 14 + 20 + 8];
            f[12] = 0x08;
            f[13] = 0x00;
            f[14] = 0x45; // IPv4 IHL=20
            f[14 + 8] = 64; // TTL
            f[14 + 9] = 1; // ICMP
            f[14 + 20] = 8; // Echo request
            f[14 + 20 + 4..14 + 20 + 6].copy_from_slice(&1u16.to_be_bytes());
            f[14 + 20 + 6..14 + 20 + 8].copy_from_slice(&(seq as u16).to_be_bytes());
            f.push(*ch);
            let total = (f.len() - 14) as u16;
            f[16..18].copy_from_slice(&total.to_be_bytes());
            pkts.push(f);
        }
        let index = mk_raw_index(1, proto::ICMP, pkts);
        let res = analyze_icmp_covert(&index);
        assert!(
            res.iter()
                .any(|r| r.mode == "payload_concat" && r.decoded_preview.contains("flag{icmp_ok}")),
            "res={res:?}"
        );
        let _ = std::fs::remove_file(&index.path);
    }

    #[test]
    fn usb_hid_decodes_keyboard_and_mouse() {
        let mut pkts = Vec::new();
        let make_usbpcap = |payload: &[u8]| {
            let mut p = vec![0u8; 27];
            p[0..2].copy_from_slice(&27u16.to_le_bytes());
            p[21] = 0x81; // IN endpoint
            p[22] = 1; // interrupt transfer
            p[23..27].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            p.extend_from_slice(payload);
            p
        };
        // Shift+A = 'A', then release, then 'b'
        pkts.push(make_usbpcap(&[0x02, 0x00, 0x04, 0, 0, 0, 0, 0]));
        pkts.push(make_usbpcap(&[0x00, 0x00, 0x00, 0, 0, 0, 0, 0]));
        pkts.push(make_usbpcap(&[0x00, 0x00, 0x05, 0, 0, 0, 0, 0]));
        // Mouse moves right (+10, -5) with left button down
        pkts.push(make_usbpcap(&[0x01, 10, (-5i8) as u8, 0]));
        let index = mk_raw_index(249, 0, pkts);
        let res = analyze_usb_hid(&index);
        assert_eq!(res.keyboard_text, "Ab");
        assert_eq!(res.mouse_points.len(), 1);
        assert_eq!(
            (
                res.mouse_points[0].x,
                res.mouse_points[0].y,
                res.mouse_points[0].buttons
            ),
            (10, -5, 1)
        );
        let _ = std::fs::remove_file(&index.path);
    }

    fn make_eth_icmp_pkt(src: [u8; 4], dst: [u8; 4], id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 14 + 20 + 8];
        f[12] = 0x08;
        f[13] = 0x00;
        f[14] = 0x45;
        f[14 + 8] = 64;
        f[14 + 9] = 1;
        f[14 + 12..14 + 16].copy_from_slice(&src);
        f[14 + 16..14 + 20].copy_from_slice(&dst);
        f[14 + 20] = 8; // Echo Request
        f[14 + 20 + 4..14 + 20 + 6].copy_from_slice(&id.to_be_bytes());
        f[14 + 20 + 6..14 + 20 + 8].copy_from_slice(&seq.to_be_bytes());
        f.extend_from_slice(payload);
        let total = (f.len() - 14) as u16;
        f[16..18].copy_from_slice(&total.to_be_bytes());
        f
    }

    fn make_eth_dns_udp(is_response: bool, qname: &str) -> Vec<u8> {
        let mut dns = vec![0u8; 12];
        let flags: u16 = if is_response { 0x8180 } else { 0x0100 };
        dns[2..4].copy_from_slice(&flags.to_be_bytes());
        dns[4..6].copy_from_slice(&1u16.to_be_bytes());
        for label in qname.split('.') {
            dns.push(label.len() as u8);
            dns.extend_from_slice(label.as_bytes());
        }
        dns.push(0);
        dns.extend_from_slice(&[0, 1, 0, 1]);

        let udp_len = (8 + dns.len()) as u16;
        let ip_len = 20 + udp_len;
        let mut f = vec![0u8; 14 + 20 + 8];
        f[12] = 0x08;
        f[14] = 0x45;
        f[16..18].copy_from_slice(&ip_len.to_be_bytes());
        f[14 + 9] = 17; // UDP
        f[14 + 20..14 + 22].copy_from_slice(&53000u16.to_be_bytes());
        f[14 + 22..14 + 24].copy_from_slice(&53u16.to_be_bytes());
        f[14 + 24..14 + 26].copy_from_slice(&udp_len.to_be_bytes());
        f.extend_from_slice(&dns);
        f
    }

    #[test]
    fn standard_windows_and_linux_ping_do_not_trigger_covert() {
        let win_fill = b"abcdefghijklmnopqrstuvwabcdefghi";
        let mut pkts = Vec::new();
        for seq in 1..=5 {
            pkts.push(make_eth_icmp_pkt(
                [10, 0, 0, 1],
                [10, 0, 0, 2],
                1,
                seq,
                win_fill,
            ));
        }
        let mut linux_fill = vec![0u8; 56];
        for i in 0..48 {
            linux_fill[8 + i] = i as u8;
        }
        for seq in 1..=5 {
            pkts.push(make_eth_icmp_pkt(
                [10, 0, 0, 3],
                [10, 0, 0, 4],
                2,
                seq,
                &linux_fill,
            ));
        }
        let index = mk_raw_index(1, proto::ICMP, pkts);
        let res = analyze_icmp_covert(&index);
        assert!(
            res.is_empty(),
            "standard ping should not trigger covert: {res:?}"
        );
        let _ = std::fs::remove_file(&index.path);
    }

    #[test]
    fn dns_covert_excludes_responses_and_counts_only_queries() {
        let q1 = "a1b2c3d4e5f6g7h8.exfil.test";
        let q2 = "b2c3d4e5f6g7h8i9.exfil.test";
        let q3 = "c3d4e5f6g7h8i9j0.exfil.test";
        let pkts = vec![
            make_eth_dns_udp(false, q1),
            make_eth_dns_udp(true, q1),
            make_eth_dns_udp(false, q2),
            make_eth_dns_udp(true, q2),
            make_eth_dns_udp(false, q3),
            make_eth_dns_udp(true, q3),
        ];
        let index = mk_raw_index(1, proto::DNS, pkts);
        let res = analyze_dns_covert(&index);
        assert_eq!(res.len(), 1, "res={res:?}");
        assert_eq!(res[0].query_count, 3, "responses must not be counted");
        assert_eq!(res[0].unique_labels, 3);
        assert_eq!(
            res[0].raw_concat,
            "a1b2c3d4e5f6g7h8b2c3d4e5f6g7h8i9c3d4e5f6g7h8i9j0"
        );
        let _ = std::fs::remove_file(&index.path);
    }

    #[test]
    fn sql_blind_recovers_binary_search_time_based_and_double_encoded() {
        // Build index with packets having timestamps for 0.2s sleep probes.
        let mut pkts = Vec::new();
        let mut txns = Vec::new();
        let mut frame = 0u32;
        // 1. Binary search interval recovery for "A" (65) and "B" (66) using `>` / `!=`.
        for (pos, target) in [(1, b'A'), (2, b'B')] {
            for (op, guess, is_true) in [
                (">", target - 1, true),
                (">", target, false),
                ("!=", target, false),
            ] {
                let raw_q =
                    format!("id=1%2527%2520AND%2520ascii(substr(secret,{pos},1)){op}{guess}--");
                pkts.push(vec![0u8; 4]);
                txns.push(HttpTransaction {
                    stream_id: frame + 1,
                    host: "lab".to_string(),
                    method: "GET".to_string(),
                    path: "/bin".to_string(),
                    query: raw_q,
                    resp_body: if is_true {
                        b"true page body longer".to_vec()
                    } else {
                        b"no".to_vec()
                    },
                    request_frame: Some(frame),
                    ..HttpTransaction::default()
                });
                frame += 1;
            }
        }
        // 2. Time-based blind with 200ms sleep (low delay clear bimodal gap).
        let time_base_frame = frame;
        let mut ts_list = Vec::new();
        let mut t = 0i64;
        for (pos, target) in [(1, b'H'), (2, b'i')] {
            for guess in [b'A', target, b'z'] {
                let req_f = frame;
                let resp_f = frame + 1;
                pkts.push(vec![0u8; 4]);
                ts_list.push(t);
                let delta = if guess == target { 220_000 } else { 5_000 };
                t += delta;
                pkts.push(vec![0u8; 4]);
                ts_list.push(t);
                t += 10_000;
                txns.push(HttpTransaction {
                    stream_id: req_f + 1,
                    host: "lab".to_string(),
                    method: "GET".to_string(),
                    path: "/sleep".to_string(),
                    query: format!(
                        "id=1' AND IF(ascii(substr(tflag,{pos},1))={guess},SLEEP(0.2),0)--"
                    ),
                    resp_body: b"ok".to_vec(),
                    request_frame: Some(req_f),
                    response_frame: Some(resp_f),
                    ..HttpTransaction::default()
                });
                frame += 2;
            }
        }
        let mut index = mk_raw_index(1, 0, pkts);
        for (i, ts) in ts_list.into_iter().enumerate() {
            index.packets[time_base_frame as usize + i].ts_rel_us = ts;
        }
        let res = analyze_sql_blind(&index, &txns);
        let bin = res.iter().find(|r| r.path == "/bin");
        assert!(bin.is_some(), "missing bin");
        if let Some(bin) = bin {
            assert_eq!(bin.recovered, "AB");
        }
        let tm = res.iter().find(|r| r.path == "/sleep");
        assert!(tm.is_some(), "missing time");
        if let Some(tm) = tm {
            assert_eq!(tm.kind, "time");
            assert_eq!(tm.recovered, "Hi");
        }
        let _ = std::fs::remove_file(&index.path);
    }

    #[test]
    fn icmp_separates_multi_host_pairs_and_honors_cancel() {
        let mut pkts = Vec::new();
        for (seq, ch) in b"hostA".iter().enumerate() {
            pkts.push(make_eth_icmp_pkt(
                [1, 1, 1, 1],
                [2, 2, 2, 2],
                1,
                seq as u16,
                &[*ch],
            ));
            pkts.push(make_eth_icmp_pkt(
                [3, 3, 3, 3],
                [4, 4, 4, 4],
                1,
                seq as u16,
                b"X",
            ));
        }
        let index = mk_raw_index(1, proto::ICMP, pkts);
        let res = analyze_icmp_covert(&index);
        assert!(
            res.iter().any(|r| r.decoded_preview.contains("hostA")),
            "res={res:?}"
        );
        let cancel = AtomicBool::new(true);
        assert!(analyze_icmp_covert_cancellable(&index, Some(&cancel)).is_empty());
        let _ = std::fs::remove_file(&index.path);
    }

    #[test]
    fn usb_hid_isolates_endpoints_and_parses_usbmon_220_len_cap() {
        let make_usbmon_220 = |ep: u8, payload: &[u8]| {
            let mut p = vec![0u8; 64];
            p[8] = b'C'; // complete event
            p[9] = 1; // interrupt transfer
            p[10] = ep;
            p[11] = 2; // devnum
            p[12..14].copy_from_slice(&1u16.to_le_bytes()); // busnum
            p[32..36].copy_from_slice(&999u32.to_le_bytes()); // length (intentionally != len_cap)
            p[36..40].copy_from_slice(&(payload.len() as u32).to_le_bytes()); // len_cap
            p.extend_from_slice(payload);
            p
        };
        let pkts = vec![
            // Endpoint 0x81 presses 'a' and holds it
            make_usbmon_220(0x81, &[0x00, 0x00, 0x04, 0, 0, 0, 0, 0]),
            // Endpoint 0x82 presses 'a' independently (must NOT be suppressed by ep 0x81!)
            make_usbmon_220(0x82, &[0x00, 0x00, 0x04, 0, 0, 0, 0, 0]),
        ];
        let index = mk_raw_index(220, 0, pkts);
        let res = analyze_usb_hid(&index);
        assert_eq!(res.keyboard_text, "aa");
        let _ = std::fs::remove_file(&index.path);
    }

    #[test]
    fn windows_ping_non_default_lengths_and_plain_alpha_do_not_false_positive_b32() {
        let win_pat = b"abcdefghijklmnopqrstuvwabcdefghi";
        let mut pkts = Vec::new();
        for len in [16usize, 64usize, 128usize] {
            let fill: Vec<u8> = (0..len).map(|i| win_pat[i % win_pat.len()]).collect();
            for seq in 1..=5 {
                pkts.push(make_eth_icmp_pkt(
                    [10, 0, 1, 1],
                    [10, 0, 1, len as u8],
                    1,
                    seq,
                    &fill,
                ));
            }
        }
        let index = mk_raw_index(1, proto::ICMP, pkts);
        let res = analyze_icmp_covert(&index);
        assert!(
            res.is_empty(),
            "windows ping -l fill must be ignored: {res:?}"
        );
        let _ = std::fs::remove_file(&index.path);

        // Plain lowercase text >= 16 bytes must remain `raw`, NOT become Base32 garbage.
        let (enc, decoded, _) = try_decode_covert_with_alts("thisisplainlowercase");
        assert_eq!(enc, "raw");
        assert_eq!(decoded, b"thisisplainlowercase");

        // Genuine Base32 encoded "flag{base32_ok}" must still decode cleanly.
        let (enc, decoded, _) = try_decode_covert_with_alts("MZWGCZ33MJQXGZJTGJPW6235");
        assert_eq!(enc, "base32");
        assert_eq!(decoded, b"flag{base32_ok}");
    }

    #[test]
    fn dns_long_channel_retains_full_raw_bytes_and_icmp_enforces_sample_byte_budget() {
        let mut dns_pkts = Vec::new();
        let mut expected = String::new();
        for i in 0..10 {
            let sub = format!("sub{i:02}abcdefghijklmnopqrstuvwxyz0123456789abcde");
            expected.push_str(&sub);
            dns_pkts.push(make_eth_dns_udp(false, &format!("{sub}.exfil.test")));
        }
        let dns_idx = mk_raw_index(1, proto::DNS, dns_pkts);
        let dns_res = analyze_dns_covert(&dns_idx);
        assert_eq!(dns_res.len(), 1);
        assert_eq!(dns_res[0].raw_bytes, expected.as_bytes());
        assert_eq!(dns_res[0].raw_concat.chars().count(), 240);
        assert!(!dns_res[0].payload_truncated);
        let _ = std::fs::remove_file(&dns_idx.path);

        // ICMP sample byte budget caps retained payload bytes when packets exceed 16 MB total.
        let big = vec![b'Z'; 40_000];
        let mut rem = 50_000usize;
        let mut hit = false;
        let p1 = make_eth_icmp_pkt([10, 0, 2, 1], [10, 0, 2, 2], 1, 1, &big);
        let s1 = parse_ipv4_icmp(0, &p1, 1, &mut rem, &mut hit);
        assert!(s1.is_some());
        if let Some(s1) = s1 {
            assert_eq!(s1.payload_prefix.len(), 40_000);
        }
        assert!(!hit);
        let p2 = make_eth_icmp_pkt([10, 0, 2, 1], [10, 0, 2, 2], 1, 2, &big);
        let s2 = parse_ipv4_icmp(1, &p2, 1, &mut rem, &mut hit);
        assert!(s2.is_some());
        if let Some(s2) = s2 {
            assert_eq!(s2.payload_prefix.len(), 10_000);
        }
        assert!(hit);
    }

    #[test]
    fn m7_icmp_budget_exhaustion_skips_empty_candidates_and_metadata_trunc_flag() {
        // Pair A exhausts 16 MB sample budget and 4 MB concat budget; Pair B has 1 byte after.
        let mut pkts = Vec::new();
        let big = vec![b'A'; 65_000];
        for seq in 1..=260u16 {
            pkts.push(make_eth_icmp_pkt([1, 1, 1, 1], [2, 2, 2, 2], 1, seq, &big));
        }
        for seq in 1..=4u16 {
            pkts.push(make_eth_icmp_pkt([3, 3, 3, 3], [4, 4, 4, 4], 2, seq, b"X"));
        }
        // Pair C has 4 distinct last bytes so payload_last_byte triggers (metadata-only).
        for (seq, b) in b"flag".iter().enumerate() {
            pkts.push(make_eth_icmp_pkt(
                [5, 5, 5, 5],
                [6, 6, 6, 6],
                3,
                seq as u16 + 1,
                &[*b],
            ));
        }
        let index = mk_raw_index(1, proto::ICMP, pkts);
        let res = analyze_icmp_covert(&index);
        let _ = std::fs::remove_file(&index.path);

        assert!(
            res.iter()
                .all(|r| !(r.mode.starts_with("payload_concat") && r.raw_len == 0)),
            "must not emit empty payload_concat after budget exhaustion: {res:?}"
        );
        let last_byte = res
            .iter()
            .find(|r| r.mode.starts_with("payload_last_byte") && r.mode.contains("5.5.5.5"));
        assert!(
            last_byte.is_some(),
            "expected metadata-only payload_last_byte"
        );
        if let Some(last_byte) = last_byte {
            assert!(
                !last_byte.payload_truncated,
                "metadata-only mode must not inherit sample_bytes_hit: {last_byte:?}"
            );
        }
    }

    #[test]
    fn m7_short_win_ping_and_hex_readability_and_usb_endpoint_isolation() {
        // Short Windows `ping -l 4` prefix (`abcd`) repeated x5 must not false positive.
        let win_pkts: Vec<Vec<u8>> = (1..=5u16)
            .map(|seq| make_eth_icmp_pkt([10, 0, 3, 1], [10, 0, 3, 2], 7, seq, b"abcd"))
            .collect();
        let win_idx = mk_raw_index(1, proto::ICMP, win_pkts);
        let win_res = analyze_icmp_covert(&win_idx);
        let _ = std::fs::remove_file(&win_idx.path);
        assert!(
            win_res.is_empty(),
            "short windows ping -l 4 should be ignored: {win_res:?}"
        );

        // ASCII hex-looking words whose hex decode is binary garbage stay `raw` with hex alt.
        let (enc, bytes, alts) = try_decode_covert_with_alts("deadbeefcafebabedeadbeefcafebabe");
        assert_eq!(enc, "raw");
        assert_eq!(bytes, b"deadbeefcafebabedeadbeefcafebabe");
        assert!(alts.iter().any(|a| a.starts_with("hex: ")));

        // Non-keyboard/non-mouse 64-byte vendor reports must NOT register USB endpoints.
        let make_usbpcap_vendor = |dev: u16| -> Vec<u8> {
            let mut p = vec![0u8; 27];
            p[0..2].copy_from_slice(&27u16.to_le_bytes()); // header_len
            p[17..19].copy_from_slice(&1u16.to_le_bytes()); // bus
            p[19..21].copy_from_slice(&dev.to_le_bytes()); // device
            p[21] = 0x81; // endpoint
            p[23..27].copy_from_slice(&64u32.to_le_bytes()); // data_len
            p.extend_from_slice(&[0xAB; 64]);
            p
        };
        let vendor_pkts: Vec<Vec<u8>> = (0..500u16).map(make_usbpcap_vendor).collect();
        let usb_idx = mk_raw_index(249, 0, vendor_pkts);
        let usb_res = analyze_usb_hid(&usb_idx);
        let _ = std::fs::remove_file(&usb_idx.path);
        assert_eq!(usb_res.hid_packet_count, 0);
        assert!(usb_res.usb_endpoints.is_empty());
        assert!(usb_res.keyboard_endpoints.is_empty());
        assert!(usb_res.mouse_endpoints.is_empty());

        // Mouse endpoints exceeding MAX_USB_ENDPOINTS must be capped cleanly.
        let make_usbpcap_mouse = |dev: u16| -> Vec<u8> {
            let mut p = vec![0u8; 27];
            p[0..2].copy_from_slice(&27u16.to_le_bytes());
            p[17..19].copy_from_slice(&1u16.to_le_bytes());
            p[19..21].copy_from_slice(&dev.to_le_bytes());
            p[21] = 0x82;
            p[22] = 1; // interrupt transfer
            p[23..27].copy_from_slice(&3u32.to_le_bytes());
            p.extend_from_slice(&[0x00, 1, 1]);
            p
        };
        let mouse_pkts: Vec<Vec<u8>> = (0..(MAX_USB_ENDPOINTS + 50) as u16)
            .map(make_usbpcap_mouse)
            .collect();
        let m_idx = mk_raw_index(249, 0, mouse_pkts);
        let m_res = analyze_usb_hid(&m_idx);
        let _ = std::fs::remove_file(&m_idx.path);
        assert_eq!(m_res.mouse_endpoints.len(), MAX_USB_ENDPOINTS);
        assert!(m_res.endpoints_truncated);
    }
}
