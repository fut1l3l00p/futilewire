//! Default clue discovery (flags, credentials, uploads) and custom regex search.

use std::collections::HashSet;

use base64::Engine as _;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::http::HttpTransaction;
use crate::model::{CaptureIndex, NO_STREAM, TransportProto, proto};

/// Category of a clue hit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClueKind {
    Flag,
    Credential,
    UploadFilename,
    RegexHit,
}

/// One clue match with its source context.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClueHit {
    pub kind: ClueKind,
    pub stream_id: Option<u32>,
    pub frame_number: Option<u32>,
    pub source: String,
    pub matched: String,
    pub snippet: String,
}

const DEFAULT_STREAM_SCAN_BYTES: usize = 2 * 1024 * 1024;

fn snippet_around(text: &str, start: usize, end: usize) -> String {
    let before: String = text[..start]
        .chars()
        .rev()
        .take(40)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let after: String = text[end..].chars().take(60).collect();
    let mut s = format!("{before}{}{after}", &text[start..end]);
    s = s.replace(['\r', '\n'], " ");
    s
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h = (bytes[i + 1] as char).to_digit(16);
            let l = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (h, l) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn stream_might_be_ftp(index: &CaptureIndex, stream: &crate::model::StreamSummary) -> bool {
    if stream.proto != TransportProto::Tcp {
        return false;
    }
    if stream
        .app_proto
        .as_deref()
        .is_some_and(|a| a.eq_ignore_ascii_case("FTP"))
    {
        return true;
    }
    if stream.src_port == 21 || stream.dst_port == 21 {
        return true;
    }
    index.packets_for_stream(stream.id).iter().any(|&idx| {
        index
            .packets
            .get(idx as usize)
            .is_some_and(|p| (p.proto_flags & proto::FTP) != 0)
    })
}

/// Values that are empty or consist solely of parameter separators do not
/// represent real credentials/tokens.
fn is_blank_or_separator_value(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.is_empty()
        || trimmed
            .chars()
            .all(|c| c.is_whitespace() || matches!(c, '&' | '/' | ';' | '?' | '=' | ',' | ':'))
}

fn stream_might_be_http(index: &CaptureIndex, stream: &crate::model::StreamSummary) -> bool {
    if stream.proto != TransportProto::Tcp {
        return false;
    }
    if stream
        .app_proto
        .as_deref()
        .is_some_and(|a| a.eq_ignore_ascii_case("HTTP"))
    {
        return true;
    }
    if matches!(stream.src_port, 80 | 8080 | 8000) || matches!(stream.dst_port, 80 | 8080 | 8000) {
        return true;
    }
    index.packets_for_stream(stream.id).iter().any(|&idx| {
        index
            .packets
            .get(idx as usize)
            .is_some_and(|p| (p.proto_flags & proto::HTTP) != 0)
    })
}

fn push_flag_matches(
    regex: &Regex,
    text: &str,
    source: &str,
    stream_id: Option<u32>,
    frame_number: Option<u32>,
    out: &mut Vec<ClueHit>,
    max_hits: usize,
) {
    for m in regex.find_iter(text) {
        if out.len() >= max_hits {
            return;
        }
        out.push(ClueHit {
            kind: ClueKind::Flag,
            stream_id,
            frame_number,
            source: source.to_string(),
            matched: m.as_str().to_string(),
            snippet: snippet_around(text, m.start(), m.end()),
        });
    }
}

/// Discover default clues: flags, HTTP Basic auth, FTP credentials, common
/// password form/URL fields, and HTTP upload filenames.
pub fn find_default_clues(
    index: &CaptureIndex,
    txns: &[HttpTransaction],
    max_hits: usize,
) -> Vec<ClueHit> {
    if max_hits == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let flag_re = Regex::new(r"(?i)(?:flag|ctf)\{[^}\r\n]{1,256}\}").expect("flag regex");
    let pass_re =
        Regex::new(r#"(?i)(?:^|[?&;\s])(pass|password|pwd)=([^&\s;"']*)"#).expect("password regex");
    let ftp_re = Regex::new(r"(?im)^\s*(USER|PASS)\s+(\S+)").expect("ftp regex");

    for txn in txns {
        let req_text = String::from_utf8_lossy(&txn.req_body).into_owned();
        let resp_text = String::from_utf8_lossy(&txn.resp_body).into_owned();
        let url_text = if txn.query.is_empty() {
            txn.path.clone()
        } else {
            format!("{}?{}", txn.path, txn.query)
        };

        // Flags in request/response bodies and URL.
        if !req_text.is_empty() {
            push_flag_matches(
                &flag_re,
                &req_text,
                "HTTP 请求",
                Some(txn.stream_id),
                txn.request_frame,
                &mut out,
                max_hits,
            );
        }
        if out.len() >= max_hits {
            return out;
        }
        if !resp_text.is_empty() {
            push_flag_matches(
                &flag_re,
                &resp_text,
                "HTTP 响应",
                Some(txn.stream_id),
                txn.response_frame,
                &mut out,
                max_hits,
            );
        }
        if out.len() >= max_hits {
            return out;
        }
        if !url_text.is_empty() {
            push_flag_matches(
                &flag_re,
                &url_text,
                "HTTP URL",
                Some(txn.stream_id),
                txn.request_frame,
                &mut out,
                max_hits,
            );
        }
        if out.len() >= max_hits {
            return out;
        }

        // HTTP Basic Authorization header.
        for (name, value) in &txn.req_headers {
            if out.len() >= max_hits {
                return out;
            }
            if name.eq_ignore_ascii_case("authorization") {
                let trimmed = value.trim();
                if let Some((scheme, token)) = trimmed.split_once(char::is_whitespace)
                    && scheme.eq_ignore_ascii_case("basic")
                {
                    let token = token.trim();
                    if is_blank_or_separator_value(token) {
                        continue;
                    }
                    let decoded = base64::engine::general_purpose::STANDARD
                        .decode(token.as_bytes())
                        .or_else(|_| {
                            let mut padded = token.to_string();
                            while padded.len() % 4 != 0 {
                                padded.push('=');
                            }
                            base64::engine::general_purpose::STANDARD.decode(padded.as_bytes())
                        })
                        .map(|b| String::from_utf8_lossy(&b).into_owned())
                        .unwrap_or_else(|_| token.to_string());
                    if is_blank_or_separator_value(&decoded) {
                        continue;
                    }
                    out.push(ClueHit {
                        kind: ClueKind::Credential,
                        stream_id: Some(txn.stream_id),
                        frame_number: txn.request_frame,
                        source: "HTTP Authorization Basic".to_string(),
                        matched: decoded.clone(),
                        snippet: format!("Authorization: Basic {token} => {decoded}"),
                    });
                }
            }
        }

        // Common password fields in URL query and POST form bodies.
        for (label, text) in [
            ("HTTP URL 参数", url_text.as_str()),
            ("HTTP POST 表单", req_text.as_str()),
        ] {
            if out.len() >= max_hits {
                return out;
            }
            if text.is_empty() {
                continue;
            }
            for cap in pass_re.captures_iter(text) {
                if out.len() >= max_hits {
                    return out;
                }
                let whole = cap.get(0).map(|m| m.as_str()).unwrap_or("");
                let key = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                let val = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                let decoded_val = percent_decode(val);
                if is_blank_or_separator_value(&decoded_val) {
                    continue;
                }
                let trimmed = whole.trim_start_matches(['?', '&', ';', ' ', '\t', '\n', '\r']);
                let matched = if decoded_val == val {
                    trimmed.to_string()
                } else {
                    format!("{key}={decoded_val}")
                };
                let start = cap.get(0).map(|m| m.start()).unwrap_or(0);
                let end = cap.get(0).map(|m| m.end()).unwrap_or(start);
                out.push(ClueHit {
                    kind: ClueKind::Credential,
                    stream_id: Some(txn.stream_id),
                    frame_number: txn.request_frame,
                    source: label.to_string(),
                    matched,
                    snippet: snippet_around(text, start, end),
                });
            }
        }

        // Uploaded filenames.
        for upload in &txn.uploads {
            if out.len() >= max_hits {
                return out;
            }
            if upload.filename.trim().is_empty() {
                continue;
            }
            out.push(ClueHit {
                kind: ClueKind::UploadFilename,
                stream_id: Some(txn.stream_id),
                frame_number: txn.request_frame,
                source: "HTTP Multipart 上传".to_string(),
                matched: upload.filename.clone(),
                snippet: format!(
                    "字段 {}={}，类型 {}",
                    upload.field_name, upload.filename, upload.content_type
                ),
            });
        }
    }
    if out.len() >= max_hits {
        return out;
    }

    // FTP USER / PASS commands from control streams.
    for stream in &index.streams {
        if out.len() >= max_hits {
            break;
        }
        if !stream_might_be_ftp(index, stream) {
            continue;
        }
        let Ok(payload) = index.follow_stream(stream.id, DEFAULT_STREAM_SCAN_BYTES) else {
            continue;
        };
        let mut a2b = Vec::new();
        let mut b2a = Vec::new();
        for seg in &payload.segments {
            if seg.is_b2a {
                b2a.extend_from_slice(&seg.data);
            } else {
                a2b.extend_from_slice(&seg.data);
            }
        }
        for buf in [&a2b, &b2a] {
            if out.len() >= max_hits {
                return out;
            }
            let text = String::from_utf8_lossy(buf).into_owned();
            for cap in ftp_re.captures_iter(&text) {
                if out.len() >= max_hits {
                    return out;
                }
                let cmd = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                let arg = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                if is_blank_or_separator_value(arg) {
                    continue;
                }
                let start = cap.get(0).map(|m| m.start()).unwrap_or(0);
                let end = cap.get(0).map(|m| m.end()).unwrap_or(start);
                out.push(ClueHit {
                    kind: ClueKind::Credential,
                    stream_id: Some(stream.id),
                    frame_number: Some(stream.first_pkt),
                    source: "FTP".to_string(),
                    matched: format!("{} {}", cmd.to_ascii_uppercase(), arg),
                    snippet: snippet_around(&text, start, end).trim().to_string(),
                });
            }
        }
    }
    if out.len() >= max_hits {
        return out;
    }

    // Scan remaining non-HTTP streams (TCP/UDP/SMTP/DNS/ICMP, etc.) for flags
    // with a per-stream byte cap.
    let http_stream_ids: HashSet<u32> = txns.iter().map(|t| t.stream_id).collect();
    for stream in &index.streams {
        if out.len() >= max_hits {
            break;
        }
        if http_stream_ids.contains(&stream.id) || stream_might_be_http(index, stream) {
            continue;
        }
        let Ok(payload) = index.follow_stream(stream.id, DEFAULT_STREAM_SCAN_BYTES) else {
            continue;
        };
        let mut a2b = Vec::new();
        let mut b2a = Vec::new();
        let mut budget = DEFAULT_STREAM_SCAN_BYTES;
        for seg in &payload.segments {
            if budget == 0 {
                break;
            }
            let take = seg.data.len().min(budget);
            let target = if seg.is_b2a { &mut b2a } else { &mut a2b };
            target.extend_from_slice(&seg.data[..take]);
            budget -= take;
        }
        for (label, is_b2a, bytes) in [("原始流 A→B", false, &a2b), ("原始流 B→A", true, &b2a)]
        {
            if bytes.is_empty() {
                continue;
            }
            let text = String::from_utf8_lossy(bytes).into_owned();
            let before = out.len();
            push_flag_matches(
                &flag_re,
                &text,
                label,
                Some(stream.id),
                Some(stream.first_pkt),
                &mut out,
                max_hits,
            );
            // Resolve actual packet index for matched flags (N-19).
            for hit in &mut out[before..] {
                if let Some(actual_pkt) =
                    find_packet_containing(index, stream.id, is_b2a, hit.matched.as_bytes())
                {
                    hit.frame_number = Some(actual_pkt);
                }
            }
            if out.len() >= max_hits {
                return out;
            }
        }
    }
    out.truncate(max_hits);
    out
}

fn push_regex_hits(
    regex: &Regex,
    text: &str,
    source: &str,
    stream_id: Option<u32>,
    frame_number: Option<u32>,
    out: &mut Vec<ClueHit>,
    max_hits: usize,
) -> bool {
    for m in regex.find_iter(text) {
        if out.len() >= max_hits {
            return true;
        }
        out.push(ClueHit {
            kind: ClueKind::RegexHit,
            stream_id,
            frame_number,
            source: source.to_string(),
            matched: m.as_str().to_string(),
            snippet: snippet_around(text, m.start(), m.end()),
        });
    }
    false
}

fn find_packet_containing(
    index: &CaptureIndex,
    stream_id: u32,
    is_b2a: bool,
    needle: &[u8],
) -> Option<u32> {
    if needle.is_empty() {
        return None;
    }
    let pkts = index.packets_for_stream(stream_id);
    let Ok(mut file) = std::fs::File::open(&index.path) else {
        return None;
    };
    for &pkt_idx in pkts {
        if index.packet_is_b2a_fast(pkt_idx as usize) != is_b2a {
            continue;
        }
        let Some(rec) = index.packets.get(pkt_idx as usize) else {
            continue;
        };
        let Ok(bytes) = index.read_packet_bytes_from(&mut file, pkt_idx as usize) else {
            continue;
        };
        let parsed = crate::protocols::parse_packet(&bytes, rec.link_type);
        let payload = parsed.l4_payload(&bytes);
        if payload.windows(needle.len()).any(|w| w == needle) {
            return Some(pkt_idx);
        }
    }
    None
}

fn push_decoded_candidates(text: &str) -> Vec<(&'static str, String)> {
    use base64::Engine as _;
    let mut out = Vec::new();
    // 1. URL percent-decode if '%' appears.
    if text.contains('%') {
        let bytes = text.as_bytes();
        let mut decoded = Vec::with_capacity(bytes.len());
        let mut i = 0;
        let mut changed = false;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && let (Some(h), Some(l)) = (
                    bytes.get(i + 1).and_then(|&b| (b as char).to_digit(16)),
                    bytes.get(i + 2).and_then(|&b| (b as char).to_digit(16)),
                )
            {
                decoded.push(((h << 4) | l) as u8);
                i += 3;
                changed = true;
                continue;
            }
            decoded.push(bytes[i]);
            i += 1;
        }
        if changed {
            out.push(("URL解码", String::from_utf8_lossy(&decoded).into_owned()));
        }
    }
    // 2. Embedded Base64 tokens (>= 16 chars, bounded to first 64 tokens).
    static B64_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let b64_re =
        B64_RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/]{16,}={0,2}").expect("valid b64 regex"));
    let engine = base64::engine::general_purpose::STANDARD;
    for m in b64_re.find_iter(text).take(64) {
        let tok = m.as_str();
        if tok.len() % 4 == 0
            && let Ok(bytes) = engine.decode(tok.as_bytes())
            && !bytes.is_empty()
            && bytes
                .iter()
                .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        {
            out.push(("Base64解码", String::from_utf8_lossy(&bytes).into_owned()));
        }
    }
    // 3. Embedded Hex tokens (>= 16 even hex chars, bounded to first 64 tokens).
    static HEX_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let hex_re =
        HEX_RE.get_or_init(|| Regex::new(r"\b[0-9a-fA-F]{16,}\b").expect("valid hex regex"));
    for m in hex_re.find_iter(text).take(64) {
        let tok = m.as_str();
        if tok.len().is_multiple_of(2)
            && let Ok(bytes) = hex::decode(tok)
            && !bytes.is_empty()
            && bytes
                .iter()
                .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        {
            out.push(("Hex解码", String::from_utf8_lossy(&bytes).into_owned()));
        }
    }
    out
}

/// Regex search over both raw and bounded decoded (URL / Base64 / Hex) text (`search --decoded`, N-13b).
pub fn search_clues_decoded(
    index: &CaptureIndex,
    txns: &[HttpTransaction],
    pattern: &str,
    max_hits: usize,
) -> Result<Vec<ClueHit>, CoreError> {
    let mut hits = search_clues(index, txns, pattern, max_hits)?;
    if hits.len() >= max_hits {
        return Ok(hits);
    }
    let regex =
        Regex::new(pattern).map_err(|e| CoreError::Malformed(format!("无效正则表达式：{e}")))?;
    let mut seen: HashSet<(Option<u32>, String)> = hits
        .iter()
        .map(|h| (h.stream_id, h.matched.clone()))
        .collect();
    for txn in txns {
        if hits.len() >= max_hits {
            break;
        }
        let sources = [
            (txn.request_frame, format!("{} {}", txn.path, txn.query)),
            (
                txn.request_frame,
                String::from_utf8_lossy(&txn.req_body).into_owned(),
            ),
            (
                txn.response_frame,
                String::from_utf8_lossy(&txn.resp_body).into_owned(),
            ),
        ];
        for (frame, text) in sources {
            for (label, decoded) in push_decoded_candidates(&text) {
                for m in regex.find_iter(&decoded) {
                    if hits.len() >= max_hits {
                        return Ok(hits);
                    }
                    let val = m.as_str().to_string();
                    if seen.insert((Some(txn.stream_id), val.clone())) {
                        hits.push(ClueHit {
                            kind: ClueKind::RegexHit,
                            stream_id: Some(txn.stream_id),
                            frame_number: frame,
                            source: format!("HTTP {label}"),
                            matched: val,
                            snippet: snippet_around(&decoded, m.start(), m.end()),
                        });
                    }
                }
            }
        }
    }
    Ok(hits)
}

/// Search HTTP requests/responses (including decoded bodies), packet metadata
/// summaries, and reassembled streams with a user-supplied regular expression.
pub fn search_clues(
    index: &CaptureIndex,
    txns: &[HttpTransaction],
    regex_pattern: &str,
    max_hits: usize,
) -> Result<Vec<ClueHit>, CoreError> {
    let regex = Regex::new(regex_pattern)
        .map_err(|e| CoreError::Malformed(format!("无效正则表达式：{e}")))?;
    if max_hits == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();

    // HTTP transactions: URL, headers, request/response bodies.
    for txn in txns {
        let sid = Some(txn.stream_id);
        let url = if txn.query.is_empty() {
            txn.path.clone()
        } else {
            format!("{}?{}", txn.path, txn.query)
        };
        if push_regex_hits(
            &regex,
            &url,
            "HTTP URL",
            sid,
            txn.request_frame,
            &mut out,
            max_hits,
        ) {
            return Ok(out);
        }
        let req_headers_text: String = txn
            .req_headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}\n"))
            .collect();
        if !req_headers_text.is_empty()
            && push_regex_hits(
                &regex,
                &req_headers_text,
                "HTTP 请求头",
                sid,
                txn.request_frame,
                &mut out,
                max_hits,
            )
        {
            return Ok(out);
        }
        if !txn.req_body.is_empty() {
            let text = String::from_utf8_lossy(&txn.req_body);
            if push_regex_hits(
                &regex,
                &text,
                "HTTP 请求正文",
                sid,
                txn.request_frame,
                &mut out,
                max_hits,
            ) {
                return Ok(out);
            }
        }
        let resp_headers_text: String = txn
            .resp_headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}\n"))
            .collect();
        if !resp_headers_text.is_empty()
            && push_regex_hits(
                &regex,
                &resp_headers_text,
                "HTTP 响应头",
                sid,
                txn.response_frame,
                &mut out,
                max_hits,
            )
        {
            return Ok(out);
        }
        if !txn.resp_body.is_empty() {
            let text = String::from_utf8_lossy(&txn.resp_body);
            if push_regex_hits(
                &regex,
                &text,
                "HTTP 响应正文",
                sid,
                txn.response_frame,
                &mut out,
                max_hits,
            ) {
                return Ok(out);
            }
        }
    }

    // PacketMeta summaries.
    let mut meta_items: Vec<(&u32, &crate::model::PacketMeta)> = index.meta.iter().collect();
    meta_items.sort_by_key(|(k, _)| **k);
    for (pkt_idx, meta) in meta_items {
        if meta.summary.is_empty() {
            continue;
        }
        let sid = index
            .packets
            .get(*pkt_idx as usize)
            .map(|rec| rec.stream_id)
            .filter(|id| *id != NO_STREAM);
        if push_regex_hits(
            &regex,
            &meta.summary,
            "PacketMeta",
            sid,
            Some(*pkt_idx + 1),
            &mut out,
            max_hits,
        ) {
            return Ok(out);
        }
    }

    // Reassembled stream payloads with a per-stream byte cap.
    for stream in &index.streams {
        let Ok(payload) = index.follow_stream(stream.id, DEFAULT_STREAM_SCAN_BYTES) else {
            continue;
        };
        let mut a2b = Vec::new();
        let mut b2a = Vec::new();
        for seg in &payload.segments {
            if seg.is_b2a {
                let rem = DEFAULT_STREAM_SCAN_BYTES.saturating_sub(b2a.len());
                if rem > 0 {
                    b2a.extend_from_slice(&seg.data[..seg.data.len().min(rem)]);
                }
            } else {
                let rem = DEFAULT_STREAM_SCAN_BYTES.saturating_sub(a2b.len());
                if rem > 0 {
                    a2b.extend_from_slice(&seg.data[..seg.data.len().min(rem)]);
                }
            }
        }
        for (label, bytes) in [("流重组 A→B", &a2b), ("流重组 B→A", &b2a)] {
            if bytes.is_empty() {
                continue;
            }
            let text = String::from_utf8_lossy(bytes);
            if push_regex_hits(
                &regex,
                &text,
                label,
                Some(stream.id),
                Some(stream.first_pkt),
                &mut out,
                max_hits,
            ) {
                return Ok(out);
            }
        }
    }
    Ok(out)
}
