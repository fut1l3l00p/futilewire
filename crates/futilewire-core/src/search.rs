//! Default clue discovery (flags, credentials, uploads) and custom regex search.

use std::collections::HashSet;
use std::fs::File;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use base64::Engine as _;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::http::HttpTransaction;
use crate::model::{CaptureIndex, NO_STREAM, TransportProto, proto};

const MAX_SEARCH_REGEX_SIZE: usize = 2 * 1024 * 1024;
const MAX_SEARCH_REGEX_PATTERN_BYTES: usize = 4096;

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

fn compile_regex(pattern: &str) -> Result<Regex, CoreError> {
    if pattern.len() > MAX_SEARCH_REGEX_PATTERN_BYTES {
        return Err(CoreError::Malformed(format!(
            "无效正则表达式：模式长度 {} 字节超过上限 {MAX_SEARCH_REGEX_PATTERN_BYTES} 字节",
            pattern.len()
        )));
    }
    RegexBuilder::new(pattern)
        .size_limit(MAX_SEARCH_REGEX_SIZE)
        .dfa_size_limit(MAX_SEARCH_REGEX_SIZE)
        .build()
        .map_err(|e| {
            CoreError::Malformed(format!(
                "无效正则表达式：{e}（编译体积上限 {MAX_SEARCH_REGEX_SIZE} 字节）"
            ))
        })
}

fn default_flag_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(?:flag|ctf)\{[^}\r\n]{1,256}\}").ok())
        .as_ref()
}

fn default_pass_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)(?:^|[?&;\s])(pass|password|pwd)=([^&\s;"']*)"#).ok())
        .as_ref()
}

fn default_ftp_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?im)^\s*(USER|PASS)\s+(\S+)").ok())
        .as_ref()
}

fn open_cached_capture_file<'a>(
    index: &CaptureIndex,
    slot: &'a mut Option<File>,
) -> Result<&'a mut File, CoreError> {
    if slot.is_none() {
        let file = index.open_verified_capture_file().map_err(|err| {
            CoreError::Io(std::io::Error::new(
                err.kind(),
                format!("无法打开抓包文件 {}：{err}", index.path.display()),
            ))
        })?;
        *slot = Some(file);
    }
    slot.as_mut()
        .ok_or_else(|| CoreError::Io(std::io::Error::other("抓包文件句柄不可用")))
}

fn to_frame_number(pkt_idx: Option<u32>) -> Option<u32> {
    pkt_idx.map(|i| i.saturating_add(1))
}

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
    /// 1-based Wireshark-style frame number across all clue sources.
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

#[derive(Default)]
struct OffsetDirStream {
    bytes: Vec<u8>,
    /// Sorted compact intervals `(byte_end_exclusive, 1-based frame_num)`.
    spans: Vec<(usize, u32)>,
}

impl OffsetDirStream {
    fn from_chunks(chunks: Vec<crate::reassembly::TcpReassembledChunk>) -> Self {
        let mut bytes = Vec::new();
        let mut spans = Vec::new();
        for chunk in chunks {
            if chunk.data.is_empty() {
                continue;
            }
            let base = bytes.len();
            let chunk_len = chunk.data.len();
            for (i, (start, pkt_idx)) in chunk.offsets.iter().enumerate() {
                let start = *start;
                if start >= chunk_len {
                    continue;
                }
                let next = chunk
                    .offsets
                    .get(i + 1)
                    .map(|(next_start, _)| *next_start)
                    .unwrap_or(chunk_len)
                    .min(chunk_len);
                if next <= start {
                    continue;
                }
                spans.push((base.saturating_add(next), pkt_idx.saturating_add(1)));
            }
            bytes.extend_from_slice(&chunk.data);
        }
        Self { bytes, spans }
    }

    fn frame_for_offset(&self, byte_pos: usize, fallback_frame: u32) -> u32 {
        let idx = self
            .spans
            .partition_point(|(byte_end, _)| *byte_end <= byte_pos);
        match self.spans.get(idx) {
            Some((_, frame)) => *frame,
            None => self
                .spans
                .last()
                .map(|(_, frame)| *frame)
                .unwrap_or(fallback_frame),
        }
    }

    fn frame_for_needle(&self, needle: &[u8], search_from: &mut usize, fallback_frame: u32) -> u32 {
        if needle.is_empty() || needle.len() > self.bytes.len() {
            return fallback_frame;
        }
        let start = (*search_from).min(self.bytes.len());
        let found = self.bytes[start..]
            .windows(needle.len())
            .position(|w| w == needle)
            .map(|rel| start + rel)
            .or_else(|| self.bytes.windows(needle.len()).position(|w| w == needle));
        if let Some(off) = found {
            *search_from = off.saturating_add(needle.len());
            self.frame_for_offset(off, fallback_frame)
        } else {
            fallback_frame
        }
    }
}

struct OwnedSegment {
    seq: Option<u32>,
    pkt_idx: u32,
    data: Vec<u8>,
}

fn build_offset_dir_stream(segments: &[OwnedSegment], max_bytes: usize) -> OffsetDirStream {
    if segments.is_empty() || max_bytes == 0 {
        return OffsetDirStream {
            bytes: Vec::new(),
            spans: Vec::new(),
        };
    }
    let refs: Vec<crate::reassembly::TcpSeqSegment<'_>> = segments
        .iter()
        .map(|segment| crate::reassembly::TcpSeqSegment {
            seq: segment.seq,
            pkt_idx: segment.pkt_idx,
            data: segment.data.as_slice(),
        })
        .collect();
    let chunks = crate::reassembly::reassemble_tcp_seq_ordered(&refs, max_bytes);
    OffsetDirStream::from_chunks(chunks)
}

/// Assemble both directions of a stream in a single file open / single scan,
/// incorporating IPv4 reassembled fragments and recording compact byte-range to
/// frame mappings (R-04, FW-30/FW-36/FW-39).
fn assemble_stream_with_offsets(
    index: &CaptureIndex,
    file: &mut File,
    stream_id: u32,
    max_bytes: usize,
    cancel: Option<&AtomicBool>,
) -> Result<(OffsetDirStream, OffsetDirStream), CoreError> {
    if max_bytes == 0 || is_cancelled(cancel) {
        return Ok((OffsetDirStream::default(), OffsetDirStream::default()));
    }
    let pkts = index.packets_for_stream(stream_id);
    let mut a2b_segs: Vec<OwnedSegment> = Vec::new();
    let mut b2a_segs: Vec<OwnedSegment> = Vec::new();
    let mut a2b_read = 0usize;
    let mut b2a_read = 0usize;
    // Track per-direction caps so one large direction cannot starve the reverse direction.
    let dir_read_cap = max_bytes.saturating_mul(2).max(max_bytes);
    let mut raw_scratch: Vec<u8> = Vec::new();
    for &pkt_idx in pkts {
        if is_cancelled(cancel) {
            return Ok((OffsetDirStream::default(), OffsetDirStream::default()));
        }
        if a2b_read >= dir_read_cap && b2a_read >= dir_read_cap {
            break;
        }
        let is_b2a = index.packet_is_b2a_fast(pkt_idx as usize);
        if (is_b2a && b2a_read >= dir_read_cap) || (!is_b2a && a2b_read >= dir_read_cap) {
            continue;
        }
        let Some(rec) = index.packets.get(pkt_idx as usize) else {
            continue;
        };
        if let Err(err) = index.read_packet_bytes_into(file, pkt_idx as usize, &mut raw_scratch) {
            return Err(CoreError::Io(std::io::Error::other(format!(
                "读取流 {stream_id} 的包 {pkt_idx} 数据失败：{err}"
            ))));
        }
        let normalized = index.normalize_btsnoop_bytes(pkt_idx as usize, rec, &raw_scratch);
        let mut parsed = crate::protocols::parse_packet(normalized.as_ref(), rec.link_type);
        let payload: &[u8] = if let Some((proto_num, full)) = index.reassembled_frags.get(&pkt_idx)
        {
            crate::protocols::reparse_reassembled(&mut parsed, *proto_num, full);
            full.get(parsed.l4_payload_offset..).unwrap_or(&[])
        } else {
            parsed.l4_payload(normalized.as_ref())
        };
        if payload.is_empty() {
            continue;
        }
        let seg = OwnedSegment {
            seq: parsed.tcp_seq,
            pkt_idx,
            data: payload.to_vec(),
        };
        if is_b2a {
            b2a_read = b2a_read.saturating_add(payload.len());
            b2a_segs.push(seg);
        } else {
            a2b_read = a2b_read.saturating_add(payload.len());
            a2b_segs.push(seg);
        }
    }
    if is_cancelled(cancel) {
        return Ok((OffsetDirStream::default(), OffsetDirStream::default()));
    }
    Ok((
        build_offset_dir_stream(&a2b_segs, max_bytes),
        build_offset_dir_stream(&b2a_segs, max_bytes),
    ))
}

/// Discover default clues: flags, HTTP Basic auth, FTP credentials, common
/// password form/URL fields, and HTTP upload filenames.
pub fn find_default_clues(
    index: &CaptureIndex,
    txns: &[HttpTransaction],
    max_hits: usize,
) -> Vec<ClueHit> {
    find_default_clues_cancellable(index, txns, max_hits, None)
}

/// Same as [`find_default_clues`], checking `cancel` between items (R-07).
pub fn find_default_clues_cancellable(
    index: &CaptureIndex,
    txns: &[HttpTransaction],
    max_hits: usize,
    cancel: Option<&AtomicBool>,
) -> Vec<ClueHit> {
    if max_hits == 0 || is_cancelled(cancel) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let Some(flag_re) = default_flag_regex() else {
        return out;
    };
    let Some(pass_re) = default_pass_regex() else {
        return out;
    };
    let Some(ftp_re) = default_ftp_regex() else {
        return out;
    };

    for txn in txns {
        if is_cancelled(cancel) {
            return out;
        }
        let req_frame = to_frame_number(txn.request_frame);
        let resp_frame = to_frame_number(txn.response_frame);
        let req_text = String::from_utf8_lossy(&txn.req_body);
        let resp_text = String::from_utf8_lossy(&txn.resp_body);
        let url_text = if txn.query.is_empty() {
            txn.path.clone()
        } else {
            format!("{}?{}", txn.path, txn.query)
        };

        // Flags in request/response bodies and URL.
        if !req_text.is_empty() {
            push_flag_matches(
                flag_re,
                req_text.as_ref(),
                "HTTP 请求",
                Some(txn.stream_id),
                req_frame,
                &mut out,
                max_hits,
            );
        }
        if out.len() >= max_hits {
            return out;
        }
        if !resp_text.is_empty() {
            push_flag_matches(
                flag_re,
                resp_text.as_ref(),
                "HTTP 响应",
                Some(txn.stream_id),
                resp_frame,
                &mut out,
                max_hits,
            );
        }
        if out.len() >= max_hits {
            return out;
        }
        if !url_text.is_empty() {
            push_flag_matches(
                flag_re,
                &url_text,
                "HTTP URL",
                Some(txn.stream_id),
                req_frame,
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
                        frame_number: req_frame,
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
            ("HTTP POST 表单", req_text.as_ref()),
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
                    frame_number: req_frame,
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
                frame_number: req_frame,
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

    let mut capture_file: Option<File> = None;

    // FTP USER / PASS commands from control streams.
    for stream in &index.streams {
        if out.len() >= max_hits || is_cancelled(cancel) {
            break;
        }
        if !stream_might_be_ftp(index, stream) {
            continue;
        }
        let file = match open_cached_capture_file(index, &mut capture_file) {
            Ok(file) => file,
            Err(_) => break,
        };
        let (a2b, b2a) = match assemble_stream_with_offsets(
            index,
            file,
            stream.id,
            DEFAULT_STREAM_SCAN_BYTES,
            cancel,
        ) {
            Ok(dirs) => dirs,
            Err(_) => break,
        };
        for dir in [&a2b, &b2a] {
            if out.len() >= max_hits || is_cancelled(cancel) {
                return out;
            }
            if dir.bytes.is_empty() {
                continue;
            }
            let text = String::from_utf8_lossy(&dir.bytes);
            let mut cursor = 0usize;
            for cap in ftp_re.captures_iter(text.as_ref()) {
                if out.len() >= max_hits {
                    return out;
                }
                let cmd = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                let arg = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                if is_blank_or_separator_value(arg) {
                    continue;
                }
                let whole = cap.get(0).map(|m| m.as_str()).unwrap_or("");
                let start = cap.get(0).map(|m| m.start()).unwrap_or(0);
                let end = cap.get(0).map(|m| m.end()).unwrap_or(start);
                let frame = dir.frame_for_needle(
                    whole.trim().as_bytes(),
                    &mut cursor,
                    stream.first_pkt.saturating_add(1),
                );
                out.push(ClueHit {
                    kind: ClueKind::Credential,
                    stream_id: Some(stream.id),
                    frame_number: Some(frame),
                    source: "FTP".to_string(),
                    matched: format!("{} {}", cmd.to_ascii_uppercase(), arg),
                    snippet: snippet_around(text.as_ref(), start, end).trim().to_string(),
                });
            }
        }
    }
    if out.len() >= max_hits {
        return out;
    }

    // Scan remaining non-HTTP streams (TCP/UDP/SMTP/DNS/ICMP, etc.) for flags
    // with a per-stream byte cap, resolving starting packet index in one pass (R-03, R-04).
    let http_stream_ids: HashSet<u32> = txns.iter().map(|t| t.stream_id).collect();
    for stream in &index.streams {
        if out.len() >= max_hits || is_cancelled(cancel) {
            break;
        }
        if http_stream_ids.contains(&stream.id) || stream_might_be_http(index, stream) {
            continue;
        }
        let file = match open_cached_capture_file(index, &mut capture_file) {
            Ok(file) => file,
            Err(_) => break,
        };
        let (a2b, b2a) = match assemble_stream_with_offsets(
            index,
            file,
            stream.id,
            DEFAULT_STREAM_SCAN_BYTES,
            cancel,
        ) {
            Ok(dirs) => dirs,
            Err(_) => break,
        };
        for (label, dir) in [("原始流 A→B", &a2b), ("原始流 B→A", &b2a)] {
            if dir.bytes.is_empty() {
                continue;
            }
            if is_cancelled(cancel) {
                return out;
            }
            let text = String::from_utf8_lossy(&dir.bytes);
            let before = out.len();
            let fallback_frame = stream.first_pkt.saturating_add(1);
            push_flag_matches(
                flag_re,
                text.as_ref(),
                label,
                Some(stream.id),
                Some(fallback_frame),
                &mut out,
                max_hits,
            );
            let mut cursor = 0usize;
            for hit in &mut out[before..] {
                let actual_frame =
                    dir.frame_for_needle(hit.matched.as_bytes(), &mut cursor, fallback_frame);
                hit.frame_number = Some(actual_frame);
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

fn lossy_utf8_with_raw_map(raw: &[u8]) -> (String, Vec<usize>) {
    let mut out = String::with_capacity(raw.len());
    let mut map = Vec::with_capacity(raw.len());
    let mut pos = 0usize;
    while pos < raw.len() {
        match std::str::from_utf8(&raw[pos..]) {
            Ok(valid) => {
                for i in 0..valid.len() {
                    map.push(pos + i);
                }
                out.push_str(valid);
                break;
            }
            Err(err) => {
                let valid_len = err.valid_up_to();
                if valid_len > 0 {
                    let valid = &raw[pos..pos + valid_len];
                    if let Ok(s) = std::str::from_utf8(valid) {
                        for i in 0..valid_len {
                            map.push(pos + i);
                        }
                        out.push_str(s);
                    }
                    pos += valid_len;
                }
                let bad_len = err.error_len().unwrap_or(raw.len() - pos).max(1);
                out.push('\u{FFFD}');
                for _ in 0..'\u{FFFD}'.len_utf8() {
                    map.push(pos);
                }
                pos += bad_len;
            }
        }
    }
    (out, map)
}

fn is_readable_decoded_utf8(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    if s.chars()
        .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
    {
        Some(s.to_string())
    } else {
        None
    }
}

struct DecodedCandidate {
    label: &'static str,
    decoded: String,
    /// For token-based decoding (Base64/Hex), the raw byte offset where the token starts.
    token_start_offset: Option<usize>,
    /// For URL percent-decoding, maps decoded byte index -> source byte index.
    url_raw_offsets: Option<Vec<usize>>,
}

fn push_decoded_candidates(text: &str) -> Vec<DecodedCandidate> {
    use base64::Engine as _;
    let mut out = Vec::new();
    // 1. URL percent-decode if '%' appears.
    if text.contains('%') {
        let bytes = text.as_bytes();
        let mut decoded = Vec::with_capacity(bytes.len());
        let mut raw_offsets = Vec::with_capacity(bytes.len());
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
                raw_offsets.push(i);
                i += 3;
                changed = true;
                continue;
            }
            decoded.push(bytes[i]);
            raw_offsets.push(i);
            i += 1;
        }
        if changed {
            let (dec_str, dec_to_raw_idx) = lossy_utf8_with_raw_map(&decoded);
            let mapped_offsets: Vec<usize> = dec_to_raw_idx
                .into_iter()
                .map(|di| raw_offsets.get(di).copied().unwrap_or(0))
                .collect();
            out.push(DecodedCandidate {
                label: "URL解码",
                decoded: dec_str,
                token_start_offset: None,
                url_raw_offsets: Some(mapped_offsets),
            });
        }
    }
    // 2. Embedded Base64 tokens (>= 16 chars, bounded to first 64 tokens).
    static B64_RE: std::sync::OnceLock<Option<Regex>> = std::sync::OnceLock::new();
    let engine = base64::engine::general_purpose::STANDARD;
    if let Some(b64_re) = B64_RE
        .get_or_init(|| Regex::new(r"[A-Za-z0-9+/]{16,}={0,2}").ok())
        .as_ref()
    {
        for m in b64_re.find_iter(text).take(64) {
            let tok = m.as_str();
            if tok.len() % 4 == 0
                && let Ok(bytes) = engine.decode(tok.as_bytes())
                && let Some(decoded_text) = is_readable_decoded_utf8(&bytes)
            {
                out.push(DecodedCandidate {
                    label: "Base64解码",
                    decoded: decoded_text,
                    token_start_offset: Some(m.start()),
                    url_raw_offsets: None,
                });
            }
        }
    }
    // 3. Embedded Hex tokens (>= 16 even hex chars, bounded to first 64 tokens).
    static HEX_RE: std::sync::OnceLock<Option<Regex>> = std::sync::OnceLock::new();
    if let Some(hex_re) = HEX_RE
        .get_or_init(|| Regex::new(r"\b[0-9a-fA-F]{16,}\b").ok())
        .as_ref()
    {
        for m in hex_re.find_iter(text).take(64) {
            let tok = m.as_str();
            if tok.len().is_multiple_of(2)
                && let Ok(bytes) = hex::decode(tok)
                && let Some(decoded_text) = is_readable_decoded_utf8(&bytes)
            {
                out.push(DecodedCandidate {
                    label: "Hex解码",
                    decoded: decoded_text,
                    token_start_offset: Some(m.start()),
                    url_raw_offsets: None,
                });
            }
        }
    }
    out
}

/// Regex search over both raw and bounded decoded (URL / Base64 / Hex) text (`search --decoded`, N-13b, R-08).
/// Covers HTTP URL/headers/request body/response body and non-HTTP bounded stream payloads.
pub fn search_clues_decoded(
    index: &CaptureIndex,
    txns: &[HttpTransaction],
    pattern: &str,
    max_hits: usize,
) -> Result<Vec<ClueHit>, CoreError> {
    search_clues_decoded_cancellable(index, txns, pattern, max_hits, None)
}

/// Same as [`search_clues_decoded`], checking `cancel` between items (R-07).
pub fn search_clues_decoded_cancellable(
    index: &CaptureIndex,
    txns: &[HttpTransaction],
    pattern: &str,
    max_hits: usize,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<ClueHit>, CoreError> {
    if max_hits == 0 || is_cancelled(cancel) {
        return Ok(Vec::new());
    }
    let regex = compile_regex(pattern)?;
    let mut hits = search_clues_compiled(index, txns, &regex, max_hits, cancel);
    if hits.len() >= max_hits || is_cancelled(cancel) {
        return Ok(hits);
    }
    let mut seen: HashSet<(Option<u32>, String)> = hits
        .iter()
        .map(|h| (h.stream_id, h.matched.clone()))
        .collect();
    for txn in txns {
        if hits.len() >= max_hits || is_cancelled(cancel) {
            break;
        }
        let req_frame = to_frame_number(txn.request_frame);
        let resp_frame = to_frame_number(txn.response_frame);
        let req_hdrs: String = txn
            .req_headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}\n"))
            .collect();
        let resp_hdrs: String = txn
            .resp_headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}\n"))
            .collect();
        let url = format!("{} {}", txn.path, txn.query);
        let req_body = String::from_utf8_lossy(&txn.req_body);
        let resp_body = String::from_utf8_lossy(&txn.resp_body);
        let sources: [(Option<u32>, &str); 5] = [
            (req_frame, url.as_str()),
            (req_frame, req_hdrs.as_str()),
            (req_frame, req_body.as_ref()),
            (resp_frame, resp_hdrs.as_str()),
            (resp_frame, resp_body.as_ref()),
        ];
        for (frame, text) in sources {
            if text.is_empty() {
                continue;
            }
            for cand in push_decoded_candidates(text) {
                for m in regex.find_iter(&cand.decoded) {
                    if hits.len() >= max_hits {
                        return Ok(hits);
                    }
                    let val = m.as_str().to_string();
                    if seen.insert((Some(txn.stream_id), val.clone())) {
                        hits.push(ClueHit {
                            kind: ClueKind::RegexHit,
                            stream_id: Some(txn.stream_id),
                            frame_number: frame,
                            source: format!("HTTP {}", cand.label),
                            matched: val,
                            snippet: snippet_around(&cand.decoded, m.start(), m.end()),
                        });
                    }
                }
            }
        }
    }
    let http_stream_ids: HashSet<u32> = txns.iter().map(|t| t.stream_id).collect();
    let mut capture_file: Option<File> = None;
    for stream in &index.streams {
        if hits.len() >= max_hits || is_cancelled(cancel) {
            break;
        }
        if http_stream_ids.contains(&stream.id) || stream_might_be_http(index, stream) {
            continue;
        }
        let file = open_cached_capture_file(index, &mut capture_file)?;
        let (a2b, b2a) = assemble_stream_with_offsets(
            index,
            file,
            stream.id,
            DEFAULT_STREAM_SCAN_BYTES,
            cancel,
        )?;
        for (dir_label, dir) in [("原始流 A→B", &a2b), ("原始流 B→A", &b2a)] {
            if dir.bytes.is_empty() || is_cancelled(cancel) {
                continue;
            }
            let (text, text_to_raw) = lossy_utf8_with_raw_map(&dir.bytes);
            for cand in push_decoded_candidates(&text) {
                for m in regex.find_iter(&cand.decoded) {
                    if hits.len() >= max_hits {
                        return Ok(hits);
                    }
                    let val = m.as_str().to_string();
                    if seen.insert((Some(stream.id), val.clone())) {
                        let text_off = cand.token_start_offset.or_else(|| {
                            cand.url_raw_offsets
                                .as_ref()
                                .and_then(|map| map.get(m.start()).copied())
                        });
                        let raw_off =
                            text_off.and_then(|off| text_to_raw.get(off).copied().or(Some(off)));
                        let frame_num = raw_off
                            .map(|off| {
                                dir.frame_for_offset(off, stream.first_pkt.saturating_add(1))
                            })
                            .unwrap_or_else(|| stream.first_pkt.saturating_add(1));
                        hits.push(ClueHit {
                            kind: ClueKind::RegexHit,
                            stream_id: Some(stream.id),
                            frame_number: Some(frame_num),
                            source: format!("{dir_label} {}", cand.label),
                            matched: val,
                            snippet: snippet_around(&cand.decoded, m.start(), m.end()),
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
    search_clues_cancellable(index, txns, regex_pattern, max_hits, None)
}

/// Same as [`search_clues`], checking `cancel` between items (R-07).
pub fn search_clues_cancellable(
    index: &CaptureIndex,
    txns: &[HttpTransaction],
    regex_pattern: &str,
    max_hits: usize,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<ClueHit>, CoreError> {
    if max_hits == 0 || is_cancelled(cancel) {
        return Ok(Vec::new());
    }
    let regex = compile_regex(regex_pattern)?;
    Ok(search_clues_compiled(index, txns, &regex, max_hits, cancel))
}

fn search_clues_compiled(
    index: &CaptureIndex,
    txns: &[HttpTransaction],
    regex: &Regex,
    max_hits: usize,
    cancel: Option<&AtomicBool>,
) -> Vec<ClueHit> {
    if max_hits == 0 || is_cancelled(cancel) {
        return Vec::new();
    }
    let mut out = Vec::new();

    // HTTP transactions: URL, headers, request/response bodies.
    for txn in txns {
        if is_cancelled(cancel) {
            return out;
        }
        let sid = Some(txn.stream_id);
        let req_frame = to_frame_number(txn.request_frame);
        let resp_frame = to_frame_number(txn.response_frame);
        let url = if txn.query.is_empty() {
            txn.path.clone()
        } else {
            format!("{}?{}", txn.path, txn.query)
        };
        if push_regex_hits(regex, &url, "HTTP URL", sid, req_frame, &mut out, max_hits) {
            return out;
        }
        let req_headers_text: String = txn
            .req_headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}\n"))
            .collect();
        if !req_headers_text.is_empty()
            && push_regex_hits(
                regex,
                &req_headers_text,
                "HTTP 请求头",
                sid,
                req_frame,
                &mut out,
                max_hits,
            )
        {
            return out;
        }
        if !txn.req_body.is_empty() {
            let text = String::from_utf8_lossy(&txn.req_body);
            if push_regex_hits(
                regex,
                text.as_ref(),
                "HTTP 请求正文",
                sid,
                req_frame,
                &mut out,
                max_hits,
            ) {
                return out;
            }
        }
        let resp_headers_text: String = txn
            .resp_headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}\n"))
            .collect();
        if !resp_headers_text.is_empty()
            && push_regex_hits(
                regex,
                &resp_headers_text,
                "HTTP 响应头",
                sid,
                resp_frame,
                &mut out,
                max_hits,
            )
        {
            return out;
        }
        if !txn.resp_body.is_empty() {
            let text = String::from_utf8_lossy(&txn.resp_body);
            if push_regex_hits(
                regex,
                text.as_ref(),
                "HTTP 响应正文",
                sid,
                resp_frame,
                &mut out,
                max_hits,
            ) {
                return out;
            }
        }
    }

    // PacketMeta summaries.
    let mut meta_items: Vec<(&u32, &crate::model::PacketMeta)> = index.meta.iter().collect();
    meta_items.sort_by_key(|(k, _)| **k);
    for (pkt_idx, meta) in meta_items {
        if is_cancelled(cancel) {
            return out;
        }
        if meta.summary.is_empty() {
            continue;
        }
        let sid = index
            .packets
            .get(*pkt_idx as usize)
            .map(|rec| rec.stream_id)
            .filter(|id| *id != NO_STREAM);
        if push_regex_hits(
            regex,
            &meta.summary,
            "PacketMeta",
            sid,
            Some(*pkt_idx + 1),
            &mut out,
            max_hits,
        ) {
            return out;
        }
    }

    // Reassembled stream payloads with a per-stream byte cap and packet mapping (R-03, R-04).
    let http_stream_ids: HashSet<u32> = txns.iter().map(|t| t.stream_id).collect();
    let mut capture_file: Option<File> = None;
    for stream in &index.streams {
        if is_cancelled(cancel) {
            return out;
        }
        if http_stream_ids.contains(&stream.id) {
            continue;
        }
        let Ok(file) = open_cached_capture_file(index, &mut capture_file) else {
            break;
        };
        let Ok((a2b, b2a)) =
            assemble_stream_with_offsets(index, file, stream.id, DEFAULT_STREAM_SCAN_BYTES, cancel)
        else {
            continue;
        };
        for (label, dir) in [("流重组 A→B", &a2b), ("流重组 B→A", &b2a)] {
            if dir.bytes.is_empty() {
                continue;
            }
            let text = String::from_utf8_lossy(&dir.bytes);
            let before = out.len();
            let full = push_regex_hits(
                regex,
                text.as_ref(),
                label,
                Some(stream.id),
                Some(stream.first_pkt.saturating_add(1)),
                &mut out,
                max_hits,
            );
            let mut cursor = 0usize;
            for hit in &mut out[before..] {
                let actual_frame = dir.frame_for_needle(
                    hit.matched.as_bytes(),
                    &mut cursor,
                    stream.first_pkt.saturating_add(1),
                );
                hit.frame_number = Some(actual_frame);
            }
            if full {
                return out;
            }
        }
    }
    out
}
