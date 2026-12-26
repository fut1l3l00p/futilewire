//! HTTP transaction extraction, body decoding, multipart upload parsing, and static-resource spoof checks.

use std::collections::BTreeMap;
use std::io::Read;

use crate::model::{CaptureIndex, TransportProto, proto};

/// One file uploaded inside a multipart/form-data request body.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MultipartFile {
    pub field_name: String,
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
}

/// A paired HTTP request/response on one TCP stream.
#[derive(Clone, Debug, Default)]
pub struct HttpTransaction {
    pub stream_id: u32,
    pub host: String,
    pub method: String,
    pub path: String,
    pub query: String,
    pub status: Option<u16>,
    pub content_type: String,
    pub req_content_type: String,
    pub req_headers: Vec<(String, String)>,
    pub resp_headers: Vec<(String, String)>,
    pub req_body: Vec<u8>,
    pub resp_body: Vec<u8>,
    pub resp_filename: Option<String>,
    pub uploads: Vec<MultipartFile>,
    pub is_static_ext: bool,
    pub spoof_exempt: bool,
    pub spoof_reason: Option<String>,
    /// 0-based packet index of the HTTP request, if known.
    pub request_frame: Option<u32>,
    /// 0-based packet index of the HTTP response, if known.
    pub response_frame: Option<u32>,
    pub req_body_truncated: bool,
    pub resp_body_truncated: bool,
}

/// Aggregated view of one `(host, path)` pair across HTTP transactions.
#[derive(Clone, Debug, Default)]
pub struct HttpPathNode {
    pub host: String,
    pub path: String,
    pub count: u32,
    pub status_counts: Vec<(u16, u32)>,
    pub all_404: bool,
    pub is_static: bool,
    pub spoof_exempt: bool,
    pub spoof_reasons: Vec<String>,
    pub stream_ids: Vec<u32>,
}

const STATIC_EXTENSIONS: &[&str] = &[
    "js", "css", "png", "jpg", "jpeg", "gif", "ico", "svg", "woff", "woff2", "ttf", "webp",
];

/// Linear-time O(N + M) substring search (KMP) for untrusted HTTP/SMTP payloads.
pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let m = needle.len();
    if m == 0 || m > haystack.len() {
        return None;
    }
    if m == 1 {
        let b = needle[0];
        return haystack.iter().position(|&x| x == b);
    }
    if m == 2 {
        let (a, b) = (needle[0], needle[1]);
        for i in 0..haystack.len() - 1 {
            if haystack[i] == a && haystack[i + 1] == b {
                return Some(i);
            }
        }
        return None;
    }
    let mut lps = vec![0usize; m];
    let mut len = 0usize;
    let mut i = 1usize;
    while i < m {
        if needle[i] == needle[len] {
            len += 1;
            lps[i] = len;
            i += 1;
        } else if len != 0 {
            len = lps[len - 1];
        } else {
            lps[i] = 0;
            i += 1;
        }
    }
    let mut hi = 0usize;
    let mut ni = 0usize;
    while hi < haystack.len() {
        if haystack[hi] == needle[ni] {
            hi += 1;
            ni += 1;
            if ni == m {
                return Some(hi - m);
            }
        } else if ni != 0 {
            ni = lps[ni - 1];
        } else {
            hi += 1;
        }
    }
    None
}

pub(crate) fn find_subslice_from(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from >= haystack.len() {
        return None;
    }
    find_subslice(&haystack[from..], needle).map(|p| p + from)
}

/// Decode a chunked transfer-encoded body with optional chunk extensions and
/// a strict output size cap. Malformed input stops decoding cleanly.
pub fn decode_chunked(raw: &[u8], max_bytes: usize) -> Vec<u8> {
    decode_chunked_with_consumed(raw, max_bytes).0
}

fn decode_chunked_with_consumed(raw: &[u8], max_bytes: usize) -> (Vec<u8>, usize, bool) {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut consumed = 0usize;
    let mut truncated = false;
    let mut saw_terminal = false;

    loop {
        if pos >= raw.len() {
            break;
        }
        // Locate end of chunk-size line.
        let mut line_end = None;
        let mut next_line = raw.len();
        let mut i = pos;
        while i < raw.len() {
            if raw[i] == b'\n' {
                if i > pos && raw[i - 1] == b'\r' {
                    line_end = Some(i - 1);
                } else {
                    line_end = Some(i);
                }
                next_line = i + 1;
                break;
            }
            i += 1;
        }
        let Some(line_end) = line_end else {
            truncated = true;
            consumed = raw.len();
            break;
        };
        let line = &raw[pos..line_end];
        let size_part = match line.iter().position(|&b| b == b';') {
            Some(idx) => &line[..idx],
            None => line,
        };
        let size_str = String::from_utf8_lossy(size_part);
        let size_str = size_str.trim();
        let Ok(size) = u64::from_str_radix(size_str, 16) else {
            truncated = true;
            consumed = next_line;
            break;
        };
        if size == 0 {
            saw_terminal = true;
            // Terminal chunk: skip optional trailer lines up to the blank line.
            let mut p = next_line;
            loop {
                if p >= raw.len() {
                    consumed = raw.len();
                    break;
                }
                if raw[p] == b'\r' && p + 1 < raw.len() && raw[p + 1] == b'\n' {
                    p += 2;
                    consumed = p;
                    break;
                }
                if raw[p] == b'\n' {
                    p += 1;
                    consumed = p;
                    break;
                }
                match raw[p..].iter().position(|&b| b == b'\n') {
                    Some(rel) => p += rel + 1,
                    None => {
                        consumed = raw.len();
                        break;
                    }
                }
            }
            break;
        }
        let data_start = next_line;
        if data_start >= raw.len() {
            consumed = raw.len();
            break;
        }
        let avail = raw.len() - data_start;
        let take = (size as usize).min(avail);
        if out.len() < max_bytes {
            let remaining = max_bytes - out.len();
            let copy = take.min(remaining);
            out.extend_from_slice(&raw[data_start..data_start + copy]);
            if copy < take {
                truncated = true;
            }
        } else if take > 0 {
            truncated = true;
        }
        if (size as usize) > avail {
            // Truncated final chunk.
            truncated = true;
            consumed = raw.len();
            break;
        }
        let after = data_start + size as usize;
        if after + 2 <= raw.len() && raw[after] == b'\r' && raw[after + 1] == b'\n' {
            pos = after + 2;
            consumed = pos;
        } else if after < raw.len() && raw[after] == b'\n' {
            pos = after + 1;
            consumed = pos;
        } else {
            consumed = raw.len();
            break;
        }
        if pos >= raw.len() {
            break;
        }
    }
    if !saw_terminal {
        truncated = true;
    }
    (out, consumed, truncated)
}

fn read_limited<R: Read>(mut reader: R, max_bytes: usize) -> Option<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    if max_bytes == 0 {
        let mut probe = [0u8; 1];
        let truncated = matches!(reader.read(&mut probe), Ok(n) if n > 0);
        return Some((out, truncated));
    }
    let mut truncated = false;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes - out.len();
                let take = n.min(remaining);
                out.extend_from_slice(&buf[..take]);
                if n > take {
                    truncated = true;
                    break;
                }
                if out.len() >= max_bytes {
                    let mut probe = [0u8; 1];
                    if matches!(reader.read(&mut probe), Ok(m) if m > 0) {
                        truncated = true;
                    }
                    break;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some((out, truncated))
}

const MAX_CONTENT_ENCODING_HEADER_BYTES: usize = 1024;
const MAX_CONTENT_ENCODING_LAYERS: usize = 4;
const MAX_HTTP_HEADER_VALUE_BYTES: usize = 4096;
const MAX_HTTP_HEADER_TOTAL_BYTES_PER_STREAM: usize = 16 * 1024 * 1024;
const MAX_HTTP_TRANSACTIONS_GLOBAL: usize = 65_536;
const MAX_HTTP_STATUS_LINE_LEN: usize = 512;
const MAX_HTTP_NEXT_LINE_LEN: usize = 512;

fn copy_truncated(raw: &[u8], max_bytes: usize) -> (Vec<u8>, bool) {
    let n = raw.len().min(max_bytes);
    (raw[..n].to_vec(), n < raw.len())
}

fn decompress_one(raw: &[u8], encoding: &str, max_bytes: usize) -> Option<(Vec<u8>, bool)> {
    match encoding {
        "gzip" | "x-gzip" => {
            let decoder = flate2::read::MultiGzDecoder::new(raw);
            read_limited(decoder, max_bytes)
        }
        "deflate" => {
            let decoder = flate2::read::ZlibDecoder::new(raw);
            if let Some(out) = read_limited(decoder, max_bytes) {
                return Some(out);
            }
            let decoder = flate2::read::DeflateDecoder::new(raw);
            read_limited(decoder, max_bytes)
        }
        "br" => {
            let decoder = brotli::Decompressor::new(raw, 4096);
            read_limited(decoder, max_bytes)
        }
        "zstd" | "x-zstd" => {
            let decoder = zstd::stream::read::Decoder::new(raw).ok()?;
            read_limited(decoder, max_bytes)
        }
        _ => None,
    }
}

fn decompress_body_with_trunc(
    raw: &[u8],
    content_encoding: &str,
    max_bytes: usize,
) -> (Vec<u8>, bool) {
    if raw.is_empty() {
        return (Vec::new(), false);
    }
    if max_bytes == 0 {
        return (Vec::new(), true);
    }
    let header = if content_encoding.len() > MAX_CONTENT_ENCODING_HEADER_BYTES {
        return (copy_truncated(raw, max_bytes).0, true);
    } else {
        content_encoding
    };
    let mut encodings: Vec<String> = Vec::new();
    let mut exceeded_layers = false;
    let mut unknown_encoding = false;
    for part in header.split(',') {
        let enc = part.trim().to_ascii_lowercase();
        if enc.is_empty() || enc == "identity" {
            continue;
        }
        if !matches!(
            enc.as_str(),
            "gzip" | "x-gzip" | "deflate" | "br" | "zstd" | "x-zstd"
        ) {
            unknown_encoding = true;
            break;
        }
        if encodings.len() >= MAX_CONTENT_ENCODING_LAYERS {
            exceeded_layers = true;
            break;
        }
        encodings.push(enc);
    }
    if encodings.is_empty() {
        let (out, trunc) = copy_truncated(raw, max_bytes);
        return (out, trunc || unknown_encoding || exceeded_layers);
    }
    if exceeded_layers || unknown_encoding {
        let (out, _) = copy_truncated(raw, max_bytes);
        return (out, true);
    }
    let mut iter = encodings.iter().rev();
    let first = iter.next().expect("non-empty encodings");
    let (mut current, mut truncated) = match decompress_one(raw, first, max_bytes) {
        Some(res) => res,
        None => {
            let (out, _) = copy_truncated(raw, max_bytes);
            return (out, true);
        }
    };
    for enc in iter {
        match decompress_one(&current, enc, max_bytes) {
            Some((out, t)) => {
                current = out;
                truncated |= t;
            }
            None => {
                let (out, _) = copy_truncated(raw, max_bytes);
                return (out, true);
            }
        }
    }
    if current.len() > max_bytes {
        current.truncate(max_bytes);
        truncated = true;
    }
    (current, truncated)
}

/// Decompress an HTTP body according to `Content-Encoding`, truncating at
/// `max_bytes` to resist decompression bombs. On decode failure the raw bytes
/// are returned (truncated to `max_bytes`).
pub fn decompress_body(raw: &[u8], content_encoding: &str, max_bytes: usize) -> Vec<u8> {
    decompress_body_with_trunc(raw, content_encoding, max_bytes).0
}

struct HttpMessage {
    method: Option<String>,
    uri: Option<String>,
    status: Option<u16>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    body_truncated: bool,
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn parse_content_length(headers: &[(String, String)]) -> Option<usize> {
    header_value(headers, "content-length").and_then(|v| v.trim().parse::<usize>().ok())
}

fn parse_transfer_chunked(headers: &[(String, String)]) -> bool {
    header_value(headers, "transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false)
}

/// Hard upper bound on parsed HTTP messages per TCP stream direction.
pub const MAX_HTTP_MESSAGES_PER_STREAM: usize = 4096;

fn truncate_header_str(s: &str) -> String {
    if s.len() <= MAX_HTTP_HEADER_VALUE_BYTES {
        s.to_string()
    } else {
        let mut end = MAX_HTTP_HEADER_VALUE_BYTES;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s[..end].to_string()
    }
}

fn collect_headers(
    raw_headers: &[httparse::Header<'_>],
    remaining_bytes: &mut usize,
) -> Vec<(String, String)> {
    let mut hdrs = Vec::with_capacity(raw_headers.len().min(128));
    for h in raw_headers {
        let name = truncate_header_str(h.name);
        let value_cow = String::from_utf8_lossy(h.value);
        let value = truncate_header_str(value_cow.trim());
        let cost = name.len().saturating_add(value.len());
        if cost > *remaining_bytes {
            break;
        }
        *remaining_bytes = remaining_bytes.saturating_sub(cost);
        hdrs.push((name, value));
    }
    hdrs
}

fn chunk_decode_cap(allowed: usize, encoding: &str) -> usize {
    if allowed == 0 {
        return 0;
    }
    let has_compression = encoding
        .split(',')
        .map(|s| s.trim())
        .any(|s| !s.is_empty() && !s.eq_ignore_ascii_case("identity"));
    if has_compression {
        allowed
            .saturating_add(64 * 1024)
            .min(allowed.saturating_mul(2))
    } else {
        allowed
    }
}

fn parse_http_requests(
    buf: &[u8],
    max_body: usize,
    max_messages: usize,
    remaining_bytes: &mut usize,
    header_remaining_bytes: &mut usize,
) -> Vec<HttpMessage> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut processed = 0usize;
    while pos < buf.len() && processed < max_messages && *header_remaining_bytes > 0 {
        while pos < buf.len() && (buf[pos] == b'\r' || buf[pos] == b'\n') {
            pos += 1;
        }
        if pos >= buf.len() {
            break;
        }
        let mut headers = [httparse::EMPTY_HEADER; 128];
        let mut req = httparse::Request::new(&mut headers);
        let consumed = match req.parse(&buf[pos..]) {
            Ok(httparse::Status::Complete(n)) => n,
            _ => break,
        };
        let method = truncate_header_str(req.method.unwrap_or(""));
        let uri = truncate_header_str(req.path.unwrap_or(""));
        let meta_cost = method.len().saturating_add(uri.len());
        *header_remaining_bytes = header_remaining_bytes.saturating_sub(meta_cost);
        let hdrs = collect_headers(req.headers, header_remaining_bytes);
        let body_start = pos + consumed;
        let chunked = parse_transfer_chunked(&hdrs);
        let encoding = header_value(&hdrs, "content-encoding")
            .unwrap_or("")
            .to_string();
        let (body, body_truncated, next_pos) = if chunked {
            let allowed = max_body.min(*remaining_bytes);
            let decode_cap = chunk_decode_cap(allowed, &encoding);
            let (decoded, used, chunk_trunc) =
                decode_chunked_with_consumed(&buf[body_start..], decode_cap);
            if allowed == 0 {
                (
                    Vec::new(),
                    chunk_trunc || !decoded.is_empty(),
                    body_start + used.max(1),
                )
            } else {
                let (decompressed, decomp_trunc) =
                    decompress_body_with_trunc(&decoded, &encoding, allowed);
                (
                    decompressed,
                    chunk_trunc || decomp_trunc,
                    body_start + used.max(1),
                )
            }
        } else if let Some(len) = parse_content_length(&hdrs) {
            let allowed = max_body.min(*remaining_bytes);
            let avail = buf.len().saturating_sub(body_start);
            let take = len.min(avail);
            if allowed == 0 {
                (Vec::new(), take > 0 || take < len, body_start + take)
            } else {
                let raw = &buf[body_start..body_start + take];
                let (decompressed, decomp_trunc) =
                    decompress_body_with_trunc(raw, &encoding, allowed);
                (decompressed, take < len || decomp_trunc, body_start + take)
            }
        } else {
            (Vec::new(), false, body_start)
        };
        *remaining_bytes = remaining_bytes.saturating_sub(body.len());
        processed += 1;
        out.push(HttpMessage {
            method: Some(method),
            uri: Some(uri),
            status: None,
            headers: hdrs,
            body,
            body_truncated,
        });
        if next_pos <= pos || next_pos >= buf.len() {
            break;
        }
        pos = next_pos;
    }
    out
}

fn looks_like_http_response_start(bytes: &[u8]) -> bool {
    if !(bytes.starts_with(b"HTTP/1.0 ") || bytes.starts_with(b"HTTP/1.1 ")) {
        return false;
    }
    let scan_end = bytes.len().min(MAX_HTTP_STATUS_LINE_LEN);
    let nl_opt = bytes[..scan_end].iter().position(|&b| b == b'\n');
    let mut line = match nl_opt {
        Some(nl) => &bytes[..nl],
        None if bytes.len() > MAX_HTTP_STATUS_LINE_LEN => return false,
        None => bytes,
    };
    if line.last() == Some(&b'\r') {
        line = &line[..line.len() - 1];
    }
    if line.len() < 12 {
        return false;
    }
    let status_ok = matches!(line[9], b'1'..=b'5')
        && line[10].is_ascii_digit()
        && line[11].is_ascii_digit()
        && matches!(line.get(12), None | Some(b' '));
    // Require reason phrase (if present) to be printable ASCII so binary/text bodies
    // containing "HTTP/1.1 200 ..." prose don't falsely split (N-21).
    let reason_ok = line
        .get(13..)
        .is_none_or(|r| r.iter().all(|b| b.is_ascii_graphic() || *b == b' '));
    if !status_ok || !reason_ok {
        return false;
    }
    // Also require at least one bounded CRLF/LF header line following status line when multiline.
    match nl_opt {
        Some(nl) => {
            let rest = &bytes[nl + 1..];
            if rest.is_empty() || rest.starts_with(b"\r\n") || rest.starts_with(b"\n") {
                true
            } else {
                let next_scan = rest.len().min(MAX_HTTP_NEXT_LINE_LEN);
                rest[..next_scan]
                    .iter()
                    .position(|&b| b == b'\n')
                    .is_some_and(|e| rest[..e].contains(&b':'))
            }
        }
        None => true,
    }
}

/// Return the byte offset at which a conservative pipelined next-response
/// boundary starts, excluding a preceding CRLF/LF delimiter.
/// Runs in linear time even on adversarial buffers full of `"HTTP/1.1 200 "` tokens.
fn find_next_http_response_boundary(raw: &[u8]) -> Option<usize> {
    if looks_like_http_response_start(raw) {
        return Some(0);
    }
    let mut from = 0usize;
    while let Some(rel) = find_subslice_from(raw, b"HTTP/1.", from) {
        // Check the preceding newline boundary in O(1) before inspecting the status line.
        let boundary = if rel >= 2 && &raw[rel - 2..rel] == b"\r\n" {
            Some(rel - 2)
        } else if rel >= 1 && raw[rel - 1] == b'\n' {
            Some(rel - 1)
        } else {
            None
        };
        if let Some(off) = boundary
            && looks_like_http_response_start(&raw[rel..])
        {
            return Some(off);
        }
        from = rel + 7;
    }
    None
}

fn parse_http_responses(
    buf: &[u8],
    max_body: usize,
    head_hints: &[bool],
    max_messages: usize,
    remaining_bytes: &mut usize,
    header_remaining_bytes: &mut usize,
) -> Vec<HttpMessage> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut processed = 0usize;
    while pos < buf.len() && processed < max_messages && *header_remaining_bytes > 0 {
        while pos < buf.len() && (buf[pos] == b'\r' || buf[pos] == b'\n') {
            pos += 1;
        }
        if pos >= buf.len() {
            break;
        }
        if !buf[pos..].starts_with(b"HTTP/") {
            break;
        }
        let mut headers = [httparse::EMPTY_HEADER; 128];
        let mut resp = httparse::Response::new(&mut headers);
        let consumed = match resp.parse(&buf[pos..]) {
            Ok(httparse::Status::Complete(n)) => n,
            _ => break,
        };
        let status = resp.code;
        let hdrs = collect_headers(resp.headers, header_remaining_bytes);
        let body_start = pos + consumed;
        let informational = matches!(status, Some(100..=199));
        // Informational responses do not occupy a slot in `out`, so they must
        // not consume a `head_hints` entry either.
        let head_response = if informational {
            false
        } else {
            head_hints.get(out.len()).copied().unwrap_or(false)
        };
        let no_body = informational || head_response || matches!(status, Some(204) | Some(304));
        let chunked = parse_transfer_chunked(&hdrs);
        let encoding = header_value(&hdrs, "content-encoding")
            .unwrap_or("")
            .to_string();
        let (body, body_truncated, next_pos) = if no_body {
            (Vec::new(), false, body_start)
        } else if chunked {
            let allowed = max_body.min(*remaining_bytes);
            let decode_cap = chunk_decode_cap(allowed, &encoding);
            let (decoded, used, chunk_trunc) =
                decode_chunked_with_consumed(&buf[body_start..], decode_cap);
            if allowed == 0 {
                (
                    Vec::new(),
                    chunk_trunc || !decoded.is_empty(),
                    body_start + used.max(1),
                )
            } else {
                let (decompressed, decomp_trunc) =
                    decompress_body_with_trunc(&decoded, &encoding, allowed);
                (
                    decompressed,
                    chunk_trunc || decomp_trunc,
                    body_start + used.max(1),
                )
            }
        } else if let Some(len) = parse_content_length(&hdrs) {
            let allowed = max_body.min(*remaining_bytes);
            let avail = buf.len().saturating_sub(body_start);
            let take = len.min(avail);
            if allowed == 0 {
                (Vec::new(), take > 0 || take < len, body_start + take)
            } else {
                let raw = &buf[body_start..body_start + take];
                let (decompressed, decomp_trunc) =
                    decompress_body_with_trunc(raw, &encoding, allowed);
                (decompressed, take < len || decomp_trunc, body_start + take)
            }
        } else {
            let allowed = max_body.min(*remaining_bytes);
            let raw = &buf[body_start..];
            // No framing headers: a keep-alive body ends at the next
            // pipelined HTTP/1.x response if one is present in the buffer.
            let boundary = find_next_http_response_boundary(raw);
            let body_end = boundary.unwrap_or(raw.len());
            if allowed == 0 {
                (Vec::new(), body_end > 0, body_start + body_end)
            } else {
                let chunk = &raw[..body_end];
                let (decompressed, decomp_trunc) =
                    decompress_body_with_trunc(chunk, &encoding, allowed);
                (decompressed, decomp_trunc, body_start + body_end)
            }
        };
        *remaining_bytes = remaining_bytes.saturating_sub(body.len());
        processed += 1;
        if !informational {
            out.push(HttpMessage {
                method: None,
                uri: None,
                status,
                headers: hdrs,
                body,
                body_truncated,
            });
        }
        if next_pos <= pos || next_pos >= buf.len() {
            break;
        }
        pos = next_pos;
    }
    out
}

fn strip_quotes(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

/// Split a header value on `;`, ignoring semicolons inside double quotes.
fn split_header_params(value: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, ch) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => {
                parts.push(&value[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&value[start..]);
    parts
}

fn percent_decode_bytes(input: &str) -> Vec<u8> {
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
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// Decode an RFC 5987 extended parameter value such as
/// `UTF-8''%E6%B5%8B%E8%AF%95.txt`.
fn decode_rfc5987(value: &str) -> String {
    let v = value.trim();
    let v = if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        &v[1..v.len() - 1]
    } else {
        v
    };
    let mut pieces = v.splitn(3, '\'');
    let charset = pieces.next().unwrap_or("");
    let _lang = pieces.next();
    let encoded = match (pieces.next(), _lang) {
        (Some(rest), Some(_)) => rest,
        _ => v,
    };
    let bytes = percent_decode_bytes(encoded);
    let charset = charset.trim().to_ascii_lowercase();
    if let Some(enc) = encoding_rs::Encoding::for_label(charset.as_bytes()) {
        let (cow, _, _) = enc.decode(&bytes);
        cow.into_owned()
    } else if charset == "iso-8859-1" || charset == "latin1" {
        bytes.into_iter().map(|b| b as char).collect()
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

/// Extract a parameter value from a header such as `Content-Disposition` or
/// `Content-Type`, matching parameter names case-insensitively. Supports
/// quoted values containing `;` and RFC 5987 `key*=` extended syntax.
fn header_param(value: &str, key: &str) -> Option<String> {
    let mut plain: Option<String> = None;
    let mut extended: Option<String> = None;
    for part in split_header_params(value) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let k = k.trim();
        if k.eq_ignore_ascii_case(key) {
            if plain.is_none() {
                plain = Some(strip_quotes(v));
            }
        } else if k.len() == key.len() + 1
            && k.ends_with('*')
            && k[..key.len()].eq_ignore_ascii_case(key)
            && extended.is_none()
        {
            extended = Some(decode_rfc5987(v));
        }
    }
    extended.or(plain)
}

fn parse_multipart(
    req_content_type: &str,
    body: &[u8],
    remaining_bytes: &mut usize,
) -> Vec<MultipartFile> {
    const MAX_MULTIPART_BOUNDARY_LEN: usize = 256;
    const MAX_MULTIPART_PARTS: usize = 128;
    let lower = req_content_type.to_ascii_lowercase();
    if !lower.contains("multipart/") {
        return Vec::new();
    }
    let Some(boundary) = header_param(req_content_type, "boundary") else {
        return Vec::new();
    };
    let boundary = boundary.trim().to_string();
    if boundary.is_empty() || boundary.len() > MAX_MULTIPART_BOUNDARY_LEN {
        return Vec::new();
    }
    let delimiter = format!("--{boundary}");
    let delim = delimiter.as_bytes();
    let mut files = Vec::new();
    let mut parts_seen = 0usize;
    let mut search_from = 0usize;
    let mut current_start: Option<usize> = None;

    while parts_seen < MAX_MULTIPART_PARTS
        && let Some(rel) = find_subslice_from(body, delim, search_from)
    {
        let after_delim = rel + delim.len();
        let is_closing = body.get(after_delim..after_delim + 2) == Some(b"--");
        if let Some(start) = current_start {
            parts_seen = parts_seen.saturating_add(1);
            let mut end = rel;
            // Trim the CRLF that precedes the next boundary.
            if end >= 2 && &body[end - 2..end] == b"\r\n" {
                end -= 2;
            } else if end >= 1 && body[end - 1] == b'\n' {
                end -= 1;
            }
            if end > start
                && *remaining_bytes > 0
                && let Some(file) = parse_multipart_part(&body[start..end], remaining_bytes)
            {
                files.push(file);
            }
        }
        if is_closing {
            break;
        }
        let mut part_start = after_delim;
        if body.get(part_start..part_start + 2) == Some(b"\r\n") {
            part_start += 2;
        } else if body.get(part_start) == Some(&b'\n') {
            part_start += 1;
        }
        current_start = Some(part_start);
        search_from = part_start;
    }
    files
}

fn parse_multipart_part(part: &[u8], remaining_bytes: &mut usize) -> Option<MultipartFile> {
    let header_end = find_subslice(part, b"\r\n\r\n")
        .map(|p| (p, 4))
        .or_else(|| find_subslice(part, b"\n\n").map(|p| (p, 2)))?;
    let headers_raw = &part[..header_end.0];
    let body_slice = &part[header_end.0 + header_end.1..];
    if body_slice.len() > *remaining_bytes {
        return None;
    }
    let data = body_slice.to_vec();
    *remaining_bytes = remaining_bytes.saturating_sub(data.len());
    let headers_text = String::from_utf8_lossy(headers_raw);
    let mut field_name = String::new();
    let mut filename = String::new();
    let mut content_type = String::new();
    for line in headers_text.lines() {
        let line = line.trim_end_matches('\r');
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-disposition") {
                if let Some(n) = header_param(value, "name") {
                    field_name = n;
                }
                if let Some(f) = header_param(value, "filename") {
                    filename = f;
                }
            } else if name.eq_ignore_ascii_case("content-type") {
                content_type = value.trim().to_string();
            }
        }
    }
    if filename.is_empty() && field_name.is_empty() {
        *remaining_bytes = remaining_bytes.saturating_add(data.len());
        return None;
    }
    let meta_cost = field_name
        .len()
        .saturating_add(filename.len())
        .saturating_add(content_type.len());
    *remaining_bytes = remaining_bytes.saturating_sub(meta_cost);
    Some(MultipartFile {
        field_name,
        filename,
        content_type,
        data,
    })
}

fn response_filename(headers: &[(String, String)]) -> Option<String> {
    let cd = header_value(headers, "content-disposition")?;
    let name = header_param(cd, "filename")?;
    let name = name.trim().to_string();
    if name.is_empty() { None } else { Some(name) }
}

fn split_uri(uri: &str) -> (String, String, Option<String>) {
    let without_frag = uri.split('#').next().unwrap_or(uri);
    let (target, query) = match without_frag.split_once('?') {
        Some((p, q)) => (p, q.to_string()),
        None => (without_frag, String::new()),
    };
    // Handle absolute-form request targets (`GET http://host/path?x HTTP/1.1`).
    let mut host_from_uri = None;
    let path = if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        if let Some(slash) = rest.find('/') {
            host_from_uri = Some(rest[..slash].to_string());
            rest[slash..].to_string()
        } else {
            host_from_uri = Some(rest.to_string());
            "/".to_string()
        }
    } else if target.is_empty() {
        "/".to_string()
    } else {
        target.to_string()
    };
    (path, query, host_from_uri)
}

fn path_extension(path: &str) -> Option<String> {
    let last_segment = path.rsplit('/').next().unwrap_or(path);
    let (_, ext) = last_segment.rsplit_once('.')?;
    if ext.is_empty() {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

fn is_static_extension(path: &str) -> bool {
    path_extension(path)
        .map(|ext| STATIC_EXTENSIONS.contains(&ext.as_str()))
        .unwrap_or(false)
}

fn is_image_extension(ext: &str) -> bool {
    matches!(ext, "png" | "jpg" | "jpeg" | "gif" | "ico" | "svg" | "webp")
}

fn tail_has_payload(tail: &[u8]) -> bool {
    tail.len() >= 4 && tail.iter().any(|b| *b != 0 && !b.is_ascii_whitespace())
}

/// Strictly parse GIF87a/GIF89a block structure and return the offset just
/// past the GIF trailer byte (`0x3B`).
pub(crate) fn find_gif_trailer_end(data: &[u8]) -> Option<usize> {
    if data.len() < 13 {
        return None;
    }
    if !(data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a")) {
        return None;
    }
    let packed = data[10];
    let mut pos = 13usize;
    if packed & 0x80 != 0 {
        let gct_len = 3usize * (1usize << ((packed & 0x07) + 1));
        pos = pos.checked_add(gct_len)?;
        if pos > data.len() {
            return None;
        }
    }
    loop {
        if pos >= data.len() {
            return None;
        }
        match data[pos] {
            0x3B => return Some(pos + 1),
            0x21 => {
                // Extension: introducer + label + sub-blocks.
                pos = pos.checked_add(2)?;
                if pos > data.len() {
                    return None;
                }
                loop {
                    if pos >= data.len() {
                        return None;
                    }
                    let len = data[pos] as usize;
                    pos += 1;
                    if len == 0 {
                        break;
                    }
                    pos = pos.checked_add(len)?;
                    if pos > data.len() {
                        return None;
                    }
                }
            }
            0x2C => {
                // Image descriptor (9 bytes) + optional local color table +
                // LZW minimum code size + sub-blocks.
                pos += 1;
                if pos.checked_add(9)? > data.len() {
                    return None;
                }
                let img_packed = data[pos + 8];
                pos += 9;
                if img_packed & 0x80 != 0 {
                    let lct_len = 3usize * (1usize << ((img_packed & 0x07) + 1));
                    pos = pos.checked_add(lct_len)?;
                    if pos > data.len() {
                        return None;
                    }
                }
                if pos >= data.len() {
                    return None;
                }
                // LZW minimum code size.
                pos += 1;
                loop {
                    if pos >= data.len() {
                        return None;
                    }
                    let len = data[pos] as usize;
                    pos += 1;
                    if len == 0 {
                        break;
                    }
                    pos = pos.checked_add(len)?;
                    if pos > data.len() {
                        return None;
                    }
                }
            }
            _ => return None,
        }
    }
}

fn image_end_marker_offset(data: &[u8], ext: &str) -> Option<usize> {
    match ext {
        "jpg" | "jpeg" => {
            if data.len() < 2 {
                return None;
            }
            let mut pos = None;
            let mut i = 0;
            while i + 1 < data.len() {
                if data[i] == 0xFF && data[i + 1] == 0xD9 {
                    pos = Some(i + 2);
                }
                i += 1;
            }
            let end = pos?;
            if tail_has_payload(&data[end..]) {
                Some(end)
            } else {
                None
            }
        }
        "png" => {
            const IEND: &[u8] = b"IEND\xaeB\x60\x82";
            let p = find_subslice(data, IEND)?;
            let end = p + IEND.len();
            if tail_has_payload(&data[end..]) {
                Some(end)
            } else {
                None
            }
        }
        "gif" => {
            let end = find_gif_trailer_end(data)?;
            if tail_has_payload(&data[end..]) {
                Some(end)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn mime_matches_static_ext(ext: &str, mime: &str) -> bool {
    let m = mime.to_ascii_lowercase();
    match ext {
        "png" => m.contains("png"),
        "jpg" | "jpeg" => m.contains("jpeg") || m.contains("jpg"),
        "gif" => m.contains("gif"),
        "webp" => m.contains("webp"),
        "ico" => m.contains("icon") || m.contains("ico"),
        "svg" => m.contains("svg"),
        "js" => m.contains("javascript") || m.contains("ecmascript"),
        "css" => m.contains("css"),
        "woff" => m.contains("woff") && !m.contains("woff2"),
        "woff2" => m.contains("woff2"),
        "ttf" => m.contains("ttf") || m.contains("truetype"),
        _ => false,
    }
}

fn is_dangerous_detected_mime(mime: &str) -> bool {
    let m = mime.to_ascii_lowercase();
    m.contains("executable")
        || m.contains("dosexec")
        || m.contains("msdownload")
        || m.contains("x-elf")
        || m.contains("x-sharedlib")
        || m.contains("x-object")
        || m.contains("zip")
        || m.contains("rar")
        || m.contains("7z")
        || m.contains("x-tar")
        || m.contains("x-gzip")
        || m.contains("x-bzip")
        || m.contains("script")
        || m.contains("x-php")
        || m.contains("x-shell")
        || m.contains("java-archive")
}

fn static_spoof_reasons(method: &str, ext: &str, data: &[u8]) -> Vec<String> {
    let mut reasons = Vec::new();
    if !method.eq_ignore_ascii_case("GET")
        && !method.eq_ignore_ascii_case("HEAD")
        && !method.is_empty()
    {
        reasons.push(format!("静态资源使用了非 GET/HEAD 方法：{method}"));
    }
    if data.is_empty() {
        return reasons;
    }
    if let Some(kind) = infer::get(data) {
        let mime = kind.mime_type();
        let mismatch = if is_dangerous_detected_mime(mime) {
            !mime_matches_static_ext(ext, mime)
        } else {
            false
        };
        if mismatch {
            reasons.push(format!(
                "响应体实际类型为 {mime}，与声明的静态资源后缀 .{ext} 明显矛盾"
            ));
        } else if mime.starts_with("image/") && !mime_matches_static_ext(ext, mime) {
            reasons.push(format!(
                "响应体实际图片类型为 {mime}，与声明的静态资源后缀 .{ext} 矛盾"
            ));
        }
    }
    if data.len() >= 4 && data.starts_with(b"MZ")
        || data.starts_with(b"\x7fELF")
        || data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"Rar!")
        || data.starts_with(b"7z\xbc\xaf\x27\x1c")
    {
        reasons.push(format!(
            "响应体以可执行/压缩文件魔数开头，与声明的静态资源后缀 .{ext} 矛盾"
        ));
    }
    let lower = data.to_ascii_lowercase();
    if find_subslice(&lower, b"<?php").is_some() {
        reasons.push("响应体包含 PHP 代码标记 <?php".to_string());
    }
    if is_image_extension(ext) && find_subslice(&lower, b"<script").is_some() {
        reasons.push("图片后缀响应体包含 <script 标记".to_string());
    }
    if let Some(off) = image_end_marker_offset(data, ext) {
        reasons.push(format!("响应体在图片结束标记后存在夹带数据（偏移 {off}）"));
    }
    reasons
}

/// Extract all HTTP request/response transactions from qualifying TCP streams.
pub fn extract_http_transactions(
    index: &CaptureIndex,
    max_body_bytes: usize,
) -> Vec<HttpTransaction> {
    extract_http_transactions_budgeted_cancellable(
        index,
        max_body_bytes,
        index.max_global_bytes,
        None,
    )
}

/// Extract HTTP transactions with both a per-body cap and a global cap on
/// retained body bytes. Once the global budget is exhausted, subsequent body
/// bytes are dropped instead of being retained in memory.
pub fn extract_http_transactions_budgeted(
    index: &CaptureIndex,
    max_body_bytes: usize,
    max_global_bytes: usize,
) -> Vec<HttpTransaction> {
    extract_http_transactions_budgeted_cancellable(index, max_body_bytes, max_global_bytes, None)
}

/// Cancellable variant of [`extract_http_transactions_budgeted`].
pub fn extract_http_transactions_budgeted_cancellable(
    index: &CaptureIndex,
    max_body_bytes: usize,
    max_global_bytes: usize,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Vec<HttpTransaction> {
    let mut out = Vec::new();
    let mut remaining_bytes = max_global_bytes;
    let mut header_remaining_bytes = max_global_bytes
        .max(64 * 1024)
        .min(MAX_HTTP_HEADER_TOTAL_BYTES_PER_STREAM.saturating_mul(8));
    for stream in &index.streams {
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            break;
        }
        if out.len() >= MAX_HTTP_TRANSACTIONS_GLOBAL || header_remaining_bytes == 0 {
            break;
        }
        if stream.proto != TransportProto::Tcp {
            continue;
        }
        let app_http = stream
            .app_proto
            .as_deref()
            .is_some_and(|a| a.eq_ignore_ascii_case("HTTP"));
        let http_port = matches!(stream.src_port, 80 | 8080 | 8000)
            || matches!(stream.dst_port, 80 | 8080 | 8000);
        let has_http_packet = !app_http
            && !http_port
            && index
                .packets_for_stream(stream.id)
                .iter()
                .any(|&idx| (index.packets[idx as usize].proto_flags & proto::HTTP) != 0);
        if !(app_http || http_port || has_http_packet) {
            continue;
        }
        let follow_limit = max_body_bytes.saturating_mul(4).max(1024);
        let Ok(payload) = index.follow_stream(stream.id, follow_limit) else {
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
        let a2b_is_response = a2b.starts_with(b"HTTP/");
        let b2a_is_request = {
            let trimmed = b2a
                .iter()
                .position(|b| !b.is_ascii_whitespace())
                .map(|p| &b2a[p..])
                .unwrap_or(&[]);
            starts_with_http_method(trimmed)
        };
        let req_is_b2a = a2b_is_response || b2a_is_request;
        let (req_buf, resp_buf) = if req_is_b2a {
            (&b2a[..], &a2b[..])
        } else {
            (&a2b[..], &b2a[..])
        };
        let parsed_requests = parse_http_requests(
            req_buf,
            max_body_bytes,
            MAX_HTTP_MESSAGES_PER_STREAM,
            &mut remaining_bytes,
            &mut header_remaining_bytes,
        );
        let mut requests: Vec<Option<HttpMessage>> =
            parsed_requests.into_iter().map(Some).collect();
        let head_hints: Vec<bool> = requests
            .iter()
            .map(|r| {
                r.as_ref()
                    .and_then(|m| m.method.as_deref())
                    .is_some_and(|m| m.eq_ignore_ascii_case("HEAD"))
            })
            .collect();
        let parsed_responses = parse_http_responses(
            resp_buf,
            max_body_bytes,
            &head_hints,
            MAX_HTTP_MESSAGES_PER_STREAM,
            &mut remaining_bytes,
            &mut header_remaining_bytes,
        );
        let mut responses: Vec<Option<HttpMessage>> =
            parsed_responses.into_iter().map(Some).collect();
        let count = requests.len().max(responses.len());
        if count == 0 {
            continue;
        }
        let mut req_frames: Vec<u32> = Vec::new();
        let mut resp_frames: Vec<u32> = Vec::new();
        let mut req_fallback: Vec<u32> = Vec::new();
        let mut resp_fallback: Vec<u32> = Vec::new();
        for &idx in index.packets_for_stream(stream.id).iter() {
            let idx_usize = idx as usize;
            let Some(rec) = index.packets.get(idx_usize) else {
                continue;
            };
            if let Some(meta) = index.meta.get(&idx) {
                if meta.http_method.is_some() {
                    req_frames.push(idx);
                }
                if let Some(status) = meta.http_status
                    && !(100..=199).contains(&status)
                {
                    resp_frames.push(idx);
                }
            }
            if rec.proto_flags & proto::HTTP != 0 {
                let dir_is_req = index.packet_is_b2a_fast(idx_usize) == req_is_b2a;
                if dir_is_req {
                    req_fallback.push(idx);
                } else {
                    resp_fallback.push(idx);
                }
            }
        }
        if req_frames.is_empty() {
            req_frames = req_fallback;
        }
        if resp_frames.is_empty() {
            resp_frames = resp_fallback;
        }
        for i in 0..count {
            if out.len() >= MAX_HTTP_TRANSACTIONS_GLOBAL {
                break;
            }
            let req = requests.get_mut(i).and_then(Option::take);
            let resp = responses.get_mut(i).and_then(Option::take);
            let (method, uri, req_headers, req_body, mut req_body_truncated) = match req {
                Some(r) => (
                    r.method.unwrap_or_default(),
                    r.uri.unwrap_or_default(),
                    r.headers,
                    r.body,
                    r.body_truncated,
                ),
                None => (String::new(), String::new(), Vec::new(), Vec::new(), false),
            };
            let (status, resp_headers, resp_body, mut resp_body_truncated) = match resp {
                Some(r) => (r.status, r.headers, r.body, r.body_truncated),
                None => (None, Vec::new(), Vec::new(), false),
            };
            let (path, query, uri_host) = split_uri(&uri);
            let host = header_value(&req_headers, "host")
                .map(|s| s.to_string())
                .or(uri_host)
                .or_else(|| header_value(&resp_headers, "host").map(|s| s.to_string()))
                .unwrap_or_default();
            let content_type = header_value(&resp_headers, "content-type")
                .unwrap_or("")
                .to_string();
            let req_content_type = header_value(&req_headers, "content-type")
                .unwrap_or("")
                .to_string();
            // If stream assembly hit follow_limit and this is the trailing response
            // without explicit Content-Length, mark it truncated (N-05 residual).
            if payload.truncated && i + 1 == count {
                if parse_content_length(&resp_headers).is_none()
                    && !parse_transfer_chunked(&resp_headers)
                    && !matches!(status, Some(204) | Some(304))
                {
                    resp_body_truncated = true;
                }
                if parse_content_length(&req_headers).is_none()
                    && parse_transfer_chunked(&req_headers)
                {
                    req_body_truncated = true;
                }
            }
            let uploads = parse_multipart(&req_content_type, &req_body, &mut remaining_bytes);
            let resp_filename = response_filename(&resp_headers);
            let ext = path_extension(&path).unwrap_or_default();
            let is_static_ext = is_static_extension(&path);
            let mut spoof_reasons = Vec::new();
            if is_static_ext {
                spoof_reasons = static_spoof_reasons(&method, &ext, &resp_body);
            }
            let spoof_exempt = !spoof_reasons.is_empty();
            let spoof_reason = if spoof_exempt {
                Some(spoof_reasons.join("；"))
            } else {
                None
            };
            out.push(HttpTransaction {
                stream_id: stream.id,
                host,
                method,
                path,
                query,
                status,
                content_type,
                req_content_type,
                req_headers,
                resp_headers,
                req_body,
                resp_body,
                resp_filename,
                uploads,
                is_static_ext,
                spoof_exempt,
                spoof_reason,
                request_frame: req_frames.get(i).or_else(|| req_frames.first()).copied(),
                response_frame: resp_frames.get(i).or_else(|| resp_frames.first()).copied(),
                req_body_truncated,
                resp_body_truncated,
            });
        }
    }
    out
}

fn starts_with_http_method(buf: &[u8]) -> bool {
    for method in [
        b"GET ".as_slice(),
        b"POST ".as_slice(),
        b"HEAD ".as_slice(),
        b"PUT ".as_slice(),
        b"DELETE ".as_slice(),
        b"OPTIONS ".as_slice(),
        b"PATCH ".as_slice(),
        b"CONNECT ".as_slice(),
        b"TRACE ".as_slice(),
    ] {
        if buf.starts_with(method) {
            return true;
        }
    }
    false
}

/// Aggregate HTTP transactions into `(host, path)` nodes with status counts
/// and static-resource spoof summary.
pub fn build_http_path_tree(txns: &[HttpTransaction]) -> Vec<HttpPathNode> {
    let mut map: BTreeMap<(String, String), HttpPathNode> = BTreeMap::new();
    for tx in txns {
        let key = (tx.host.clone(), tx.path.clone());
        let node = map.entry(key).or_insert_with(|| HttpPathNode {
            host: tx.host.clone(),
            path: tx.path.clone(),
            ..HttpPathNode::default()
        });
        node.count = node.count.saturating_add(1);
        if let Some(code) = tx.status {
            if let Some(entry) = node.status_counts.iter_mut().find(|(c, _)| *c == code) {
                entry.1 = entry.1.saturating_add(1);
            } else {
                node.status_counts.push((code, 1));
            }
        }
        if tx.is_static_ext || is_static_extension(&tx.path) {
            node.is_static = true;
        }
        if tx.spoof_exempt {
            node.spoof_exempt = true;
            if let Some(reason) = &tx.spoof_reason
                && !node.spoof_reasons.contains(reason)
            {
                node.spoof_reasons.push(reason.clone());
            }
        }
        if !node.stream_ids.contains(&tx.stream_id) {
            node.stream_ids.push(tx.stream_id);
        }
    }
    for node in map.values_mut() {
        node.status_counts.sort_by_key(|(code, _)| *code);
        node.all_404 = {
            let total: u32 = node.status_counts.iter().map(|(_, c)| *c).sum();
            total == node.count
                && !node.status_counts.is_empty()
                && node.status_counts.iter().all(|(code, _)| *code == 404)
        };
    }
    map.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::model::{CaptureFormat, CaptureStats, PacketRecord, StreamSummary};

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn tcp_frame(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0u8; 6]);
        frame.extend_from_slice(&[1u8; 6]);
        frame.extend_from_slice(&[0x08, 0x00]);
        let total_len = (20 + 20 + payload.len()) as u16;
        frame.push(0x45);
        frame.push(0);
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&[0x40, 0x00]);
        frame.push(64);
        frame.push(6);
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(&sport.to_be_bytes());
        frame.extend_from_slice(&dport.to_be_bytes());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes());
        frame.push(0x50);
        frame.push(0x18);
        frame.extend_from_slice(&64240u16.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, 0]);
        frame.extend_from_slice(payload);
        frame
    }

    struct FrameSpec {
        is_b2a: bool,
        bytes: Vec<u8>,
    }

    fn build_http_index(frames: &[FrameSpec]) -> CaptureIndex {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "futilewire_http_test_{}_{}.bin",
            std::process::id(),
            n
        ));
        let mut file = std::fs::File::create(&path).expect("create temp capture");
        let mut records = Vec::new();
        let mut offset = 0u64;
        let mut dir_b2a = vec![0u8; frames.len().div_ceil(8)];
        for (i, spec) in frames.iter().enumerate() {
            use std::io::Write as _;
            file.write_all(&spec.bytes).expect("write frame");
            records.push(PacketRecord {
                file_offset: offset,
                ts_rel_us: i as i64,
                caplen: spec.bytes.len() as u32,
                origlen: spec.bytes.len() as u32,
                stream_id: 0,
                proto_flags: proto::TCP | proto::HTTP,
                link_type: 1,
            });
            offset += spec.bytes.len() as u64;
            if spec.is_b2a {
                dir_b2a[i / 8] |= 1 << (i % 8);
            }
        }
        let stream = StreamSummary {
            id: 0,
            proto_stream_ord: 0,
            proto: TransportProto::Tcp,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 43000,
            dst_port: 80,
            packet_count: frames.len() as u32,
            bytes_a2b: 0,
            bytes_b2a: 0,
            first_pkt: 0,
            last_pkt: frames.len().saturating_sub(1) as u32,
            truncated: false,
            app_proto: Some("HTTP".to_string()),
        };
        let stream_packets = vec![(0..frames.len() as u32).collect()];
        CaptureIndex {
            path: PathBuf::from(&path),
            format: CaptureFormat::Pcap,
            base_ts_us: 0,
            packets: records,
            dir_b2a,
            streams: vec![stream],
            meta: std::collections::HashMap::new(),
            secrets: Vec::new(),
            stats: CaptureStats::default(),
            stream_packets,
            ts_missing: vec![0u8; frames.len().div_ceil(8)],
            reassembled_frags: std::collections::HashMap::new(),
            non_stream_endpoints: std::collections::HashMap::new(),
            tcp_flags_per_pkt: Vec::new(),
            btsnoop_datalink: 0,
            btsnoop_flags: Vec::new(),
            max_global_bytes: 512 * 1024 * 1024,
        }
    }

    #[test]
    fn gzip_multi_response_stream_respects_global_budget_during_parse() {
        let client = [10, 0, 0, 1];
        let server = [10, 0, 0, 2];
        let count = 8usize;
        let plain_len = 4096usize;
        let budget = 5000usize;
        let mut reqs = Vec::new();
        let mut resps = Vec::new();
        for i in 0..count {
            reqs.extend_from_slice(format!("GET /f{i}.bin HTTP/1.1\r\nHost: h\r\n\r\n").as_bytes());
            let body = vec![b'A'; plain_len];
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            use std::io::Write as _;
            encoder.write_all(&body).unwrap();
            let gz = encoder.finish().unwrap();
            resps.extend_from_slice(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                    gz.len()
                )
                .as_bytes(),
            );
            resps.extend_from_slice(&gz);
        }
        let frames = vec![
            FrameSpec {
                is_b2a: false,
                bytes: tcp_frame(client, server, 43000, 80, 1, &reqs),
            },
            FrameSpec {
                is_b2a: true,
                bytes: tcp_frame(server, client, 80, 43000, 1, &resps),
            },
        ];
        let index = build_http_index(&frames);
        let txns = extract_http_transactions_budgeted(&index, 8192, budget);
        assert_eq!(txns.len(), count);
        let retained: usize = txns
            .iter()
            .map(|t| t.req_body.len() + t.resp_body.len())
            .sum();
        assert!(retained <= budget, "retained={retained} budget={budget}");
        assert!(txns.iter().any(|t| t.resp_body_truncated));
        assert_eq!(txns[0].resp_body.len(), plain_len);
        assert!(!txns[0].resp_body_truncated);
        let _ = std::fs::remove_file(&index.path);
    }

    #[test]
    fn identity_chain_and_excess_layers_are_bounded() {
        let body = vec![b'X'; 1024 * 1024];
        let mut enc = String::new();
        for _ in 0..10_000 {
            enc.push_str("identity,");
        }
        let started = std::time::Instant::now();
        let (out, trunc) = decompress_body_with_trunc(&body, &enc, 256 * 1024);
        assert!(started.elapsed().as_millis() < 500);
        assert_eq!(out.len(), 256 * 1024);
        assert!(trunc);

        let (zero_out, zero_trunc) = decompress_body_with_trunc(&body, "gzip", 0);
        assert!(zero_out.is_empty());
        assert!(zero_trunc);

        let (too_deep, deep_trunc) =
            decompress_body_with_trunc(b"raw", "gzip,gzip,gzip,gzip,gzip", 1024);
        assert_eq!(too_deep, b"raw");
        assert!(deep_trunc);
    }

    #[test]
    fn boundary_scan_and_kmp_stay_linear_on_adversarial_inputs() {
        let mut payload = Vec::with_capacity(650_000);
        payload.push(b'A');
        for _ in 0..50_000 {
            payload.extend_from_slice(b"HTTP/1.1 200 ");
        }
        let started = std::time::Instant::now();
        assert_eq!(find_next_http_response_boundary(&payload), None);
        assert!(started.elapsed().as_millis() < 500);

        let needle = vec![b'a'; 255];
        let mut hay = Vec::with_capacity(4 * 1024 * 1024);
        while hay.len() + 256 <= 4 * 1024 * 1024 {
            hay.extend_from_slice(&needle[..254]);
            hay.push(b'X');
        }
        let kmp_start = std::time::Instant::now();
        assert_eq!(find_subslice(&hay, &needle), None);
        assert!(kmp_start.elapsed().as_millis() < 500);
    }
}
