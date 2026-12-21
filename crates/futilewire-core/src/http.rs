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

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_subslice_from(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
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

fn decompress_one(raw: &[u8], encoding: &str, max_bytes: usize) -> Option<(Vec<u8>, bool)> {
    match encoding.trim().to_ascii_lowercase().as_str() {
        "" | "identity" => {
            let n = raw.len().min(max_bytes);
            Some((raw[..n].to_vec(), n < raw.len()))
        }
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
        _ => {
            let n = raw.len().min(max_bytes);
            Some((raw[..n].to_vec(), n < raw.len()))
        }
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
    let encodings: Vec<String> = content_encoding
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if encodings.is_empty() {
        let n = raw.len().min(max_bytes);
        return (raw[..n].to_vec(), n < raw.len());
    }
    let mut current = raw.to_vec();
    let mut truncated = false;
    for enc in encodings.iter().rev() {
        match decompress_one(&current, enc, max_bytes) {
            Some((out, t)) => {
                current = out;
                truncated |= t;
            }
            None => {
                let n = raw.len().min(max_bytes);
                return (raw[..n].to_vec(), n < raw.len());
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

fn parse_http_requests(buf: &[u8], max_body: usize) -> Vec<HttpMessage> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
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
        let method = req.method.unwrap_or("").to_string();
        let uri = req.path.unwrap_or("").to_string();
        let hdrs: Vec<(String, String)> = req
            .headers
            .iter()
            .map(|h| {
                (
                    h.name.to_string(),
                    String::from_utf8_lossy(h.value).trim().to_string(),
                )
            })
            .collect();
        let body_start = pos + consumed;
        let chunked = parse_transfer_chunked(&hdrs);
        let encoding = header_value(&hdrs, "content-encoding")
            .unwrap_or("")
            .to_string();
        let (body, body_truncated, next_pos) = if chunked {
            let (decoded, used, chunk_trunc) = decode_chunked_with_consumed(
                &buf[body_start..],
                max_body.saturating_mul(4).max(max_body),
            );
            let (decompressed, decomp_trunc) =
                decompress_body_with_trunc(&decoded, &encoding, max_body);
            (
                decompressed,
                chunk_trunc || decomp_trunc,
                body_start + used.max(1),
            )
        } else if let Some(len) = parse_content_length(&hdrs) {
            let avail = buf.len().saturating_sub(body_start);
            let take = len.min(avail);
            let raw = &buf[body_start..body_start + take];
            let (decompressed, decomp_trunc) = decompress_body_with_trunc(raw, &encoding, max_body);
            (decompressed, take < len || decomp_trunc, body_start + take)
        } else {
            (Vec::new(), false, body_start)
        };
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
    let mut line = match bytes.iter().position(|&b| b == b'\n') {
        Some(nl) => &bytes[..nl],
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
    // Also require at least one CRLF/LF header line following status line when multiline.
    let next_line_ok = match bytes.iter().position(|&b| b == b'\n') {
        Some(nl) => {
            let rest = &bytes[nl + 1..];
            rest.is_empty()
                || rest.starts_with(b"\r\n")
                || rest.starts_with(b"\n")
                || rest
                    .iter()
                    .position(|&b| b == b'\n')
                    .is_some_and(|e| rest[..e].contains(&b':'))
        }
        None => true,
    };
    status_ok && reason_ok && next_line_ok
}

/// Return the byte offset at which a conservative pipelined next-response
/// boundary starts, excluding a preceding CRLF/LF delimiter.
fn find_next_http_response_boundary(raw: &[u8]) -> Option<usize> {
    if looks_like_http_response_start(raw) {
        return Some(0);
    }
    let mut from = 0usize;
    while let Some(rel) = find_subslice_from(raw, b"HTTP/1.", from) {
        if looks_like_http_response_start(&raw[rel..]) {
            if rel >= 2 && &raw[rel - 2..rel] == b"\r\n" {
                return Some(rel - 2);
            }
            if rel >= 1 && raw[rel - 1] == b'\n' {
                return Some(rel - 1);
            }
        }
        from = rel + 7;
    }
    None
}

fn parse_http_responses(buf: &[u8], max_body: usize, head_hints: &[bool]) -> Vec<HttpMessage> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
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
        let hdrs: Vec<(String, String)> = resp
            .headers
            .iter()
            .map(|h| {
                (
                    h.name.to_string(),
                    String::from_utf8_lossy(h.value).trim().to_string(),
                )
            })
            .collect();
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
            let (decoded, used, chunk_trunc) = decode_chunked_with_consumed(
                &buf[body_start..],
                max_body.saturating_mul(4).max(max_body),
            );
            let (decompressed, decomp_trunc) =
                decompress_body_with_trunc(&decoded, &encoding, max_body);
            (
                decompressed,
                chunk_trunc || decomp_trunc,
                body_start + used.max(1),
            )
        } else if let Some(len) = parse_content_length(&hdrs) {
            let avail = buf.len().saturating_sub(body_start);
            let take = len.min(avail);
            let raw = &buf[body_start..body_start + take];
            let (decompressed, decomp_trunc) = decompress_body_with_trunc(raw, &encoding, max_body);
            (decompressed, take < len || decomp_trunc, body_start + take)
        } else {
            let raw = &buf[body_start..];
            // No framing headers: a keep-alive body ends at the next
            // pipelined HTTP/1.x response if one is present in the buffer.
            let boundary = find_next_http_response_boundary(raw);
            let body_end = boundary.unwrap_or(raw.len());
            let chunk = &raw[..body_end];
            let (decompressed, decomp_trunc) =
                decompress_body_with_trunc(chunk, &encoding, max_body);
            (decompressed, decomp_trunc, body_start + body_end)
        };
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

fn parse_multipart(req_content_type: &str, body: &[u8]) -> Vec<MultipartFile> {
    let lower = req_content_type.to_ascii_lowercase();
    if !lower.contains("multipart/") {
        return Vec::new();
    }
    let Some(boundary) = header_param(req_content_type, "boundary") else {
        return Vec::new();
    };
    let boundary = boundary.trim().to_string();
    if boundary.is_empty() {
        return Vec::new();
    }
    let delimiter = format!("--{boundary}");
    let delim = delimiter.as_bytes();
    let mut files = Vec::new();
    let mut search_from = 0usize;
    let mut current_start: Option<usize> = None;

    while let Some(rel) = find_subslice_from(body, delim, search_from) {
        let after_delim = rel + delim.len();
        let is_closing = body.get(after_delim..after_delim + 2) == Some(b"--");
        if let Some(start) = current_start {
            let mut end = rel;
            // Trim the CRLF that precedes the next boundary.
            if end >= 2 && &body[end - 2..end] == b"\r\n" {
                end -= 2;
            } else if end >= 1 && body[end - 1] == b'\n' {
                end -= 1;
            }
            if end > start
                && let Some(file) = parse_multipart_part(&body[start..end])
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

fn parse_multipart_part(part: &[u8]) -> Option<MultipartFile> {
    let header_end = find_subslice(part, b"\r\n\r\n")
        .map(|p| (p, 4))
        .or_else(|| find_subslice(part, b"\n\n").map(|p| (p, 2)))?;
    let headers_raw = &part[..header_end.0];
    let data = part[header_end.0 + header_end.1..].to_vec();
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
        return None;
    }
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
    extract_http_transactions_budgeted(index, max_body_bytes, index.max_global_bytes)
}

/// Extract HTTP transactions with both a per-body cap and a global cap on
/// retained body bytes. Once the global budget is exhausted, subsequent body
/// bytes are dropped instead of being retained in memory.
pub fn extract_http_transactions_budgeted(
    index: &CaptureIndex,
    max_body_bytes: usize,
    max_global_bytes: usize,
) -> Vec<HttpTransaction> {
    let mut out = Vec::new();
    let mut global_body_bytes = 0usize;
    for stream in &index.streams {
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
        let requests = parse_http_requests(req_buf, max_body_bytes);
        let head_hints: Vec<bool> = requests
            .iter()
            .map(|r| {
                r.method
                    .as_deref()
                    .is_some_and(|m| m.eq_ignore_ascii_case("HEAD"))
            })
            .collect();
        let responses = parse_http_responses(resp_buf, max_body_bytes, &head_hints);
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
            let req = requests.get(i);
            let resp = responses.get(i);
            let method = req.and_then(|r| r.method.clone()).unwrap_or_default();
            let uri = req.and_then(|r| r.uri.clone()).unwrap_or_default();
            let (path, query, uri_host) = split_uri(&uri);
            let req_headers = req.map(|r| r.headers.clone()).unwrap_or_default();
            let resp_headers = resp.map(|r| r.headers.clone()).unwrap_or_default();
            let host = header_value(&req_headers, "host")
                .map(|s| s.to_string())
                .or(uri_host)
                .or_else(|| header_value(&resp_headers, "host").map(|s| s.to_string()))
                .unwrap_or_default();
            let status = resp.and_then(|r| r.status);
            let content_type = header_value(&resp_headers, "content-type")
                .unwrap_or("")
                .to_string();
            let req_content_type = header_value(&req_headers, "content-type")
                .unwrap_or("")
                .to_string();
            let mut req_body = req.map(|r| r.body.clone()).unwrap_or_default();
            let mut resp_body = resp.map(|r| r.body.clone()).unwrap_or_default();
            let mut req_body_truncated = req.is_some_and(|r| r.body_truncated);
            let mut resp_body_truncated = resp.is_some_and(|r| r.body_truncated);
            // If stream assembly hit follow_limit and this is the trailing response
            // without explicit Content-Length, mark it truncated (N-05 residual).
            if payload.truncated && i + 1 == count {
                if let Some(r) = resp
                    && parse_content_length(&r.headers).is_none()
                    && !parse_transfer_chunked(&r.headers)
                    && !matches!(r.status, Some(204) | Some(304))
                {
                    resp_body_truncated = true;
                }
                if let Some(r) = req
                    && parse_content_length(&r.headers).is_none()
                    && parse_transfer_chunked(&r.headers)
                {
                    req_body_truncated = true;
                }
            }
            let remaining = max_global_bytes.saturating_sub(global_body_bytes);
            if req_body.len() > remaining {
                req_body.truncate(remaining);
                req_body_truncated = true;
            }
            let remaining = remaining.saturating_sub(req_body.len());
            if resp_body.len() > remaining {
                resp_body.truncate(remaining);
                resp_body_truncated = true;
            }
            global_body_bytes = global_body_bytes
                .saturating_add(req_body.len())
                .saturating_add(resp_body.len());
            let uploads = parse_multipart(&req_content_type, &req_body);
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
