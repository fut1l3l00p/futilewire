//! Multi-layer decoding pipeline: manual composable Decode Chains and bounded
//! automatic recursive decoding (depth, expansion ratio, and per-step byte caps).

use std::collections::HashSet;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::CoreError;
use crate::model::StreamSegment;

pub const DEFAULT_AUTO_MAX_DEPTH: usize = 8;
pub const DEFAULT_MAX_EXPANSION_RATIO: usize = 100;
pub const DEFAULT_MAX_STEP_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_STREAM_SEGMENTS: usize = 64;
pub const DEFAULT_MAX_STREAM_TOTAL_BYTES: usize = 8 * 1024 * 1024;

/// Safety limits enforced during manual and automatic decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodeLimits {
    pub max_depth: usize,
    pub max_expansion_ratio: usize,
    pub max_step_bytes: usize,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_AUTO_MAX_DEPTH,
            max_expansion_ratio: DEFAULT_MAX_EXPANSION_RATIO,
            max_step_bytes: DEFAULT_MAX_STEP_BYTES,
        }
    }
}

/// One composable decoding or normalization step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecodeOp {
    UrlDecode,
    HtmlEntityDecode,
    UnicodeUnescape,
    Base64Decode,
    Base32Decode,
    HexDecode,
    GzipDecompress,
    DeflateDecompress,
    BrotliDecompress,
    ZstdDecompress,
    Rot13,
    Reverse,
    XorByte { key: u8 },
    XorRepeating { key: Vec<u8> },
    GbkToUtf8,
    StripSqlComments,
    NormalizeWhitespace,
}

impl DecodeOp {
    pub fn label(&self) -> &'static str {
        match self {
            Self::UrlDecode => "URL 解码",
            Self::HtmlEntityDecode => "HTML 实体解码",
            Self::UnicodeUnescape => "Unicode/\\x 转义还原",
            Self::Base64Decode => "Base64 解码",
            Self::Base32Decode => "Base32 解码",
            Self::HexDecode => "Hex 解码",
            Self::GzipDecompress => "Gzip 解压",
            Self::DeflateDecompress => "Deflate 解压",
            Self::BrotliDecompress => "Brotli 解压",
            Self::ZstdDecompress => "Zstd 解压",
            Self::Rot13 => "ROT13",
            Self::Reverse => "字节反转",
            Self::XorByte { .. } => "单字节 XOR",
            Self::XorRepeating { .. } => "重复密钥 XOR",
            Self::GbkToUtf8 => "GBK/GB18030 转 UTF-8",
            Self::StripSqlComments => "去除 SQL 内联注释",
            Self::NormalizeWhitespace => "空白归一化",
        }
    }

    pub fn cli_name(&self) -> String {
        match self {
            Self::UrlDecode => "url".to_string(),
            Self::HtmlEntityDecode => "html".to_string(),
            Self::UnicodeUnescape => "unicode".to_string(),
            Self::Base64Decode => "b64".to_string(),
            Self::Base32Decode => "base32".to_string(),
            Self::HexDecode => "hex".to_string(),
            Self::GzipDecompress => "gzip".to_string(),
            Self::DeflateDecompress => "deflate".to_string(),
            Self::BrotliDecompress => "br".to_string(),
            Self::ZstdDecompress => "zstd".to_string(),
            Self::Rot13 => "rot13".to_string(),
            Self::Reverse => "reverse".to_string(),
            Self::XorByte { key } => format!("xor:0x{key:02x}"),
            Self::XorRepeating { key } => format!("xorkey:{}", String::from_utf8_lossy(key)),
            Self::GbkToUtf8 => "gbk".to_string(),
            Self::StripSqlComments => "sqlcomment".to_string(),
            Self::NormalizeWhitespace => "ws".to_string(),
        }
    }

    /// Parse a concise CLI step token such as `url`, `b64`, `hex`, `xor:0x42`, `xorkey:secret`.
    pub fn from_cli_name(spec: &str) -> Result<Self, CoreError> {
        let s = spec.trim();
        let lower = s.to_ascii_lowercase();
        if let Some(arg) = lower.strip_prefix("xor:") {
            let trimmed = arg.trim();
            let byte = if let Some(h) = trimmed.strip_prefix("0x") {
                u8::from_str_radix(h, 16)
            } else {
                trimmed.parse::<u8>()
            }
            .map_err(|_| CoreError::InvalidArgument(format!("无效单字节 XOR 密钥：{arg}")))?;
            return Ok(Self::XorByte { key: byte });
        }
        if let Some(rest) = s
            .split_once(':')
            .and_then(|(k, v)| k.eq_ignore_ascii_case("xorkey").then_some(v))
        {
            if rest.is_empty() {
                return Err(CoreError::InvalidArgument(
                    "xorkey 密钥不能为空".to_string(),
                ));
            }
            return Ok(Self::XorRepeating {
                key: rest.as_bytes().to_vec(),
            });
        }
        match lower.as_str() {
            "url" | "urldecode" => Ok(Self::UrlDecode),
            "html" | "entity" => Ok(Self::HtmlEntityDecode),
            "unicode" | "unescape" => Ok(Self::UnicodeUnescape),
            "b64" | "base64" => Ok(Self::Base64Decode),
            "b32" | "base32" => Ok(Self::Base32Decode),
            "hex" => Ok(Self::HexDecode),
            "gzip" | "gz" => Ok(Self::GzipDecompress),
            "deflate" | "zlib" => Ok(Self::DeflateDecompress),
            "br" | "brotli" => Ok(Self::BrotliDecompress),
            "zstd" | "zst" => Ok(Self::ZstdDecompress),
            "rot13" => Ok(Self::Rot13),
            "rev" | "reverse" => Ok(Self::Reverse),
            "gbk" | "gb18030" => Ok(Self::GbkToUtf8),
            "sqlcomment" | "sql" => Ok(Self::StripSqlComments),
            "ws" | "whitespace" => Ok(Self::NormalizeWhitespace),
            _ => Err(CoreError::InvalidArgument(format!("未知解码步骤：{s}"))),
        }
    }
}

/// Trace record for one executed decode step.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecodeStepResult {
    pub step_index: usize,
    pub op: String,
    pub input_len: usize,
    pub output_len: usize,
    pub preview: String,
    pub truncated: bool,
}

/// Output of a manual or automatic decoding pipeline.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecodeResult {
    #[serde(skip)]
    pub final_bytes: Vec<u8>,
    pub final_text: String,
    pub steps: Vec<DecodeStepResult>,
    pub stopped_reason: Option<String>,
}

/// Built-in Decode Chain presets for common CTF and Web analysis workflows.
pub fn builtin_decode_presets() -> Vec<(&'static str, Vec<DecodeOp>)> {
    vec![
        (
            "URL + Base64",
            vec![DecodeOp::UrlDecode, DecodeOp::Base64Decode],
        ),
        (
            "双重 URL + SQL 注释剥离",
            vec![
                DecodeOp::UrlDecode,
                DecodeOp::UrlDecode,
                DecodeOp::StripSqlComments,
                DecodeOp::NormalizeWhitespace,
            ],
        ),
        (
            "HTML 实体 + Unicode 还原",
            vec![DecodeOp::HtmlEntityDecode, DecodeOp::UnicodeUnescape],
        ),
        (
            "Hex + Gzip 解压",
            vec![DecodeOp::HexDecode, DecodeOp::GzipDecompress],
        ),
        (
            "Base64 + Zstd 解压",
            vec![DecodeOp::Base64Decode, DecodeOp::ZstdDecompress],
        ),
        (
            "URL + Hex + GBK",
            vec![
                DecodeOp::UrlDecode,
                DecodeOp::HexDecode,
                DecodeOp::GbkToUtf8,
            ],
        ),
    ]
}

fn preview_text(bytes: &[u8]) -> String {
    let shown = bytes.len().min(160);
    let s = String::from_utf8_lossy(&bytes[..shown]).replace(['\r', '\n'], " ");
    if bytes.len() > shown {
        format!("{s}…")
    } else {
        s
    }
}

fn read_capped<R: Read>(mut reader: R, max_bytes: usize) -> Result<(Vec<u8>, bool), CoreError> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    if max_bytes == 0 {
        let mut probe = [0u8; 1];
        let truncated = matches!(reader.read(&mut probe), Ok(n) if n > 0);
        return Ok((out, truncated));
    }
    let mut truncated = false;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let rem = max_bytes - out.len();
                let take = n.min(rem);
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
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(CoreError::Malformed(format!("解压失败：{e}"))),
        }
    }
    Ok((out, truncated))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn url_decode_bytes(input: &[u8]) -> Vec<u8> {
    url_decode_bytes_capped(input, usize::MAX).0
}

fn url_decode_bytes_capped(input: &[u8], max_bytes: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(input.len().min(max_bytes));
    let mut i = 0usize;
    let mut truncated = false;
    while i < input.len() {
        let (byte, step) = if input[i] == b'%'
            && let (Some(h), Some(l)) = (
                input.get(i + 1).and_then(|&b| hex_val(b)),
                input.get(i + 2).and_then(|&b| hex_val(b)),
            ) {
            ((h << 4) | l, 3)
        } else if input[i] == b'+' {
            (b' ', 1)
        } else {
            (input[i], 1)
        };
        if out.len() >= max_bytes {
            truncated = true;
            break;
        }
        out.push(byte);
        i += step;
    }
    (out, truncated)
}

fn push_char_bytes_capped(out: &mut Vec<u8>, ch: char, max_bytes: usize) -> bool {
    let len = ch.len_utf8();
    if out.len().saturating_add(len) > max_bytes {
        return false;
    }
    let mut buf = [0u8; 4];
    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
    true
}

fn push_byte_capped(out: &mut Vec<u8>, byte: u8, max_bytes: usize) -> bool {
    if out.len() >= max_bytes {
        return false;
    }
    out.push(byte);
    true
}

fn next_lossy_char(bytes: &[u8], i: usize) -> (char, usize) {
    let rem = bytes.len().saturating_sub(i);
    if rem == 0 {
        return ('\u{FFFD}', 0);
    }
    if bytes[i] < 0x80 {
        return (bytes[i] as char, 1);
    }
    let max_len = rem.min(4);
    for len in 2..=max_len {
        if let Ok(s) = std::str::from_utf8(&bytes[i..i + len])
            && let Some(ch) = s.chars().next()
            && ch.len_utf8() == len
        {
            return (ch, len);
        }
    }
    let skip = match std::str::from_utf8(&bytes[i..i + max_len]) {
        Err(err) => err.error_len().unwrap_or(max_len),
        Ok(_) => 1,
    }
    .max(1);
    ('\u{FFFD}', skip.min(rem))
}

pub(crate) fn html_entity_decode(input: &str) -> String {
    let (bytes, _) = html_entity_decode_bytes_capped(input.as_bytes(), usize::MAX);
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(test)]
fn html_entity_decode_capped(input: &str, max_bytes: usize) -> (String, bool) {
    let (bytes, truncated) = html_entity_decode_bytes_capped(input.as_bytes(), max_bytes);
    (String::from_utf8_lossy(&bytes).into_owned(), truncated)
}

fn decode_html_entity_char(entity: &str) -> Option<char> {
    if let Some(num) = entity
        .strip_prefix("#x")
        .or_else(|| entity.strip_prefix("#X"))
    {
        u32::from_str_radix(num, 16).ok().and_then(char::from_u32)
    } else if let Some(num) = entity.strip_prefix('#') {
        num.parse::<u32>().ok().and_then(char::from_u32)
    } else {
        match entity {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" | "rsquo" => Some('\''),
            "nbsp" => Some(' '),
            "sol" => Some('/'),
            "bsol" => Some('\\'),
            "lpar" => Some('('),
            "rpar" => Some(')'),
            _ => None,
        }
    }
}

fn html_entity_decode_bytes_capped(input: &[u8], max_bytes: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(input.len().min(max_bytes));
    let mut i = 0usize;
    while i < input.len() {
        if input[i] == b'&'
            && let Some(semi_rel) = input[i..input.len().min(i + 12)]
                .iter()
                .position(|&b| b == b';')
            && let Ok(entity) = std::str::from_utf8(&input[i + 1..i + semi_rel])
            && let Some(ch) = decode_html_entity_char(entity)
        {
            if !push_char_bytes_capped(&mut out, ch, max_bytes) {
                return (out, true);
            }
            i += semi_rel + 1;
            continue;
        }
        let b = input[i];
        if b < 0x80 {
            if out.len() >= max_bytes {
                return (out, true);
            }
            out.push(b);
            i += 1;
        } else {
            let (ch, step) = next_lossy_char(input, i);
            if !push_char_bytes_capped(&mut out, ch, max_bytes) {
                return (out, true);
            }
            i += step.max(1);
        }
    }
    (out, false)
}

pub(crate) fn unicode_unescape(input: &str) -> String {
    let (bytes, _) = unicode_unescape_bytes_capped(input.as_bytes(), usize::MAX);
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(test)]
fn unicode_unescape_capped(input: &str, max_bytes: usize) -> (String, bool) {
    let (bytes, truncated) = unicode_unescape_bytes_capped(input.as_bytes(), max_bytes);
    (String::from_utf8_lossy(&bytes).into_owned(), truncated)
}

fn parse_hex_codepoint(bytes: &[u8]) -> Option<char> {
    let s = std::str::from_utf8(bytes).ok()?;
    u32::from_str_radix(s, 16).ok().and_then(char::from_u32)
}

fn unicode_unescape_bytes_capped(input: &[u8], max_bytes: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(input.len().min(max_bytes));
    let mut i = 0usize;
    while i < input.len() {
        if input[i] == b'\\' && i + 1 < input.len() {
            match input[i + 1] {
                b'u' if i + 6 <= input.len()
                    && input[i + 2..i + 6].iter().all(|b| b.is_ascii_hexdigit()) =>
                {
                    if let Some(ch) = parse_hex_codepoint(&input[i + 2..i + 6]) {
                        if !push_char_bytes_capped(&mut out, ch, max_bytes) {
                            return (out, true);
                        }
                        i += 6;
                        continue;
                    }
                }
                b'u' if input.get(i + 2) == Some(&b'{') => {
                    if let Some(end_rel) = input[i + 3..input.len().min(i + 12)]
                        .iter()
                        .position(|&b| b == b'}')
                        && input[i + 3..i + 3 + end_rel]
                            .iter()
                            .all(|b| b.is_ascii_hexdigit())
                        && let Some(ch) = parse_hex_codepoint(&input[i + 3..i + 3 + end_rel])
                    {
                        if !push_char_bytes_capped(&mut out, ch, max_bytes) {
                            return (out, true);
                        }
                        i += 3 + end_rel + 1;
                        continue;
                    }
                }
                b'x' if i + 4 <= input.len()
                    && input[i + 2..i + 4].iter().all(|b| b.is_ascii_hexdigit()) =>
                {
                    if let Some(ch) = parse_hex_codepoint(&input[i + 2..i + 4]) {
                        if !push_char_bytes_capped(&mut out, ch, max_bytes) {
                            return (out, true);
                        }
                        i += 4;
                        continue;
                    }
                }
                _ => {}
            }
        }
        let b = input[i];
        if b < 0x80 {
            if out.len() >= max_bytes {
                return (out, true);
            }
            out.push(b);
            i += 1;
        } else {
            let (ch, step) = next_lossy_char(input, i);
            if !push_char_bytes_capped(&mut out, ch, max_bytes) {
                return (out, true);
            }
            i += step.max(1);
        }
    }
    (out, false)
}

pub(crate) fn base64_decode_lenient(input: &[u8]) -> Result<Vec<u8>, CoreError> {
    base64_decode_capped(input, usize::MAX).map(|(b, _)| b)
}

fn base64_decode_capped(input: &[u8], max_bytes: usize) -> Result<(Vec<u8>, bool), CoreError> {
    let max_cleaned = if max_bytes == usize::MAX {
        usize::MAX
    } else {
        max_bytes
            .saturating_div(3)
            .saturating_mul(4)
            .saturating_add(8)
    };
    let mut cleaned = Vec::with_capacity(input.len().min(max_cleaned));
    let mut truncated = false;
    for &b in input {
        if b.is_ascii_whitespace() {
            continue;
        }
        if cleaned.len() >= max_cleaned {
            truncated = true;
            break;
        }
        cleaned.push(b);
    }
    if cleaned.is_empty() {
        return Err(CoreError::Malformed("Base64 输入为空".to_string()));
    }
    while !cleaned.len().is_multiple_of(4) {
        cleaned.push(b'=');
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&cleaned)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&cleaned))
        .map_err(|e| CoreError::Malformed(format!("Base64 解码失败：{e}")))?;
    let (out, cap_trunc) = cap_bytes(decoded, max_bytes);
    Ok((out, truncated || cap_trunc))
}

pub(crate) fn base32_decode_lenient(input: &[u8]) -> Result<Vec<u8>, CoreError> {
    base32_decode_capped(input, usize::MAX).map(|(b, _)| b)
}

fn base32_decode_capped(input: &[u8], max_bytes: usize) -> Result<(Vec<u8>, bool), CoreError> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    let mut saw_any = false;
    let mut truncated = false;
    for &b in input {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val: u32 = match b.to_ascii_uppercase() {
            b'A'..=b'Z' => (b.to_ascii_uppercase() - b'A') as u32,
            b'2'..=b'7' => (b - b'2' + 26) as u32,
            _ => {
                return Err(CoreError::Malformed(format!(
                    "非法 Base32 字符：{}",
                    b as char
                )));
            }
        };
        saw_any = true;
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            if out.len() >= max_bytes {
                truncated = true;
                break;
            }
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    if !saw_any {
        return Err(CoreError::Malformed("Base32 输入为空".to_string()));
    }
    Ok((out, truncated))
}

pub(crate) fn hex_decode_lenient(input: &[u8]) -> Result<Vec<u8>, CoreError> {
    hex_decode_capped(input, usize::MAX).map(|(b, _)| b)
}

fn hex_decode_capped(input: &[u8], max_bytes: usize) -> Result<(Vec<u8>, bool), CoreError> {
    let max_nibbles = if max_bytes == usize::MAX {
        usize::MAX
    } else {
        max_bytes.saturating_mul(2)
    };
    let mut out = Vec::with_capacity((input.len() / 2).min(max_bytes));
    let mut high: Option<u8> = None;
    let mut nibbles = 0usize;
    let mut truncated = false;
    let mut i = 0usize;
    while i < input.len() {
        let b = input[i];
        if b == b'0' && matches!(input.get(i + 1), Some(b'x' | b'X')) {
            i += 2;
            continue;
        }
        if b.is_ascii_whitespace() || matches!(b, b':' | b'-' | b',') {
            i += 1;
            continue;
        }
        let Some(v) = hex_val(b) else {
            return Err(CoreError::Malformed(format!("Hex 非法字符：{}", b as char)));
        };
        if let Some(h) = high.take() {
            if out.len() >= max_bytes {
                truncated = true;
                break;
            }
            out.push((h << 4) | v);
        } else {
            if nibbles >= max_nibbles {
                truncated = true;
                break;
            }
            high = Some(v);
        }
        nibbles += 1;
        i += 1;
    }
    if !truncated && (nibbles == 0 || high.is_some()) {
        return Err(CoreError::Malformed("Hex 长度必须为非零偶数".to_string()));
    }
    Ok((out, truncated))
}

/// Remove SQL inline comments `/* ... */` (preserving MySQL conditional `/*!...*/` body)
/// and `-- ...` / `# ...` line comments outside quoted strings for Web audit normalization.
pub(crate) fn strip_sql_comments(input: &str) -> String {
    strip_sql_comments_impl(input, true)
}

pub(crate) fn strip_sql_comments_impl(input: &str, replace_block_with_space: bool) -> String {
    let (out, _) =
        strip_sql_comments_bytes_capped(input.as_bytes(), replace_block_with_space, usize::MAX);
    String::from_utf8_lossy(&out).into_owned()
}

fn strip_sql_comments_bytes_capped(
    bytes: &[u8],
    replace_block_with_space: bool,
    max_bytes: usize,
) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(bytes.len().min(max_bytes));
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    let mut no_more_block_close = false;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b < 0x80 {
                if out.len() >= max_bytes {
                    return (out, true);
                }
                out.push(b);
                i += 1;
                if b == b'\\' && i < bytes.len() {
                    let (esc, step) = next_lossy_char(bytes, i);
                    if !push_char_bytes_capped(&mut out, esc, max_bytes) {
                        return (out, true);
                    }
                    i += step.max(1);
                    continue;
                }
                if b == q {
                    quote = None;
                }
            } else {
                let (ch, step) = next_lossy_char(bytes, i);
                if !push_char_bytes_capped(&mut out, ch, max_bytes) {
                    return (out, true);
                }
                i += step.max(1);
            }
            continue;
        }
        if b == b'\'' || b == b'"' {
            // Only enter quote state if a matching unescaped closing quote exists on the same line.
            // This preserves string literals like `'keep -- # inside'` while still stripping
            // comments after an SQLi-closing quote like `1' -- comment`.
            let mut j = i + 1;
            let mut has_close_on_line = false;
            while j < bytes.len() && bytes[j] != b'\n' {
                if bytes[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if bytes[j] == b {
                    has_close_on_line = true;
                    break;
                }
                j += 1;
            }
            if has_close_on_line {
                quote = Some(b);
            }
            if out.len() >= max_bytes {
                return (out, true);
            }
            out.push(b);
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') && !no_more_block_close {
            match bytes[i + 2..].windows(2).position(|w| w == b"*/") {
                Some(end_rel) => {
                    let inner = &bytes[i + 2..i + 2 + end_rel];
                    if let Some(cond) = inner.strip_prefix(&b"!"[..]) {
                        // Strip optional version digits in /*!50000select*/
                        let mut start = 0usize;
                        while start < cond.len() && cond[start].is_ascii_digit() {
                            start += 1;
                        }
                        let body = &cond[start..];
                        if replace_block_with_space && !push_byte_capped(&mut out, b' ', max_bytes)
                        {
                            return (out, true);
                        }
                        if out.len().saturating_add(body.len()) > max_bytes {
                            let take = max_bytes.saturating_sub(out.len());
                            out.extend_from_slice(&body[..take]);
                            return (out, true);
                        }
                        out.extend_from_slice(body);
                        if replace_block_with_space && !push_byte_capped(&mut out, b' ', max_bytes)
                        {
                            return (out, true);
                        }
                    } else if replace_block_with_space
                        && !push_byte_capped(&mut out, b' ', max_bytes)
                    {
                        return (out, true);
                    }
                    i += 2 + end_rel + 2;
                    continue;
                }
                None => {
                    // No closing `*/` anywhere in the remaining input; remember this so
                    // repeated `/*` sequences cannot rescan the tail quadratically.
                    no_more_block_close = true;
                }
            }
        }
        // `--` line comment (MySQL/standard SQL: followed by whitespace, control, or EOF).
        if b == b'-'
            && bytes.get(i + 1) == Some(&b'-')
            && matches!(
                bytes.get(i + 2),
                None | Some(b' ' | b'\t' | b'\r' | b'\n' | 0x0c)
            )
        {
            if replace_block_with_space && !push_byte_capped(&mut out, b' ', max_bytes) {
                return (out, true);
            }
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if i < bytes.len() {
                if !push_byte_capped(&mut out, b'\n', max_bytes) {
                    return (out, true);
                }
                i += 1;
            }
            continue;
        }
        // `#` MySQL line comment (skip PostgreSQL JSON/JSONB `#>` / `#>>` / `#-` and
        // standalone bitwise XOR like `select 5 # 3` where `#` sits between value and numeric operand).
        if b == b'#'
            && !matches!(bytes.get(i + 1), Some(b'>' | b'-'))
            && !is_pg_bitwise_xor_hash(bytes, i)
        {
            if replace_block_with_space && !push_byte_capped(&mut out, b' ', max_bytes) {
                return (out, true);
            }
            i += 1;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if i < bytes.len() {
                if !push_byte_capped(&mut out, b'\n', max_bytes) {
                    return (out, true);
                }
                i += 1;
            }
            continue;
        }
        if b < 0x80 {
            if out.len() >= max_bytes {
                return (out, true);
            }
            out.push(b);
            i += 1;
        } else {
            let (ch, step) = next_lossy_char(bytes, i);
            if !push_char_bytes_capped(&mut out, ch, max_bytes) {
                return (out, true);
            }
            i += step.max(1);
        }
    }
    (out, false)
}

fn is_pg_bitwise_xor_hash(bytes: &[u8], pos: usize) -> bool {
    let mut left = pos;
    while left > 0 && matches!(bytes[left - 1], b' ' | b'\t') {
        left -= 1;
    }
    if left == 0 {
        return false;
    }
    let prev = bytes[left - 1];
    // Reject quotes so SQLi payloads like `admin' # 1` still strip trailing comments.
    if !(prev.is_ascii_alphanumeric() || prev == b'_' || prev == b')') {
        return false;
    }
    let mut right = pos + 1;
    while right < bytes.len() && matches!(bytes[right], b' ' | b'\t') {
        right += 1;
    }
    if right >= bytes.len() || !bytes[right].is_ascii_digit() {
        return false;
    }
    let mut end = right;
    if bytes[end] == b'0' && matches!(bytes.get(end + 1), Some(b'x' | b'X')) {
        end += 2;
        let hex_start = end;
        while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
            end += 1;
        }
        if end == hex_start {
            return false;
        }
    } else {
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
    }
    matches!(
        bytes.get(end),
        None | Some(b' ' | b'\t' | b'\r' | b'\n' | b';' | b',' | b')')
    )
}

pub(crate) fn normalize_whitespace(input: &str) -> String {
    let (out, _) = normalize_whitespace_bytes_capped(input.as_bytes(), usize::MAX);
    String::from_utf8_lossy(&out).into_owned()
}

fn normalize_whitespace_bytes_capped(input: &[u8], max_bytes: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(input.len().min(max_bytes));
    let mut pending_space = false;
    let mut i = 0usize;
    while i < input.len() {
        let (ch, step) = next_lossy_char(input, i);
        i += step.max(1);
        if ch.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if pending_space {
            if out.len() >= max_bytes {
                return (out, true);
            }
            out.push(b' ');
            pending_space = false;
        }
        if !push_char_bytes_capped(&mut out, ch, max_bytes) {
            return (out, true);
        }
    }
    (out, false)
}

fn gbk_to_utf8_capped(input: &[u8], max_bytes: usize) -> (Vec<u8>, bool) {
    let mut decoder = encoding_rs::GB18030.new_decoder_without_bom_handling();
    let mut out = Vec::with_capacity(input.len().min(max_bytes));
    let mut buf = [0u8; 8192];
    let mut pos = 0usize;
    let mut truncated = false;
    loop {
        let last = pos >= input.len();
        let (result, read, written, _had_errors) =
            decoder.decode_to_utf8(&input[pos..], &mut buf, last);
        pos = pos.saturating_add(read);
        if written > 0 {
            let rem = max_bytes.saturating_sub(out.len());
            if written > rem {
                out.extend_from_slice(&buf[..rem]);
                truncated = true;
                break;
            }
            out.extend_from_slice(&buf[..written]);
        }
        match result {
            encoding_rs::CoderResult::InputEmpty => {
                if last {
                    break;
                }
                if read == 0 && written == 0 {
                    break;
                }
            }
            encoding_rs::CoderResult::OutputFull => {}
        }
    }
    (out, truncated)
}

fn cap_bytes(mut bytes: Vec<u8>, max_step_bytes: usize) -> (Vec<u8>, bool) {
    if bytes.len() > max_step_bytes {
        bytes.truncate(max_step_bytes);
        bytes.shrink_to_fit();
        (bytes, true)
    } else {
        (bytes, false)
    }
}

/// Apply a single [`DecodeOp`] with a strict per-step output byte cap.
pub fn apply_decode_op(
    input: &[u8],
    op: &DecodeOp,
    max_step_bytes: usize,
) -> Result<(Vec<u8>, bool), CoreError> {
    match op {
        DecodeOp::UrlDecode => Ok(url_decode_bytes_capped(input, max_step_bytes)),
        DecodeOp::HtmlEntityDecode => Ok(html_entity_decode_bytes_capped(input, max_step_bytes)),
        DecodeOp::UnicodeUnescape => Ok(unicode_unescape_bytes_capped(input, max_step_bytes)),
        DecodeOp::Base64Decode => base64_decode_capped(input, max_step_bytes),
        DecodeOp::Base32Decode => base32_decode_capped(input, max_step_bytes),
        DecodeOp::HexDecode => hex_decode_capped(input, max_step_bytes),
        DecodeOp::GzipDecompress => {
            read_capped(flate2::read::MultiGzDecoder::new(input), max_step_bytes)
        }
        DecodeOp::DeflateDecompress => {
            read_capped(flate2::read::ZlibDecoder::new(input), max_step_bytes)
                .or_else(|_| read_capped(flate2::read::DeflateDecoder::new(input), max_step_bytes))
        }
        DecodeOp::BrotliDecompress => {
            read_capped(brotli::Decompressor::new(input, 4096), max_step_bytes)
        }
        DecodeOp::ZstdDecompress => {
            let dec = zstd::stream::read::Decoder::new(input)
                .map_err(|e| CoreError::Malformed(format!("Zstd 解压初始化失败：{e}")))?;
            read_capped(dec, max_step_bytes)
        }
        DecodeOp::Rot13 => {
            let truncated = input.len() > max_step_bytes;
            let slice = &input[..input.len().min(max_step_bytes)];
            let out: Vec<u8> = slice
                .iter()
                .map(|&b| match b {
                    b'a'..=b'z' => b'a' + (b - b'a' + 13) % 26,
                    b'A'..=b'Z' => b'A' + (b - b'A' + 13) % 26,
                    other => other,
                })
                .collect();
            Ok((out, truncated))
        }
        DecodeOp::Reverse => {
            let truncated = input.len() > max_step_bytes;
            let mut out: Vec<u8> = input.iter().rev().take(max_step_bytes).copied().collect();
            if truncated {
                out.shrink_to_fit();
            }
            Ok((out, truncated))
        }
        DecodeOp::XorByte { key } => {
            let truncated = input.len() > max_step_bytes;
            let slice = &input[..input.len().min(max_step_bytes)];
            let out: Vec<u8> = slice.iter().map(|b| b ^ key).collect();
            Ok((out, truncated))
        }
        DecodeOp::XorRepeating { key } => {
            if key.is_empty() {
                return Err(CoreError::InvalidArgument("XOR 密钥不能为空".to_string()));
            }
            let truncated = input.len() > max_step_bytes;
            let slice = &input[..input.len().min(max_step_bytes)];
            let out: Vec<u8> = slice
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ key[i % key.len()])
                .collect();
            Ok((out, truncated))
        }
        DecodeOp::GbkToUtf8 => Ok(gbk_to_utf8_capped(input, max_step_bytes)),
        DecodeOp::StripSqlComments => {
            Ok(strip_sql_comments_bytes_capped(input, true, max_step_bytes))
        }
        DecodeOp::NormalizeWhitespace => {
            Ok(normalize_whitespace_bytes_capped(input, max_step_bytes))
        }
    }
}

/// Execute an ordered manual Decode Chain with expansion/size limits.
pub fn run_decode_chain(
    input: &[u8],
    ops: &[DecodeOp],
    limits: &DecodeLimits,
) -> Result<DecodeResult, CoreError> {
    run_decode_chain_cancellable(input, ops, limits, None)
}

/// Cancellable variant of [`run_decode_chain`] that also bounds passthrough inputs to `max_step_bytes`.
pub fn run_decode_chain_cancellable(
    input: &[u8],
    ops: &[DecodeOp],
    limits: &DecodeLimits,
    cancel: Option<&AtomicBool>,
) -> Result<DecodeResult, CoreError> {
    let input_truncated = input.len() > limits.max_step_bytes;
    let mut current = input[..input.len().min(limits.max_step_bytes)].to_vec();
    let mut steps = Vec::with_capacity(ops.len());
    let mut stopped_reason =
        input_truncated.then(|| format!("输入超过单步上限 {} 字节，已截断", limits.max_step_bytes));
    let orig_len = input.len().max(1);
    let max_expanded = orig_len.saturating_mul(limits.max_expansion_ratio.max(1));

    for (idx, op) in ops.iter().enumerate() {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            stopped_reason = Some("已取消解码".to_string());
            break;
        }
        if idx >= limits.max_depth {
            stopped_reason = Some(format!("达到最大解码深度 {}", limits.max_depth));
            break;
        }
        let in_len = current.len();
        let expansion_limited = max_expanded <= limits.max_step_bytes;
        let step_cap = limits.max_step_bytes.min(max_expanded);
        let (next, truncated) = match apply_decode_op(&current, op, step_cap) {
            Ok(result) => result,
            Err(err) => {
                stopped_reason = Some(format!("步骤 {}（{}）解码失败：{err}", idx + 1, op.label()));
                break;
            }
        };
        let out_len = next.len();
        if out_len > max_expanded {
            stopped_reason = Some(format!(
                "超过最大膨胀倍率 {}x（步骤 {}，已丢弃该步结果并终止）",
                limits.max_expansion_ratio,
                idx + 1
            ));
            break;
        }
        if truncated && expansion_limited {
            stopped_reason = Some(format!(
                "超过最大膨胀倍率 {}x（步骤 {}，已丢弃该步结果并终止）",
                limits.max_expansion_ratio,
                idx + 1
            ));
            break;
        }
        steps.push(DecodeStepResult {
            step_index: idx + 1,
            op: op.label().to_string(),
            input_len: in_len,
            output_len: out_len,
            preview: preview_text(&next),
            truncated,
        });
        current = next;
        if truncated {
            stopped_reason = Some(format!("达到单步输出上限 {} 字节", limits.max_step_bytes));
            break;
        }
    }

    let final_text = String::from_utf8_lossy(&current).into_owned();
    Ok(DecodeResult {
        final_bytes: current,
        final_text,
        steps,
        stopped_reason,
    })
}

fn sha256_digest(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

fn is_mostly_readable(bytes: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut total = 0usize;
    let mut printable = 0usize;
    let mut non_ws = 0usize;
    for ch in s.chars() {
        total += 1;
        if !ch.is_control() || matches!(ch, '\n' | '\r' | '\t') {
            printable += 1;
            if !ch.is_whitespace() {
                non_ws += 1;
            }
        }
    }
    total > 0 && non_ws > 0 && printable * 10 >= total * 9
}

fn is_gzip_magic(b: &[u8]) -> bool {
    b.len() >= 2 && b[0] == 0x1f && b[1] == 0x8b
}

fn is_zstd_magic(b: &[u8]) -> bool {
    b.len() >= 4 && &b[..4] == b"\x28\xb5\x2f\xfd"
}

fn is_zlib_magic(b: &[u8]) -> bool {
    b.len() >= 2 && b[0] == 0x78 && matches!(b[1], 0x01 | 0x5e | 0x9c | 0xda)
}

fn looks_like_hex_payload(b: &[u8]) -> bool {
    let mut it = b
        .iter()
        .copied()
        .filter(|&raw| !(raw.is_ascii_whitespace() || raw == b':' || raw == b'-'))
        .peekable();
    let Some(first) = it.next() else {
        return false;
    };
    let mut hex_count = 0usize;
    if first == b'0' && matches!(it.peek(), Some(b'x' | b'X')) {
        it.next();
    } else if first.is_ascii_hexdigit() {
        hex_count += 1;
    } else {
        return false;
    }
    for raw in it {
        if !raw.is_ascii_hexdigit() {
            return false;
        }
        hex_count += 1;
    }
    hex_count >= 8 && hex_count.is_multiple_of(2)
}

fn looks_like_b64_payload(b: &[u8]) -> bool {
    let mut stripped_len = 0usize;
    let mut last = 0u8;
    let mut has_padding = false;
    let mut has_b64_sym = false;
    let mut has_url_sym = false;
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    for &c in b {
        if c.is_ascii_whitespace() {
            continue;
        }
        if !(c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'-' | b'_' | b'=')) {
            return false;
        }
        stripped_len += 1;
        last = c;
        match c {
            b'+' | b'/' => has_b64_sym = true,
            b'-' | b'_' => has_url_sym = true,
            b'=' => has_padding = true,
            b'A'..=b'Z' => has_upper = true,
            b'a'..=b'z' => has_lower = true,
            b'0'..=b'9' => has_digit = true,
            _ => {}
        }
    }
    if stripped_len < 8 {
        return false;
    }
    has_padding = has_padding && last == b'=';
    if has_padding || has_b64_sym {
        return true;
    }
    if !stripped_len.is_multiple_of(4) || stripped_len < 16 {
        return false;
    }
    let classes = (has_upper as u8) + (has_lower as u8) + (has_digit as u8) + (has_url_sym as u8);
    // Avoid treating plain single-case words or uniform strings as Base64.
    classes >= 2 && (has_upper || has_digit || has_url_sym)
}

fn looks_like_b32_payload(b: &[u8]) -> bool {
    let mut stripped_len = 0usize;
    let mut last = 0u8;
    let mut has_digit = false;
    for &c in b {
        if c.is_ascii_whitespace() {
            continue;
        }
        let u = c.to_ascii_uppercase();
        if !matches!(u, b'A'..=b'Z' | b'2'..=b'7' | b'=') {
            return false;
        }
        stripped_len += 1;
        last = c;
        if matches!(c, b'2'..=b'7') {
            has_digit = true;
        }
    }
    if stripped_len < 16 {
        return false;
    }
    let has_padding = last == b'=';
    has_padding || (stripped_len.is_multiple_of(8) && has_digit)
}

/// Automatically detect and recursively peel layered encodings up to `limits`.
pub fn auto_decode(input: &[u8], limits: &DecodeLimits) -> DecodeResult {
    auto_decode_cancellable(input, limits, None)
}

/// Cancellable variant of [`auto_decode`] that also bounds passthrough inputs to `max_step_bytes`.
pub fn auto_decode_cancellable(
    input: &[u8],
    limits: &DecodeLimits,
    cancel: Option<&AtomicBool>,
) -> DecodeResult {
    let input_truncated = input.len() > limits.max_step_bytes;
    let mut current = input[..input.len().min(limits.max_step_bytes)].to_vec();
    let mut steps = Vec::new();
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    seen.insert(sha256_digest(&current));
    let mut stopped_reason =
        input_truncated.then(|| format!("输入超过单步上限 {} 字节，已截断", limits.max_step_bytes));
    let orig_len = input.len().max(1);
    let max_expanded = orig_len.saturating_mul(limits.max_expansion_ratio.max(1));
    let step_cap = limits.max_step_bytes.min(max_expanded);
    let expansion_limited = max_expanded <= limits.max_step_bytes;

    for depth in 0..limits.max_depth {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            stopped_reason = Some("已取消解码".to_string());
            break;
        }
        if current.is_empty() {
            break;
        }
        let mut chosen: Option<(DecodeOp, Vec<u8>, bool, [u8; 32])> = None;

        // 1. Binary compression magics take highest priority.
        if is_gzip_magic(&current) {
            if let Ok((out, trunc)) = apply_decode_op(&current, &DecodeOp::GzipDecompress, step_cap)
                && !out.is_empty()
            {
                let digest = sha256_digest(&out);
                if !seen.contains(&digest) {
                    chosen = Some((DecodeOp::GzipDecompress, out, trunc, digest));
                }
            }
        } else if is_zstd_magic(&current) {
            if let Ok((out, trunc)) = apply_decode_op(&current, &DecodeOp::ZstdDecompress, step_cap)
                && !out.is_empty()
            {
                let digest = sha256_digest(&out);
                if !seen.contains(&digest) {
                    chosen = Some((DecodeOp::ZstdDecompress, out, trunc, digest));
                }
            }
        } else if is_zlib_magic(&current)
            && let Ok((out, trunc)) =
                apply_decode_op(&current, &DecodeOp::DeflateDecompress, step_cap)
            && !out.is_empty()
        {
            let digest = sha256_digest(&out);
            if !seen.contains(&digest) {
                chosen = Some((DecodeOp::DeflateDecompress, out, trunc, digest));
            }
        }

        // 2. Escape / text encodings.
        if chosen.is_none()
            && current.contains(&b'%')
            && let Ok((out, trunc)) = apply_decode_op(&current, &DecodeOp::UrlDecode, step_cap)
            && out != current
        {
            let digest = sha256_digest(&out);
            if !seen.contains(&digest) {
                chosen = Some((DecodeOp::UrlDecode, out, trunc, digest));
            }
        }
        if chosen.is_none()
            && (current.windows(2).any(|w| w == b"\\u" || w == b"\\x"))
            && let Ok((out, trunc)) =
                apply_decode_op(&current, &DecodeOp::UnicodeUnescape, step_cap)
            && out != current
        {
            let digest = sha256_digest(&out);
            if !seen.contains(&digest) {
                chosen = Some((DecodeOp::UnicodeUnescape, out, trunc, digest));
            }
        }
        if chosen.is_none()
            && current.contains(&b'&')
            && current.contains(&b';')
            && let Ok((out, trunc)) =
                apply_decode_op(&current, &DecodeOp::HtmlEntityDecode, step_cap)
            && out != current
        {
            let digest = sha256_digest(&out);
            if !seen.contains(&digest) {
                chosen = Some((DecodeOp::HtmlEntityDecode, out, trunc, digest));
            }
        }
        // 3. Whole-buffer Hex / Base64 / Base32 (require valid UTF-8 readable result or compression magic).
        if chosen.is_none()
            && looks_like_hex_payload(&current)
            && let Ok((out, trunc)) = apply_decode_op(&current, &DecodeOp::HexDecode, step_cap)
            && (is_mostly_readable(&out)
                || is_gzip_magic(&out)
                || is_zstd_magic(&out)
                || is_zlib_magic(&out))
        {
            let digest = sha256_digest(&out);
            if !seen.contains(&digest) {
                chosen = Some((DecodeOp::HexDecode, out, trunc, digest));
            }
        }
        if chosen.is_none()
            && looks_like_b64_payload(&current)
            && let Ok((out, trunc)) = apply_decode_op(&current, &DecodeOp::Base64Decode, step_cap)
            && (is_mostly_readable(&out)
                || is_gzip_magic(&out)
                || is_zstd_magic(&out)
                || is_zlib_magic(&out))
        {
            let digest = sha256_digest(&out);
            if !seen.contains(&digest) {
                chosen = Some((DecodeOp::Base64Decode, out, trunc, digest));
            }
        }
        if chosen.is_none()
            && looks_like_b32_payload(&current)
            && let Ok((out, trunc)) = apply_decode_op(&current, &DecodeOp::Base32Decode, step_cap)
            && (is_mostly_readable(&out)
                || is_gzip_magic(&out)
                || is_zstd_magic(&out)
                || is_zlib_magic(&out))
        {
            let digest = sha256_digest(&out);
            if !seen.contains(&digest) {
                chosen = Some((DecodeOp::Base32Decode, out, trunc, digest));
            }
        }

        let Some((op, next, truncated, digest)) = chosen else {
            break;
        };
        let in_len = current.len();
        let out_len = next.len();
        if out_len > max_expanded {
            stopped_reason = Some(format!(
                "超过最大膨胀倍率 {}x（深度 {}）",
                limits.max_expansion_ratio,
                depth + 1
            ));
            break;
        }
        if truncated && expansion_limited {
            stopped_reason = Some(format!(
                "超过最大膨胀倍率 {}x（深度 {}）",
                limits.max_expansion_ratio,
                depth + 1
            ));
            break;
        }
        steps.push(DecodeStepResult {
            step_index: depth + 1,
            op: op.label().to_string(),
            input_len: in_len,
            output_len: out_len,
            preview: preview_text(&next),
            truncated,
        });
        seen.insert(digest);
        current = next;
        if truncated {
            stopped_reason = Some(format!("达到单步输出上限 {} 字节", limits.max_step_bytes));
            break;
        }
        if depth + 1 == limits.max_depth {
            stopped_reason = Some(format!("达到最大自动递归深度 {}", limits.max_depth));
        }
    }

    let final_text = String::from_utf8_lossy(&current).into_owned();
    DecodeResult {
        final_bytes: current,
        final_text,
        steps,
        stopped_reason,
    }
}

/// Apply a Decode Chain across every segment of a followed stream (preserving direction flag),
/// bounded to `DEFAULT_MAX_STREAM_SEGMENTS` segments and `DEFAULT_MAX_STREAM_TOTAL_BYTES` output bytes.
pub fn decode_stream_segments(
    segments: &[StreamSegment],
    ops: &[DecodeOp],
    limits: &DecodeLimits,
) -> Vec<(bool, DecodeResult)> {
    decode_stream_segments_cancellable(segments, ops, limits, None)
}

/// Cancellable variant of [`decode_stream_segments`] strictly enforcing `DEFAULT_MAX_STREAM_TOTAL_BYTES`.
pub fn decode_stream_segments_cancellable(
    segments: &[StreamSegment],
    ops: &[DecodeOp],
    limits: &DecodeLimits,
    cancel: Option<&AtomicBool>,
) -> Vec<(bool, DecodeResult)> {
    let mut out = Vec::with_capacity(segments.len().min(DEFAULT_MAX_STREAM_SEGMENTS));
    let mut total_bytes = 0usize;
    for seg in segments.iter().take(DEFAULT_MAX_STREAM_SEGMENTS) {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            break;
        }
        if total_bytes >= DEFAULT_MAX_STREAM_TOTAL_BYTES {
            break;
        }
        let rem = DEFAULT_MAX_STREAM_TOTAL_BYTES - total_bytes;
        let step_is_bottleneck = limits.max_step_bytes < rem;
        let cap = limits.max_step_bytes.min(rem);
        let seg_limits = DecodeLimits {
            max_depth: limits.max_depth,
            max_expansion_ratio: limits.max_expansion_ratio,
            max_step_bytes: cap,
        };
        let input_slice = &seg.data[..seg.data.len().min(cap)];
        let mut res = if ops.is_empty() {
            auto_decode_cancellable(input_slice, &seg_limits, cancel)
        } else {
            run_decode_chain_cancellable(input_slice, ops, &seg_limits, cancel).unwrap_or_else(
                |e| DecodeResult {
                    final_bytes: Vec::new(),
                    final_text: String::new(),
                    steps: Vec::new(),
                    stopped_reason: Some(format!("解码失败：{e}")),
                },
            )
        };
        if seg.data.len() > cap && res.stopped_reason.is_none() {
            res.stopped_reason = Some(if step_is_bottleneck {
                format!(
                    "受单步上限限制，该段已截断至 {cap} 字节（原始 {} 字节）",
                    seg.data.len()
                )
            } else {
                format!(
                    "受流总量预算限制，该段已截断至 {cap} 字节（原始 {} 字节）",
                    seg.data.len()
                )
            });
        }
        total_bytes = total_bytes.saturating_add(res.final_bytes.len());
        out.push((seg.is_b2a, res));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn auto_decode_unwraps_url_base64_and_gzip() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"flag{multi_layer_ok}").unwrap();
        let compressed = gz.finish().unwrap();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&compressed);
        let url_encoded = b64
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D");
        let res = auto_decode(url_encoded.as_bytes(), &DecodeLimits::default());
        assert_eq!(res.final_text, "flag{multi_layer_ok}");
        assert!(res.steps.len() >= 3, "steps={:?}", res.steps);
    }

    #[test]
    fn zstd_and_gbk_decode_ops_work() {
        let compressed = zstd::stream::encode_all(&b"hello zstd"[..], 3).unwrap();
        let res = run_decode_chain(
            &compressed,
            &[DecodeOp::ZstdDecompress],
            &DecodeLimits::default(),
        )
        .unwrap();
        assert_eq!(res.final_text, "hello zstd");

        let (gbk_bytes, _, _) = encoding_rs::GB18030.encode("测试中文");
        let res =
            run_decode_chain(&gbk_bytes, &[DecodeOp::GbkToUtf8], &DecodeLimits::default()).unwrap();
        assert_eq!(res.final_text, "测试中文");
    }

    #[test]
    fn expansion_ratio_stops_decompression_bomb() {
        let big = vec![b'A'; 4096];
        let compressed = zstd::stream::encode_all(&big[..], 19).unwrap();
        let limits = DecodeLimits {
            max_depth: 8,
            max_expansion_ratio: 5,
            max_step_bytes: 16 * 1024 * 1024,
        };
        let res = auto_decode(&compressed, &limits);
        assert!(
            res.stopped_reason.is_some(),
            "expected expansion stop: {res:?}"
        );
    }

    #[test]
    fn sql_comments_and_html_unicode_decode_work() {
        let raw = br"un/*!50000ion*/%20select%20&#x61;&#98;\u0063";
        let res = run_decode_chain(
            raw,
            &[
                DecodeOp::UrlDecode,
                DecodeOp::HtmlEntityDecode,
                DecodeOp::UnicodeUnescape,
                DecodeOp::StripSqlComments,
                DecodeOp::NormalizeWhitespace,
            ],
            &DecodeLimits::default(),
        )
        .unwrap();
        assert_eq!(res.final_text, "un ion select abc");
    }

    #[test]
    fn cli_xor_and_base32_work() {
        let xored: Vec<u8> = b"secret".iter().map(|b| b ^ 0x55).collect();
        let op = DecodeOp::from_cli_name("xor:0x55").unwrap();
        let res = run_decode_chain(&xored, &[op], &DecodeLimits::default()).unwrap();
        assert_eq!(res.final_text, "secret");

        // RFC 4648 base32 for "hello"
        let res = run_decode_chain(
            b"NBSWY3DP",
            &[DecodeOp::Base32Decode],
            &DecodeLimits::default(),
        )
        .unwrap();
        assert_eq!(res.final_text, "hello");
    }

    #[test]
    fn auto_decode_does_not_mangle_plain_ascii_word() {
        for word in [
            b"testtesttest".as_slice(),
            b"administrator",
            b"authentication",
            b"aaaaaaaaaaaa",
        ] {
            let res = auto_decode(word, &DecodeLimits::default());
            assert_eq!(res.steps.len(), 0, "word={}", String::from_utf8_lossy(word));
            assert_eq!(res.final_bytes, word);
        }
    }

    #[test]
    fn strip_sql_comments_handles_line_comments_and_quotes() {
        let raw = b"1' -- line comment\n OR 1=1 # hash comment\n AND x='keep -- # inside'";
        let res = run_decode_chain(
            raw,
            &[DecodeOp::StripSqlComments, DecodeOp::NormalizeWhitespace],
            &DecodeLimits::default(),
        )
        .unwrap();
        assert_eq!(res.final_text, "1' OR 1=1 AND x='keep -- # inside'");
    }

    #[test]
    fn run_decode_chain_discards_output_exceeding_expansion_ratio() {
        let big = vec![b'A'; 4096];
        let compressed = zstd::stream::encode_all(&big[..], 19).unwrap();
        let limits = DecodeLimits {
            max_depth: 8,
            max_expansion_ratio: 5,
            max_step_bytes: 16 * 1024 * 1024,
        };
        let res = run_decode_chain(&compressed, &[DecodeOp::ZstdDecompress], &limits).unwrap();
        assert!(res.stopped_reason.is_some());
        assert!(res.steps.is_empty());
        assert_eq!(res.final_bytes, compressed);
    }

    #[test]
    fn stream_budget_and_passthrough_cap_are_strict() {
        let segs = vec![
            StreamSegment {
                is_b2a: false,
                data: vec![b'A'; 5 * 1024 * 1024],
            },
            StreamSegment {
                is_b2a: true,
                data: vec![b'B'; 5 * 1024 * 1024],
            },
            StreamSegment {
                is_b2a: false,
                data: vec![b'C'; 5 * 1024 * 1024],
            },
        ];
        let results = decode_stream_segments(&segs, &[], &DecodeLimits::default());
        let total: usize = results.iter().map(|(_, r)| r.final_bytes.len()).sum();
        assert!(
            total <= DEFAULT_MAX_STREAM_TOTAL_BYTES,
            "total={total} exceeded {DEFAULT_MAX_STREAM_TOTAL_BYTES}"
        );
        assert_eq!(total, DEFAULT_MAX_STREAM_TOTAL_BYTES);

        let tiny = DecodeLimits {
            max_depth: 4,
            max_expansion_ratio: 10,
            max_step_bytes: 16,
        };
        let auto_res = auto_decode(&vec![b'X'; 4096], &tiny);
        assert_eq!(auto_res.final_bytes.len(), 16);
        assert!(auto_res.stopped_reason.is_some());

        let chain_res = run_decode_chain(&vec![b'Y'; 4096], &[], &tiny).unwrap();
        assert_eq!(chain_res.final_bytes.len(), 16);
        assert!(chain_res.stopped_reason.is_some());
    }

    #[test]
    fn sql_comment_strip_preserves_postgres_jsonb_operators() {
        let raw = b"select data #>> '{a}' from t";
        let res = run_decode_chain(
            raw,
            &[DecodeOp::StripSqlComments, DecodeOp::NormalizeWhitespace],
            &DecodeLimits::default(),
        )
        .unwrap();
        assert_eq!(res.final_text, "select data #>> '{a}' from t");
    }

    #[test]
    fn from_cli_name_returns_invalid_argument_not_malformed() {
        let err = DecodeOp::from_cli_name("nope").unwrap_err();
        assert!(matches!(err, CoreError::InvalidArgument(_)), "got {err:?}");
        assert!(err.to_string().contains("参数错误"));
    }

    #[test]
    fn cancel_flag_stops_decode_chain_early() {
        let cancel = AtomicBool::new(true);
        let res = run_decode_chain_cancellable(
            b"hello",
            &[DecodeOp::Rot13],
            &DecodeLimits::default(),
            Some(&cancel),
        )
        .unwrap();
        assert!(res.steps.is_empty());
        assert_eq!(res.stopped_reason.as_deref(), Some("已取消解码"));
    }

    #[test]
    fn sql_comment_strip_preserves_pg_bitwise_xor_and_strips_mysql_hash_comment() {
        let xor_res = run_decode_chain(
            b"select 5 # 3 from t",
            &[DecodeOp::StripSqlComments, DecodeOp::NormalizeWhitespace],
            &DecodeLimits::default(),
        )
        .unwrap();
        assert_eq!(xor_res.final_text, "select 5 # 3 from t");

        let mysql_res = run_decode_chain(
            b"select 1 # comment\n + 1",
            &[DecodeOp::StripSqlComments, DecodeOp::NormalizeWhitespace],
            &DecodeLimits::default(),
        )
        .unwrap();
        assert_eq!(mysql_res.final_text, "select 1 + 1");

        let sqli_res = run_decode_chain(
            b"admin' # 1",
            &[DecodeOp::StripSqlComments, DecodeOp::NormalizeWhitespace],
            &DecodeLimits::default(),
        )
        .unwrap();
        assert_eq!(sqli_res.final_text, "admin'");
    }

    #[test]
    fn capped_decoders_stop_at_step_limit() {
        let (u, trunc) = url_decode_bytes_capped(b"%41%42%43%44%45", 3);
        assert_eq!(u, b"ABC");
        assert!(trunc);

        let (h, trunc) = html_entity_decode_capped("&lt;&gt;&amp;&quot;", 2);
        assert_eq!(h, "<>");
        assert!(trunc);

        let (un, trunc) = unicode_unescape_capped("\\u0041\\u0042\\u0043", 2);
        assert_eq!(un, "AB");
        assert!(trunc);

        let (hx, trunc) = hex_decode_capped(b"4142434445", 3).unwrap();
        assert_eq!(hx, b"ABC");
        assert!(trunc);

        let (b32, trunc) = base32_decode_capped(b"MZWGCZ33MJQXGZJTGJPW6235", 4).unwrap();
        assert_eq!(b32, b"flag");
        assert!(trunc);

        let (b64, trunc) = base64_decode_capped(b"ZmxhZ3t0ZXN0X29rfQ==", 4).unwrap();
        assert_eq!(b64, b"flag");
        assert!(trunc);
    }
}
