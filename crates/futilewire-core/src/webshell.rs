//! Webshell (Chopper, AntSword, Behinder v2–v4, Godzilla, modified/high-entropy)
//! and proxy tunnel (`suo5`, `reGeorg`/`Neo-reGeorg`, `SOCKS4/5`, `FRP`, `Chisel`,
//! Cobalt Strike heuristic) detection and decryption.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use aes::Aes128;
use cipher::block_padding::Pkcs7;
use cipher::{BlockModeDecrypt, KeyInit, KeyIvInit};
use des::Des;
use md5::{Digest, Md5};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sm4::Sm4;

use crate::decode::{
    DecodeLimits, DecodeOp, apply_decode_op, base64_decode_lenient, url_decode_bytes,
};
use crate::error::CoreError;
use crate::extract::{ExtractedArtifact, shannon_entropy};
use crate::http::HttpTransaction;
use crate::model::{CaptureIndex, TransportProto};

pub const MAX_WEBSHELL_FINDINGS: usize = 512;
pub const MAX_WEBSHELL_BODY_BYTES: usize = 256 * 1024;
pub const MAX_WEBSHELL_DECRYPTED_PREVIEW_BYTES: usize = 4096;
pub const MAX_WEBSHELL_KEYS: usize = 64;
/// Hard byte cap for `--key-file` inputs (2 MiB).
pub const MAX_KEY_FILE_BYTES: usize = 2 * 1024 * 1024;
/// Hard count cap for keys loaded from `--key-file`.
pub const MAX_KEY_FILE_KEYS: usize = 4_096;
/// Hard byte length cap per individual key line.
pub const MAX_KEY_LEN_BYTES: usize = 128;
/// Hard cap for candidate keys automatically extracted from upload artifacts.
pub const MAX_AUTO_CANDIDATE_KEYS: usize = 256;
const MAX_ARTIFACT_KEY_SCAN_BYTES: usize = 128 * 1024;
const MAX_ARTIFACT_KEY_SCAN_TOTAL_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_TUNNEL_FINDINGS: usize = 256;
pub const MAX_TUNNEL_STREAMS: usize = 4096;
const MAX_DECRYPT_CIPHERTEXT_BYTES: usize = 128 * 1024;
const MAX_GZIP_OUTPUT_BYTES: usize = 256 * 1024;
/// Strict decode limits for custom high-entropy Webshell payload scanning:
/// bounded single-step output and shallow recursion so a 256 KiB request cannot
/// expand into multi-megabyte intermediate buffers.
const CUSTOM_DECODE_LIMITS: DecodeLimits = DecodeLimits {
    max_depth: 3,
    max_expansion_ratio: 8,
    max_step_bytes: 512 * 1024,
};
/// Hard cap for decryption attempts spent on a single HTTP transaction.
pub const MAX_DECRYPT_ATTEMPTS_PER_TXN: usize = 2_048;
/// Hard cap for decryption attempts across one capture analysis.
pub const MAX_DECRYPT_ATTEMPTS_GLOBAL: usize = 1_000_000;
/// Hard cap for decrypted bytes spent on a single HTTP transaction.
pub const MAX_DECRYPT_BYTES_PER_TXN: usize = 8 * 1024 * 1024;
/// Hard cap for decrypted bytes across one capture analysis (64 MiB).
pub const MAX_DECRYPT_BYTES_GLOBAL: usize = 64 * 1024 * 1024;

type Aes128EcbDec = ecb::Decryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;
type Sm4EcbDec = ecb::Decryptor<Sm4>;
type DesEcbDec = ecb::Decryptor<Des>;

// ---------------------------------------------------------------------------
// Data models
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WebshellFamily {
    OneLiner,
    Chopper,
    AntSword,
    Behinder,
    Godzilla,
    CustomHighEntropy,
}

impl WebshellFamily {
    pub fn label(self) -> &'static str {
        match self {
            Self::OneLiner => "一句话木马",
            Self::Chopper => "菜刀 (Chopper)",
            Self::AntSword => "蚁剑 (AntSword)",
            Self::Behinder => "冰蝎 (Behinder)",
            Self::Godzilla => "哥斯拉 (Godzilla)",
            Self::CustomHighEntropy => "魔改/高熵 Webshell",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum WebshellConfidence {
    Medium,
    High,
    Confirmed,
}

impl WebshellConfidence {
    pub fn label(self) -> &'static str {
        match self {
            Self::Medium => "中",
            Self::High => "高",
            Self::Confirmed => "确认",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebshellKeyConfig {
    /// User-supplied passwords (hashed via MD5[..16]), raw 8/16-byte ASCII keys, or 16/32-char hex keys.
    /// Capped at [`MAX_WEBSHELL_KEYS`] entries.
    pub keys: Vec<String>,
    /// Try well-known default keys (e.g. `rebeyond` / `e45e329feb5d925b`, `pass`, `key`).
    pub try_defaults: bool,
    /// Try XOR-16 fallbacks (Behinder no-openssl PHP/JSP and Godzilla XOR).
    pub try_xor_fallback: bool,
}

impl Default for WebshellKeyConfig {
    fn default() -> Self {
        Self {
            keys: Vec::new(),
            try_defaults: true,
            try_xor_fallback: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebshellFinding {
    pub stream_id: u32,
    pub frame_number: Option<u32>,
    pub host: String,
    pub method: String,
    pub path: String,
    pub status: Option<u16>,
    pub family: WebshellFamily,
    pub variant: String,
    pub confidence: WebshellConfidence,
    pub cipher: String,
    pub matched_key: Option<String>,
    pub indicators: Vec<String>,
    pub request_preview: String,
    pub response_preview: String,
    pub decrypted_request: Option<String>,
    pub decrypted_response: Option<String>,
    pub entropy_req: f32,
    pub entropy_resp: f32,
    pub truncated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TunnelKind {
    Suo5,
    ReGeorg,
    Socks4,
    Socks5,
    Frp,
    Chisel,
    CobaltStrike,
}

impl TunnelKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Suo5 => "suo5",
            Self::ReGeorg => "reGeorg / Neo-reGeorg",
            Self::Socks4 => "SOCKS4",
            Self::Socks5 => "SOCKS5",
            Self::Frp => "FRP",
            Self::Chisel => "Chisel",
            Self::CobaltStrike => "Cobalt Strike (启发式)",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TunnelFinding {
    pub kind: TunnelKind,
    pub stream_id: u32,
    pub frame_number: Option<u32>,
    pub endpoint: String,
    pub confidence: WebshellConfidence,
    pub indicators: Vec<String>,
    pub sample_preview: String,
}

// ---------------------------------------------------------------------------
// Helpers: key derivation, previews, crypto, readability
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct DerivedKey {
    label: String,
    bytes16: Option<[u8; 16]>,
    bytes8: Option<[u8; 8]>,
}

#[cfg(test)]
fn build_candidate_keys(cfg: &WebshellKeyConfig) -> Vec<DerivedKey> {
    build_candidate_keys_with_extra(cfg, &[])
}

fn mask_secret_for_label(raw: &str) -> String {
    let len = raw.chars().count();
    let prefix: String = raw.chars().take(2).collect();
    format!("{prefix}***(len={len})")
}

fn build_candidate_keys_with_extra(
    cfg: &WebshellKeyConfig,
    extra_keys: &[String],
) -> Vec<DerivedKey> {
    let mut out = Vec::new();
    let mut seen16: HashSet<[u8; 16]> = HashSet::new();
    let mut seen8: HashSet<[u8; 8]> = HashSet::new();

    let mut add_user_or_default = |raw: &str, redact_label: bool| {
        let s = raw.trim();
        if s.is_empty() {
            return;
        }
        let display = |kind: &str, value: &str| -> String {
            if redact_label {
                format!("{kind}:{}", mask_secret_for_label(value))
            } else if kind.is_empty() {
                value.to_string()
            } else {
                format!("{kind}:{value}")
            }
        };
        // Raw 8-byte ASCII key (DES-ECB only)
        if s.len() == 8 && s.is_ascii() {
            let mut k8 = [0u8; 8];
            k8.copy_from_slice(s.as_bytes());
            if seen8.insert(k8) {
                out.push(DerivedKey {
                    label: display("raw8", s),
                    bytes16: None,
                    bytes8: Some(k8),
                });
            }
        }
        // 16-char hex representing raw 8 bytes (DES-ECB only)
        if s.len() == 16
            && s.bytes().all(|b| b.is_ascii_hexdigit())
            && let Ok(decoded) = hex::decode(s)
            && decoded.len() == 8
        {
            let mut k8 = [0u8; 8];
            k8.copy_from_slice(&decoded);
            if seen8.insert(k8) {
                out.push(DerivedKey {
                    label: display("hex8", s),
                    bytes16: None,
                    bytes8: Some(k8),
                });
            }
        }
        // Raw 16-byte ASCII key (e.g. "e45e329feb5d925b")
        if s.len() == 16 && s.is_ascii() {
            let mut k = [0u8; 16];
            k.copy_from_slice(s.as_bytes());
            if seen16.insert(k) {
                let mut k8 = [0u8; 8];
                k8.copy_from_slice(&k[..8]);
                let b8 = seen8.insert(k8).then_some(k8);
                out.push(DerivedKey {
                    label: if redact_label {
                        display("raw16", s)
                    } else {
                        s.to_string()
                    },
                    bytes16: Some(k),
                    bytes8: b8,
                });
            }
        }
        // 32-char hex representing raw 16 bytes
        if s.len() == 32
            && s.bytes().all(|b| b.is_ascii_hexdigit())
            && let Ok(decoded) = hex::decode(s)
            && decoded.len() == 16
        {
            let mut k = [0u8; 16];
            k.copy_from_slice(&decoded);
            if seen16.insert(k) {
                let mut k8 = [0u8; 8];
                k8.copy_from_slice(&k[..8]);
                let b8 = seen8.insert(k8).then_some(k8);
                out.push(DerivedKey {
                    label: display("hex", s),
                    bytes16: Some(k),
                    bytes8: b8,
                });
            }
        }
        // MD5(password)[0..16] hex string as ASCII bytes (Behinder v3/v4 & Godzilla convention)
        let digest = Md5::digest(s.as_bytes());
        let hex_str = hex::encode(digest);
        let mut k = [0u8; 16];
        k.copy_from_slice(&hex_str.as_bytes()[..16]);
        if seen16.insert(k) {
            let mut k8 = [0u8; 8];
            k8.copy_from_slice(&k[..8]);
            let b8 = seen8.insert(k8).then_some(k8);
            out.push(DerivedKey {
                label: if redact_label {
                    format!("{} (md5[..16])", mask_secret_for_label(s))
                } else {
                    format!("{s} (md5[..16]={})", &hex_str[..16])
                },
                bytes16: Some(k),
                bytes8: b8,
            });
        }
    };

    for k in cfg.keys.iter().take(MAX_WEBSHELL_KEYS) {
        add_user_or_default(k, true);
    }
    if cfg.try_defaults {
        // Prioritize common defaults before large key-file / auto-candidate dictionaries
        // so per-transaction decrypt budgets never starve default Behinder/Godzilla keys.
        for def in ["rebeyond", "pass", "key", "password", "123456", "admin"] {
            add_user_or_default(def, false);
        }
    }
    for k in extra_keys
        .iter()
        .take(MAX_KEY_FILE_KEYS + MAX_AUTO_CANDIDATE_KEYS)
    {
        if k.len() <= MAX_KEY_LEN_BYTES {
            add_user_or_default(k, true);
        }
    }
    out
}

/// Load a bounded, deduplicated Webshell key dictionary file.
///
/// Validates the target is an existing regular non-symlink/non-reparse file,
/// enforces [`MAX_KEY_FILE_BYTES`] via a single-handle bounded read (with Unix
/// `(dev, ino)` and Windows file-ID verification), trims `\r\n`, skips blank
/// and `#` comment lines, drops entries exceeding [`MAX_KEY_LEN_BYTES`], and
/// caps total keys at [`MAX_KEY_FILE_KEYS`]. Never echoes raw file contents in
/// error messages.
pub fn load_webshell_key_file(path: &std::path::Path) -> Result<Vec<String>, CoreError> {
    let buf = crate::fs_safe::read_bounded_regular_file(path, MAX_KEY_FILE_BYTES, "密钥文件")
        .map_err(|e| match e {
            CoreError::Malformed(msg) => CoreError::InvalidArgument(msg),
            CoreError::Io(io_err) => {
                CoreError::InvalidArgument(format!("无法读取密钥文件 {}：{io_err}", path.display()))
            }
            other => other,
        })?;
    let text = String::from_utf8_lossy(&buf);
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches(['\r', '\n']).trim();
        if line.is_empty() || line.starts_with('#') || line.len() > MAX_KEY_LEN_BYTES {
            continue;
        }
        if seen.insert(line.to_string()) {
            out.push(line.to_string());
            if out.len() >= MAX_KEY_FILE_KEYS {
                break;
            }
        }
    }
    Ok(out)
}

fn is_candidate_key_artifact(art: &ExtractedArtifact) -> bool {
    if !art.content_retained || art.data.is_empty() {
        return false;
    }
    let ext = art
        .filename
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .or_else(|| (!art.detected_ext.is_empty()).then(|| art.detected_ext.to_ascii_lowercase()))
        .unwrap_or_default();
    if matches!(
        ext.as_str(),
        "php"
            | "phtml"
            | "php5"
            | "jsp"
            | "jspx"
            | "asp"
            | "aspx"
            | "ashx"
            | "txt"
            | "bin"
            | "inc"
            | "cfg"
            | "conf"
    ) {
        return true;
    }
    let mime = art.detected_mime.to_ascii_lowercase();
    mime.starts_with("text/")
        || mime.contains("php")
        || mime.contains("json")
        || mime.contains("xml")
        || mime.contains("script")
}

fn cached_regex<'a>(cell: &'a OnceLock<Option<Regex>>, pattern: &str) -> Option<&'a Regex> {
    cell.get_or_init(|| Regex::new(pattern).ok()).as_ref()
}

/// Extract bounded, deduplicated candidate Webshell keys from small text/script
/// extracted artifacts using conservative patterns (PHP superglobal keys,
/// variable assignments, `md5("...")` literals, and quoted 8–32 char keys).
///
/// Strictly capped at [`MAX_AUTO_CANDIDATE_KEYS`] to avoid brute-force blow-up.
pub fn extract_candidate_keys_from_artifacts(artifacts: &[ExtractedArtifact]) -> Vec<String> {
    static RE_SUPERGLOBAL: OnceLock<Option<Regex>> = OnceLock::new();
    static RE_ASSIGN: OnceLock<Option<Regex>> = OnceLock::new();
    static RE_MD5_CALL: OnceLock<Option<Regex>> = OnceLock::new();
    static RE_QUOTED_HEX_OR_KEY: OnceLock<Option<Regex>> = OnceLock::new();

    let Some(re_sg) = cached_regex(
        &RE_SUPERGLOBAL,
        r#"\$_(?:POST|GET|REQUEST|COOKIE)\s*\[\s*['"]([A-Za-z0-9_]{1,32})['"]\s*\]"#,
    ) else {
        return Vec::new();
    };
    let Some(re_assign) = cached_regex(
        &RE_ASSIGN,
        r#"(?i)(?:\$|\b(?:var|let|const|String)\s+)(?:key|pass|password|pwd|secret|xc|k)\s*=\s*['"]([A-Za-z0-9_!@#$%^&*\-]{4,32})['"]"#,
    ) else {
        return Vec::new();
    };
    let Some(re_md5) = cached_regex(
        &RE_MD5_CALL,
        r#"(?i)md5\s*\(\s*['"]([A-Za-z0-9_!@#$%^&*\-]{1,64})['"]\s*\)"#,
    ) else {
        return Vec::new();
    };
    let Some(re_quoted) = cached_regex(
        &RE_QUOTED_HEX_OR_KEY,
        r#"['"]([0-9a-fA-F]{16}|[0-9a-fA-F]{32})['"]"#,
    ) else {
        return Vec::new();
    };

    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    let mut total_scanned = 0usize;

    let push_key = |raw: &str, seen: &mut HashSet<String>, out: &mut Vec<String>| -> bool {
        let s = raw.trim();
        if s.is_empty() || s.len() > MAX_KEY_LEN_BYTES {
            return out.len() >= MAX_AUTO_CANDIDATE_KEYS;
        }
        if seen.insert(s.to_string()) {
            out.push(s.to_string());
        }
        out.len() >= MAX_AUTO_CANDIDATE_KEYS
    };

    for art in artifacts {
        if out.len() >= MAX_AUTO_CANDIDATE_KEYS
            || total_scanned >= MAX_ARTIFACT_KEY_SCAN_TOTAL_BYTES
        {
            break;
        }
        if !is_candidate_key_artifact(art) {
            continue;
        }
        let budget = MAX_ARTIFACT_KEY_SCAN_TOTAL_BYTES - total_scanned;
        let take = art.data.len().min(MAX_ARTIFACT_KEY_SCAN_BYTES).min(budget);
        let slice = &art.data[..take];
        total_scanned += take;

        // Skip clearly binary content (e.g., PNG/PE stored under .bin)
        let text = match std::str::from_utf8(slice) {
            Ok(s) => s,
            Err(e) if e.valid_up_to() >= 16 => {
                std::str::from_utf8(&slice[..e.valid_up_to()]).unwrap_or("")
            }
            Err(_) => continue,
        };
        let mut sample_end = text.len().min(4096);
        while !text.is_char_boundary(sample_end) {
            sample_end -= 1;
        }
        if !is_mostly_printable_str(&text[..sample_end]) {
            continue;
        }

        for cap in re_assign.captures_iter(text) {
            if let Some(m) = cap.get(1)
                && push_key(m.as_str(), &mut seen, &mut out)
            {
                return out;
            }
        }
        for cap in re_md5.captures_iter(text) {
            if let Some(m) = cap.get(1)
                && push_key(m.as_str(), &mut seen, &mut out)
            {
                return out;
            }
        }
        for cap in re_quoted.captures_iter(text) {
            if let Some(m) = cap.get(1)
                && push_key(m.as_str(), &mut seen, &mut out)
            {
                return out;
            }
        }
        for cap in re_sg.captures_iter(text) {
            if let Some(m) = cap.get(1)
                && push_key(m.as_str(), &mut seen, &mut out)
            {
                return out;
            }
        }
    }

    out
}

fn preview_bytes(data: &[u8], max_bytes: usize) -> String {
    let shown = &data[..data.len().min(max_bytes)];
    let s = String::from_utf8_lossy(shown);
    let cleaned = s.replace(['\r', '\n'], " ");
    if cleaned.len() <= max_bytes {
        cleaned
    } else {
        let mut end = max_bytes;
        while end > 0 && !cleaned.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &cleaned[..end])
    }
}

fn preview_str(s: &str, max_bytes: usize) -> String {
    let cleaned = s.replace(['\r', '\n'], " ");
    if cleaned.len() <= max_bytes {
        cleaned
    } else {
        let mut end = max_bytes;
        while end > 0 && !cleaned.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &cleaned[..end])
    }
}

fn is_readable_payload(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if infer::get(bytes).is_some()
        || bytes.starts_with(b"\xca\xfe\xba\xbe")
        || bytes.starts_with(b"\x1f\x8b")
    {
        return true;
    }
    let sample = &bytes[..bytes.len().min(2048)];
    let Ok(s) = std::str::from_utf8(sample) else {
        // Allow partial UTF-8 truncation at end of sample
        let valid_len = match std::str::from_utf8(sample) {
            Ok(_) => sample.len(),
            Err(e) => e.valid_up_to(),
        };
        if valid_len < sample.len().saturating_sub(4) || valid_len == 0 {
            return false;
        }
        let s = &sample[..valid_len];
        let s = std::str::from_utf8(s).unwrap_or("");
        return is_mostly_printable_str(s);
    };
    is_mostly_printable_str(s)
}

fn is_mostly_printable_str(s: &str) -> bool {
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

struct GunzipOutput {
    bytes: Vec<u8>,
    corrupt: bool,
    capped: bool,
}

fn is_key_echo_or_constant(pt: &[u8], key: &[u8]) -> bool {
    if pt.is_empty() {
        return true;
    }
    // Single repeated byte (e.g. XOR with constant plaintext or zeroed block)
    if pt.len() >= 8 && pt.iter().all(|&b| b == pt[0]) {
        return true;
    }
    // Exact key echo / rotated key echo (e.g. XOR-16 against all-zero ciphertext)
    if !key.is_empty() && pt.len() >= 8 {
        let match_rot0 = pt.iter().enumerate().all(|(i, &b)| b == key[i % key.len()]);
        let match_rot1 = pt
            .iter()
            .enumerate()
            .all(|(i, &b)| b == key[(i + 1) % key.len()]);
        if match_rot0 || match_rot1 {
            return true;
        }
    }
    false
}

/// Stricter filter reserved strictly for XOR-16 fallbacks (avoids false positives on
/// low-entropy binary blobs while never discarding legitimate AES/SM4/DES hex hashes).
fn is_degenerate_xor_plaintext(pt: &[u8], key: &[u8]) -> bool {
    if is_key_echo_or_constant(pt, key) {
        return true;
    }
    // Pure lowercase hex string with no delimiters/whitespace is often a key echo under XOR
    if pt.len() >= 16
        && pt
            .iter()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return true;
    }
    // Very low diversity of distinct bytes (e.g. XOR against repeated constant byte like 0x20 / 0x5A)
    if pt.len() >= 16 {
        let mut seen = [false; 256];
        let mut uniq = 0usize;
        for &b in &pt[..pt.len().min(64)] {
            if !seen[b as usize] {
                seen[b as usize] = true;
                uniq += 1;
            }
        }
        if uniq <= 4 {
            return true;
        }
    }
    false
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

/// ASCII case-insensitive substring test without allocating a lowercase copy.
fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || needle_lower.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle_lower.len()).any(|w| {
        w.iter()
            .zip(needle_lower)
            .all(|(&a, &b)| a.to_ascii_lowercase() == b)
    })
}

fn has_strong_webshell_marker(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"\xca\xfe\xba\xbe") {
        return true; // JVM class bytecode (Behinder/AntSword JSP)
    }
    if bytes.starts_with(b"\x1f\x8b")
        && let Some(gz) = try_gunzip_capped(bytes)
        && !gz.corrupt
        && (is_readable_payload(&gz.bytes) || gz.bytes.starts_with(b"\xca\xfe\xba\xbe"))
    {
        return true;
    }
    let sample = &bytes[..bytes.len().min(2048)];
    // Behinder v4 JSON envelope requires both "status" and "msg"
    if contains_ascii_ci(sample, b"\"status\"") && contains_ascii_ci(sample, b"\"msg\"") {
        return true;
    }
    const STRONG_MARKERS: &[&str] = &[
        "assert|",
        "eval(",
        "base64_decode",
        "@error_reporting",
        "@ini_set",
        "system(",
        "shell_exec(",
        "passthru(",
        "exec(",
        "popen(",
        "proc_open(",
        "preg_replace",
        "create_function",
        "cmd=",
        "dir=",
        "action=",
        "methodname",
        "classname",
        "getbasicsinfo",
        "basicinfo",
        "drivelist",
        "currentpath",
        "osinfo",
        "phpinfo",
        "whoami",
        "uname",
        "uid=",
        "gid=",
        "/bin/",
        "/etc/",
        "c:\\",
        "windows\\",
        "microsoft windows",
        "->|",
        "|<-",
    ];
    STRONG_MARKERS
        .iter()
        .any(|m| contains_ascii_ci(sample, m.as_bytes()))
}

fn looks_like_webshell_plaintext(bytes: &[u8]) -> bool {
    if has_strong_webshell_marker(bytes) {
        return true;
    }
    is_readable_payload(bytes)
}

fn try_gunzip_capped(data: &[u8]) -> Option<GunzipOutput> {
    if !data.starts_with(b"\x1f\x8b") {
        return None;
    }
    let mut dec = flate2::read::MultiGzDecoder::new(data);
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let mut corrupt = false;
    let mut capped = false;
    loop {
        match dec.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(MAX_GZIP_OUTPUT_BYTES.saturating_sub(out.len()));
                out.extend_from_slice(&buf[..take]);
                if take < n {
                    capped = true;
                    break;
                }
                if out.len() >= MAX_GZIP_OUTPUT_BYTES {
                    // Probe 1 more byte so exact 256 KiB streams are not falsely marked capped.
                    let mut probe = [0u8; 1];
                    match dec.read(&mut probe) {
                        Ok(0) => {}
                        Ok(_) => capped = true,
                        Err(_) => corrupt = true,
                    }
                    break;
                }
            }
            Err(_) => {
                corrupt = true;
                break;
            }
        }
    }
    (!out.is_empty()).then_some(GunzipOutput {
        bytes: out,
        corrupt,
        capped,
    })
}

fn postprocess_decrypted(bytes: Vec<u8>) -> String {
    if bytes.starts_with(b"\xca\xfe\xba\xbe") {
        return format!(
            "[Java Class Bytecode, {} B] {}",
            bytes.len(),
            hex::encode(&bytes[..bytes.len().min(64)])
        );
    }
    if let Some(gz) = try_gunzip_capped(&bytes) {
        let tag = match (gz.corrupt, gz.capped) {
            (true, _) => "gzip解压/损坏截断",
            (false, true) => "gzip解压/已达上限",
            (false, false) => "gzip解压",
        };
        return format!(
            "[{tag}, {} B] {}",
            gz.bytes.len(),
            preview_bytes(&gz.bytes, MAX_WEBSHELL_DECRYPTED_PREVIEW_BYTES)
        );
    }
    // Behinder v4 JSON envelope: {"status":"c3VjY2Vzcw==","msg":"..."}
    if let Ok(text) = std::str::from_utf8(&bytes)
        && text.trim_start().starts_with('{')
        && let (Some(st), Some(msg)) = (
            extract_json_string_field(text, "status"),
            extract_json_string_field(text, "msg"),
        )
    {
        let st_dec = base64_decode_lenient(st.as_bytes())
            .ok()
            .filter(|b| is_readable_payload(b))
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_else(|| st.to_string());
        let msg_dec = base64_decode_lenient(msg.as_bytes())
            .ok()
            .filter(|b| is_readable_payload(b))
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_else(|| msg.to_string());
        return preview_str(
            &format!("status={st_dec} msg={msg_dec}"),
            MAX_WEBSHELL_DECRYPTED_PREVIEW_BYTES,
        );
    }
    preview_bytes(&bytes, MAX_WEBSHELL_DECRYPTED_PREVIEW_BYTES)
}

fn extract_json_string_field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let rest = json.get(pos + needle.len()..)?.trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    rest.get(..end)
}

struct DecryptHit {
    cipher: &'static str,
    key_label: String,
    plaintext: Vec<u8>,
    strong_marker: bool,
}

struct DecryptBudget {
    attempts_left: Cell<usize>,
    bytes_left: Cell<usize>,
    global_attempts_left: Cell<usize>,
    global_bytes_left: Cell<usize>,
    stage_attempts_left: Cell<usize>,
    stage_bytes_left: Cell<usize>,
}

impl DecryptBudget {
    fn new(attempts: usize, bytes: usize) -> Self {
        Self {
            attempts_left: Cell::new(attempts),
            bytes_left: Cell::new(bytes),
            global_attempts_left: Cell::new(attempts),
            global_bytes_left: Cell::new(bytes),
            stage_attempts_left: Cell::new(usize::MAX),
            stage_bytes_left: Cell::new(usize::MAX),
        }
    }

    fn for_capture() -> Self {
        Self::new(MAX_DECRYPT_ATTEMPTS_GLOBAL, MAX_DECRYPT_BYTES_GLOBAL)
    }

    fn start_txn(&self) {
        self.attempts_left
            .set(MAX_DECRYPT_ATTEMPTS_PER_TXN.min(self.global_attempts_left.get()));
        self.bytes_left
            .set(MAX_DECRYPT_BYTES_PER_TXN.min(self.global_bytes_left.get()));
        self.end_stage();
    }

    fn txn_remaining(&self) -> (usize, usize) {
        (self.attempts_left.get(), self.bytes_left.get())
    }

    fn begin_stage(&self, attempts: usize, bytes: usize) {
        self.stage_attempts_left.set(attempts);
        self.stage_bytes_left.set(bytes);
    }

    fn end_stage(&self) {
        self.stage_attempts_left.set(usize::MAX);
        self.stage_bytes_left.set(usize::MAX);
    }

    fn consume(&self, bytes: usize) -> bool {
        let attempts = self.attempts_left.get();
        let txn_bytes = self.bytes_left.get();
        let global_attempts = self.global_attempts_left.get();
        let global_bytes = self.global_bytes_left.get();
        let stage_attempts = self.stage_attempts_left.get();
        let stage_bytes = self.stage_bytes_left.get();
        if attempts == 0
            || txn_bytes < bytes
            || global_attempts == 0
            || global_bytes < bytes
            || stage_attempts == 0
            || stage_bytes < bytes
        {
            return false;
        }
        self.attempts_left.set(attempts - 1);
        self.bytes_left.set(txn_bytes - bytes);
        self.global_attempts_left.set(global_attempts - 1);
        self.global_bytes_left.set(global_bytes - bytes);
        self.stage_attempts_left.set(stage_attempts - 1);
        self.stage_bytes_left.set(stage_bytes - bytes);
        true
    }
}

#[derive(Clone, Copy)]
enum Block16Cipher {
    AesEcb,
    AesCbcZeroIv,
    AesCbcKeyIv,
    Sm4Ecb,
}

impl Block16Cipher {
    const ALL: [Self; 4] = [
        Self::AesEcb,
        Self::AesCbcZeroIv,
        Self::AesCbcKeyIv,
        Self::Sm4Ecb,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::AesEcb => "AES-128-ECB",
            Self::AesCbcZeroIv => "AES-128-CBC(zero-iv)",
            Self::AesCbcKeyIv => "AES-128-CBC(iv=key)",
            Self::Sm4Ecb => "SM4-ECB",
        }
    }

    fn decrypt_once(self, ct: &[u8], scratch: &mut Vec<u8>, k16: &[u8; 16]) -> Option<usize> {
        if scratch.len() < ct.len() {
            scratch.resize(ct.len(), 0);
        }
        scratch[..ct.len()].copy_from_slice(ct);
        let zero_iv = [0u8; 16];
        let buf = &mut scratch[..ct.len()];
        match self {
            Self::AesEcb => Aes128EcbDec::new(&(*k16).into())
                .decrypt_padded::<Pkcs7>(buf)
                .ok()
                .map(|pt| pt.len()),
            Self::AesCbcZeroIv => Aes128CbcDec::new(&(*k16).into(), &zero_iv.into())
                .decrypt_padded::<Pkcs7>(buf)
                .ok()
                .map(|pt| pt.len()),
            Self::AesCbcKeyIv => Aes128CbcDec::new(&(*k16).into(), &(*k16).into())
                .decrypt_padded::<Pkcs7>(buf)
                .ok()
                .map(|pt| pt.len()),
            Self::Sm4Ecb => Sm4EcbDec::new(&(*k16).into())
                .decrypt_padded::<Pkcs7>(buf)
                .ok()
                .map(|pt| pt.len()),
        }
    }
}

fn try_decrypt_ciphertext(
    ct: &[u8],
    keys: &[DerivedKey],
    try_xor: bool,
    budget: &DecryptBudget,
    cancel: Option<&AtomicBool>,
) -> Option<DecryptHit> {
    if ct.is_empty() || ct.len() > MAX_DECRYPT_CIPHERTEXT_BYTES || is_cancelled(cancel) {
        return None;
    }
    let ct_len = ct.len();
    let block16_ok = ct_len.is_multiple_of(16);
    let block8_ok = ct_len.is_multiple_of(8);
    if !block16_ok && !block8_ok && !(try_xor && ct_len >= 8) {
        return None;
    }
    // Reuse one ciphertext scratch buffer across every key/cipher attempt.
    let mut scratch = vec![0u8; ct_len];
    for k in keys {
        if is_cancelled(cancel) {
            return None;
        }
        if block16_ok && let Some(k16) = k.bytes16 {
            for cipher in Block16Cipher::ALL {
                if is_cancelled(cancel) {
                    return None;
                }
                if !budget.consume(ct_len) {
                    return None;
                }
                let Some(pt_len) = cipher.decrypt_once(ct, &mut scratch, &k16) else {
                    continue;
                };
                let pt = &scratch[..pt_len];
                let strong = has_strong_webshell_marker(pt);
                if !is_key_echo_or_constant(pt, &k16) && (strong || is_readable_payload(pt)) {
                    let plaintext = pt.to_vec();
                    return Some(DecryptHit {
                        cipher: cipher.name(),
                        key_label: k.label.clone(),
                        strong_marker: strong,
                        plaintext,
                    });
                }
            }
        }
        // DES-ECB (legacy / custom ASPX/Java Webshells)
        if block8_ok && let Some(k8) = k.bytes8 {
            if is_cancelled(cancel) {
                return None;
            }
            if !budget.consume(ct_len) {
                return None;
            }
            scratch.copy_from_slice(ct);
            if let Ok(pt) = DesEcbDec::new(&k8.into()).decrypt_padded::<Pkcs7>(&mut scratch) {
                let strong = has_strong_webshell_marker(pt);
                if !is_key_echo_or_constant(pt, &k8) && (strong || is_readable_payload(pt)) {
                    let plaintext = pt.to_vec();
                    return Some(DecryptHit {
                        cipher: "DES-ECB",
                        key_label: k.label.clone(),
                        strong_marker: strong,
                        plaintext,
                    });
                }
            }
        }
        // XOR-16 fallbacks require strong Webshell markers and non-degenerate output to prevent key-echo FPs.
        if try_xor
            && ct_len >= 8
            && let Some(k16) = k.bytes16
        {
            if is_cancelled(cancel) {
                return None;
            }
            if !budget.consume(ct_len) {
                return None;
            }
            for (cipher_name, offset) in [("XOR-16(i+1)", 1usize), ("XOR-16(i)", 0usize)] {
                if is_cancelled(cancel) {
                    return None;
                }
                if offset == 0 && !budget.consume(ct_len) {
                    return None;
                }
                for (i, &b) in ct.iter().enumerate() {
                    scratch[i] = b ^ k16[(i + offset) & 15];
                }
                if !is_degenerate_xor_plaintext(&scratch, &k16)
                    && has_strong_webshell_marker(&scratch)
                {
                    return Some(DecryptHit {
                        cipher: cipher_name,
                        key_label: k.label.clone(),
                        strong_marker: true,
                        plaintext: scratch,
                    });
                }
            }
        }
    }
    None
}

fn is_valid_b64_mid(mid: &[u8], min_len: usize) -> bool {
    if mid.len() < min_len {
        return false;
    }
    let mut saw_padding = false;
    for &b in mid {
        if b == b'=' {
            saw_padding = true;
            continue;
        }
        if saw_padding {
            return false;
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_')) {
            return false;
        }
    }
    true
}

fn b64_mid_decodes_readable(mid: &[u8]) -> bool {
    let take = mid.len().min(4096);
    let aligned = take - (take % 4);
    let probe = if aligned >= 8 { &mid[..aligned] } else { mid };
    let Ok(decoded) = base64_decode_lenient(probe) else {
        return false;
    };
    !decoded.is_empty() && is_readable_payload(&decoded)
}

/// Extract `<hex_prefix><payload><hex_suffix>` envelopes used by Godzilla (16+16) & AntSword (6..16).
///
/// Strictly validates byte slices before constructing `&str` so arbitrary UTF-8 responses
/// can never panic on multi-byte character boundaries.
fn extract_hex_envelope(body: &[u8]) -> Option<(&str, &[u8], &str)> {
    let text = std::str::from_utf8(body).ok()?.trim();
    let bytes = text.as_bytes();
    if bytes.len() < 32 {
        return None;
    }
    // 1. Exact Godzilla 16-hex prefix + payload + 16-hex suffix
    if bytes.len() >= 40
        && bytes[..16].iter().all(|b| b.is_ascii_hexdigit())
        && bytes[bytes.len() - 16..]
            .iter()
            .all(|b| b.is_ascii_hexdigit())
    {
        let mid = &bytes[16..bytes.len() - 16];
        if is_valid_b64_mid(mid, 8) {
            let prefix = std::str::from_utf8(&bytes[..16]).ok()?;
            let suffix = std::str::from_utf8(&bytes[bytes.len() - 16..]).ok()?;
            return Some((prefix, mid, suffix));
        }
    }
    // 2. Variable-length AntSword hex delimiters (6..=16). Delimiter runs are not
    // blindly greedy: a Base64 payload may itself start/end with hex digits, so
    // test shorter delimiter splits first and prefer a split whose payload decodes
    // to readable bytes instead of misaligning the payload boundary.
    let lead_hex = bytes.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    let trail_hex = bytes
        .iter()
        .rev()
        .take_while(|b| b.is_ascii_hexdigit())
        .count();
    if lead_hex < 6 || trail_hex < 6 {
        return None;
    }
    let max_p = lead_hex.min(16);
    let max_s = trail_hex.min(16);
    let mut fallback: Option<(usize, usize)> = None;
    let mut readable: Option<(usize, usize)> = None;
    'candidates: for p_len in 6..=max_p {
        for s_len in 6..=max_s {
            if p_len + s_len + 12 > bytes.len() {
                continue;
            }
            let mid = &bytes[p_len..bytes.len() - s_len];
            if !is_valid_b64_mid(mid, 12) {
                continue;
            }
            if fallback.is_none() {
                fallback = Some((p_len, s_len));
            }
            if b64_mid_decodes_readable(mid) {
                readable = Some((p_len, s_len));
                break 'candidates;
            }
        }
    }
    let (p_len, s_len) = readable.or(fallback)?;
    let prefix = std::str::from_utf8(&bytes[..p_len]).ok()?;
    let suffix = std::str::from_utf8(&bytes[bytes.len() - s_len..]).ok()?;
    Some((prefix, &bytes[p_len..bytes.len() - s_len], suffix))
}

/// Check if a body is cleanly decodable Base64 (optional URL-decoding first).
fn try_extract_base64_body(raw: &[u8]) -> Option<Vec<u8>> {
    let trimmed = std::str::from_utf8(raw).ok()?.trim();
    if trimmed.len() < 16 {
        return None;
    }
    let candidate = if trimmed.contains('%') {
        String::from_utf8(url_decode_bytes(trimmed.as_bytes())).ok()?
    } else {
        trimmed.to_string()
    };
    let clean: String = candidate
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if clean.len() < 16
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'='))
    {
        return None;
    }
    base64_decode_lenient(clean.as_bytes()).ok()
}

fn is_plausible_base64_value(value: &str) -> bool {
    let bytes = value.trim().as_bytes();
    if bytes.len() < 16 || bytes.len() > MAX_WEBSHELL_BODY_BYTES.saturating_mul(2) {
        return false;
    }
    let mut saw_padding = false;
    for &b in bytes {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            saw_padding = true;
            continue;
        }
        if saw_padding || !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_')) {
            return false;
        }
    }
    true
}

fn is_mostly_readable_bytes_auto(bytes: &[u8]) -> bool {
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

fn is_gzip_magic_bytes(b: &[u8]) -> bool {
    b.len() >= 2 && b[0] == 0x1f && b[1] == 0x8b
}

fn is_zstd_magic_bytes(b: &[u8]) -> bool {
    b.len() >= 4 && &b[..4] == b"\x28\xb5\x2f\xfd"
}

fn is_zlib_magic_bytes(b: &[u8]) -> bool {
    b.len() >= 2 && b[0] == 0x78 && matches!(b[1], 0x01 | 0x5e | 0x9c | 0xda)
}

fn looks_like_hex_payload_bytes(b: &[u8]) -> bool {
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

fn looks_like_b64_payload_bytes(b: &[u8]) -> bool {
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
    classes >= 2 && (has_upper || has_digit || has_url_sym)
}

fn looks_like_b32_payload_bytes(b: &[u8]) -> bool {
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

fn md5_digest16(bytes: &[u8]) -> [u8; 16] {
    let digest = Md5::digest(bytes);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

/// Bytes-only bounded auto decoder for custom high-entropy Webshell payloads.
///
/// Mirrors the decode pipeline detection order while enforcing
/// [`CUSTOM_DECODE_LIMITS`] and never materializing the unused lossy
/// `DecodeResult::final_text` string copy of the payload.
fn auto_decode_webshell_bytes(input: &[u8], cancel: Option<&AtomicBool>) -> (Vec<u8>, usize) {
    let limits = CUSTOM_DECODE_LIMITS;
    let mut current = input[..input.len().min(limits.max_step_bytes)].to_vec();
    let mut step_count = 0usize;
    let orig_len = input.len().max(1);
    let max_expanded = orig_len.saturating_mul(limits.max_expansion_ratio.max(1));
    let step_cap = limits.max_step_bytes.min(max_expanded);
    let expansion_limited = max_expanded <= limits.max_step_bytes;
    let mut seen: HashSet<[u8; 16]> = HashSet::new();
    seen.insert(md5_digest16(&current));

    for _depth in 0..limits.max_depth {
        if is_cancelled(cancel) || current.is_empty() {
            break;
        }
        let mut chosen: Option<(Vec<u8>, bool, [u8; 16])> = None;

        if is_gzip_magic_bytes(&current) {
            if let Ok((out, trunc)) = apply_decode_op(&current, &DecodeOp::GzipDecompress, step_cap)
                && !out.is_empty()
            {
                let digest = md5_digest16(&out);
                if !seen.contains(&digest) {
                    chosen = Some((out, trunc, digest));
                }
            }
        } else if is_zstd_magic_bytes(&current) {
            if let Ok((out, trunc)) = apply_decode_op(&current, &DecodeOp::ZstdDecompress, step_cap)
                && !out.is_empty()
            {
                let digest = md5_digest16(&out);
                if !seen.contains(&digest) {
                    chosen = Some((out, trunc, digest));
                }
            }
        } else if is_zlib_magic_bytes(&current)
            && let Ok((out, trunc)) =
                apply_decode_op(&current, &DecodeOp::DeflateDecompress, step_cap)
            && !out.is_empty()
        {
            let digest = md5_digest16(&out);
            if !seen.contains(&digest) {
                chosen = Some((out, trunc, digest));
            }
        }

        if chosen.is_none()
            && current.contains(&b'%')
            && let Ok((out, trunc)) = apply_decode_op(&current, &DecodeOp::UrlDecode, step_cap)
            && out != current
        {
            let digest = md5_digest16(&out);
            if !seen.contains(&digest) {
                chosen = Some((out, trunc, digest));
            }
        }
        if chosen.is_none()
            && (current.windows(2).any(|w| w == b"\\u" || w == b"\\x"))
            && let Ok((out, trunc)) =
                apply_decode_op(&current, &DecodeOp::UnicodeUnescape, step_cap)
            && out != current
        {
            let digest = md5_digest16(&out);
            if !seen.contains(&digest) {
                chosen = Some((out, trunc, digest));
            }
        }
        if chosen.is_none()
            && current.contains(&b'&')
            && current.contains(&b';')
            && let Ok((out, trunc)) =
                apply_decode_op(&current, &DecodeOp::HtmlEntityDecode, step_cap)
            && out != current
        {
            let digest = md5_digest16(&out);
            if !seen.contains(&digest) {
                chosen = Some((out, trunc, digest));
            }
        }
        if chosen.is_none()
            && looks_like_hex_payload_bytes(&current)
            && let Ok((out, trunc)) = apply_decode_op(&current, &DecodeOp::HexDecode, step_cap)
            && (is_mostly_readable_bytes_auto(&out)
                || is_gzip_magic_bytes(&out)
                || is_zstd_magic_bytes(&out)
                || is_zlib_magic_bytes(&out))
        {
            let digest = md5_digest16(&out);
            if !seen.contains(&digest) {
                chosen = Some((out, trunc, digest));
            }
        }
        if chosen.is_none()
            && looks_like_b64_payload_bytes(&current)
            && let Ok((out, trunc)) = apply_decode_op(&current, &DecodeOp::Base64Decode, step_cap)
            && (is_mostly_readable_bytes_auto(&out)
                || is_gzip_magic_bytes(&out)
                || is_zstd_magic_bytes(&out)
                || is_zlib_magic_bytes(&out))
        {
            let digest = md5_digest16(&out);
            if !seen.contains(&digest) {
                chosen = Some((out, trunc, digest));
            }
        }
        if chosen.is_none()
            && looks_like_b32_payload_bytes(&current)
            && let Ok((out, trunc)) = apply_decode_op(&current, &DecodeOp::Base32Decode, step_cap)
            && (is_mostly_readable_bytes_auto(&out)
                || is_gzip_magic_bytes(&out)
                || is_zstd_magic_bytes(&out)
                || is_zlib_magic_bytes(&out))
        {
            let digest = md5_digest16(&out);
            if !seen.contains(&digest) {
                chosen = Some((out, trunc, digest));
            }
        }

        let Some((next, truncated, digest)) = chosen else {
            break;
        };
        if next.len() > max_expanded || (truncated && expansion_limited) {
            break;
        }
        step_count += 1;
        seen.insert(digest);
        current = next;
        if truncated {
            break;
        }
    }

    (current, step_count)
}

fn path_has_script_extension_lower(path_lower: &str) -> bool {
    let p = path_lower.split('?').next().unwrap_or(path_lower);
    [
        ".php", ".php5", ".phtml", ".jsp", ".jspx", ".aspx", ".ashx", ".asp", ".do", ".action",
    ]
    .iter()
    .any(|ext| p.ends_with(ext))
}

fn has_script_extension(path: &str) -> bool {
    let p = path.split('?').next().unwrap_or(path).to_ascii_lowercase();
    path_has_script_extension_lower(&p)
}

fn is_normal_json_or_multipart(req_ct_low: &str, body: &[u8]) -> bool {
    let ct = req_ct_low;
    if ct.contains("multipart/form-data")
        || ct.starts_with("image/")
        || ct.starts_with("video/")
        || ct.starts_with("audio/")
    {
        return true;
    }
    if ct.contains("application/json") {
        let s = std::str::from_utf8(body).unwrap_or("").trim_start();
        if s.starts_with('{') || s.starts_with('[') {
            return true;
        }
    }
    // Skip known benign binary file formats (e.g. direct media/archive upload).
    infer::get(body).is_some_and(|k| {
        let m = k.mime_type();
        m.starts_with("image/")
            || m.starts_with("video/")
            || m.starts_with("audio/")
            || m == "application/pdf"
            || m == "application/zip"
    })
}

fn contains_script_features(text: &str) -> bool {
    let bytes = text.as_bytes();
    [
        "<?php",
        "<%@",
        "<script",
        "eval(",
        "assert(",
        "base64_decode",
        "shell_exec",
        "passthru(",
        "system(",
        "exec(",
        "$_post",
        "$_get",
        "runtime.getruntime",
        "processbuilder",
        "request.getparameter",
        "cmd.exe",
        "/bin/sh",
        "/bin/bash",
        "javascript:",
    ]
    .iter()
    .any(|marker| contains_ascii_ci(bytes, marker.as_bytes()))
}

fn field_is_high_entropy_long(value: &str) -> bool {
    if value.len() < 64 {
        return false;
    }
    if shannon_entropy(value.as_bytes()) >= 4.5 {
        return true;
    }
    if !value.as_bytes().contains(&b'%') {
        return false;
    }
    let decoded = url_decode_bytes(value.as_bytes());
    decoded.len() >= 64 && shannon_entropy(&decoded) >= 4.5
}

fn is_likely_benign_form_or_compressed_json(
    req_ct_low: &str,
    req_lossy: &str,
    dec_bytes: Option<&[u8]>,
) -> bool {
    if req_lossy.is_empty() {
        return false;
    }
    let ct = req_ct_low;
    if ct.contains("application/x-www-form-urlencoded") {
        if contains_script_features(req_lossy) {
            return false;
        }
        let mut pair_count = 0usize;
        for pair in req_lossy.split('&') {
            if pair.is_empty() {
                continue;
            }
            let Some((key, value)) = pair.split_once('=') else {
                return false;
            };
            if key.is_empty() {
                return false;
            }
            if contains_script_features(key) || contains_script_features(value) {
                return false;
            }
            if field_is_high_entropy_long(key) || field_is_high_entropy_long(value) {
                return false;
            }
            pair_count += 1;
        }
        if pair_count == 0 {
            return false;
        }
        return true;
    }
    if ct.contains("multipart/form-data") {
        if contains_script_features(req_lossy) {
            return false;
        }
        let mut saw_boundary = false;
        for line in req_lossy.lines() {
            let trimmed = line.trim().trim_end_matches('\r');
            if trimmed.starts_with("--") {
                saw_boundary = true;
                continue;
            }
            if trimmed.contains(": ") && trimmed.len() < 256 {
                continue;
            }
            if field_is_high_entropy_long(trimmed) {
                return false;
            }
        }
        return saw_boundary;
    }
    if let Some(b) = dec_bytes {
        let t = String::from_utf8_lossy(b);
        let t = t.trim_start();
        if (t.starts_with('{') || t.starts_with('[')) && !contains_script_features(t) {
            return true;
        }
    }
    false
}

fn header_val<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn content_type_is_winrm(ct: &str) -> bool {
    (ct.contains("multipart/encrypted")
        && [
            "http-spnego-session-encrypted",
            "http-kerberos-session-encrypted",
            "http-credssp-session-encrypted",
        ]
        .iter()
        .any(|marker| ct.contains(marker)))
        || ct.contains("application/soap+xml")
}

fn has_strict_winrm_soap_namespaces(body: &[u8]) -> bool {
    let end = body.len().min(16 * 1024);
    let text = String::from_utf8_lossy(&body[..end]).to_ascii_lowercase();
    text.contains("http://schemas.xmlsoap.org/soap/envelope/")
        && text.contains("http://schemas.dmtf.org/wbem/wsman")
}

fn has_standard_encrypted_boundary(body: &[u8]) -> bool {
    let Some(start) = body.iter().position(|b| !b.is_ascii_whitespace()) else {
        return false;
    };
    let trimmed = &body[start..];
    trimmed.starts_with(b"--Encrypted Boundary\r\n")
        || trimmed.starts_with(b"--Encrypted Boundary\n")
        || trimmed.starts_with(b"--Encrypted Boundary\r")
}

/// Standard WinRM `/wsman` envelope traffic: suppress only the heuristic
/// `CustomHighEntropy` fallback while keeping all known webshell detectors active.
///
/// Suppression requires the full WinRM `/wsman` envelope context: an exact
/// `/wsman` path, a WinRM request content type, a 5985/5986 listener port, and
/// at least one genuine server-side response signal (MS-HTTPAPI server header,
/// WinRM `WWW-Authenticate`, strict SOAP/WinRM response namespaces, or a
/// two-sided encrypted multipart boundary matched between request and
/// response). Client-only headers, a forged XML request prefix, or partial
/// headers therefore never suppress custom high-entropy detection.
fn is_standard_winrm_wsman(txn: &HttpTransaction, path_low: &str, req_ct_low: &str) -> bool {
    let path = path_low.split(['?', '#']).next().unwrap_or(path_low);
    if path != "/wsman" {
        return false;
    }

    if !content_type_is_winrm(req_ct_low) {
        return false;
    }

    let host_is_winrm_port = {
        let host = header_val(&txn.req_headers, "Host")
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .unwrap_or(txn.host.as_str())
            .to_ascii_lowercase();
        host.ends_with(":5985") || host.ends_with(":5986")
    };
    if !host_is_winrm_port {
        return false;
    }

    let server_is_httpapi = header_val(&txn.resp_headers, "Server")
        .is_some_and(|server| contains_ascii_ci(server.as_bytes(), b"microsoft-httpapi"));
    let resp_ct = txn.content_type.to_ascii_lowercase();
    let resp_ct_is_winrm_multipart =
        content_type_is_winrm(&resp_ct) && resp_ct.contains("multipart/encrypted");
    let www_auth_is_winrm =
        header_val(&txn.resp_headers, "WWW-Authenticate").is_some_and(|value| {
            let value = value.as_bytes();
            const MARKERS: &[&[u8]] = &[b"negotiate", b"kerberos", b"credssp"];
            MARKERS
                .iter()
                .any(|marker| contains_ascii_ci(value, marker))
        });
    let resp_soap_namespaces = has_strict_winrm_soap_namespaces(&txn.resp_body);
    let encrypted_boundary_matched = resp_ct_is_winrm_multipart
        && (has_standard_encrypted_boundary(&txn.req_body)
            || has_standard_encrypted_boundary(&txn.resp_body));

    server_is_httpapi || www_auth_is_winrm || resp_soap_namespaces || encrypted_boundary_matched
}

// ---------------------------------------------------------------------------
// Core Webshell analyzer
// ---------------------------------------------------------------------------

fn tx_body_hash(req: &[u8], resp: &[u8]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    req.len().hash(&mut h);
    req[..req.len().min(4096)].hash(&mut h);
    resp.len().hash(&mut h);
    resp[..resp.len().min(4096)].hash(&mut h);
    h.finish()
}

/// Detect and attempt decryption of Webshell traffic across HTTP transactions.
pub fn analyze_webshells(
    txns: &[HttpTransaction],
    key_cfg: &WebshellKeyConfig,
) -> Vec<WebshellFinding> {
    analyze_webshells_cancellable(txns, key_cfg, None)
}

/// Cancellable variant of [`analyze_webshells`].
pub fn analyze_webshells_cancellable(
    txns: &[HttpTransaction],
    key_cfg: &WebshellKeyConfig,
    cancel: Option<&AtomicBool>,
) -> Vec<WebshellFinding> {
    analyze_webshells_with_extra_keys(txns, key_cfg, &[], cancel)
}

/// Variant of [`analyze_webshells_cancellable`] that also tries bounded extra
/// candidate keys (e.g., from `--key-file` and uploaded script artifacts).
pub fn analyze_webshells_with_extra_keys(
    txns: &[HttpTransaction],
    key_cfg: &WebshellKeyConfig,
    extra_keys: &[String],
    cancel: Option<&AtomicBool>,
) -> Vec<WebshellFinding> {
    let keys = build_candidate_keys_with_extra(key_cfg, extra_keys);
    let decrypt_budget = DecryptBudget::for_capture();
    let mut path_post_counts: HashMap<(&str, &str), usize> = HashMap::new();
    for t in txns {
        if t.method.eq_ignore_ascii_case("POST") {
            *path_post_counts
                .entry((t.host.as_str(), t.path.as_str()))
                .or_default() += 1;
        }
    }

    let mut out = Vec::new();
    // Deduplicate only exact same transaction replays; keep distinct keep-alive commands on the same stream.
    let mut seen: HashSet<(u32, String, WebshellFamily, Option<u32>, u64)> = HashSet::new();

    for txn in txns {
        if out.len() >= MAX_WEBSHELL_FINDINGS {
            break;
        }
        if is_cancelled(cancel) {
            break;
        }
        if !txn.method.eq_ignore_ascii_case("POST") && !txn.method.eq_ignore_ascii_case("PUT") {
            continue;
        }
        let req_len = txn.req_body.len().min(MAX_WEBSHELL_BODY_BYTES);
        let resp_len = txn.resp_body.len().min(MAX_WEBSHELL_BODY_BYTES);
        let req = &txn.req_body[..req_len];
        let resp = &txn.resp_body[..resp_len];
        let truncated = txn.req_body.len() > req_len || txn.resp_body.len() > resp_len;
        if req.is_empty() && resp.is_empty() {
            continue;
        }
        decrypt_budget.start_txn();

        let req_entropy = shannon_entropy(req);
        let req_lossy = String::from_utf8_lossy(req);
        let resp_lossy = String::from_utf8_lossy(resp);
        let req_ct_low = txn.req_content_type.to_ascii_lowercase();
        let path_low = txn.path.to_ascii_lowercase();
        let script_path = path_has_script_extension_lower(&path_low);

        // Decode/lowercase request text once per transaction and share it across detectors.
        let req_dec_bytes = url_decode_bytes(req_lossy.as_bytes());
        let req_dec_owned = String::from_utf8_lossy(&req_dec_bytes);
        let has_ctrl_x01 = req_dec_owned.as_bytes().contains(&0x01);
        let req_clean: Cow<'_, str> = if req_dec_owned.chars().any(|c| c.is_control()) {
            Cow::Owned(req_dec_owned.chars().filter(|c| !c.is_control()).collect())
        } else {
            Cow::Borrowed(req_dec_owned.as_ref())
        };
        let req_low = req_clean.to_ascii_lowercase();

        let post_count = path_post_counts
            .get(&(txn.host.as_str(), txn.path.as_str()))
            .copied()
            .unwrap_or(1);

        let frame_number = txn.request_frame.map(|f| f.saturating_add(1));
        let body_digest = tx_body_hash(req, resp);

        // 1. Chopper (菜刀) / Dropper / One-liner
        if let Some(mut f) = detect_chopper_or_oneliner(
            txn,
            resp,
            &req_dec_owned,
            &req_clean,
            &req_low,
            &resp_lossy,
            has_ctrl_x01,
            req_entropy,
            truncated,
            cancel,
        ) {
            f.frame_number = frame_number;
            if seen.insert((
                txn.stream_id,
                txn.path.clone(),
                f.family,
                txn.request_frame,
                body_digest,
            )) {
                out.push(f);
            }
            continue;
        }

        // 2. AntSword (蚁剑) & Modified nested PHP wrappers
        if let Some(mut f) = detect_antsword_or_modified(
            txn,
            resp,
            &req_dec_owned,
            &req_low,
            &resp_lossy,
            req_entropy,
            truncated,
            cancel,
        ) {
            f.frame_number = frame_number;
            if seen.insert((
                txn.stream_id,
                txn.path.clone(),
                f.family,
                txn.request_frame,
                body_digest,
            )) {
                out.push(f);
            }
            continue;
        }

        // 3. Godzilla (哥斯拉) — 16-hex envelope or keyed decrypt.
        // Reserve at least half of the per-transaction decrypt budget for Behinder
        // so a large dictionary in the Godzilla detector cannot starve it.
        let godzilla_finding = {
            let (remaining_attempts, remaining_bytes) = decrypt_budget.txn_remaining();
            let godzilla_attempts = remaining_attempts / 2;
            let godzilla_bytes = remaining_bytes / 2;
            decrypt_budget.begin_stage(godzilla_attempts, godzilla_bytes);
            let result = detect_godzilla(
                txn,
                req,
                resp,
                &keys,
                key_cfg.try_xor_fallback,
                &decrypt_budget,
                req_entropy,
                shannon_entropy(resp),
                truncated,
                cancel,
            );
            decrypt_budget.end_stage();
            result
        };
        if let Some(mut f) = godzilla_finding {
            f.frame_number = frame_number;
            if seen.insert((
                txn.stream_id,
                txn.path.clone(),
                f.family,
                txn.request_frame,
                body_digest,
            )) {
                out.push(f);
            }
            continue;
        }

        // 4. Behinder (冰蝎 v2/v3/v4) — AES/SM4/DES/XOR Base64 or v2 octet-stream
        if let Some(mut f) = detect_behinder(
            txn,
            req,
            resp,
            &keys,
            key_cfg.try_xor_fallback,
            &decrypt_budget,
            &req_ct_low,
            req_entropy,
            shannon_entropy(resp),
            truncated,
            cancel,
        ) {
            f.frame_number = frame_number;
            if seen.insert((
                txn.stream_id,
                txn.path.clone(),
                f.family,
                txn.request_frame,
                body_digest,
            )) {
                out.push(f);
            }
            continue;
        }

        if is_cancelled(cancel) {
            break;
        }

        // 5. Modified / High-Entropy unknown Webshell (strictly guarded against JSON/multipart/media/login FPs)
        let is_form_ct = req_ct_low.contains("application/x-www-form-urlencoded")
            || req_ct_low.contains("multipart/form-data");
        let benign_form =
            is_form_ct && is_likely_benign_form_or_compressed_json(&req_ct_low, &req_lossy, None);
        if !is_normal_json_or_multipart(&req_ct_low, req)
            && !benign_form
            && !is_standard_winrm_wsman(txn, &path_low, &req_ct_low)
            && (script_path || post_count >= 2)
            && (req_entropy >= 5.0
                || (req_entropy >= 4.4
                    && req.len() >= 120
                    && try_extract_base64_body(req).is_some()))
            && !path_low.contains("/login")
            && !path_low.contains("/wp-login")
            && !path_low.contains("/media/upload")
        {
            let (dec_bytes, dec_steps) = auto_decode_webshell_bytes(req, cancel);
            if !is_form_ct
                && is_likely_benign_form_or_compressed_json(
                    &req_ct_low,
                    &req_lossy,
                    Some(&dec_bytes),
                )
            {
                continue;
            }
            // Skip raw gzip/zlib-compressed payloads that decoded cleanly without script markers.
            let is_gzip_telemetry = req.starts_with(b"\x1f\x8b")
                && dec_steps > 0
                && !looks_like_webshell_plaintext(&dec_bytes);
            if is_gzip_telemetry {
                continue;
            }
            let mut indicators = vec![format!(
                "高熵 POST 请求 (熵={req_entropy:.2}, {} B)",
                req.len()
            )];
            if post_count >= 2 {
                indicators.push(format!("同路径重复 POST {post_count} 次"));
            }
            if script_path {
                indicators.push("目标为动态脚本路径".to_string());
            }
            let dec_req = if dec_steps > 0 && is_readable_payload(&dec_bytes) {
                indicators.push(format!("自动解码成功 ({dec_steps} 步)"));
                Some(preview_bytes(
                    &dec_bytes,
                    MAX_WEBSHELL_DECRYPTED_PREVIEW_BYTES,
                ))
            } else {
                None
            };
            let f = WebshellFinding {
                stream_id: txn.stream_id,
                frame_number,
                host: txn.host.clone(),
                method: txn.method.clone(),
                path: txn.path.clone(),
                status: txn.status,
                family: WebshellFamily::CustomHighEntropy,
                variant: "未知高熵/疑似魔改 Webshell".to_string(),
                confidence: WebshellConfidence::Medium,
                cipher: "unknown".to_string(),
                matched_key: None,
                indicators,
                request_preview: preview_bytes(req, 320),
                response_preview: preview_bytes(resp, 320),
                decrypted_request: dec_req,
                decrypted_response: None,
                entropy_req: req_entropy,
                entropy_resp: shannon_entropy(resp),
                truncated,
            };
            if seen.insert((
                txn.stream_id,
                txn.path.clone(),
                f.family,
                txn.request_frame,
                body_digest,
            )) {
                out.push(f);
            }
        }
    }

    out
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[allow(clippy::too_many_arguments)]
fn detect_chopper_or_oneliner(
    txn: &HttpTransaction,
    resp_raw: &[u8],
    req_dec: &str,
    req_clean: &str,
    req_low: &str,
    resp_lossy: &str,
    has_ctrl_x01: bool,
    req_entropy: f32,
    truncated: bool,
    cancel: Option<&AtomicBool>,
) -> Option<WebshellFinding> {
    // Require ordered `->|` followed by `|<-` in raw response bytes.
    let resp_delim_slice = find_bytes(resp_raw, b"->|").and_then(|s| {
        let after = &resp_raw[s + 3..];
        find_bytes(after, b"|<-").map(|e| &after[..e])
    });
    let has_chopper_resp = resp_delim_slice.is_some();
    let resp_starts_with_delim = resp_raw
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .is_some_and(|i| resp_raw[i..].starts_with(b"->|"))
        && resp_raw
            .iter()
            .rposition(|b| !b.is_ascii_whitespace())
            .is_some_and(|i| resp_raw[..=i].ends_with(b"|<-"));

    let low = req_low;
    let has_eval_b64 = low.contains("eval(base64_decode(")
        || low.contains("assert(base64_decode(")
        || (low.contains("@eval(") && low.contains("$_post"));
    let has_dropper = low.contains("file_put_contents(") && low.contains("base64_decode(");
    let has_x_at_y = resp_lossy.contains("X@Y");

    // Lightweight feature pre-check: without any Chopper/one-liner marker there is
    // no need to Base64-decode every form parameter in the request body.
    if !(has_chopper_resp || has_x_at_y || has_eval_b64 || has_dropper) {
        return None;
    }

    // Decode first large Base64 parameter (e.g. `action=...`, `z0=...`, or `base64_decode("...")`)
    let mut dec_req_parts = Vec::new();
    let mut has_chopper_param_payload = false;
    for pair in req_dec.split('&') {
        if is_cancelled(cancel) {
            return None;
        }
        if let Some((k, v)) = pair.split_once('=') {
            let k_low = k.to_ascii_lowercase();
            let is_chopper_name = matches!(k_low.as_str(), "z0" | "z1" | "z2" | "action");
            if !k.eq_ignore_ascii_case("a")
                && v.len() >= 16
                && is_plausible_base64_value(v)
                && let Ok(bytes) = base64_decode_lenient(v.as_bytes())
                && is_readable_payload(&bytes)
            {
                if is_chopper_name && has_strong_webshell_marker(&bytes) {
                    has_chopper_param_payload = true;
                }
                dec_req_parts.push(format!("{k}={}", preview_bytes(&bytes, 1024)));
            }
        }
    }
    let has_req_chopper_hint = has_eval_b64 || has_ctrl_x01 || has_chopper_param_payload;

    // Standalone `X@Y` or benign `action=<base64("admin_login")>` + `X@Y` must NOT trigger Confirmed Chopper.
    let chopper_confirmed = (has_eval_b64 && low.contains("$_post["))
        || (has_chopper_resp && has_req_chopper_hint)
        || (has_x_at_y && has_req_chopper_hint);
    let chopper_medium = has_chopper_resp && resp_starts_with_delim;

    if !chopper_confirmed && !chopper_medium && !has_eval_b64 && !has_dropper {
        return None;
    }

    // Do not steal modified AntSword `eval(base64_decode(strrev(urldecode(...))))` from detector 2.
    if low.contains("strrev(") && low.contains("urldecode(") {
        return None;
    }

    let mut indicators = Vec::new();
    let (family, variant, confidence) = if chopper_confirmed {
        if has_chopper_resp {
            indicators.push("响应命中菜刀分隔符 `->|...|<-`".to_string());
        }
        if has_x_at_y {
            indicators.push("响应命中菜刀标记 `X@Y`（已结合请求特征）".to_string());
        }
        if has_eval_b64 {
            indicators.push("请求包含 `eval/assert(base64_decode($_POST[...]))`".to_string());
        }
        if has_ctrl_x01 {
            indicators.push("检测到 `\\x01` 控制字节混淆".to_string());
        }
        (
            WebshellFamily::Chopper,
            "Chopper 菜刀 PHP Webshell".to_string(),
            WebshellConfidence::Confirmed,
        )
    } else if chopper_medium {
        indicators.push("响应起止命中 `->|...|<-`（未见请求侧强特征，列为候选）".to_string());
        (
            WebshellFamily::Chopper,
            "疑似 Chopper 菜刀响应".to_string(),
            WebshellConfidence::Medium,
        )
    } else if has_dropper {
        indicators
            .push("请求包含 `file_put_contents(..., base64_decode(...))` 落马行为".to_string());
        (
            WebshellFamily::OneLiner,
            "一句话木马投递 (Dropper)".to_string(),
            WebshellConfidence::Confirmed,
        )
    } else {
        indicators.push("请求包含 PHP `eval`/`assert` 执行特征".to_string());
        (
            WebshellFamily::OneLiner,
            "PHP 一句话木马".to_string(),
            WebshellConfidence::High,
        )
    };

    if dec_req_parts.is_empty()
        && has_dropper
        && let Some(start) = req_dec.find("base64_decode(\"")
    {
        let rest = &req_dec[start + 15..];
        if let Some(end) = rest.find('"')
            && let Ok(bytes) = base64_decode_lenient(&rest.as_bytes()[..end])
        {
            dec_req_parts.push(preview_bytes(&bytes, 2048));
        }
    }

    // Slice raw response bytes (not UTF-8 lossy text) so binary payloads (e.g. RAR/ZIP) keep authentic bytes.
    let dec_resp = resp_delim_slice.map(|raw_mid| {
        if let Some(kind) = infer::get(raw_mid) {
            format!(
                "[二进制载荷, {} B, {}] {}",
                raw_mid.len(),
                kind.mime_type(),
                hex::encode(&raw_mid[..raw_mid.len().min(32)])
            )
        } else {
            preview_bytes(raw_mid, MAX_WEBSHELL_DECRYPTED_PREVIEW_BYTES)
        }
    });

    Some(WebshellFinding {
        stream_id: txn.stream_id,
        frame_number: None,
        host: txn.host.clone(),
        method: txn.method.clone(),
        path: txn.path.clone(),
        status: txn.status,
        family,
        variant,
        confidence,
        cipher: if dec_req_parts.is_empty() {
            "plaintext".to_string()
        } else {
            "url+base64".to_string()
        },
        matched_key: None,
        indicators,
        request_preview: preview_str(req_clean, 320),
        response_preview: preview_str(resp_lossy, 320),
        decrypted_request: (!dec_req_parts.is_empty()).then(|| dec_req_parts.join(" | ")),
        decrypted_response: dec_resp,
        entropy_req: req_entropy,
        entropy_resp: shannon_entropy(resp_raw),
        truncated,
    })
}

fn try_decode_antsword_nested_wrapper(req_dec: &str) -> Option<(String, String)> {
    // Matches `eval(base64_decode(strrev(urldecode('...'))))` (classic modified AntSword PHP wrapper).
    static WRAP_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = cached_regex(
        &WRAP_RE,
        r#"(?is)eval\s*\(\s*base64_decode\s*\(\s*strrev\s*\(\s*urldecode\s*\(\s*['"]([^'"]+)['"]"#,
    )?;
    if let Some(cap) = re.captures(req_dec) {
        let inner = cap.get(1)?.as_str();
        let u = url_decode_bytes(inner.as_bytes());
        let rev: Vec<u8> = u.into_iter().rev().collect();
        if let Ok(pt) = base64_decode_lenient(&rev)
            && is_readable_payload(&pt)
        {
            return Some((
                "urldecode->strrev->base64".to_string(),
                preview_bytes(&pt, MAX_WEBSHELL_DECRYPTED_PREVIEW_BYTES),
            ));
        }
    }
    // Also handle `eval(base64_decode(strrev('...')))` without urldecode
    static WRAP_RE2: OnceLock<Option<Regex>> = OnceLock::new();
    let re2 = cached_regex(
        &WRAP_RE2,
        r#"(?is)eval\s*\(\s*base64_decode\s*\(\s*strrev\s*\(\s*['"]([^'"]+)['"]"#,
    )?;
    if let Some(cap) = re2.captures(req_dec) {
        let inner = cap.get(1)?.as_str();
        let rev: Vec<u8> = inner.bytes().rev().collect();
        if let Ok(pt) = base64_decode_lenient(&rev)
            && is_readable_payload(&pt)
        {
            return Some((
                "strrev->base64".to_string(),
                preview_bytes(&pt, MAX_WEBSHELL_DECRYPTED_PREVIEW_BYTES),
            ));
        }
    }
    None
}

fn antsword_b64_prefix_matches(rest: &[u8]) -> bool {
    let take = rest.len().min(128);
    let aligned = take - (take % 4);
    let probe = if aligned >= 8 { &rest[..aligned] } else { rest };
    let Ok(prefix) = base64_decode_lenient(probe) else {
        return false;
    };
    if prefix.starts_with(b"\xca\xfe\xba\xbe") {
        return true;
    }
    const PHP_MARKERS: &[&[u8]] = &[
        b"@ini_set(\"display_errors\"",
        b"@ini_set('display_errors'",
        b"set_time_limit(0)",
        b"asenc(",
    ];
    PHP_MARKERS
        .iter()
        .any(|marker| contains_ascii_ci(&prefix, marker))
}

#[allow(clippy::too_many_arguments)]
fn detect_antsword_or_modified(
    txn: &HttpTransaction,
    resp: &[u8],
    req_dec: &str,
    req_low: &str,
    resp_lossy: &str,
    req_entropy: f32,
    truncated: bool,
    cancel: Option<&AtomicBool>,
) -> Option<WebshellFinding> {
    let low = req_low;

    // Case A: Modified wrapper `eval(base64_decode(strrev(urldecode('...'))))`
    if low.contains("strrev")
        && low.contains("base64_decode")
        && low.contains("eval")
        && let Some((chain, pt)) = try_decode_antsword_nested_wrapper(req_dec)
    {
        let mut indicators = vec![format!("命中魔改嵌套执行链 `{chain}`")];
        let mut dec_resp = None;
        if let Some((p, mid, s)) = extract_hex_envelope(resp) {
            indicators.push(format!(
                "响应命中十六进制包裹边界 ({}B + B64 + {}B)",
                p.len(),
                s.len()
            ));
            if let Ok(b) = base64_decode_lenient(mid)
                && is_readable_payload(&b)
            {
                dec_resp = Some(preview_bytes(&b, MAX_WEBSHELL_DECRYPTED_PREVIEW_BYTES));
            }
        }
        return Some(WebshellFinding {
            stream_id: txn.stream_id,
            frame_number: None,
            host: txn.host.clone(),
            method: txn.method.clone(),
            path: txn.path.clone(),
            status: txn.status,
            family: WebshellFamily::CustomHighEntropy,
            variant: format!("魔改蚁剑/PHP Webshell ({chain})"),
            confidence: WebshellConfidence::Confirmed,
            cipher: chain,
            matched_key: None,
            indicators,
            request_preview: preview_str(req_dec, 320),
            response_preview: preview_str(resp_lossy, 320),
            decrypted_request: Some(pt),
            decrypted_response: dec_resp,
            entropy_req: req_entropy,
            entropy_resp: shannon_entropy(resp),
            truncated,
        });
    }

    // Case B: Plain URL-encoded AntSword PHP (`@ini_set("display_errors","0");@set_time_limit`)
    let is_plain_antsword = low.contains("@ini_set(\"display_errors\"")
        || low.contains("@ini_set('display_errors'")
        || (low.contains("set_time_limit(0)")
            && (low.contains("asenc") || low.contains("echo(") || low.contains("@ob_start")));
    if is_plain_antsword {
        let mut indicators =
            vec!["请求命中蚁剑默认 PHP 特征 (`@ini_set`/`@set_time_limit`)".to_string()];
        let dec_resp = extract_hex_envelope(resp).and_then(|(p, mid, s)| {
            indicators.push(format!(
                "响应命中随机十六进制边界 ({}B/{}B)",
                p.len(),
                s.len()
            ));
            base64_decode_lenient(mid)
                .ok()
                .filter(|b| is_readable_payload(b))
                .map(|b| preview_bytes(&b, MAX_WEBSHELL_DECRYPTED_PREVIEW_BYTES))
        });
        return Some(WebshellFinding {
            stream_id: txn.stream_id,
            frame_number: None,
            host: txn.host.clone(),
            method: txn.method.clone(),
            path: txn.path.clone(),
            status: txn.status,
            family: WebshellFamily::AntSword,
            variant: "AntSword 蚁剑 PHP (URL编码)".to_string(),
            confidence: WebshellConfidence::Confirmed,
            cipher: "url-encode".to_string(),
            matched_key: None,
            indicators,
            request_preview: preview_str(req_dec, 320),
            response_preview: preview_str(resp_lossy, 320),
            decrypted_request: Some(preview_str(req_dec, MAX_WEBSHELL_DECRYPTED_PREVIEW_BYTES)),
            decrypted_response: dec_resp,
            entropy_req: req_entropy,
            entropy_resp: shannon_entropy(resp),
            truncated,
        });
    }

    // Case C: AntSword Base64 / Random-prefix(0..=4) + Base64 in form parameter
    // (covers both PHP `QGluaV9zZXQo...` and JSP `6WeXY2Nn...` -> JVM `0xCAFEBABE`).
    for pair in req_dec.split('&') {
        if is_cancelled(cancel) {
            return None;
        }
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let v_trim = v.trim();
        if v_trim.len() < 24 {
            continue;
        }
        for skip in 0..=4usize {
            if is_cancelled(cancel) {
                return None;
            }
            if skip >= v_trim.len() {
                break;
            }
            let rest = &v_trim.as_bytes()[skip..];
            // Lightweight bounded prefix decode before allocating/decoding the full value.
            if !antsword_b64_prefix_matches(rest) {
                continue;
            }
            let Ok(bytes) = base64_decode_lenient(rest) else {
                continue;
            };
            let is_jvm = bytes.starts_with(b"\xca\xfe\xba\xbe");
            let dec_prefix = String::from_utf8_lossy(&bytes[..bytes.len().min(512)]);
            let is_php_as =
                contains_ascii_ci(dec_prefix.as_bytes(), b"@ini_set(\"display_errors\"")
                    || contains_ascii_ci(dec_prefix.as_bytes(), b"@ini_set('display_errors'")
                    || contains_ascii_ci(dec_prefix.as_bytes(), b"set_time_limit(0)")
                    || contains_ascii_ci(dec_prefix.as_bytes(), b"asenc(");
            if !is_jvm && !is_php_as {
                continue;
            }
            let mut indicators = vec![format!(
                "参数 `{k}` 命中偏移 {skip} 字节的 Base64 AntSword 载荷"
            )];
            if is_jvm {
                indicators.push("解码出 JVM Class 字节码魔数 (`0xCAFEBABE`)".to_string());
            } else {
                indicators.push("解码出 AntSword PHP 初始化脚本".to_string());
            }
            let dec_resp = extract_hex_envelope(resp).and_then(|(p, mid, s)| {
                indicators.push(format!("响应命中十六进制边界 ({}B/{}B)", p.len(), s.len()));
                base64_decode_lenient(mid)
                    .ok()
                    .filter(|b| is_readable_payload(b))
                    .map(|b| preview_bytes(&b, MAX_WEBSHELL_DECRYPTED_PREVIEW_BYTES))
            });
            return Some(WebshellFinding {
                stream_id: txn.stream_id,
                frame_number: None,
                host: txn.host.clone(),
                method: txn.method.clone(),
                path: txn.path.clone(),
                status: txn.status,
                family: WebshellFamily::AntSword,
                variant: if is_jvm {
                    format!("AntSword 蚁剑 JSP (prefix={skip}+Base64)")
                } else {
                    format!("AntSword 蚁剑 PHP (prefix={skip}+Base64)")
                },
                confidence: WebshellConfidence::Confirmed,
                cipher: if skip > 0 {
                    format!("prefix({skip})+base64")
                } else {
                    "base64".to_string()
                },
                matched_key: None,
                indicators,
                request_preview: preview_str(req_dec, 320),
                response_preview: preview_str(resp_lossy, 320),
                decrypted_request: Some(postprocess_decrypted(bytes)),
                decrypted_response: dec_resp,
                entropy_req: req_entropy,
                entropy_resp: shannon_entropy(resp),
                truncated,
            });
        }
    }

    None
}

#[allow(clippy::too_many_arguments)]
fn detect_godzilla(
    txn: &HttpTransaction,
    req: &[u8],
    resp: &[u8],
    keys: &[DerivedKey],
    try_xor: bool,
    budget: &DecryptBudget,
    req_entropy: f32,
    resp_entropy: f32,
    truncated: bool,
    cancel: Option<&AtomicBool>,
) -> Option<WebshellFinding> {
    let (prefix, mid, suffix) = extract_hex_envelope(resp)?;
    // Godzilla strictly uses 16+16 hex chars (`md5(pass+key)[0..16]` and `[16..32]`).
    if prefix.len() != 16 || suffix.len() != 16 {
        return None;
    }
    let mut indicators = vec![format!("响应命中哥斯拉 16-hex 包络 ({prefix}...{suffix})")];
    let resp_ct = base64_decode_lenient(mid).ok();
    let req_ct = try_extract_base64_body(req).or_else(|| {
        // Preserve literal `+` in non-URL-encoded Base64 before falling back to form `k=v` decoding.
        let req_raw_s = std::str::from_utf8(req).ok()?;
        let (_, v) = req_raw_s.split_once('=')?;
        try_extract_base64_body(v.as_bytes()).or_else(|| {
            let dec = url_decode_bytes(v.as_bytes());
            try_extract_base64_body(&dec)
        })
    });

    let mut matched_cipher = "unknown".to_string();
    let mut matched_key = None;
    let mut strong_marker = false;
    let mut dec_req = None;
    let mut dec_resp = None;

    if let Some(ref ct) = resp_ct
        && let Some(hit) = try_decrypt_ciphertext(ct, keys, try_xor, budget, cancel)
    {
        matched_cipher = hit.cipher.to_string();
        matched_key = Some(hit.key_label);
        strong_marker |= hit.strong_marker;
        dec_resp = Some(postprocess_decrypted(hit.plaintext));
        indicators.push(format!("响应使用 {matched_cipher} 成功解密"));
    }
    if let Some(ref ct) = req_ct
        && let Some(hit) = try_decrypt_ciphertext(ct, keys, try_xor, budget, cancel)
    {
        let c = hit.cipher;
        if matched_key.is_none() {
            matched_cipher = c.to_string();
            matched_key = Some(hit.key_label);
        }
        strong_marker |= hit.strong_marker;
        dec_req = Some(postprocess_decrypted(hit.plaintext));
        indicators.push(format!("请求使用 {c} 成功解密"));
    }

    let cookie_ends_semi =
        header_val(&txn.req_headers, "Cookie").is_some_and(|c| c.trim_end().ends_with(';'));
    let script_path = has_script_extension(&txn.path);
    let has_godzilla_req_shape = req_ct.is_some() || cookie_ends_semi;

    // If neither decrypted with known keys, check if inner response is plain Base64 (modified AntSword/Godzilla hybrid).
    if dec_resp.is_none()
        && let Some(ref b) = resp_ct
        && is_readable_payload(b)
    {
        let inner_has_marker = has_strong_webshell_marker(b);
        if !inner_has_marker && !(script_path && has_godzilla_req_shape) {
            // Avoid High/Medium FP on ordinary `16hex + base64(plain text) + 16hex` signed tokens.
            return None;
        }
        matched_cipher = "base64-envelope".to_string();
        dec_resp = Some(preview_bytes(b, MAX_WEBSHELL_DECRYPTED_PREVIEW_BYTES));
        if inner_has_marker {
            strong_marker = true;
            indicators.push("包络内 Base64 解码命中 Webshell 语义特征".to_string());
        } else {
            indicators.push("未匹配密钥，包络内为可读 Base64 文本（列为候选）".to_string());
        }
    }

    // Without key decryption, require a script path or Godzilla-style request shape to reduce random token FPs.
    if matched_key.is_none() && !strong_marker && !(script_path || has_godzilla_req_shape) {
        return None;
    }

    let confidence = if matched_key.is_some() && strong_marker {
        WebshellConfidence::Confirmed
    } else if matched_key.is_some() {
        WebshellConfidence::High
    } else {
        WebshellConfidence::Medium
    };

    Some(WebshellFinding {
        stream_id: txn.stream_id,
        frame_number: None,
        host: txn.host.clone(),
        method: txn.method.clone(),
        path: txn.path.clone(),
        status: txn.status,
        family: WebshellFamily::Godzilla,
        variant: "Godzilla 哥斯拉 Webshell (16-hex 包络)".to_string(),
        confidence,
        cipher: matched_cipher,
        matched_key,
        indicators,
        request_preview: preview_bytes(req, 320),
        response_preview: preview_bytes(resp, 320),
        decrypted_request: dec_req,
        decrypted_response: dec_resp,
        entropy_req: req_entropy,
        entropy_resp: resp_entropy,
        truncated,
    })
}

#[allow(clippy::too_many_arguments)]
fn detect_behinder(
    txn: &HttpTransaction,
    req: &[u8],
    resp: &[u8],
    keys: &[DerivedKey],
    try_xor: bool,
    budget: &DecryptBudget,
    req_ct_low: &str,
    req_entropy: f32,
    resp_entropy: f32,
    truncated: bool,
    cancel: Option<&AtomicBool>,
) -> Option<WebshellFinding> {
    let req_ct = try_extract_base64_body(req);
    let resp_ct = try_extract_base64_body(resp);
    let is_v2_like = req_ct_low.contains("application/octet-stream")
        && header_val(&txn.req_headers, "Accept")
            .is_some_and(|a| a.contains("image/gif, image/jpeg, *; q=.2"));

    // Fast path: raw Base64 ciphertext successfully decrypts with Behinder AES/SM4/DES/XOR key.
    let mut dec_req_hit = req_ct
        .as_deref()
        .and_then(|ct| try_decrypt_ciphertext(ct, keys, try_xor, budget, cancel));
    let mut dec_resp_hit = resp_ct
        .as_deref()
        .and_then(|ct| try_decrypt_ciphertext(ct, keys, try_xor, budget, cancel));

    // Behinder v2 raw binary octet-stream ciphertext (without Base64)
    if dec_req_hit.is_none() && is_v2_like && !req.is_empty() {
        dec_req_hit = try_decrypt_ciphertext(req, keys, try_xor, budget, cancel);
    }
    if dec_resp_hit.is_none() && is_v2_like && !resp.is_empty() {
        dec_resp_hit = try_decrypt_ciphertext(resp, keys, try_xor, budget, cancel);
    }

    if dec_req_hit.is_none() && dec_resp_hit.is_none() && !is_v2_like {
        return None;
    }

    let mut indicators = Vec::new();
    let mut cipher = "unknown".to_string();
    let mut matched_key = None;
    let mut strong_marker = false;
    let mut dec_req = None;
    let mut dec_resp = None;

    if let Some(hit) = dec_req_hit {
        indicators.push(format!("请求体使用 {} 成功解密", hit.cipher));
        cipher = hit.cipher.to_string();
        matched_key = Some(hit.key_label);
        strong_marker |= hit.strong_marker;
        dec_req = Some(postprocess_decrypted(hit.plaintext));
    }
    if let Some(hit) = dec_resp_hit {
        indicators.push(format!("响应体使用 {} 成功解密", hit.cipher));
        if matched_key.is_none() {
            cipher = hit.cipher.to_string();
            matched_key = Some(hit.key_label);
        }
        strong_marker |= hit.strong_marker;
        dec_resp = Some(postprocess_decrypted(hit.plaintext));
    }
    if is_v2_like {
        if matched_key.is_none() {
            indicators
                .push("命中冰蝎 v2 默认 Accept/Content-Type 头（未解密，列为候选）".to_string());
        } else {
            indicators.push("命中冰蝎 v2 默认 Accept/Content-Type 特征".to_string());
        }
    }

    let variant = if is_v2_like {
        "Behinder 冰蝎 v2".to_string()
    } else if dec_resp
        .as_deref()
        .is_some_and(|s| s.starts_with("status="))
    {
        "Behinder 冰蝎 v4 (JSON信封)".to_string()
    } else {
        format!("Behinder 冰蝎 v3/v4 ({cipher})")
    };

    let confidence = if matched_key.is_some() && strong_marker {
        WebshellConfidence::Confirmed
    } else if matched_key.is_some() {
        WebshellConfidence::High
    } else {
        WebshellConfidence::Medium
    };

    Some(WebshellFinding {
        stream_id: txn.stream_id,
        frame_number: None,
        host: txn.host.clone(),
        method: txn.method.clone(),
        path: txn.path.clone(),
        status: txn.status,
        family: WebshellFamily::Behinder,
        variant,
        confidence,
        cipher,
        matched_key,
        indicators,
        request_preview: preview_bytes(req, 320),
        response_preview: preview_bytes(resp, 320),
        decrypted_request: dec_req,
        decrypted_response: dec_resp,
        entropy_req: req_entropy,
        entropy_resp: resp_entropy,
        truncated,
    })
}

// ---------------------------------------------------------------------------
// Proxy tunnel detector (HTTP + raw TCP streams)
// ---------------------------------------------------------------------------

fn cs_checksum8(path: &str) -> Option<u8> {
    let trimmed = path.trim_start_matches('/');
    if trimmed.len() != 4 || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let sum: u32 = trimmed.bytes().map(|b| b as u32).sum();
    Some((sum % 256) as u8)
}

/// Detect HTTP and raw-TCP proxy tunnels (`suo5`, `reGeorg`/`Neo-reGeorg`, `SOCKS4/5`,
/// `FRP`, `Chisel`, and heuristic `Cobalt Strike` beacons/stagers).
pub fn analyze_proxy_tunnels(index: &CaptureIndex, txns: &[HttpTransaction]) -> Vec<TunnelFinding> {
    analyze_proxy_tunnels_cancellable(index, txns, None)
}

/// Cancellable variant of [`analyze_proxy_tunnels`].
pub fn analyze_proxy_tunnels_cancellable(
    index: &CaptureIndex,
    txns: &[HttpTransaction],
    cancel: Option<&AtomicBool>,
) -> Vec<TunnelFinding> {
    let mut out = Vec::new();
    let mut seen: HashSet<(TunnelKind, u32)> = HashSet::new();

    // 1. HTTP-based tunnels (suo5, reGeorg/Neo-reGeorg, Chisel, Cobalt Strike heuristic)
    let mut suo5_counts: HashMap<(&str, &str), usize> = HashMap::new();
    for txn in txns {
        if out.len() >= MAX_TUNNEL_FINDINGS {
            break;
        }
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return out;
        }
        let frame_number = txn.request_frame.map(|f| f.saturating_add(1));
        let endpoint = format!("{}{}", txn.host, txn.path);
        let req_ct = txn.req_content_type.to_ascii_lowercase();
        let resp_ct = txn.content_type.to_ascii_lowercase();
        let x_accel = header_val(&txn.resp_headers, "X-Accel-Buffering")
            .is_some_and(|v| v.eq_ignore_ascii_case("no"));
        let resp_lossy = String::from_utf8_lossy(&txn.resp_body[..txn.resp_body.len().min(512)]);

        // suo5: require multi-signal correlation (avoid FP on benign Nginx `X-Accel-Buffering: no` uploads or plain binary APIs)
        if txn.method.eq_ignore_ascii_case("POST") && req_ct.contains("application/octet-stream") {
            let cnt = suo5_counts
                .entry((txn.host.as_str(), txn.path.as_str()))
                .or_default();
            *cnt += 1;
            let path_low = txn.path.to_ascii_lowercase();
            // Match `suo5` strictly in the Referer path (ignore query strings like `?q=suo5`).
            let has_suo5_referer = header_val(&txn.req_headers, "Referer").is_some_and(|r| {
                let before_q = r.split('?').next().unwrap_or(r).to_ascii_lowercase();
                before_q.contains("/suo5")
            });
            let has_suo5_path = path_low.contains("suo5");
            let resp_is_octet = resp_ct.contains("application/octet-stream");
            let resp_is_chunked = header_val(&txn.resp_headers, "Transfer-Encoding")
                .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
            let is_duplex_chunked = resp_is_chunked && resp_is_octet;

            let suo5_hit = has_suo5_referer
                || (x_accel
                    && (has_suo5_path || is_duplex_chunked || (resp_is_octet && *cnt >= 3)));
            if suo5_hit && seen.insert((TunnelKind::Suo5, txn.stream_id)) {
                let mut indicators = vec!["POST application/octet-stream 二进制隧道".to_string()];
                if has_suo5_referer {
                    indicators.push("请求头 Referer 路径包含 `/suo5`".to_string());
                }
                if has_suo5_path {
                    indicators.push("请求路径包含 `suo5`".to_string());
                }
                if x_accel {
                    indicators
                        .push("响应头 `X-Accel-Buffering: no`（suo5 全双工特征）".to_string());
                }
                if is_duplex_chunked {
                    indicators.push(
                        "响应为 `application/octet-stream` + Chunked 全双工流式传输".to_string(),
                    );
                }
                if *cnt >= 3 && resp_is_octet {
                    indicators.push(format!("同路径高频双向二进制轮询 ({} 次)", *cnt));
                }
                let conf =
                    if has_suo5_referer || has_suo5_path || (x_accel && resp_is_octet && *cnt >= 3)
                    {
                        WebshellConfidence::High
                    } else {
                        WebshellConfidence::Medium
                    };
                out.push(TunnelFinding {
                    kind: TunnelKind::Suo5,
                    stream_id: txn.stream_id,
                    frame_number,
                    endpoint,
                    confidence: conf,
                    indicators,
                    sample_preview: hex::encode(&txn.req_body[..txn.req_body.len().min(32)]),
                });
                continue;
            }
        }

        // reGeorg / Neo-reGeorg: require banner or multi-signal correlation (avoid FP on generic `cmd=connect` APIs)
        let q_low = txn.query.to_ascii_lowercase();
        let path_low = txn.path.to_ascii_lowercase();
        let x_cmd = header_val(&txn.req_headers, "X-CMD");
        let x_status = header_val(&txn.resp_headers, "X-STATUS");
        let x_target = header_val(&txn.req_headers, "X-TARGET");
        let is_regeorg_q = q_low.contains("cmd=connect")
            || q_low.contains("cmd=forward")
            || q_low.contains("cmd=read")
            || q_low.contains("cmd=disconnect");
        let is_regeorg_x_cmd = x_cmd.is_some_and(|v| {
            matches!(
                v.to_ascii_uppercase().as_str(),
                "CONNECT" | "READ" | "FORWARD" | "DISCONNECT"
            )
        });
        let is_regeorg_x_status = x_status.is_some_and(|v| {
            matches!(v.to_ascii_uppercase().as_str(), "OK" | "FAIL")
                && header_val(&txn.resp_headers, "X-ERROR").is_some()
        });
        let is_tunnel_path = path_low.contains("regeorg")
            || path_low.contains("neo-regeorg")
            || path_low.contains("tunnel.")
            || path_low.contains("georg");
        let is_octet = req_ct.contains("octet-stream") || resp_ct.contains("octet-stream");
        let is_regeorg_banner = resp_lossy.contains("Georg says, 'All seems fine'");

        let regeorg_confirmed = is_regeorg_banner
            || (is_regeorg_x_cmd
                && (is_regeorg_x_status || x_target.is_some() || is_octet || is_tunnel_path));
        let regeorg_high = is_regeorg_x_status && (is_regeorg_q || is_tunnel_path || is_octet);
        let regeorg_medium = is_regeorg_q && is_tunnel_path;

        if (regeorg_confirmed || regeorg_high || regeorg_medium)
            && seen.insert((TunnelKind::ReGeorg, txn.stream_id))
        {
            let mut indicators = Vec::new();
            if is_regeorg_q {
                indicators.push(format!(
                    "Query 参数命中 reGeorg 控制指令：{}",
                    preview_str(&txn.query, 80)
                ));
            }
            if let Some(c) = x_cmd {
                indicators.push(format!("请求头 `X-CMD: {c}`"));
            }
            if is_regeorg_x_status {
                indicators.push("响应头命中 `X-STATUS` + `X-ERROR`".to_string());
            }
            if is_tunnel_path {
                indicators.push("路径命中典型隧道脚本名".to_string());
            }
            if is_regeorg_banner {
                indicators.push("响应命中 `Georg says, 'All seems fine'`".to_string());
            }
            let conf = if regeorg_confirmed {
                WebshellConfidence::Confirmed
            } else if regeorg_high {
                WebshellConfidence::High
            } else {
                WebshellConfidence::Medium
            };
            out.push(TunnelFinding {
                kind: TunnelKind::ReGeorg,
                stream_id: txn.stream_id,
                frame_number,
                endpoint,
                confidence: conf,
                indicators,
                sample_preview: preview_str(&resp_lossy, 160),
            });
            continue;
        }

        // Chisel (WebSocket protocol `chisel-v3`)
        let ws_proto = header_val(&txn.req_headers, "Sec-WebSocket-Protocol");
        if ws_proto.is_some_and(|v| v.to_ascii_lowercase().contains("chisel"))
            && seen.insert((TunnelKind::Chisel, txn.stream_id))
        {
            out.push(TunnelFinding {
                kind: TunnelKind::Chisel,
                stream_id: txn.stream_id,
                frame_number,
                endpoint,
                confidence: WebshellConfidence::Confirmed,
                indicators: vec![format!(
                    "`Sec-WebSocket-Protocol: {}`",
                    ws_proto.unwrap_or("")
                )],
                sample_preview: "Chisel SSH-over-WebSocket 隧道握手".to_string(),
            });
            continue;
        }

        // Cobalt Strike heuristic (checksum8 stager URI or classic beacon Cookie + binary response)
        if txn.method.eq_ignore_ascii_case("GET") {
            let c8 = cs_checksum8(&txn.path);
            let is_cs_stager = matches!(c8, Some(92 | 93))
                && (txn.resp_body.len() >= 1024 || resp_ct.contains("application/octet-stream"));
            let cookie_b64 = header_val(&txn.req_headers, "Cookie").is_some_and(|c| {
                c.len() >= 120
                    && c.contains('=')
                    && c.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
            });
            let is_cs_uri = matches!(
                txn.path.to_ascii_lowercase().as_str(),
                "/pixel.gif" | "/ga.js" | "/__utm.gif" | "/dpixel" | "/updates.rss" | "/submit.php"
            );
            let is_cs_beacon =
                cookie_b64 && is_cs_uri && resp_ct.contains("application/octet-stream");
            if (is_cs_stager || is_cs_beacon)
                && seen.insert((TunnelKind::CobaltStrike, txn.stream_id))
            {
                let mut indicators = Vec::new();
                if is_cs_stager {
                    indicators.push(format!(
                        "4 字符 URI 命中 Cobalt Strike checksum8 ({}) 且返回 {} B 二进制载荷",
                        c8.unwrap_or(0),
                        txn.resp_body.len()
                    ));
                }
                if is_cs_beacon {
                    indicators
                        .push("典型 CS Beacon URI + 超长 Cookie + octet-stream 响应".to_string());
                }
                out.push(TunnelFinding {
                    kind: TunnelKind::CobaltStrike,
                    stream_id: txn.stream_id,
                    frame_number,
                    endpoint,
                    confidence: WebshellConfidence::Medium,
                    indicators,
                    sample_preview: preview_str(&txn.path, 80),
                });
            }
        }
    }

    // 2. Raw TCP tunnels (SOCKS4 / SOCKS5 / FRP JSON control)
    let tcp_tunnel_streams = index
        .streams
        .iter()
        .filter(|stream| {
            stream.proto == TransportProto::Tcp
                && stream.bytes_a2b.saturating_add(stream.bytes_b2a) >= 4
        })
        .take(MAX_TUNNEL_STREAMS);
    for (ord, stream) in tcp_tunnel_streams.enumerate() {
        if out.len() >= MAX_TUNNEL_FINDINGS {
            break;
        }
        if ord & 255 == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return out;
        }
        let Ok(payload) = index.follow_stream(stream.id, 4096) else {
            continue;
        };
        let a2b: Vec<u8> = payload
            .segments
            .iter()
            .filter(|s| !s.is_b2a)
            .flat_map(|s| s.data.iter().copied())
            .take(512)
            .collect();
        let b2a: Vec<u8> = payload
            .segments
            .iter()
            .filter(|s| s.is_b2a)
            .flat_map(|s| s.data.iter().copied())
            .take(512)
            .collect();
        let endpoint = format!(
            "{}:{} <-> {}:{}",
            stream.src_ip, stream.src_port, stream.dst_ip, stream.dst_port
        );
        let frame_number = stream.first_pkt.saturating_add(1);

        // SOCKS5: client [0x05, nmethods(1..=16), methods...], server [0x05, method]
        if a2b.len() >= 3 && b2a.len() >= 2 && a2b[0] == 0x05 && b2a[0] == 0x05 {
            let n = a2b[1] as usize;
            if (1..=16).contains(&n)
                && a2b.len() >= 2 + n
                && matches!(b2a[1], 0x00 | 0x02 | 0xFF)
                && a2b[2..2 + n].contains(&b2a[1])
                && seen.insert((TunnelKind::Socks5, stream.id))
            {
                out.push(TunnelFinding {
                    kind: TunnelKind::Socks5,
                    stream_id: stream.id,
                    frame_number: Some(frame_number),
                    endpoint,
                    confidence: WebshellConfidence::High,
                    indicators: vec![format!(
                        "SOCKS5 握手：方法数={n}，服务端选定=0x{:02x}",
                        b2a[1]
                    )],
                    sample_preview: hex::encode(&a2b[..a2b.len().min(16)]),
                });
                continue;
            }
        }

        // SOCKS4 / 4a: client [0x04, 0x01|0x02, port(2B), ip(4B), ...0x00], server [0x00, 0x5A..=0x5D]
        if a2b.len() >= 9
            && b2a.len() >= 8
            && a2b[0] == 0x04
            && matches!(a2b[1], 0x01 | 0x02)
            && b2a[0] == 0x00
            && matches!(b2a[1], 0x5A..=0x5D)
            && seen.insert((TunnelKind::Socks4, stream.id))
        {
            let port = u16::from_be_bytes([a2b[2], a2b[3]]);
            out.push(TunnelFinding {
                kind: TunnelKind::Socks4,
                stream_id: stream.id,
                frame_number: Some(frame_number),
                endpoint,
                confidence: WebshellConfidence::High,
                indicators: vec![format!(
                    "SOCKS4 握手：cmd={} dst={}.{}.{}.{}:{port} reply=0x{:02x}",
                    a2b[1], a2b[4], a2b[5], a2b[6], a2b[7], b2a[1]
                )],
                sample_preview: hex::encode(&a2b[..a2b.len().min(16)]),
            });
            continue;
        }

        // FRP JSON control framing
        let a2b_txt = String::from_utf8_lossy(&a2b);
        if (a2b_txt.contains("\"privilege_key\"")
            || a2b_txt.contains("\"run_id\"")
            || (a2b_txt.contains("\"proxy_name\"") && a2b_txt.contains("\"proxy_type\"")))
            && seen.insert((TunnelKind::Frp, stream.id))
        {
            out.push(TunnelFinding {
                kind: TunnelKind::Frp,
                stream_id: stream.id,
                frame_number: Some(frame_number),
                endpoint,
                confidence: WebshellConfidence::High,
                indicators: vec![
                    "命中 FRP JSON 控制报文特征 (`privilege_key`/`run_id`/`proxy_name`)"
                        .to_string(),
                ],
                sample_preview: preview_str(&a2b_txt, 160),
            });
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ReassemblyConfig;
    use crate::reader::index_capture;
    use base64::Engine as _;
    use cipher::BlockModeEncrypt;
    use std::io::Write as _;

    type Aes128EcbEnc = ecb::Encryptor<Aes128>;
    type Aes128CbcEnc = cbc::Encryptor<Aes128>;
    type Sm4EcbEnc = ecb::Encryptor<Sm4>;
    type DesEcbEnc = ecb::Encryptor<Des>;

    fn mk_post(stream_id: u32, path: &str, req: &[u8], resp: &[u8]) -> HttpTransaction {
        HttpTransaction {
            stream_id,
            host: "10.0.0.1".to_string(),
            method: "POST".to_string(),
            path: path.to_string(),
            req_content_type: "application/x-www-form-urlencoded".to_string(),
            content_type: "text/html".to_string(),
            status: Some(200),
            req_body: req.to_vec(),
            resp_body: resp.to_vec(),
            request_frame: Some(0),
            ..Default::default()
        }
    }

    fn pad_encrypt_ecb_aes(key: &[u8; 16], pt: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; pt.len() + 16];
        buf[..pt.len()].copy_from_slice(pt);
        Aes128EcbEnc::new(&(*key).into())
            .encrypt_padded::<Pkcs7>(&mut buf, pt.len())
            .unwrap()
            .to_vec()
    }

    #[test]
    fn detects_chopper_with_ctrl_obfuscation_and_delimiter() {
        let action = base64::engine::general_purpose::STANDARD.encode("system('whoami');");
        let req = format!("a=@eval\x01(base64_decode($_POST[action]));&action={action}");
        let resp = b"->|/var/www/html\troot|<-";
        let findings = analyze_webshells(
            &[mk_post(1, "/shell.php", req.as_bytes(), resp)],
            &WebshellKeyConfig::default(),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].family, WebshellFamily::Chopper);
        assert_eq!(findings[0].confidence, WebshellConfidence::Confirmed);
        assert!(
            findings[0]
                .decrypted_request
                .as_deref()
                .unwrap()
                .contains("whoami")
        );
        assert_eq!(
            findings[0].decrypted_response.as_deref(),
            Some("/var/www/html\troot")
        );
    }

    #[test]
    fn detects_antsword_plain_jsp_prefix_and_modified_strrev_wrapper() {
        // 1. Plain URL-encoded PHP
        let req1 = b"pwd=%40ini_set(%22display_errors%22%2C%20%220%22)%3B%40set_time_limit(0)%3B";
        let f1 = analyze_webshells(
            &[mk_post(1, "/a.php", req1, b"")],
            &WebshellKeyConfig::default(),
        );
        assert_eq!(f1[0].family, WebshellFamily::AntSword);

        // 2. JSP 2-char random prefix + Base64 JVM magic (0xCAFEBABE...)
        let jvm = b"\xca\xfe\xba\xbe\x00\x00\x00\x34ant_payload_bytes_here";
        let b64 = base64::engine::general_purpose::STANDARD.encode(jvm);
        let req2 = format!("randkey=Xy{b64}");
        let resp2 = format!(
            "19a48e302{}3f95de30e9",
            base64::engine::general_purpose::STANDARD.encode("/usr/local/tomcat\troot")
        );
        let f2 = analyze_webshells(
            &[mk_post(2, "/yesec.jsp", req2.as_bytes(), resp2.as_bytes())],
            &WebshellKeyConfig::default(),
        );
        assert_eq!(f2[0].family, WebshellFamily::AntSword);
        assert!(
            f2[0]
                .decrypted_response
                .as_deref()
                .unwrap()
                .contains("tomcat")
        );

        // 3. Modified wrapper: eval(base64_decode(strrev(urldecode('...'))))
        let inner_b64 = base64::engine::general_purpose::STANDARD
            .encode("@ini_set('display_errors','0');echo('ok');");
        let rev: String = inner_b64.chars().rev().collect();
        let req3 = format!(
            "ctfsogood=eval%28base64_decode%28strrev%28urldecode%28%27{rev}%27%29%29%29%29"
        );
        let f3 = analyze_webshells(
            &[mk_post(3, "/aaa.php", req3.as_bytes(), b"")],
            &WebshellKeyConfig::default(),
        );
        assert_eq!(f3[0].family, WebshellFamily::CustomHighEntropy);
        assert!(
            f3[0]
                .decrypted_request
                .as_deref()
                .unwrap()
                .contains("display_errors")
        );
    }

    #[test]
    fn decrypts_behinder_aes_sm4_des_and_xor16() {
        let key16 = *b"e45e329feb5d925b"; // md5("rebeyond")[..16]
        let pt = b"assert|eval(base64_decode('ZWNobyAxOw=='));";

        // AES-128-ECB (default Behinder v3 key)
        let ct_aes = pad_encrypt_ecb_aes(&key16, pt);
        let b64_aes = base64::engine::general_purpose::STANDARD.encode(&ct_aes);
        let resp_v4 = pad_encrypt_ecb_aes(&key16, br#"{"status":"c3VjY2Vzcw==","msg":"b2s="}"#);
        let b64_resp = base64::engine::general_purpose::STANDARD.encode(&resp_v4);
        let f = analyze_webshells(
            &[mk_post(
                1,
                "/1.php",
                b64_aes.as_bytes(),
                b64_resp.as_bytes(),
            )],
            &WebshellKeyConfig::default(),
        );
        assert_eq!(f[0].family, WebshellFamily::Behinder);
        assert_eq!(f[0].cipher, "AES-128-ECB");
        assert!(
            f[0].decrypted_request
                .as_deref()
                .unwrap()
                .contains("assert|")
        );
        assert_eq!(
            f[0].decrypted_response.as_deref(),
            Some("status=success msg=ok")
        );

        // SM4-ECB with custom key
        let sm4_key = *b"0123456789abcdef";
        let mut sbuf = vec![0u8; pt.len() + 16];
        sbuf[..pt.len()].copy_from_slice(pt);
        let ct_sm4 = Sm4EcbEnc::new(&sm4_key.into())
            .encrypt_padded::<Pkcs7>(&mut sbuf, pt.len())
            .unwrap();
        let b64_sm4 = base64::engine::general_purpose::STANDARD.encode(ct_sm4);
        let cfg = WebshellKeyConfig {
            keys: vec!["0123456789abcdef".to_string()],
            try_defaults: false,
            try_xor_fallback: false,
        };
        let fs = analyze_webshells(&[mk_post(2, "/s.php", b64_sm4.as_bytes(), b"")], &cfg);
        assert_eq!(fs[0].cipher, "SM4-ECB");

        // DES-ECB with custom key (first 8 bytes)
        let mut dbuf = vec![0u8; pt.len() + 8];
        dbuf[..pt.len()].copy_from_slice(pt);
        let ct_des = DesEcbEnc::new(&(*b"01234567").into())
            .encrypt_padded::<Pkcs7>(&mut dbuf, pt.len())
            .unwrap();
        let b64_des = base64::engine::general_purpose::STANDARD.encode(ct_des);
        let fd = analyze_webshells(&[mk_post(3, "/d.aspx", b64_des.as_bytes(), b"")], &cfg);
        assert_eq!(fd[0].cipher, "DES-ECB");

        // XOR-16 (Behinder PHP no-openssl: key[(i+1)&15])
        let xored: Vec<u8> = pt
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ key16[(i + 1) & 15])
            .collect();
        let b64_xor = base64::engine::general_purpose::STANDARD.encode(&xored);
        let fx = analyze_webshells(
            &[mk_post(4, "/x.php", b64_xor.as_bytes(), b"")],
            &WebshellKeyConfig::default(),
        );
        assert_eq!(fx[0].family, WebshellFamily::Behinder);
        assert_eq!(fx[0].cipher, "XOR-16(i+1)");
    }

    #[test]
    fn decrypts_godzilla_envelope_with_aes_cbc_and_gzip() {
        let key16 = *b"3c6e0b8a9c15224a"; // md5("key")[..16]
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"uid=0(root) gid=0(root)").unwrap();
        let gz_bytes = gz.finish().unwrap();
        let mut buf = vec![0u8; gz_bytes.len() + 16];
        buf[..gz_bytes.len()].copy_from_slice(&gz_bytes);
        let ct = Aes128CbcEnc::new(&key16.into(), &key16.into())
            .encrypt_padded::<Pkcs7>(&mut buf, gz_bytes.len())
            .unwrap();
        let resp = format!(
            "0123456789abcdef{}fedcba9876543210",
            base64::engine::general_purpose::STANDARD.encode(ct)
        );
        let cfg = WebshellKeyConfig {
            keys: vec!["3c6e0b8a9c15224a".to_string()],
            try_defaults: false,
            try_xor_fallback: true,
        };
        let f = analyze_webshells(&[mk_post(1, "/g.php", b"pass=AAAA", resp.as_bytes())], &cfg);
        assert_eq!(f[0].family, WebshellFamily::Godzilla);
        assert_eq!(f[0].confidence, WebshellConfidence::Confirmed);
        assert!(
            f[0].decrypted_response
                .as_deref()
                .unwrap()
                .contains("uid=0(root)")
        );
    }

    #[test]
    fn benign_json_and_login_posts_do_not_false_positive() {
        let mut json_txn = mk_post(
            1,
            "/api/telemetry",
            br#"{"device":"tbox","rssi":-65,"ok":true}"#,
            br#"{"ok":true}"#,
        );
        json_txn.req_content_type = "application/json".to_string();
        let login = mk_post(
            2,
            "/login.php",
            b"username=admin&password=very_secret_password_12345",
            b"ok",
        );
        let wp_login = mk_post(
            3,
            "/wp/wp-login.php",
            b"log=admin&pwd=123456&redirect_to=http%3A%2F%2Fexample.com%2Fwp%2FFOZNUHPI%2F",
            b"ok",
        );
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(br#"{"dataUpdates":[{"windowGlass":{"fl":1,"fr":0}}]}"#)
            .unwrap();
        let gz_json = mk_post(4, "/api/v1/vehicle-state", &gz.finish().unwrap(), b"ok");
        let findings = analyze_webshells(
            &[json_txn, login, wp_login, gz_json],
            &WebshellKeyConfig::default(),
        );
        assert!(findings.is_empty(), "unexpected FP: {findings:?}");
    }

    #[test]
    fn detects_http_and_raw_tcp_tunnels_and_honors_cancel() {
        let mut suo5 = mk_post(1, "/suo5.jsp", &[0x00, 0x00, 0x00, 0x04, 1, 2, 3, 4], b"");
        suo5.req_content_type = "application/octet-stream".to_string();
        suo5.resp_headers
            .push(("X-Accel-Buffering".to_string(), "no".to_string()));

        let mut regeorg = mk_post(2, "/tunnel.php", b"", b"Georg says, 'All seems fine'");
        regeorg.query = "cmd=connect&target=127.0.0.1&port=22".to_string();

        let mut chisel = HttpTransaction {
            stream_id: 3,
            host: "10.0.0.2".to_string(),
            method: "GET".to_string(),
            path: "/".to_string(),
            req_headers: vec![(
                "Sec-WebSocket-Protocol".to_string(),
                "chisel-v3".to_string(),
            )],
            ..Default::default()
        };
        chisel.request_frame = Some(1);

        // Build a synthetic PCAP (DLT_RAW=101) with a real IPv4/TCP SOCKS5 handshake.
        let make_ipv4_tcp_raw =
            |src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, seq: u32, payload: &[u8]| {
                let total_len = (20 + 20 + payload.len()) as u16;
                let mut p = Vec::with_capacity(total_len as usize);
                p.extend_from_slice(&[0x45, 0x00]);
                p.extend_from_slice(&total_len.to_be_bytes());
                p.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 64, 6, 0x00, 0x00]);
                p.extend_from_slice(&src);
                p.extend_from_slice(&dst);
                p.extend_from_slice(&sport.to_be_bytes());
                p.extend_from_slice(&dport.to_be_bytes());
                p.extend_from_slice(&seq.to_be_bytes());
                p.extend_from_slice(&0u32.to_be_bytes());
                p.extend_from_slice(&[0x50, 0x18, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00]);
                p.extend_from_slice(payload);
                p
            };
        let p1 = make_ipv4_tcp_raw(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            50000,
            1080,
            1,
            b"\x05\x02\x00\x02",
        );
        let p2 = make_ipv4_tcp_raw([10, 0, 0, 2], [10, 0, 0, 1], 1080, 50000, 1, b"\x05\x00");
        let mut pcap = Vec::new();
        pcap.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&0i32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        pcap.extend_from_slice(&101u32.to_le_bytes()); // LINKTYPE_RAW
        for (sec, pkt) in [(1u32, &p1), (2u32, &p2)] {
            pcap.extend_from_slice(&sec.to_le_bytes());
            pcap.extend_from_slice(&0u32.to_le_bytes());
            pcap.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            pcap.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            pcap.extend_from_slice(pkt);
        }
        static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir();
        let path = dir.join(format!("fw_ws_socks_{}_{seq}.pcap", std::process::id()));
        std::fs::write(&path, &pcap).unwrap();
        let index = index_capture(&path, &ReassemblyConfig::default(), |_| {}).unwrap();

        let txns = vec![suo5, regeorg, chisel];
        let found = analyze_proxy_tunnels(&index, &txns);
        let _ = std::fs::remove_file(&path);
        assert!(found.iter().any(|t| t.kind == TunnelKind::Suo5));
        assert!(found.iter().any(|t| t.kind == TunnelKind::ReGeorg));
        assert!(found.iter().any(|t| t.kind == TunnelKind::Chisel));
        assert!(
            found.iter().any(|t| t.kind == TunnelKind::Socks5),
            "got {found:?}"
        );

        let cancel = AtomicBool::new(true);
        assert!(
            analyze_webshells_cancellable(&txns, &WebshellKeyConfig::default(), Some(&cancel))
                .is_empty()
        );
        assert!(analyze_proxy_tunnels_cancellable(&index, &txns, Some(&cancel)).is_empty());
    }

    #[test]
    fn utf8_multibyte_response_does_not_panic_in_hex_envelope() {
        let cn = "中".repeat(20);
        let hex_plus_cn = format!("0123456789abcdef{}", "文".repeat(10));
        let emoji = "😀".repeat(16);
        let mut bad_utf8 = b"0123456789abcdef".to_vec();
        bad_utf8.extend_from_slice(&[0xe4, 0xb8]); // truncated UTF-8

        assert!(extract_hex_envelope(cn.as_bytes()).is_none());
        assert!(extract_hex_envelope(hex_plus_cn.as_bytes()).is_none());
        assert!(extract_hex_envelope(emoji.as_bytes()).is_none());
        assert!(extract_hex_envelope(&bad_utf8).is_none());

        let txns = vec![
            mk_post(1, "/a.php", b"x=1", cn.as_bytes()),
            mk_post(2, "/b.php", b"x=1", hex_plus_cn.as_bytes()),
            mk_post(3, "/c.php", b"x=1", emoji.as_bytes()),
            mk_post(4, "/d.php", b"x=1", &bad_utf8),
        ];
        let _ = analyze_webshells(&txns, &WebshellKeyConfig::default());
    }

    #[test]
    fn chopper_ignores_standalone_x_at_y_and_preserves_raw_binary_resp() {
        let benign = mk_post(
            1,
            "/api/feedback.php",
            b"name=alice&comment=great+service",
            b"Thanks, contact X@Y for follow-up.",
        );
        let benign_delim = mk_post(2, "/api/log.php", b"msg=hello", b"log entry ->|ok|<- end");
        let reversed_delim = mk_post(3, "/api/rev.php", b"msg=hello", b"|<- backwards ->|");
        assert!(
            analyze_webshells(
                &[benign, benign_delim, reversed_delim],
                &WebshellKeyConfig::default()
            )
            .is_empty()
        );

        // Real Chopper with binary RAR bytes (>0x7F) must NOT turn into UTF-8 replacement `efbfbd`.
        let action = base64::engine::general_purpose::STANDARD.encode("system('id');");
        let req = format!("a=@eval\x01(base64_decode($_POST[action]));&action={action}");
        let mut resp = b"->|Rar!\x1a\x07\x01\x00\x33\x99\xaa\xbb\xcc\x0a\x01|<-".to_vec();
        let f = analyze_webshells(
            &[mk_post(4, "/shell.php", req.as_bytes(), &resp)],
            &WebshellKeyConfig::default(),
        );
        assert_eq!(f.len(), 1);
        let dec = f[0].decrypted_response.as_deref().unwrap();
        assert!(dec.contains("application/vnd.rar"), "got {dec}");
        assert!(dec.contains("99aabbcc"), "lost raw binary bytes: {dec}");
        assert!(!dec.contains("efbfbd"), "replacement char leaked: {dec}");
        resp.clear();
    }

    #[test]
    fn xor16_rejects_all_zero_and_degenerate_payloads() {
        let zeros = base64::engine::general_purpose::STANDARD.encode(vec![0u8; 32]);
        let spaces = base64::engine::general_purpose::STANDARD.encode(vec![0x20u8; 32]);
        let const5a = base64::engine::general_purpose::STANDARD.encode(vec![0x5Au8; 32]);
        let txns = vec![
            mk_post(1, "/api/upload.php", zeros.as_bytes(), b""),
            mk_post(2, "/api/upload2.php", spaces.as_bytes(), b""),
            mk_post(3, "/api/upload3.php", const5a.as_bytes(), b""),
        ];
        let findings = analyze_webshells(&txns, &WebshellKeyConfig::default());
        assert!(findings.is_empty(), "unexpected FP: {findings:?}");
    }

    #[test]
    fn tunnels_ignore_benign_octet_stream_and_generic_cmd_connect() {
        let mut upload = mk_post(1, "/upload.php", &[0x01, 0x02, 0x03, 0x04], b"ok");
        upload.req_content_type = "application/octet-stream".to_string();
        upload
            .resp_headers
            .push(("X-Accel-Buffering".to_string(), "no".to_string()));

        let mut dev_api = HttpTransaction {
            stream_id: 2,
            host: "192.168.1.1".to_string(),
            method: "GET".to_string(),
            path: "/api/device".to_string(),
            query: "cmd=connect&target=10.0.0.5&port=22".to_string(),
            ..Default::default()
        };
        dev_api.request_frame = Some(1);

        let mut bins = Vec::new();
        for sid in 3..=5u32 {
            let mut b = mk_post(sid, "/api/binary", &[1, 2, 3, 4], &[5, 6, 7, 8]);
            b.req_content_type = "application/octet-stream".to_string();
            b.content_type = "application/octet-stream".to_string();
            bins.push(b);
        }

        let mut all = vec![upload, dev_api];
        all.extend(bins);

        static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir();
        let path = dir.join(format!("fw_ws_empty_{}_{seq}.pcap", std::process::id()));
        let mut pcap = Vec::new();
        pcap.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&0i32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        pcap.extend_from_slice(&101u32.to_le_bytes());
        std::fs::write(&path, &pcap).unwrap();
        let index = index_capture(&path, &ReassemblyConfig::default(), |_| {}).unwrap();
        let _ = std::fs::remove_file(&path);

        let found = analyze_proxy_tunnels(&index, &all);
        assert!(found.is_empty(), "unexpected tunnel FP: {found:?}");
    }

    #[test]
    fn godzilla_and_behinder_v2_shape_heuristics_calibrated() {
        // 16-hex + b64(normal text) + 16-hex on non-script path should NOT fire.
        let token_resp = format!(
            "0123456789abcdef{}fedcba9876543210",
            base64::engine::general_purpose::STANDARD
                .encode("hello world, this is a normal signed payload")
        );
        let f_tok = analyze_webshells(
            &[mk_post(1, "/api/token", b"id=1", token_resp.as_bytes())],
            &WebshellKeyConfig::default(),
        );
        assert!(f_tok.is_empty(), "unexpected Godzilla FP: {f_tok:?}");

        // Behinder v2 headers only (undecryptable binary) -> Medium candidate, not High/Confirmed.
        let mut v2 = mk_post(2, "/upload.bin", &[0x80u8; 32], b"");
        v2.req_content_type = "application/octet-stream".to_string();
        v2.req_headers.push((
            "Accept".to_string(),
            "image/gif, image/jpeg, *; q=.2".to_string(),
        ));
        let f_v2 = analyze_webshells(&[v2], &WebshellKeyConfig::default());
        assert_eq!(f_v2.len(), 1);
        assert_eq!(f_v2[0].family, WebshellFamily::Behinder);
        assert_eq!(f_v2[0].confidence, WebshellConfidence::Medium);
    }

    #[test]
    fn keepalive_multiple_commands_on_same_stream_are_preserved() {
        let a1 = base64::engine::general_purpose::STANDARD.encode("system('id');");
        let a2 = base64::engine::general_purpose::STANDARD.encode("system('whoami');");
        let mut t1 = mk_post(
            1,
            "/shell.php",
            format!("a=@eval(base64_decode($_POST[action]));&action={a1}").as_bytes(),
            b"->|uid=0(root)|<-",
        );
        t1.request_frame = Some(10);
        let mut t2 = mk_post(
            1,
            "/shell.php",
            format!("a=@eval(base64_decode($_POST[action]));&action={a2}").as_bytes(),
            b"->|root|<-",
        );
        t2.request_frame = Some(20);
        let f = analyze_webshells(&[t1, t2], &WebshellKeyConfig::default());
        assert_eq!(f.len(), 2, "expected both keep-alive commands, got {f:?}");
        assert!(f[0].decrypted_request.as_deref().unwrap().contains("id"));
        assert!(
            f[1].decrypted_request
                .as_deref()
                .unwrap()
                .contains("whoami")
        );
    }

    #[test]
    fn des_raw_8byte_and_16hex_keys_and_gunzip_corrupt_flag() {
        let pt = b"assert|system('whoami');";
        let mut dbuf = vec![0u8; pt.len() + 8];
        dbuf[..pt.len()].copy_from_slice(pt);
        let ct = DesEcbEnc::new(&(*b"01234567").into())
            .encrypt_padded::<Pkcs7>(&mut dbuf, pt.len())
            .unwrap();
        let b64 = base64::engine::general_purpose::STANDARD.encode(ct);

        let cfg_raw8 = WebshellKeyConfig {
            keys: vec!["01234567".to_string()],
            try_defaults: false,
            try_xor_fallback: false,
        };
        let f1 = analyze_webshells(&[mk_post(1, "/d.aspx", b64.as_bytes(), b"")], &cfg_raw8);
        assert_eq!(f1.len(), 1);
        assert_eq!(f1[0].cipher, "DES-ECB");
        assert_eq!(f1[0].matched_key.as_deref(), Some("raw8:01***(len=8)"));

        let cfg_hex8 = WebshellKeyConfig {
            keys: vec!["3031323334353637".to_string()],
            try_defaults: false,
            try_xor_fallback: false,
        };
        let f2 = analyze_webshells(&[mk_post(2, "/d2.aspx", b64.as_bytes(), b"")], &cfg_hex8);
        assert_eq!(f2.len(), 1);
        assert_eq!(f2[0].cipher, "DES-ECB");
        assert_eq!(f2[0].matched_key.as_deref(), Some("hex8:30***(len=16)"));

        // Excess keys capped cleanly
        let many_keys = (0..100).map(|i| format!("k{i}")).collect();
        let cfg_many = WebshellKeyConfig {
            keys: many_keys,
            try_defaults: false,
            try_xor_fallback: false,
        };
        assert_eq!(build_candidate_keys(&cfg_many).len(), MAX_WEBSHELL_KEYS);

        // Truncated gzip stream marked corrupt
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"hello world from gzip payload!").unwrap();
        let mut gz_bytes = gz.finish().unwrap();
        gz_bytes.truncate(gz_bytes.len().saturating_sub(5));
        if let Some(res) = try_gunzip_capped(&gz_bytes) {
            assert!(res.corrupt);
        }
    }

    #[test]
    fn m9_hex_hash_plaintext_and_residual_fp_regressions() {
        // M9-01: Legitimate hex-only plaintext (e.g. MD5 hash) encrypted via AES must NOT be discarded.
        let godzilla_key = *b"3c6e0b8a9c15224a"; // md5("key")[..16]
        let hash_pt = b"deadbeefdeadbeefdeadbeefdeadbeef";
        let mut gbuf = vec![0u8; hash_pt.len() + 16];
        gbuf[..hash_pt.len()].copy_from_slice(hash_pt);
        let gct = Aes128CbcEnc::new(&godzilla_key.into(), &godzilla_key.into())
            .encrypt_padded::<Pkcs7>(&mut gbuf, hash_pt.len())
            .unwrap();
        let g_resp = format!(
            "0123456789abcdef{}fedcba9876543210",
            base64::engine::general_purpose::STANDARD.encode(gct)
        );
        let fg = analyze_webshells(
            &[mk_post(1, "/g.php", b"pass=AAAA", g_resp.as_bytes())],
            &WebshellKeyConfig::default(),
        );
        assert_eq!(fg.len(), 1);
        assert_eq!(fg[0].family, WebshellFamily::Godzilla);
        assert_eq!(fg[0].cipher, "AES-128-CBC(iv=key)");
        assert_eq!(
            fg[0].decrypted_response.as_deref(),
            Some("deadbeefdeadbeefdeadbeefdeadbeef")
        );

        let behinder_key = *b"e45e329feb5d925b"; // md5("rebeyond")[..16]
        let bct = pad_encrypt_ecb_aes(&behinder_key, hash_pt);
        let b_req = base64::engine::general_purpose::STANDARD.encode(bct);
        let fb = analyze_webshells(
            &[mk_post(2, "/shell.php", b_req.as_bytes(), b"")],
            &WebshellKeyConfig::default(),
        );
        assert_eq!(fb.len(), 1);
        assert_eq!(fb[0].family, WebshellFamily::Behinder);
        assert_eq!(fb[0].cipher, "AES-128-ECB");
        assert_eq!(
            fb[0].decrypted_request.as_deref(),
            Some("deadbeefdeadbeefdeadbeefdeadbeef")
        );

        // M9-02: Benign `action=<base64("admin_login")>` + `X@Y` must NOT trigger Chopper.
        let benign_action = base64::engine::general_purpose::STANDARD.encode("admin_login");
        let benign_chop = mk_post(
            3,
            "/api/form.php",
            format!("action={benign_action}&user=alice").as_bytes(),
            b"Contact X@Y support.",
        );
        assert!(analyze_webshells(&[benign_chop], &WebshellKeyConfig::default()).is_empty());

        // M9-03: Benign chunked upload + X-Accel (resp not octet-stream) & search Referer `?q=suo5`
        let mut chunked_up = mk_post(4, "/upload/file", &[1, 2, 3, 4], b"ok");
        chunked_up.req_content_type = "application/octet-stream".to_string();
        chunked_up
            .req_headers
            .push(("Transfer-Encoding".to_string(), "chunked".to_string()));
        chunked_up
            .resp_headers
            .push(("X-Accel-Buffering".to_string(), "no".to_string()));

        let mut search_ref = mk_post(5, "/upload/file", &[1, 2, 3, 4], b"ok");
        search_ref.req_content_type = "application/octet-stream".to_string();
        search_ref.req_headers.push((
            "Referer".to_string(),
            "https://intranet.example/search?q=suo5".to_string(),
        ));

        static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("fw_ws_m9_{}_{seq}.pcap", std::process::id()));
        let mut pcap = Vec::new();
        pcap.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&0i32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        pcap.extend_from_slice(&101u32.to_le_bytes());
        std::fs::write(&path, &pcap).unwrap();
        let index = index_capture(&path, &ReassemblyConfig::default(), |_| {}).unwrap();
        let _ = std::fs::remove_file(&path);
        let tf = analyze_proxy_tunnels(&index, &[chunked_up, search_ref]);
        assert!(tf.is_empty(), "unexpected suo5 FP: {tf:?}");
    }

    #[test]
    fn wsman_client_only_headers_still_detect_custom_high_entropy() {
        let alphabet =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~!$^*()[]{}:%";
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut body = Vec::with_capacity(640);
        for _ in 0..640 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            body.push(alphabet[(state as usize) % alphabet.len()]);
        }
        assert!(shannon_entropy(&body) >= 5.0);

        let mut txns = Vec::new();
        for i in 0..3 {
            let mut t = mk_post(100 + i, "/wsman", &body, b"");
            t.host = "10.0.0.5:5985".to_string();
            t.req_content_type =
                "multipart/encrypted; protocol=\"application/HTTP-SPNEGO-session-encrypted\""
                    .to_string();
            t.req_headers
                .push(("Host".to_string(), "10.0.0.5:5985".to_string()));
            t.req_headers.push((
                "User-Agent".to_string(),
                "Microsoft WinRM Client".to_string(),
            ));
            txns.push(t);
        }
        let findings = analyze_webshells(&txns, &WebshellKeyConfig::default());
        assert!(
            findings
                .iter()
                .any(|f| f.family == WebshellFamily::CustomHighEntropy),
            "client-only forged WinRM headers must still detect CustomHighEntropy: {findings:?}"
        );
    }

    #[test]
    fn suppresses_custom_high_entropy_for_real_winrm_response() {
        let alphabet =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~!$^*()[]{}:%";
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut body = Vec::with_capacity(640);
        for _ in 0..640 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            body.push(alphabet[(state as usize) % alphabet.len()]);
        }
        assert!(shannon_entropy(&body) >= 5.0);

        let mut txns = Vec::new();
        for i in 0..3 {
            let mut t = mk_post(150 + i, "/wsman", &body, b"");
            t.host = "10.0.0.5:5986".to_string();
            t.req_content_type =
                "multipart/encrypted; protocol=\"application/HTTP-SPNEGO-session-encrypted\""
                    .to_string();
            t.req_headers
                .push(("Host".to_string(), "10.0.0.5:5986".to_string()));
            t.resp_headers
                .push(("Server".to_string(), "Microsoft-HTTPAPI/2.0".to_string()));
            txns.push(t);
        }
        let findings = analyze_webshells(&txns, &WebshellKeyConfig::default());
        assert!(
            findings
                .iter()
                .all(|f| f.family != WebshellFamily::CustomHighEntropy),
            "real WinRM response must suppress CustomHighEntropy: {findings:?}"
        );
    }

    #[test]
    fn suppresses_custom_high_entropy_for_winrm_encrypted_boundary_body() {
        let alphabet =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~!$^*()[]{}:%";
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut body = b"--Encrypted Boundary\r\n".to_vec();
        for _ in 0..640 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            body.push(alphabet[(state as usize) % alphabet.len()]);
        }
        assert!(shannon_entropy(&body) >= 5.0);

        let mut txns = Vec::new();
        for i in 0..3 {
            let mut t = mk_post(170 + i, "/wsman", &body, b"");
            t.host = "10.0.0.5:5985".to_string();
            t.req_content_type =
                "multipart/encrypted; protocol=\"application/HTTP-SPNEGO-session-encrypted\""
                    .to_string();
            t.req_headers
                .push(("Host".to_string(), "10.0.0.5:5985".to_string()));
            // Matching server-side WinRM multipart/encrypted response is required.
            t.content_type =
                "multipart/encrypted; protocol=\"application/HTTP-SPNEGO-session-encrypted\""
                    .to_string();
            txns.push(t);
        }
        let findings = analyze_webshells(&txns, &WebshellKeyConfig::default());
        assert!(
            findings
                .iter()
                .all(|f| f.family != WebshellFamily::CustomHighEntropy),
            "WinRM encrypted boundary with matching response must suppress CustomHighEntropy: {findings:?}"
        );
    }

    #[test]
    fn wsman_xml_prefix_and_client_only_encrypted_boundary_do_not_suppress() {
        let alphabet =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~!$^*()[]{}:%";
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = Vec::with_capacity(640);
        for _ in 0..640 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            random.push(alphabet[(state as usize) % alphabet.len()]);
        }
        let mut xml_body = b"<?xml version=\"1.0\"?><s:Envelope>".to_vec();
        xml_body.extend_from_slice(&random);
        assert!(shannon_entropy(&xml_body) >= 5.0);

        let mut xml_txns = Vec::new();
        for i in 0..3 {
            let mut t = mk_post(400 + i, "/wsman", &xml_body, b"");
            t.host = "10.0.0.5:5985".to_string();
            t.req_content_type = "application/soap+xml; charset=utf-8".to_string();
            t.req_headers
                .push(("Host".to_string(), "10.0.0.5:5985".to_string()));
            t.req_headers.push((
                "User-Agent".to_string(),
                "Microsoft WinRM Client".to_string(),
            ));
            xml_txns.push(t);
        }
        let xml_findings = analyze_webshells(&xml_txns, &WebshellKeyConfig::default());
        assert!(
            xml_findings
                .iter()
                .any(|f| f.family == WebshellFamily::CustomHighEntropy),
            "forged <?xml request prefix without server response signal must not suppress: {xml_findings:?}"
        );

        // Strict SOAP/WinRM namespaces in a server response are a valid suppression signal.
        let mut soap_body = b"<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" xmlns:w=\"http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd\"><s:Body/></s:Envelope>".to_vec();
        soap_body.extend_from_slice(&random);
        let mut soap_txns = Vec::new();
        for i in 0..3 {
            let mut t = mk_post(410 + i, "/wsman", &random, &soap_body);
            t.host = "10.0.0.5:5986".to_string();
            t.req_content_type = "application/soap+xml; charset=utf-8".to_string();
            t.req_headers
                .push(("Host".to_string(), "10.0.0.5:5986".to_string()));
            soap_txns.push(t);
        }
        let soap_findings = analyze_webshells(&soap_txns, &WebshellKeyConfig::default());
        assert!(
            soap_findings
                .iter()
                .all(|f| f.family != WebshellFamily::CustomHighEntropy),
            "strict SOAP/WinRM response namespaces must suppress: {soap_findings:?}"
        );
    }

    #[test]
    fn wsman_suppression_rejects_path_and_header_bypasses() {
        let alphabet =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~!$^*()[]{}:%";
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut body = Vec::with_capacity(640);
        for _ in 0..640 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            body.push(alphabet[(state as usize) % alphabet.len()]);
        }
        assert!(shannon_entropy(&body) >= 5.0);
        let winrm_ct =
            "multipart/encrypted; protocol=\"application/HTTP-SPNEGO-session-encrypted\"";

        let mut slash_path = Vec::new();
        for i in 0..3 {
            let mut t = mk_post(301 + i, "/wsman/shell.php", &body, b"");
            t.host = "10.0.0.5:5985".to_string();
            t.req_content_type = winrm_ct.to_string();
            t.req_headers
                .push(("Host".to_string(), "10.0.0.5:5985".to_string()));
            slash_path.push(t);
        }
        let f_slash = analyze_webshells(&slash_path, &WebshellKeyConfig::default());
        assert!(
            f_slash
                .iter()
                .any(|f| f.family == WebshellFamily::CustomHighEntropy),
            "/wsman/shell.php must not be suppressed: {f_slash:?}"
        );

        let mut forged_host = Vec::new();
        for i in 0..3 {
            let mut t = mk_post(311 + i, "/wsman", &body, b"");
            t.req_content_type = "application/x-www-form-urlencoded".to_string();
            t.req_headers
                .push(("Host".to_string(), "x:5985".to_string()));
            forged_host.push(t);
        }
        let f_host = analyze_webshells(&forged_host, &WebshellKeyConfig::default());
        assert!(
            f_host
                .iter()
                .any(|f| f.family == WebshellFamily::CustomHighEntropy),
            "forged Host :5985 without WinRM Content-Type must not suppress: {f_host:?}"
        );

        let mut forged_ua = Vec::new();
        for i in 0..3 {
            let mut t = mk_post(321 + i, "/wsman", &body, b"");
            t.host = "10.0.0.5".to_string();
            t.req_content_type = winrm_ct.to_string();
            t.req_headers
                .push(("User-Agent".to_string(), "WinRM".to_string()));
            forged_ua.push(t);
        }
        let f_ua = analyze_webshells(&forged_ua, &WebshellKeyConfig::default());
        assert!(
            f_ua.iter()
                .any(|f| f.family == WebshellFamily::CustomHighEntropy),
            "forged User-Agent WinRM must not suppress: {f_ua:?}"
        );

        let mut forged_all_headers = Vec::new();
        for i in 0..3 {
            let mut t = mk_post(331 + i, "/wsman", &body, b"");
            t.host = "10.0.0.5:5985".to_string();
            t.req_content_type = winrm_ct.to_string();
            t.req_headers.push((
                "User-Agent".to_string(),
                "Microsoft WinRM Client".to_string(),
            ));
            t.req_headers
                .push(("Authorization".to_string(), "Negotiate abc".to_string()));
            t.req_headers
                .push(("Host".to_string(), "10.0.0.5:5985".to_string()));
            forged_all_headers.push(t);
        }
        let f_all = analyze_webshells(&forged_all_headers, &WebshellKeyConfig::default());
        assert!(
            f_all
                .iter()
                .any(|f| f.family == WebshellFamily::CustomHighEntropy),
            "request-only WinRM spoof without response/structure signal must not suppress: {f_all:?}"
        );
    }

    #[test]
    fn detects_known_webshells_disguised_on_wsman_path() {
        let action = base64::engine::general_purpose::STANDARD.encode("system('whoami');");
        let chop_req = format!("a=@eval\x01(base64_decode($_POST[action]));&action={action}");
        let mut chop = mk_post(201, "/wsman", chop_req.as_bytes(), b"->|/root|<-");
        chop.host = "10.0.0.5:5985".to_string();
        chop.req_content_type =
            "multipart/encrypted; protocol=\"application/HTTP-SPNEGO-session-encrypted\""
                .to_string();

        let mut antsword = mk_post(
            202,
            "/wsman",
            b"pwd=%40ini_set(%22display_errors%22%2C%20%220%22)%3B%40set_time_limit(0)%3B",
            b"",
        );
        antsword.host = "10.0.0.5:5985".to_string();
        antsword.req_content_type =
            "multipart/encrypted; protocol=\"application/HTTP-SPNEGO-session-encrypted\""
                .to_string();

        let behinder_key = *b"e45e329feb5d925b";
        let ct = pad_encrypt_ecb_aes(
            &behinder_key,
            b"assert|eval(base64_decode('ZWNobyAxOw=='));",
        );
        let b64 = base64::engine::general_purpose::STANDARD.encode(&ct);
        let mut behinder = mk_post(203, "/wsman", b64.as_bytes(), b"");
        behinder.host = "10.0.0.5:5985".to_string();
        behinder.req_content_type =
            "multipart/encrypted; protocol=\"application/HTTP-SPNEGO-session-encrypted\""
                .to_string();

        let findings =
            analyze_webshells(&[chop, antsword, behinder], &WebshellKeyConfig::default());
        assert!(
            findings.iter().any(|f| f.family == WebshellFamily::Chopper),
            "Chopper on /wsman must still be detected: {findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.family == WebshellFamily::AntSword),
            "AntSword on /wsman must still be detected: {findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.family == WebshellFamily::Behinder),
            "Behinder on /wsman must still be detected: {findings:?}"
        );
    }

    #[test]
    fn key_file_validation_dedup_caps_and_artifact_candidate_extraction() {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fw_ws_m3_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Valid key file: comments, CRLF, blanks, duplicates, overlong line skipped
        let kf = dir.join("keys.txt");
        let overlong = "a".repeat(MAX_KEY_LEN_BYTES + 10);
        let content =
            format!("# comment line\r\n\r\nalpha\r\nbeta\r\nalpha\r\n{overlong}\r\n  gamma  \r\n");
        std::fs::write(&kf, content).unwrap();
        let loaded = load_webshell_key_file(&kf).expect("valid key file");
        assert_eq!(loaded, vec!["alpha", "beta", "gamma"]);

        // H-02 / N-03: Leading UTF-8 BOM must be stripped before comment/key handling.
        let bom_comment = dir.join("bom_comment.txt");
        std::fs::write(&bom_comment, "\u{feff}# leading comment\r\nfirst_key\r\n").unwrap();
        assert_eq!(
            load_webshell_key_file(&bom_comment).unwrap(),
            vec!["first_key"]
        );

        let bom_key = dir.join("bom_key.txt");
        std::fs::write(&bom_key, "\u{feff}bom_first\r\nsecond_key\r\n").unwrap();
        assert_eq!(
            load_webshell_key_file(&bom_key).unwrap(),
            vec!["bom_first", "second_key"]
        );

        // H-01 / N-01: Multi-byte UTF-8 straddling byte 4096 must not panic.
        let mut utf8_boundary_data = " ".repeat(4095);
        utf8_boundary_data.push('中'); // bytes 4095..4098 straddle 4096
        utf8_boundary_data.push_str("\n<?php $key = \"utf8_boundary_ok\"; ?>");
        let utf8_art = ExtractedArtifact {
            id: 99,
            parent_id: None,
            stream_id: 0,
            source: crate::extract::ArtifactSource::HttpUpload,
            filename: "utf8_boundary.php".to_string(),
            declared_mime: "text/plain".to_string(),
            detected_mime: "text/plain".to_string(),
            detected_ext: "php".to_string(),
            size: utf8_boundary_data.len(),
            sha256: String::new(),
            md5: String::new(),
            entropy: 1.0,
            risks: Vec::new(),
            notes: Vec::new(),
            tail_offset: None,
            truncated: false,
            content_retained: true,
            data: utf8_boundary_data.into_bytes(),
        };
        assert!(
            extract_candidate_keys_from_artifacts(&[utf8_art])
                .contains(&"utf8_boundary_ok".to_string())
        );

        // Key count capped at MAX_KEY_FILE_KEYS
        let many_path = dir.join("many.txt");
        let many_content: String = (0..(MAX_KEY_FILE_KEYS + 50))
            .map(|i| format!("k_{i}\n"))
            .collect();
        std::fs::write(&many_path, many_content).unwrap();
        assert_eq!(
            load_webshell_key_file(&many_path).unwrap().len(),
            MAX_KEY_FILE_KEYS
        );

        // Oversized key file rejected without echoing content
        let big_path = dir.join("big.txt");
        std::fs::write(&big_path, vec![b'x'; MAX_KEY_FILE_BYTES + 1]).unwrap();
        let err = load_webshell_key_file(&big_path).unwrap_err().to_string();
        assert!(err.contains("上限"), "err={err}");
        assert!(!err.contains("xxxx"));

        // Non-existent / directory rejected
        assert!(load_webshell_key_file(&dir).is_err());
        assert!(load_webshell_key_file(&dir.join("missing.txt")).is_err());

        #[cfg(unix)]
        {
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&kf, &link).unwrap();
            assert!(load_webshell_key_file(&link).is_err());
        }

        // Benign synthetic script-like artifact for candidate key extraction
        let benign_script = r#"
            <?php
            $key = "custom_m3_key";
            $derived = substr(md5("synth_seed_42"), 0, 16);
            $hex = "0123456789abcdef";
            $v = $_POST['cmd_param'];
            ?>
        "#;
        let art = ExtractedArtifact {
            id: 1,
            parent_id: None,
            stream_id: 0,
            source: crate::extract::ArtifactSource::HttpUpload,
            filename: "helper.php".to_string(),
            declared_mime: "text/plain".to_string(),
            detected_mime: "text/plain".to_string(),
            detected_ext: "php".to_string(),
            size: benign_script.len(),
            sha256: String::new(),
            md5: String::new(),
            entropy: 4.0,
            risks: Vec::new(),
            notes: Vec::new(),
            tail_offset: None,
            truncated: false,
            content_retained: true,
            data: benign_script.as_bytes().to_vec(),
        };
        let extracted = extract_candidate_keys_from_artifacts(&[art]);
        assert!(extracted.contains(&"custom_m3_key".to_string()));
        assert!(extracted.contains(&"synth_seed_42".to_string()));
        assert!(extracted.contains(&"0123456789abcdef".to_string()));
        assert!(extracted.contains(&"cmd_param".to_string()));

        // Verify extra_keys enable decrypting a synthetic AES-ECB payload without try_defaults
        let key_digest = hex::encode(Md5::digest(b"custom_m3_key"));
        let mut k16 = [0u8; 16];
        k16.copy_from_slice(&key_digest.as_bytes()[..16]);
        let pt = b"assert|echo('synthetic_ok');";
        let ct = pad_encrypt_ecb_aes(&k16, pt);
        let b64 = base64::engine::general_purpose::STANDARD.encode(ct);
        let cfg = WebshellKeyConfig {
            keys: Vec::new(),
            try_defaults: false,
            try_xor_fallback: false,
        };
        let txns = [mk_post(1, "/u.php", b64.as_bytes(), b"")];
        assert!(analyze_webshells(&txns, &cfg).is_empty());
        let found = analyze_webshells_with_extra_keys(&txns, &cfg, &extracted, None);
        assert_eq!(found.len(), 1);
        assert!(
            found[0]
                .decrypted_request
                .as_deref()
                .unwrap_or("")
                .contains("synthetic_ok")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn decrypt_budget_caps_attempts_and_bytes() {
        let key = *b"e45e329feb5d925b";
        let ct = pad_encrypt_ecb_aes(&key, b"assert|echo('budget');");
        let right = DerivedKey {
            label: "right".to_string(),
            bytes16: Some(key),
            bytes8: None,
        };
        let wrong = DerivedKey {
            label: "wrong".to_string(),
            bytes16: Some([0x11; 16]),
            bytes8: None,
        };

        let zero_attempts = DecryptBudget::new(0, MAX_DECRYPT_CIPHERTEXT_BYTES);
        assert!(
            try_decrypt_ciphertext(
                &ct,
                std::slice::from_ref(&right),
                false,
                &zero_attempts,
                None
            )
            .is_none()
        );

        let too_few_bytes = DecryptBudget::new(16, ct.len() - 1);
        assert!(
            try_decrypt_ciphertext(
                &ct,
                std::slice::from_ref(&right),
                false,
                &too_few_bytes,
                None
            )
            .is_none()
        );

        let enough = DecryptBudget::new(1, ct.len());
        assert!(
            try_decrypt_ciphertext(&ct, std::slice::from_ref(&right), false, &enough, None)
                .is_some_and(|hit| hit.cipher == "AES-128-ECB")
        );

        // Wrong key consumes its AES attempts before the right key can be tried.
        let cut_before_right = DecryptBudget::new(2, ct.len() * 8);
        assert!(
            try_decrypt_ciphertext(
                &ct,
                &[wrong.clone(), right.clone()],
                false,
                &cut_before_right,
                None
            )
            .is_none()
        );
        let reaches_right = DecryptBudget::new(5, ct.len() * 8);
        assert!(
            try_decrypt_ciphertext(&ct, &[wrong, right], false, &reaches_right, None).is_some()
        );
    }

    #[test]
    fn csrf_form_suffix_cannot_bypass_custom_high_entropy() {
        let alphabet =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~!$^*()[]{}:%";
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = Vec::with_capacity(640);
        for _ in 0..640 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            random.push(alphabet[(state as usize) % alphabet.len()]);
        }
        let mut forged = random.clone();
        forged.extend_from_slice(b"&csrf=1");
        let mut forged_txn = mk_post(500, "/shell.php", &forged, b"");
        forged_txn.req_content_type = "application/x-www-form-urlencoded".to_string();
        let findings = analyze_webshells(&[forged_txn], &WebshellKeyConfig::default());
        assert!(
            findings
                .iter()
                .any(|f| f.family == WebshellFamily::CustomHighEntropy),
            "`&csrf=1` suffix must not suppress high-entropy webshell: {findings:?}"
        );

        // A genuinely benign short login form remains exempt.
        let benign_form = mk_post(
            501,
            "/portal.php",
            b"username=alice&password=hunter2&csrf=1",
            b"ok",
        );
        let benign = analyze_webshells(&[benign_form], &WebshellKeyConfig::default());
        assert!(
            benign
                .iter()
                .all(|f| f.family != WebshellFamily::CustomHighEntropy),
            "short benign form must stay exempt: {benign:?}"
        );
    }

    #[test]
    fn raw_tcp_tunnel_scan_filters_non_tcp_before_take_cap() {
        fn push_ipv4_udp(pcap: &mut Vec<u8>, ts: u32, src: [u8; 4], dst: [u8; 4], sport: u16) {
            let total_len = 20u16 + 8 + 1;
            let mut pkt = Vec::with_capacity(total_len as usize);
            pkt.extend_from_slice(&[0x45, 0x00]);
            pkt.extend_from_slice(&total_len.to_be_bytes());
            pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 64, 17, 0x00, 0x00]);
            pkt.extend_from_slice(&src);
            pkt.extend_from_slice(&dst);
            pkt.extend_from_slice(&sport.to_be_bytes());
            pkt.extend_from_slice(&53u16.to_be_bytes());
            pkt.extend_from_slice(&(8u16 + 1).to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes());
            pkt.push(b'x');
            pcap.extend_from_slice(&ts.to_le_bytes());
            pcap.extend_from_slice(&0u32.to_le_bytes());
            pcap.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            pcap.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            pcap.extend_from_slice(&pkt);
        }
        fn push_ipv4_tcp(
            pcap: &mut Vec<u8>,
            ts: u32,
            src: [u8; 4],
            dst: [u8; 4],
            sport: u16,
            dport: u16,
            payload: &[u8],
        ) {
            let total_len = (20 + 20 + payload.len()) as u16;
            let mut pkt = Vec::with_capacity(total_len as usize);
            pkt.extend_from_slice(&[0x45, 0x00]);
            pkt.extend_from_slice(&total_len.to_be_bytes());
            pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 64, 6, 0x00, 0x00]);
            pkt.extend_from_slice(&src);
            pkt.extend_from_slice(&dst);
            pkt.extend_from_slice(&sport.to_be_bytes());
            pkt.extend_from_slice(&dport.to_be_bytes());
            pkt.extend_from_slice(&1u32.to_be_bytes());
            pkt.extend_from_slice(&0u32.to_be_bytes());
            pkt.extend_from_slice(&[0x50, 0x18, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00]);
            pkt.extend_from_slice(payload);
            pcap.extend_from_slice(&ts.to_le_bytes());
            pcap.extend_from_slice(&0u32.to_le_bytes());
            pcap.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            pcap.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            pcap.extend_from_slice(&pkt);
        }

        let mut pcap = Vec::new();
        pcap.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&0i32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        pcap.extend_from_slice(&101u32.to_le_bytes()); // LINKTYPE_RAW
        let udp_count = MAX_TUNNEL_STREAMS + 7;
        for i in 0..udp_count {
            let src = [10, 1, ((i >> 8) & 0xFF) as u8, (i & 0xFF) as u8];
            push_ipv4_udp(&mut pcap, 1 + i as u32, src, [10, 2, 0, 1], 30000);
        }
        push_ipv4_tcp(
            &mut pcap,
            9000,
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            50000,
            1080,
            b"\x05\x02\x00\x02",
        );
        push_ipv4_tcp(
            &mut pcap,
            9001,
            [10, 0, 0, 2],
            [10, 0, 0, 1],
            1080,
            50000,
            b"\x05\x00",
        );

        static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fw_ws_tunnel_cap_{}_{seq}.pcap",
            std::process::id()
        ));
        std::fs::write(&path, &pcap).unwrap();
        let index = index_capture(&path, &ReassemblyConfig::default(), |_| {}).unwrap();
        let found = analyze_proxy_tunnels(&index, &[]);
        let _ = std::fs::remove_file(&path);
        assert!(
            found.iter().any(|t| t.kind == TunnelKind::Socks5),
            "TCP SOCKS5 after >MAX_TUNNEL_STREAMS non-TCP flows must be detected: {found:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn key_file_windows_identity_and_reparse_checks() {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fw_ws_winid_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a.txt");
        let b = dir.join("b.txt");
        std::fs::write(&a, b"key_a\n").unwrap();
        std::fs::write(&b, b"key_b\n").unwrap();

        crate::fs_safe::validate_ancestors_real_dirs(&a, "密钥文件").expect("normal ancestors");
        let keys_a = load_webshell_key_file(&a).expect("regular key file a");
        assert_eq!(keys_a, vec!["key_a".to_string()]);
        let keys_b = load_webshell_key_file(&b).expect("regular key file b");
        assert_eq!(keys_b, vec!["key_b".to_string()]);
        assert!(
            load_webshell_key_file(&dir).is_err(),
            "directory must be rejected as key file"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
