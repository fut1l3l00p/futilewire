//! Artifact extraction (HTTP responses/uploads, FTP transfers, SMTP attachments),
//! content validation, polyglot carving, quarantine, and safe export.

use std::collections::{BTreeSet, HashSet};
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use aho_corasick::AhoCorasick;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::CoreError;
use crate::http::HttpTransaction;
use crate::model::{CaptureIndex, StreamSummary, TransportProto, proto};
use crate::reassembly::{TcpSeqSegment, reassemble_tcp_seq_ordered};

/// Where an extracted artifact originated from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArtifactSource {
    HttpResponse,
    HttpUpload,
    FtpData,
    SmtpAttachment,
    CarvedPolyglot,
    BluetoothObex,
}

/// Risk flags attached to an extracted artifact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArtifactRisk {
    ExtMismatch,
    PolyglotTail,
    EmbeddedMagic,
    Executable,
    HighEntropy,
}

/// One extracted file-like artifact with validation and risk metadata.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtractedArtifact {
    pub id: usize,
    pub parent_id: Option<usize>,
    pub stream_id: u32,
    pub source: ArtifactSource,
    pub filename: String,
    pub declared_mime: String,
    pub detected_mime: String,
    pub detected_ext: String,
    pub size: usize,
    pub sha256: String,
    pub md5: String,
    pub entropy: f32,
    pub risks: Vec<ArtifactRisk>,
    pub notes: Vec<String>,
    pub tail_offset: Option<usize>,
    #[serde(default)]
    pub truncated: bool,
    /// True when the full (or capped) bytes are retained in `data`; false when dropped by global budget (N-20).
    #[serde(default = "default_true")]
    pub content_retained: bool,
    #[serde(skip)]
    pub data: Vec<u8>,
}

fn default_true() -> bool {
    true
}

/// Shannon entropy (bits per byte) of `data`.
pub fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy as f32
}

const IMAGE_END_PATTERNS: &[&[u8]] = &[
    b"\xFF\xD9",          // JPEG EOI
    b"IEND\xaeB\x60\x82", // PNG IEND chunk end
];

const EMBED_MAGIC_PATTERNS: &[&[u8]] = &[
    b"PK\x03\x04",
    b"MZ",
    b"\x7fELF",
    b"Rar!",
    b"7z\xbc\xaf\x27\x1c",
    b"%PDF-",
    b"<?php",
];

// Compile-time constant pattern literals; invalid patterns are impossible.
// 静态 OnceLock 仅使用编译期常量模式初始化，无需动态错误处理。
#[allow(clippy::expect_used)]
fn image_end_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| AhoCorasick::new(IMAGE_END_PATTERNS).expect("valid image end patterns"))
}

// Compile-time constant pattern literals; invalid patterns are impossible.
// 静态 OnceLock 仅使用编译期常量模式初始化，无需动态错误处理。
#[allow(clippy::expect_used)]
fn embed_magic_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasick::new(EMBED_MAGIC_PATTERNS).expect("valid embedded magic patterns")
    })
}

const MAX_EMBED_MAGIC_OFFSETS: usize = 64;
const MAX_CARVED_PER_ARTIFACT: usize = 16;
const MAX_CARVED_TOTAL_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_CARVED_GLOBAL_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_EXTRACTED_ARTIFACTS: usize = 4096;
const MAX_SMTP_ATTACHMENTS_PER_STREAM: usize = 256;
const MAX_FTP_CTRL_PACKETS: usize = 16_384;
const MAX_FTP_TRANSFERS_PER_CONTROL: usize = 256;
const MAX_EXPORT_COLLISIONS: usize = 1000;

use crate::http::{find_subslice, find_subslice_from};

fn hex_sha256(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

fn compute_hashes_and_entropy(data: &[u8]) -> (String, String, f32) {
    use md5::Md5;
    let mut sha = Sha256::new();
    let mut md5 = Md5::new();
    let mut counts = [0u64; 256];
    for chunk in data.chunks(8192) {
        sha.update(chunk);
        md5.update(chunk);
        for &b in chunk {
            counts[b as usize] += 1;
        }
    }
    let entropy = if data.is_empty() {
        0.0f32
    } else {
        let len = data.len() as f64;
        let mut entropy = 0.0f64;
        for &c in &counts {
            if c > 0 {
                let p = c as f64 / len;
                entropy -= p * p.log2();
            }
        }
        entropy as f32
    };
    (
        hex::encode(sha.finalize()),
        hex::encode(md5.finalize()),
        entropy,
    )
}

fn declared_extension(filename: &str) -> Option<String> {
    let base = filename.rsplit(['/', '\\']).next().unwrap_or(filename);
    let (_, ext) = base.rsplit_once('.')?;
    if ext.is_empty() {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

fn normalize_ext(ext: &str) -> &str {
    match ext {
        "jpeg" | "jpe" | "jfif" => "jpg",
        "htm" => "html",
        "tif" => "tiff",
        other => other,
    }
}

fn ext_matches(declared: &str, detected: &str) -> bool {
    normalize_ext(declared) == normalize_ext(detected)
}

fn normalize_mime(mime: &str) -> String {
    mime.split(';')
        .next()
        .unwrap_or(mime)
        .trim()
        .to_ascii_lowercase()
}

fn mime_family(mime: &str) -> String {
    let m = normalize_mime(mime);
    let m = match m.as_str() {
        "image/jpg" | "image/pjpeg" => "image/jpeg",
        "application/x-javascript" | "application/ecmascript" => "text/javascript",
        "application/x-httpd-php" | "text/x-php" => "application/x-httpd-php",
        "application/x-msdos-program" | "application/x-dosexec" => {
            "application/vnd.microsoft.portable-executable"
        }
        other => other,
    };
    m.to_string()
}

fn mime_equivalent(declared: &str, detected: &str) -> bool {
    let d = normalize_mime(declared);
    let t = normalize_mime(detected);
    if d.is_empty() || t.is_empty() {
        return true;
    }
    if d == t {
        return true;
    }
    if d == "application/octet-stream" && t == "application/octet-stream" {
        return true;
    }
    // Generic container/text declarations should not be treated as a mismatch
    // unless the detected type is clearly incompatible.
    if d == "application/octet-stream" {
        return false;
    }
    let df = mime_family(&d);
    let tf = mime_family(&t);
    if df == tf {
        return true;
    }
    // `text/*` declarations may legitimately be served with a charset or as
    // `application/javascript`.
    let dbase = df.split('/').next().unwrap_or("");
    let tbase = tf.split('/').next().unwrap_or("");
    dbase == "text" && tbase == "text"
}

fn detect_real_type(data: &[u8]) -> (Option<&'static str>, Option<&'static str>) {
    if let Some(kind) = infer::get(data) {
        return (Some(kind.mime_type()), Some(kind.extension()));
    }
    let lower_start = data
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|p| &data[p..])
        .unwrap_or(&[]);
    if lower_start.len() >= 5 && lower_start[..5].eq_ignore_ascii_case(b"<?php") {
        return (Some("application/x-httpd-php"), Some("php"));
    }
    if data.starts_with(b"<?") || data.starts_with(b"#!/") {
        return (None, Some("script"));
    }
    (None, None)
}

fn has_pe_header(data: &[u8], off: usize) -> bool {
    if off.checked_add(0x40).is_none_or(|end| end > data.len()) {
        return false;
    }
    let lfanew_pos = off + 0x3c;
    let e_lfanew = u32::from_le_bytes([
        data[lfanew_pos],
        data[lfanew_pos + 1],
        data[lfanew_pos + 2],
        data[lfanew_pos + 3],
    ]) as usize;
    let Some(pe) = off.checked_add(e_lfanew) else {
        return false;
    };
    let Some(pe_end) = pe.checked_add(4) else {
        return false;
    };
    pe_end <= data.len() && &data[pe..pe + 4] == b"PE\0\0"
}

fn zip_internal_local_header_offsets(data: &[u8]) -> HashSet<usize> {
    let mut offsets = HashSet::new();
    if let Some(eocd) = data.windows(4).rposition(|w| w == b"PK\x05\x06")
        && eocd + 22 <= data.len()
    {
        let total_entries = u16::from_le_bytes([data[eocd + 10], data[eocd + 11]]) as usize;
        let cd_size = u32::from_le_bytes([
            data[eocd + 12],
            data[eocd + 13],
            data[eocd + 14],
            data[eocd + 15],
        ]) as usize;
        let cd_off = u32::from_le_bytes([
            data[eocd + 16],
            data[eocd + 17],
            data[eocd + 18],
            data[eocd + 19],
        ]) as usize;
        if total_entries != 0xFFFF
            && cd_off
                .checked_add(cd_size)
                .is_some_and(|end| end <= data.len())
        {
            let cd_end = cd_off + cd_size;
            let mut pos = cd_off;
            let mut parsed = 0usize;
            let mut ok = true;
            while parsed < total_entries {
                if pos.checked_add(46).is_none_or(|end| end > cd_end)
                    || &data[pos..pos + 4] != b"PK\x01\x02"
                {
                    ok = false;
                    break;
                }
                let name_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
                let extra_len = u16::from_le_bytes([data[pos + 30], data[pos + 31]]) as usize;
                let comment_len = u16::from_le_bytes([data[pos + 32], data[pos + 33]]) as usize;
                let local_off = u32::from_le_bytes([
                    data[pos + 42],
                    data[pos + 43],
                    data[pos + 44],
                    data[pos + 45],
                ]) as usize;
                let Some(entry_len) = 46usize
                    .checked_add(name_len)
                    .and_then(|v| v.checked_add(extra_len))
                    .and_then(|v| v.checked_add(comment_len))
                else {
                    ok = false;
                    break;
                };
                if pos.checked_add(entry_len).is_none_or(|end| end > cd_end) {
                    ok = false;
                    break;
                }
                if local_off.checked_add(4).is_none_or(|end| end > data.len())
                    || &data[local_off..local_off + 4] != b"PK\x03\x04"
                {
                    ok = false;
                    break;
                }
                offsets.insert(local_off);
                pos += entry_len;
                parsed += 1;
            }
            if ok && parsed == total_entries {
                return offsets;
            }
            offsets.clear();
        }
    }
    // Fallback: walk the local file header chain.
    let mut pos = 0usize;
    while pos + 30 <= data.len() && &data[pos..pos + 4] == b"PK\x03\x04" {
        offsets.insert(pos);
        let flags = u16::from_le_bytes([data[pos + 6], data[pos + 7]]);
        let comp_size = u32::from_le_bytes([
            data[pos + 18],
            data[pos + 19],
            data[pos + 20],
            data[pos + 21],
        ]) as usize;
        let name_len = u16::from_le_bytes([data[pos + 26], data[pos + 27]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
        let Some(data_start) = pos
            .checked_add(30)
            .and_then(|v| v.checked_add(name_len))
            .and_then(|v| v.checked_add(extra_len))
            .filter(|&v| v <= data.len())
        else {
            break;
        };
        if comp_size > 0 {
            match data_start.checked_add(comp_size) {
                Some(next) if next > pos && next <= data.len() => pos = next,
                _ => break,
            }
        } else if flags & 0x08 != 0 {
            let mut next = None;
            let mut i = data_start;
            while i + 4 <= data.len() {
                if &data[i..i + 4] == b"PK\x03\x04" {
                    next = Some(i);
                    break;
                }
                i += 1;
            }
            match next {
                Some(n) if n > pos => pos = n,
                _ => break,
            }
        } else {
            if data_start <= pos {
                break;
            }
            pos = data_start;
        }
    }
    offsets
}

fn is_php_source(filename: &str, declared_mime: &str, data: &[u8]) -> bool {
    let ext = filename
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(
        ext.as_str(),
        "php" | "phtml" | "php3" | "php4" | "php5" | "php7" | "phps" | "inc"
    ) {
        return true;
    }
    if declared_mime.to_ascii_lowercase().contains("php") {
        return true;
    }
    let trimmed = data
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &data[i..])
        .unwrap_or(&[]);
    trimmed.starts_with(b"<?php")
}

fn embedded_magic_offsets(data: &[u8], skip_php_tags: bool) -> Vec<usize> {
    let zip_local_offsets = if data.starts_with(b"PK\x03\x04") {
        zip_internal_local_header_offsets(data)
    } else {
        HashSet::new()
    };
    let mut offsets = Vec::new();
    for m in embed_magic_ac().find_iter(data) {
        let start = m.start();
        if start == 0 || offsets.contains(&start) {
            continue;
        }
        if zip_local_offsets.contains(&start) {
            continue;
        }
        let pat = m.pattern().as_usize();
        // Two-byte "MZ" is only a valid embedded executable if it points to
        // a real PE header.
        if pat == 1 && !has_pe_header(data, start) {
            continue;
        }
        // Multiple `<?php` blocks inside a legitimate PHP file are not embedded
        // second-layer magics (N-08).
        if pat == 6 && skip_php_tags {
            continue;
        }
        offsets.push(start);
        if offsets.len() >= MAX_EMBED_MAGIC_OFFSETS {
            break;
        }
    }
    offsets.sort_unstable();
    offsets
}

fn image_tail_offset(data: &[u8], detected_ext: &str) -> Option<usize> {
    let gif_hint = data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a");
    let is_gif =
        detected_ext == "gif" || (gif_hint && !matches!(detected_ext, "jpg" | "jpeg" | "png"));
    let end = if is_gif {
        crate::http::find_gif_trailer_end(data)?
    } else if matches!(detected_ext, "jpg" | "jpeg")
        || (detected_ext != "png" && data.starts_with(&[0xFF, 0xD8]))
    {
        crate::http::find_jpeg_eoi_end(data)?
    } else {
        let kind = match detected_ext {
            "png" => 1usize,
            _ => {
                if data.starts_with(b"\x89PNG\r\n\x1a\n") {
                    1
                } else {
                    return None;
                }
            }
        };
        let mut end: Option<usize> = None;
        for m in image_end_ac().find_iter(data) {
            if m.pattern().as_usize() == kind {
                end = Some(m.end());
            }
        }
        end?
    };
    let tail = &data[end..];
    if tail.len() >= 4 && tail.iter().any(|b| *b != 0 && !b.is_ascii_whitespace()) {
        Some(end)
    } else {
        None
    }
}

fn looks_like_executable(data: &[u8], detected_mime: &str) -> bool {
    let m = detected_mime.to_ascii_lowercase();
    if m.contains("executable")
        || m.contains("dosexec")
        || m.contains("msdownload")
        || m.contains("x-sharedlib")
        || m.contains("x-object")
        || m.contains("x-mach-binary")
    {
        return true;
    }
    data.starts_with(b"MZ")
        || data.starts_with(b"\x7fELF")
        || data.starts_with(&[0xFE, 0xED, 0xFA, 0xCE])
        || data.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
        || data.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
        || data.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
        || data.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
}

struct Analysis {
    detected_mime: String,
    detected_ext: String,
    entropy: f32,
    sha256: String,
    md5: String,
    risks: Vec<ArtifactRisk>,
    notes: Vec<String>,
    tail_offset: Option<usize>,
}

fn analyze_file(filename: &str, declared_mime: &str, data: &[u8]) -> Analysis {
    let (det_mime, det_ext) = detect_real_type(data);
    let detected_mime = det_mime.unwrap_or("").to_string();
    let detected_ext = det_ext.unwrap_or("").to_string();
    let mut risks = Vec::new();
    let mut notes = Vec::new();

    if !detected_mime.is_empty() {
        notes.push(format!(
            "infer 识别真实类型：{detected_mime} (.{detected_ext})"
        ));
    }

    let declared_ext = declared_extension(filename);
    let mut mismatch = false;
    if let (Some(dext), Some(actual)) = (declared_ext.as_deref(), det_ext)
        && !ext_matches(dext, actual)
    {
        mismatch = true;
        notes.push(format!("声明后缀 .{dext} 与实际识别后缀 .{actual} 不一致"));
    }
    let dm = normalize_mime(declared_mime);
    if !dm.is_empty()
        && dm != "application/octet-stream"
        && det_mime.is_some()
        && !mime_equivalent(&dm, &detected_mime)
    {
        mismatch = true;
        notes.push(format!(
            "声明 MIME {dm} 与实际识别类型 {detected_mime} 不一致"
        ));
    }
    if mismatch {
        risks.push(ArtifactRisk::ExtMismatch);
    }

    let tail_offset = image_tail_offset(data, &detected_ext);
    if let Some(off) = tail_offset {
        risks.push(ArtifactRisk::PolyglotTail);
        notes.push(format!("图片结束标记之后发现尾随夹带数据（偏移 {off}）"));
    }

    let embedded = embedded_magic_offsets(data, is_php_source(filename, declared_mime, data));
    if let Some(first) = embedded.first().copied() {
        risks.push(ArtifactRisk::EmbeddedMagic);
        notes.push(format!(
            "内容中内嵌第二层魔数（首个偏移 {first}，共 {} 处）",
            embedded.len()
        ));
    }

    if looks_like_executable(data, &detected_mime) {
        risks.push(ArtifactRisk::Executable);
        notes.push("判定为可执行格式".to_string());
    }

    let (sha256, md5, entropy) = compute_hashes_and_entropy(data);
    if entropy > 7.4 && data.len() >= 256 {
        risks.push(ArtifactRisk::HighEntropy);
        notes.push(format!("高熵内容：{entropy:.3} bits/byte"));
    }

    Analysis {
        detected_mime,
        detected_ext,
        entropy,
        sha256,
        md5,
        risks,
        notes,
        tail_offset,
    }
}

const MAX_ARTIFACT_FILENAME_CHARS: usize = 255;

fn limit_artifact_filename(name: String) -> String {
    if name.chars().count() <= MAX_ARTIFACT_FILENAME_CHARS {
        name
    } else {
        truncate_filename(&name, MAX_ARTIFACT_FILENAME_CHARS)
    }
}

#[allow(clippy::too_many_arguments)]
fn build_artifact(
    id: usize,
    parent_id: Option<usize>,
    stream_id: u32,
    source: ArtifactSource,
    filename: String,
    declared_mime: String,
    data: &[u8],
    max_file_bytes: usize,
) -> ExtractedArtifact {
    let filename = limit_artifact_filename(filename);
    let truncated = data.len() > max_file_bytes;
    let take = data.len().min(max_file_bytes);
    let bytes = data[..take].to_vec();
    let analysis = analyze_file(&filename, &declared_mime, &bytes);
    ExtractedArtifact {
        id,
        parent_id,
        stream_id,
        source,
        filename,
        declared_mime,
        detected_mime: analysis.detected_mime,
        detected_ext: analysis.detected_ext,
        size: bytes.len(),
        sha256: analysis.sha256,
        md5: analysis.md5,
        entropy: analysis.entropy,
        risks: analysis.risks,
        notes: analysis.notes,
        tail_offset: analysis.tail_offset,
        truncated,
        content_retained: true,
        data: bytes,
    }
}

const MAX_DROPPED_PLACEHOLDERS: usize = 8;

struct ArtifactBudget {
    remaining: usize,
    built: usize,
    max_artifacts: usize,
    dropped_placeholders: usize,
    temp_reserved: usize,
}

impl ArtifactBudget {
    fn new(remaining: usize) -> Self {
        Self {
            remaining,
            built: 0,
            max_artifacts: MAX_EXTRACTED_ARTIFACTS,
            dropped_placeholders: 0,
            temp_reserved: 0,
        }
    }

    fn can_push(&self) -> bool {
        self.built < self.max_artifacts
    }

    fn can_record_dropped(&self) -> bool {
        self.can_push() && self.dropped_placeholders < MAX_DROPPED_PLACEHOLDERS
    }

    /// Reserve `bytes` of temporary extraction buffer against the global budget.
    /// Returns the reserved amount to pass back to [`Self::release_temp`].
    fn reserve_temp(&mut self, bytes: usize) -> usize {
        self.temp_reserved = self.temp_reserved.saturating_add(bytes);
        bytes
    }

    fn release_temp(&mut self, reserved: usize) {
        self.temp_reserved = self.temp_reserved.saturating_sub(reserved);
    }

    fn available_retained(&self) -> usize {
        self.remaining.saturating_sub(self.temp_reserved)
    }

    #[allow(clippy::too_many_arguments)]
    fn placeholder(
        &mut self,
        id: usize,
        parent_id: Option<usize>,
        stream_id: u32,
        source: ArtifactSource,
        filename: String,
        declared_mime: String,
        take: usize,
    ) -> Option<ExtractedArtifact> {
        if self.dropped_placeholders >= MAX_DROPPED_PLACEHOLDERS {
            return None;
        }
        self.dropped_placeholders += 1;
        Some(ExtractedArtifact {
            id,
            parent_id,
            stream_id,
            source,
            filename,
            declared_mime,
            detected_mime: "application/octet-stream".to_string(),
            detected_ext: "bin".to_string(),
            size: take,
            sha256: String::new(),
            md5: String::new(),
            entropy: 0.0,
            risks: Vec::new(),
            notes: vec!["全局内存预算不足，已跳过正文保留与深度内容分析".to_string()],
            tail_offset: None,
            truncated: true,
            content_retained: false,
            data: Vec::new(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        &mut self,
        id: usize,
        parent_id: Option<usize>,
        stream_id: u32,
        source: ArtifactSource,
        filename: String,
        declared_mime: String,
        data: &[u8],
        max_file_bytes: usize,
    ) -> Option<ExtractedArtifact> {
        if !self.can_push() {
            return None;
        }
        let filename = limit_artifact_filename(filename);
        self.built += 1;
        let truncated_by_cap = data.len() > max_file_bytes;
        let take = data.len().min(max_file_bytes);
        let content_retained = take <= self.available_retained();
        if !content_retained {
            return self.placeholder(
                id,
                parent_id,
                stream_id,
                source,
                filename,
                declared_mime,
                take,
            );
        }
        let slice = &data[..take];
        let analysis = analyze_file(&filename, &declared_mime, slice);
        self.remaining -= take;
        Some(ExtractedArtifact {
            id,
            parent_id,
            stream_id,
            source,
            filename,
            declared_mime,
            detected_mime: analysis.detected_mime,
            detected_ext: analysis.detected_ext,
            size: take,
            sha256: analysis.sha256,
            md5: analysis.md5,
            entropy: analysis.entropy,
            risks: analysis.risks,
            notes: analysis.notes,
            tail_offset: analysis.tail_offset,
            truncated: truncated_by_cap,
            content_retained: true,
            data: slice.to_vec(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn build_owned(
        &mut self,
        id: usize,
        parent_id: Option<usize>,
        stream_id: u32,
        source: ArtifactSource,
        filename: String,
        declared_mime: String,
        mut data: Vec<u8>,
        max_file_bytes: usize,
    ) -> Option<ExtractedArtifact> {
        if !self.can_push() {
            return None;
        }
        let filename = limit_artifact_filename(filename);
        self.built += 1;
        let truncated_by_cap = data.len() > max_file_bytes;
        if truncated_by_cap {
            data.truncate(max_file_bytes);
        }
        let take = data.len();
        let content_retained = take <= self.available_retained();
        if !content_retained {
            return self.placeholder(
                id,
                parent_id,
                stream_id,
                source,
                filename,
                declared_mime,
                take,
            );
        }
        let analysis = analyze_file(&filename, &declared_mime, &data);
        self.remaining -= take;
        Some(ExtractedArtifact {
            id,
            parent_id,
            stream_id,
            source,
            filename,
            declared_mime,
            detected_mime: analysis.detected_mime,
            detected_ext: analysis.detected_ext,
            size: take,
            sha256: analysis.sha256,
            md5: analysis.md5,
            entropy: analysis.entropy,
            risks: analysis.risks,
            notes: analysis.notes,
            tail_offset: analysis.tail_offset,
            truncated: truncated_by_cap,
            content_retained: true,
            data,
        })
    }
}

/// Hard cap enforced directly by [`build_obex_artifact`] so direct callers cannot allocate unbounded artifact bodies.
pub const MAX_OBEX_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;

/// Build an artifact for a file transferred over a Bluetooth OBEX stream.
/// Reuses the same validation, hashing, entropy, and risk analysis pipeline as
/// HTTP/FTP/SMTP artifacts and enforces [`MAX_OBEX_ARTIFACT_BYTES`] internally.
pub fn build_obex_artifact(
    id: usize,
    stream_id: u32,
    filename: String,
    declared_mime: String,
    mut data: Vec<u8>,
    mut truncated: bool,
) -> ExtractedArtifact {
    if data.len() > MAX_OBEX_ARTIFACT_BYTES {
        data.truncate(MAX_OBEX_ARTIFACT_BYTES);
        truncated = true;
    }
    let filename = limit_artifact_filename(filename);
    let analysis = analyze_file(&filename, &declared_mime, &data);
    let size = data.len();
    ExtractedArtifact {
        id,
        parent_id: None,
        stream_id,
        source: ArtifactSource::BluetoothObex,
        filename,
        declared_mime,
        detected_mime: analysis.detected_mime,
        detected_ext: analysis.detected_ext,
        size,
        sha256: analysis.sha256,
        md5: analysis.md5,
        entropy: analysis.entropy,
        risks: analysis.risks,
        notes: analysis.notes,
        tail_offset: analysis.tail_offset,
        truncated,
        content_retained: true,
        data,
    }
}

fn guess_response_filename(txn: &HttpTransaction, id: usize) -> String {
    if let Some(name) = &txn.resp_filename {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let path = txn.path.trim_end_matches('/');
    let last = path.rsplit('/').next().unwrap_or("");
    if last.is_empty() {
        format!("http_{}_{}.bin", txn.stream_id, id)
    } else {
        last.to_string()
    }
}

fn has_suspicious_body_shape(body: &[u8]) -> bool {
    if body.is_empty() {
        return false;
    }
    let (_, ext) = detect_real_type(body);
    if let Some(ext) = ext
        && image_tail_offset(body, ext).is_some()
    {
        return true;
    }
    !embedded_magic_offsets(body, is_php_source("", "", body)).is_empty()
}

fn is_binary_declared_mime(content_type: &str) -> bool {
    let ct = content_type
        .split(';')
        .next()
        .unwrap_or(content_type)
        .trim()
        .to_ascii_lowercase();
    ct == "application/octet-stream"
        || ct == "binary/octet-stream"
        || ct == "application/pdf"
        || ct == "application/zip"
        || ct == "application/x-zip-compressed"
        || ct == "application/x-rar-compressed"
        || ct == "application/x-7z-compressed"
        || ct.starts_with("image/")
        || ct.starts_with("audio/")
        || ct.starts_with("video/")
}

fn should_keep_http_response(txn: &HttpTransaction) -> bool {
    let body = &txn.resp_body;
    if body.is_empty() {
        return false;
    }
    if let Some(kind) = infer::get(body) {
        let mime = kind.mime_type();
        let is_textual = mime.starts_with("text/")
            || mime.contains("html")
            || mime.contains("json")
            || mime.contains("xml")
            || mime == "application/javascript";
        if !is_textual {
            return true;
        }
    }
    if txn
        .resp_filename
        .as_ref()
        .is_some_and(|f| !f.trim().is_empty())
    {
        return true;
    }
    if is_binary_declared_mime(&txn.content_type) {
        return true;
    }
    // Keep standalone PHP source responses (e.g. `GET /shell` with `text/plain`)
    // as normal extractable artifacts without flagging secondary `<?php` tags as EmbeddedMagic (R-05).
    if starts_with_php_tag(body) {
        return true;
    }
    txn.spoof_exempt || has_suspicious_body_shape(body)
}

fn starts_with_php_tag(data: &[u8]) -> bool {
    let trimmed = data
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &data[i..])
        .unwrap_or(&[]);
    trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case(b"<?php")
}

fn extract_http(
    index: &CaptureIndex,
    txns: &[HttpTransaction],
    max_file_bytes: usize,
    budget: &mut ArtifactBudget,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Vec<ExtractedArtifact> {
    let mut out = Vec::new();
    for txn in txns {
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            break;
        }
        if !budget.can_push() || (budget.remaining == 0 && !budget.can_record_dropped()) {
            break;
        }
        if should_keep_http_response(txn) {
            let id = out.len();
            let filename = guess_response_filename(txn, id);
            let Some(mut artifact) = budget.build(
                id,
                None,
                txn.stream_id,
                ArtifactSource::HttpResponse,
                filename,
                txn.content_type.clone(),
                &txn.resp_body,
                max_file_bytes,
            ) else {
                break;
            };
            if txn.resp_body_truncated {
                artifact.truncated = true;
            }
            out.push(artifact);
        }
        for upload in &txn.uploads {
            if !budget.can_push() || (budget.remaining == 0 && !budget.can_record_dropped()) {
                break;
            }
            let id = out.len();
            let filename = if upload.filename.trim().is_empty() {
                format!("upload_{id}.bin")
            } else {
                upload.filename.clone()
            };
            let Some(mut artifact) = budget.build(
                id,
                None,
                txn.stream_id,
                ArtifactSource::HttpUpload,
                filename,
                upload.content_type.clone(),
                &upload.data,
                max_file_bytes,
            ) else {
                break;
            };
            if txn.req_body_truncated {
                artifact.truncated = true;
            }
            out.push(artifact);
        }
    }
    let _ = index;
    out
}

fn parse_passive_227(line: &str) -> Option<u16> {
    if !line.trim_start().starts_with("227") {
        return None;
    }
    let start = line.find('(')?;
    let end = line[start + 1..].find(')')? + start + 1;
    let inner = &line[start + 1..end];
    let nums: Vec<u32> = inner
        .split(',')
        .filter_map(|p| p.trim().parse::<u32>().ok())
        .collect();
    if nums.len() < 2 {
        return None;
    }
    let p1 = nums[nums.len() - 2];
    let p2 = nums[nums.len() - 1];
    if p1 > 255 || p2 > 255 {
        return None;
    }
    Some((p1 * 256 + p2) as u16)
}

fn parse_epsv_229(line: &str) -> Option<u16> {
    if !line.trim_start().starts_with("229") {
        return None;
    }
    let start = line.find("|||")? + 3;
    let end = line[start..].find('|')? + start;
    line[start..end].trim().parse::<u16>().ok()
}

fn parse_port_command(line: &str) -> Option<u16> {
    let trimmed = line.trim();
    let mut parts = trimmed.splitn(2, |c: char| c.is_ascii_whitespace());
    let verb = parts.next()?;
    if !verb.eq_ignore_ascii_case("PORT") {
        return None;
    }
    let rest = parts.next()?.trim();
    let nums: Vec<u32> = rest
        .split(',')
        .filter_map(|p| p.trim().parse::<u32>().ok())
        .collect();
    if nums.len() < 2 {
        return None;
    }
    let p1 = nums[nums.len() - 2];
    let p2 = nums[nums.len() - 1];
    if p1 > 255 || p2 > 255 {
        return None;
    }
    Some((p1 * 256 + p2) as u16)
}

fn parse_eprt_command(line: &str) -> Option<u16> {
    let trimmed = line.trim();
    let mut parts = trimmed.splitn(2, |c: char| c.is_ascii_whitespace());
    let verb = parts.next()?;
    if !verb.eq_ignore_ascii_case("EPRT") {
        return None;
    }
    let rest = parts.next()?.trim();
    let delim = rest.chars().next()?;
    let mut fields = rest.split(delim);
    fields.next()?; // empty field before the opening delimiter
    let _proto = fields.next()?;
    let _addr = fields.next()?;
    let port = fields.next()?.trim().parse::<u16>().ok()?;
    if port == 0 { None } else { Some(port) }
}

fn stream_is_ftp(index: &CaptureIndex, stream: &StreamSummary) -> bool {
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

/// Linear-time O(N + M) ASCII case-insensitive substring search (KMP).
fn find_subslice_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    let m = needle_lower.len();
    if m == 0 || m > haystack.len() {
        return None;
    }
    if m == 1 {
        let b = needle_lower[0];
        return haystack.iter().position(|x| x.to_ascii_lowercase() == b);
    }
    let mut lps = vec![0usize; m];
    let mut len = 0usize;
    let mut i = 1usize;
    while i < m {
        if needle_lower[i] == needle_lower[len] {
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
        if haystack[hi].to_ascii_lowercase() == needle_lower[ni] {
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

fn unstuff_smtp_dots(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut at_line_start = true;
    let mut i = 0usize;
    while i < raw.len() {
        if at_line_start && raw[i] == b'.' && raw.get(i + 1) == Some(&b'.') {
            out.push(b'.');
            i += 2;
            at_line_start = false;
            continue;
        }
        let b = raw[i];
        out.push(b);
        at_line_start = b == b'\n';
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(10 + b - b'a'),
        b'A'..=b'F' => Some(10 + b - b'A'),
        _ => None,
    }
}

fn decode_quoted_printable(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'=' {
            let mut j = i + 1;
            while j < raw.len() && matches!(raw[j], b' ' | b'\t') {
                j += 1;
            }
            if raw.get(j) == Some(&b'\r') && raw.get(j + 1) == Some(&b'\n') {
                i = j + 2;
                continue;
            }
            if raw.get(j) == Some(&b'\n') {
                i = j + 1;
                continue;
            }
            if let (Some(hi), Some(lo)) = (
                raw.get(i + 1).and_then(|&b| hex_val(b)),
                raw.get(i + 2).and_then(|&b| hex_val(b)),
            ) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

const MAX_FTP_CTRL_BYTES: usize = 2 * 1024 * 1024;

struct FtpCtrlSeg {
    seq: Option<u32>,
    pkt_idx: u32,
    data: Vec<u8>,
}

/// Reassemble one direction of an FTP control stream via the shared TCP
/// sequence-ordered reassembler and return `(line_start_pkt_idx, line)` pairs
/// in strict sequence order.
fn assemble_ftp_control_lines(segments: &[FtpCtrlSeg]) -> Vec<(u32, String)> {
    if segments.is_empty() {
        return Vec::new();
    }
    let refs: Vec<TcpSeqSegment<'_>> = segments
        .iter()
        .map(|seg| TcpSeqSegment {
            seq: seg.seq,
            pkt_idx: seg.pkt_idx,
            data: &seg.data,
        })
        .collect();
    let chunks = reassemble_tcp_seq_ordered(&refs, MAX_FTP_CTRL_BYTES);
    let lookup_pkt = |offsets: &[(usize, u32)], byte_pos: usize| -> u32 {
        match offsets.binary_search_by_key(&byte_pos, |(off, _)| *off) {
            Ok(i) => offsets[i].1,
            Err(0) => offsets.first().map(|(_, p)| *p).unwrap_or(0),
            Err(i) => offsets[i - 1].1,
        }
    };

    let mut lines = Vec::new();
    let chunk_count = chunks.len();
    for (chunk_idx, chunk) in chunks.into_iter().enumerate() {
        let bytes = chunk.data;
        let offsets = chunk.offsets;
        let is_last_chunk = chunk_idx + 1 == chunk_count;
        let mut start = 0usize;
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'\n' {
                let mut end = i;
                if end > start && bytes[end - 1] == b'\r' {
                    end -= 1;
                }
                let pkt = lookup_pkt(&offsets, start);
                lines.push((
                    pkt,
                    String::from_utf8_lossy(&bytes[start..end]).into_owned(),
                ));
                start = i + 1;
            }
        }
        // Only flush an unterminated trailing line for the final EOF chunk;
        // gap-terminated chunks may end mid-command (L4-02).
        if is_last_chunk && start < bytes.len() {
            let mut end = bytes.len();
            if end > start && bytes[end - 1] == b'\r' {
                end -= 1;
            }
            let pkt = lookup_pkt(&offsets, start);
            lines.push((
                pkt,
                String::from_utf8_lossy(&bytes[start..end]).into_owned(),
            ));
        }
    }
    lines
}

enum PendingFtpCmd {
    List {
        cmd_pkt: u32,
    },
    Transfer {
        is_retr: bool,
        filename: String,
        cmd_pkt: u32,
    },
}

/// Diagnostics returned alongside extracted artifacts so callers can report I/O errors or cancellation.
#[derive(Clone, Debug, Default)]
pub struct ExtractDiagnostics {
    pub cancelled: bool,
    pub read_errors: u64,
    pub open_error: Option<String>,
    pub truncated: bool,
}

fn normalized_ip_pair(
    a: std::net::IpAddr,
    b: std::net::IpAddr,
) -> (std::net::IpAddr, std::net::IpAddr) {
    if a <= b { (a, b) } else { (b, a) }
}

fn build_ftp_stream_port_index(
    index: &CaptureIndex,
) -> std::collections::HashMap<(std::net::IpAddr, std::net::IpAddr, u16), Vec<u32>> {
    let mut map: std::collections::HashMap<(std::net::IpAddr, std::net::IpAddr, u16), Vec<u32>> =
        std::collections::HashMap::new();
    for s in &index.streams {
        if s.proto != TransportProto::Tcp {
            continue;
        }
        let pair = normalized_ip_pair(s.src_ip, s.dst_ip);
        map.entry((pair.0, pair.1, s.src_port))
            .or_default()
            .push(s.id);
        if s.dst_port != s.src_port {
            map.entry((pair.0, pair.1, s.dst_port))
                .or_default()
                .push(s.id);
        }
    }
    map
}

fn find_closest_ftp_stream<'a>(
    index: &'a CaptureIndex,
    port_index: &std::collections::HashMap<(std::net::IpAddr, std::net::IpAddr, u16), Vec<u32>>,
    consumed_streams: &BTreeSet<u32>,
    control: &StreamSummary,
    port: u16,
    cmd_pkt: u32,
) -> Option<&'a StreamSummary> {
    let pair = normalized_ip_pair(control.src_ip, control.dst_ip);
    let ids = port_index.get(&(pair.0, pair.1, port))?;
    ids.iter()
        .filter(|id| **id != control.id && !consumed_streams.contains(id))
        .filter_map(|&id| index.streams.get(id as usize))
        .min_by_key(|s| {
            if s.first_pkt >= cmd_pkt {
                (0u8, s.first_pkt - cmd_pkt)
            } else {
                (1u8, cmd_pkt - s.first_pkt)
            }
        })
}

fn extract_ftp(
    index: &CaptureIndex,
    file: &mut std::fs::File,
    scratch: &mut Vec<u8>,
    max_file_bytes: usize,
    budget: &mut ArtifactBudget,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    diag: &mut ExtractDiagnostics,
) -> Vec<ExtractedArtifact> {
    let mut out = Vec::new();
    if !budget.can_push() || budget.remaining == 0 {
        return out;
    }
    let has_ftp_stream = index.streams.iter().any(|s| stream_is_ftp(index, s));
    if !has_ftp_stream {
        return out;
    }
    let port_index = build_ftp_stream_port_index(index);
    let mut consumed_streams: BTreeSet<u32> = BTreeSet::new();

    for control in &index.streams {
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            diag.cancelled = true;
            break;
        }
        if !budget.can_push() || budget.remaining == 0 {
            break;
        }
        if !stream_is_ftp(index, control) {
            continue;
        }
        let pkt_indices = index.packets_for_stream(control.id);

        let mut pending_data_port: Option<u16> = None;
        let mut waiting_cmds: std::collections::VecDeque<PendingFtpCmd> =
            std::collections::VecDeque::new();
        let mut transfers: Vec<(bool, String, u16, u32)> = Vec::new();
        let mut pending_dir_cmd = false;
        let mut seen_list_data_ports: Vec<(u16, u32)> = Vec::new();
        let mut server_ip: Option<std::net::IpAddr> = if control.dst_port == 21 {
            Some(control.dst_ip)
        } else if control.src_port == 21 {
            Some(control.src_ip)
        } else {
            None
        };
        const MAX_FTP_CTRL_SEGS: usize = 8192;
        let mut a2b_segs: Vec<FtpCtrlSeg> = Vec::new();
        let mut b2a_segs: Vec<FtpCtrlSeg> = Vec::new();
        let mut ctrl_bytes_used = 0usize;

        for (ctrl_pkts_scanned, &pkt_idx) in pkt_indices.iter().enumerate() {
            if ctrl_pkts_scanned >= MAX_FTP_CTRL_PACKETS
                || a2b_segs.len() + b2a_segs.len() >= MAX_FTP_CTRL_SEGS
                || ctrl_bytes_used >= MAX_FTP_CTRL_BYTES
            {
                diag.truncated = true;
                break;
            }
            if (ctrl_pkts_scanned & 63) == 0
                && cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed))
            {
                diag.cancelled = true;
                return out;
            }
            let rec = match index.packets.get(pkt_idx as usize) {
                Some(r) => r,
                None => continue,
            };
            // Skip obviously empty header-only Ethernet/IPv4/TCP frames without disk I/O.
            if rec.caplen == 0 {
                continue;
            }
            let bytes = match index.read_packet_bytes_from(file, pkt_idx as usize) {
                Ok(b) => b,
                Err(_) => {
                    diag.read_errors = diag.read_errors.saturating_add(1);
                    diag.truncated = true;
                    continue;
                }
            };
            let mut parsed = crate::protocols::parse_packet(&bytes, rec.link_type);
            let payload_buf;
            let payload: &[u8] =
                if let Some((proto_num, full)) = index.reassembled_frags.get(&pkt_idx) {
                    crate::protocols::reparse_reassembled(&mut parsed, *proto_num, full);
                    payload_buf = full;
                    payload_buf.get(parsed.l4_payload_offset..).unwrap_or(&[])
                } else {
                    parsed.l4_payload(&bytes)
                };
            if payload.is_empty() {
                continue;
            }
            let room = MAX_FTP_CTRL_BYTES.saturating_sub(ctrl_bytes_used);
            if room == 0 {
                diag.truncated = true;
                break;
            }
            let take = payload.len().min(room);
            ctrl_bytes_used = ctrl_bytes_used.saturating_add(take);
            let is_b2a = index.packet_is_b2a_fast(pkt_idx as usize);
            let seg = FtpCtrlSeg {
                seq: parsed.tcp_seq,
                pkt_idx,
                data: payload[..take].to_vec(),
            };
            if is_b2a {
                b2a_segs.push(seg);
            } else {
                a2b_segs.push(seg);
            }
        }

        let a2b_lines = assemble_ftp_control_lines(&a2b_segs);
        let b2a_lines = assemble_ftp_control_lines(&b2a_segs);

        let mut ia = 0usize;
        let mut ib = 0usize;
        let mut ordered_lines: Vec<(bool, u32, &str)> =
            Vec::with_capacity(a2b_lines.len() + b2a_lines.len());
        while ia < a2b_lines.len() || ib < b2a_lines.len() {
            let take_b = match (a2b_lines.get(ia), b2a_lines.get(ib)) {
                (Some((pa, _)), Some((pb, _))) => pb < pa,
                (None, Some(_)) => true,
                _ => false,
            };
            if take_b {
                let (pkt_idx, line) = &b2a_lines[ib];
                ordered_lines.push((true, *pkt_idx, line.as_str()));
                ib += 1;
            } else {
                let (pkt_idx, line) = &a2b_lines[ia];
                ordered_lines.push((false, *pkt_idx, line.as_str()));
                ia += 1;
            }
        }

        for (is_b2a, pkt_idx, line) in ordered_lines {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let pkt_src_ip = if is_b2a {
                control.dst_ip
            } else {
                control.src_ip
            };
            let is_reply_line = trimmed.len() >= 3
                && trimmed.as_bytes()[..3].iter().all(u8::is_ascii_digit)
                && matches!(trimmed.as_bytes().get(3), None | Some(b' ') | Some(b'-'));
            if is_reply_line && server_ip.is_none() {
                server_ip = Some(pkt_src_ip);
            }
            let is_from_server = server_ip == Some(pkt_src_ip) || is_reply_line;
            if is_from_server {
                if let Some(p) = parse_passive_227(trimmed).or_else(|| parse_epsv_229(trimmed)) {
                    match waiting_cmds.pop_front() {
                        Some(PendingFtpCmd::Transfer {
                            is_retr,
                            filename,
                            cmd_pkt,
                        }) => {
                            if transfers.len() < MAX_FTP_TRANSFERS_PER_CONTROL {
                                transfers.push((is_retr, filename, p, cmd_pkt));
                            } else {
                                diag.truncated = true;
                            }
                        }
                        Some(PendingFtpCmd::List { cmd_pkt }) => {
                            if seen_list_data_ports.len() < MAX_FTP_TRANSFERS_PER_CONTROL {
                                seen_list_data_ports.push((p, cmd_pkt));
                            } else {
                                diag.truncated = true;
                            }
                        }
                        None => pending_data_port = Some(p),
                    }
                    continue;
                }
                if pending_dir_cmd && trimmed.starts_with("226") {
                    pending_dir_cmd = false;
                }
                continue;
            }

            if let Some(p) = parse_port_command(trimmed).or_else(|| parse_eprt_command(trimmed)) {
                match waiting_cmds.pop_front() {
                    Some(PendingFtpCmd::Transfer {
                        is_retr,
                        filename,
                        cmd_pkt,
                    }) => {
                        if transfers.len() < MAX_FTP_TRANSFERS_PER_CONTROL {
                            transfers.push((is_retr, filename, p, cmd_pkt));
                        } else {
                            diag.truncated = true;
                        }
                    }
                    Some(PendingFtpCmd::List { cmd_pkt }) => {
                        if seen_list_data_ports.len() < MAX_FTP_TRANSFERS_PER_CONTROL {
                            seen_list_data_ports.push((p, cmd_pkt));
                        } else {
                            diag.truncated = true;
                        }
                    }
                    None => pending_data_port = Some(p),
                }
                continue;
            }
            let upper = trimmed.to_ascii_uppercase();
            if upper == "LIST"
                || upper.starts_with("LIST ")
                || upper == "NLST"
                || upper.starts_with("NLST ")
                || upper == "MLSD"
                || upper.starts_with("MLSD ")
            {
                if let Some(p) = pending_data_port.take() {
                    if seen_list_data_ports.len() < MAX_FTP_TRANSFERS_PER_CONTROL {
                        seen_list_data_ports.push((p, pkt_idx));
                    } else {
                        diag.truncated = true;
                    }
                } else if waiting_cmds.len() < MAX_FTP_TRANSFERS_PER_CONTROL {
                    waiting_cmds.push_back(PendingFtpCmd::List { cmd_pkt: pkt_idx });
                } else {
                    diag.truncated = true;
                }
                pending_dir_cmd = true;
                continue;
            }
            if (upper.starts_with("RETR ") || upper.starts_with("STOR ")) && trimmed.len() > 5 {
                let is_retr = upper.starts_with("RETR ");
                let name = trimmed[5..].trim().to_string();
                if !name.is_empty() {
                    pending_dir_cmd = false;
                    if let Some(port) = pending_data_port.take() {
                        if transfers.len() < MAX_FTP_TRANSFERS_PER_CONTROL {
                            transfers.push((is_retr, name, port, pkt_idx));
                        } else {
                            diag.truncated = true;
                        }
                    } else if waiting_cmds.len() < MAX_FTP_TRANSFERS_PER_CONTROL {
                        waiting_cmds.push_back(PendingFtpCmd::Transfer {
                            is_retr,
                            filename: name,
                            cmd_pkt: pkt_idx,
                        });
                    } else {
                        diag.truncated = true;
                    }
                }
                continue;
            }
        }

        for (list_port, list_cmd_pkt) in seen_list_data_ports {
            if let Some(ds) = find_closest_ftp_stream(
                index,
                &port_index,
                &consumed_streams,
                control,
                list_port,
                list_cmd_pkt,
            ) {
                consumed_streams.insert(ds.id);
            }
        }

        for (is_retr, filename, port, cmd_pkt) in transfers {
            if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                diag.cancelled = true;
                break;
            }
            if !budget.can_push() || budget.remaining == 0 {
                break;
            }
            let Some(data_stream) = find_closest_ftp_stream(
                index,
                &port_index,
                &consumed_streams,
                control,
                port,
                cmd_pkt,
            ) else {
                continue;
            };
            consumed_streams.insert(data_stream.id);
            let ftp_limit = max_file_bytes.min(budget.remaining);
            let data_payload =
                match index.follow_stream_from(file, scratch, data_stream.id, ftp_limit) {
                    Ok(p) => p,
                    Err(_) => {
                        diag.read_errors = diag.read_errors.saturating_add(1);
                        diag.truncated = true;
                        continue;
                    }
                };
            let payload_bytes: usize = data_payload.segments.iter().map(|seg| seg.data.len()).sum();
            let payload_reserved = budget.reserve_temp(payload_bytes);
            let server_is_data_src = match server_ip {
                Some(ip) => data_stream.src_ip == ip,
                None => data_stream.src_port == port,
            };
            let want_b2a = if is_retr {
                !server_is_data_src
            } else {
                server_is_data_src
            };
            let mut bytes = Vec::new();
            let mut bytes_reserved = 0usize;
            let mut ftp_truncated = data_payload.truncated;
            for seg in &data_payload.segments {
                if seg.is_b2a == want_b2a {
                    if bytes.len() < max_file_bytes {
                        let room = max_file_bytes - bytes.len();
                        let take = seg.data.len().min(room).min(budget.available_retained());
                        if take > 0 {
                            bytes_reserved =
                                bytes_reserved.saturating_add(budget.reserve_temp(take));
                            bytes.extend_from_slice(&seg.data[..take]);
                        }
                        if take < seg.data.len() {
                            ftp_truncated = true;
                        }
                    } else if !seg.data.is_empty() {
                        ftp_truncated = true;
                    }
                }
            }
            if bytes.is_empty() {
                for seg in &data_payload.segments {
                    if bytes.len() >= max_file_bytes {
                        if !seg.data.is_empty() {
                            ftp_truncated = true;
                        }
                        break;
                    }
                    let room = max_file_bytes - bytes.len();
                    let take = seg.data.len().min(room).min(budget.available_retained());
                    if take == 0 {
                        if !seg.data.is_empty() {
                            ftp_truncated = true;
                            break;
                        }
                        continue;
                    }
                    bytes_reserved = bytes_reserved.saturating_add(budget.reserve_temp(take));
                    bytes.extend_from_slice(&seg.data[..take]);
                    if take < seg.data.len() {
                        ftp_truncated = true;
                    }
                }
            }
            drop(data_payload);
            budget.release_temp(bytes_reserved);
            budget.release_temp(payload_reserved);
            if bytes.is_empty() {
                continue;
            }
            let id = out.len();
            let Some(mut artifact) = budget.build_owned(
                id,
                None,
                data_stream.id,
                ArtifactSource::FtpData,
                filename,
                String::new(),
                bytes,
                max_file_bytes,
            ) else {
                break;
            };
            if ftp_truncated {
                artifact.truncated = true;
            }
            out.push(artifact);
        }
    }
    out
}

fn split_header_params_quoted(value: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = value.as_bytes();
    let mut start = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' {
                escaped = true;
                continue;
            }
            if b == q {
                quote = None;
            }
            continue;
        }
        if b == b'"' {
            quote = Some(b'"');
            continue;
        }
        if b == b'\'' {
            let prev = bytes[..i]
                .iter()
                .rev()
                .find(|c| !c.is_ascii_whitespace())
                .copied();
            if matches!(prev, None | Some(b'=') | Some(b';')) {
                quote = Some(b'\'');
                continue;
            }
        }
        if b == b';' {
            parts.push(value[start..i].trim());
            start = i + 1;
        }
    }
    parts.push(value[start..].trim());
    parts
}

fn decode_rfc5987_ext(raw: &str) -> String {
    let v = raw.trim();
    let v = if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        &v[1..v.len() - 1]
    } else {
        v
    };
    let mut pieces = v.splitn(3, '\'');
    let charset = pieces.next().unwrap_or("");
    let lang = pieces.next();
    let payload = match (pieces.next(), lang) {
        (Some(rest), Some(_)) => rest,
        _ => v,
    };
    let bytes = payload.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let (Some(hi), Some(lo)) = (
                bytes.get(i + 1).and_then(|&b| hex_val(b)),
                bytes.get(i + 2).and_then(|&b| hex_val(b)),
            )
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    let cs = charset.trim().to_ascii_lowercase();
    if let Some(enc) = encoding_rs::Encoding::for_label(cs.as_bytes()) {
        let (cow, _, _) = enc.decode(&out);
        cow.into_owned()
    } else if matches!(cs.as_str(), "iso-8859-1" | "latin1" | "windows-1252") {
        out.into_iter().map(|b| b as char).collect()
    } else {
        String::from_utf8_lossy(&out).into_owned()
    }
}

fn extract_header_param(value: &str, key: &str) -> Option<String> {
    let ext_key = if key.ends_with('*') {
        key.to_string()
    } else {
        format!("{key}*")
    };
    let mut normal: Option<String> = None;
    for part in split_header_params_quoted(value).into_iter().skip(1) {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let k = k.trim();
        let v = v.trim();
        let unquoted = if v.len() >= 2
            && ((v.starts_with('"') && v.ends_with('"'))
                || (v.starts_with('\'') && v.ends_with('\'')))
        {
            &v[1..v.len() - 1]
        } else {
            v
        };
        if k.eq_ignore_ascii_case(&ext_key) {
            return Some(decode_rfc5987_ext(unquoted));
        }
        if k.eq_ignore_ascii_case(key) {
            normal = Some(unquoted.to_string());
        }
    }
    normal
}

fn decode_base64_text(raw: &[u8]) -> Option<Vec<u8>> {
    let mut cleaned: Vec<u8> = raw
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() {
        return Some(Vec::new());
    }
    let rem = cleaned.len() % 4;
    if rem != 0 {
        let padded_len = cleaned.len() + (4 - rem);
        cleaned.resize(padded_len, b'=');
    }
    base64::engine::general_purpose::STANDARD
        .decode(&cleaned)
        .ok()
}

fn unfold_mime_headers(text: &str) -> Vec<String> {
    let mut unfolded: Vec<String> = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if (line.starts_with(' ') || line.starts_with('\t'))
            && let Some(prev) = unfolded.last_mut()
        {
            prev.push(' ');
            prev.push_str(line.trim_start());
        } else {
            unfolded.push(line.to_string());
        }
    }
    unfolded
}

fn find_anchored_boundary(
    raw: &[u8],
    delim: &[u8],
    mut search_from: usize,
) -> Option<(usize, bool, usize)> {
    while let Some(rel) = find_subslice_from(raw, delim, search_from) {
        let anchored_start = rel == 0 || raw[rel - 1] == b'\n';
        let after = rel + delim.len();
        if anchored_start {
            if raw.get(after..after + 2) == Some(b"--") {
                let tail = after + 2;
                let valid_end = tail == raw.len()
                    || raw.get(tail..tail + 2) == Some(b"\r\n")
                    || raw.get(tail) == Some(&b'\n')
                    || raw.get(tail).is_some_and(|b| *b == b' ' || *b == b'\t');
                if valid_end {
                    return Some((rel, true, tail));
                }
            } else {
                let mut t = after;
                while t < raw.len() && matches!(raw[t], b' ' | b'\t') {
                    t += 1;
                }
                if t == raw.len() {
                    return Some((rel, false, t));
                } else if raw.get(t..t + 2) == Some(b"\r\n") {
                    return Some((rel, false, t + 2));
                } else if raw.get(t) == Some(&b'\n') {
                    return Some((rel, false, t + 1));
                }
            }
        }
        search_from = rel + 1;
    }
    None
}

fn find_header_body_separator(raw: &[u8]) -> Option<(usize, usize)> {
    let crlf = find_subslice(raw, b"\r\n\r\n").map(|p| (p, 4usize));
    let lf = find_subslice(raw, b"\n\n").map(|p| (p, 2usize));
    match (crlf, lf) {
        (Some(a), Some(b)) => {
            if a.0 <= b.0 {
                Some(a)
            } else {
                Some(b)
            }
        }
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn parse_mime_part(
    part: &[u8],
    fallback_index: usize,
    strip_terminal_dot: bool,
    max_part_bytes: usize,
) -> Option<(String, String, Vec<u8>, bool)> {
    let sep = find_header_body_separator(part)?;
    let headers_raw = &part[..sep.0];
    let body_raw = &part[sep.0 + sep.1..];
    let headers_text = String::from_utf8_lossy(headers_raw);
    let mut disposition = String::new();
    let mut content_type = String::new();
    let mut transfer_encoding = String::new();
    for line in unfold_mime_headers(&headers_text) {
        if let Some((name, value)) = line.split_once(':') {
            let n = name.trim();
            if n.eq_ignore_ascii_case("content-disposition") {
                disposition = value.trim().to_string();
            } else if n.eq_ignore_ascii_case("content-type") {
                content_type = value.trim().to_string();
            } else if n.eq_ignore_ascii_case("content-transfer-encoding") {
                transfer_encoding = value.trim().to_ascii_lowercase();
            }
        }
    }
    let disp_lower = disposition.to_ascii_lowercase();
    let filename = extract_header_param(&disposition, "filename")
        .or_else(|| extract_header_param(&content_type, "filename"))
        .or_else(|| extract_header_param(&content_type, "name"));
    let is_attachment = disp_lower.contains("attachment");
    if !is_attachment && filename.is_none() && !disp_lower.contains("filename=") {
        return None;
    }
    // Preserve legitimate trailing newlines in attachments. For single-part SMTP DATA,
    // strip only the exact SMTP end-of-data terminator (`\r\n.\r\n` or `\n.\n`).
    let mut body_end = body_raw.len();
    if strip_terminal_dot {
        if body_raw[..body_end].ends_with(b"\r\n.\r\n") {
            body_end -= 5;
        } else if body_raw[..body_end].ends_with(b"\n.\n")
            || body_raw[..body_end].ends_with(b"\r\n.")
        {
            body_end -= 3;
        } else if body_raw[..body_end].ends_with(b"\n.") {
            body_end -= 2;
        }
    }
    let body = &body_raw[..body_end];
    let mut part_truncated = false;
    let data = if transfer_encoding.contains("base64") {
        let max_encoded = max_part_bytes
            .div_ceil(3)
            .saturating_mul(4)
            .saturating_add(64);
        let raw = if body.len() > max_encoded {
            part_truncated = true;
            let mut take = max_encoded;
            while take > 0 && !take.is_multiple_of(4) {
                take -= 1;
            }
            &body[..take]
        } else {
            body
        };
        let mut decoded = decode_base64_text(raw).unwrap_or_else(|| raw.to_vec());
        if decoded.len() > max_part_bytes {
            decoded.truncate(max_part_bytes);
            part_truncated = true;
        }
        decoded
    } else if transfer_encoding.contains("quoted-printable") {
        if body.len() > max_part_bytes {
            part_truncated = true;
        }
        let mut decoded = decode_quoted_printable(&body[..body.len().min(max_part_bytes)]);
        if decoded.len() > max_part_bytes {
            decoded.truncate(max_part_bytes);
            part_truncated = true;
        }
        decoded
    } else {
        if body.len() > max_part_bytes {
            part_truncated = true;
        }
        body[..body.len().min(max_part_bytes)].to_vec()
    };
    let name = filename.unwrap_or_else(|| format!("smtp_attachment_{fallback_index}.bin"));
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    Some((name, mime, data, part_truncated))
}

fn parse_mime_part_capped(
    part: &[u8],
    fallback_index: usize,
    strip_terminal_dot: bool,
    max_part_bytes: usize,
) -> Option<(String, String, Vec<u8>, bool)> {
    let (name, mime, mut data, mut part_trunc) =
        parse_mime_part(part, fallback_index, strip_terminal_dot, max_part_bytes)?;
    if data.len() > max_part_bytes {
        data.truncate(max_part_bytes);
        part_trunc = true;
    }
    Some((name, mime, data, part_trunc))
}

fn for_each_smtp_attachment<F>(
    raw: &[u8],
    max_part_bytes: usize,
    max_attachments: usize,
    budget: &mut ArtifactBudget,
    mut on_part: F,
) where
    F: FnMut(String, String, Vec<u8>, bool, &mut ArtifactBudget) -> bool,
{
    let mut boundary: Option<String> = None;
    if let Some((header_end, _)) = find_header_body_separator(raw) {
        let top = String::from_utf8_lossy(&raw[..header_end]);
        for line in unfold_mime_headers(&top) {
            if let Some((name, value)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("content-type")
                && value.to_ascii_lowercase().contains("multipart")
            {
                boundary = extract_header_param(value, "boundary");
            }
        }
    }
    if let Some(boundary) = boundary
        && !boundary.is_empty()
        && boundary.len() <= 256
    {
        let delim = format!("--{boundary}");
        let delim = delim.as_bytes();
        let mut search_from = 0usize;
        let mut current_start: Option<usize> = None;
        let mut idx = 0usize;
        let mut closed = false;
        let mut stop = false;
        while idx < max_attachments && budget.can_push() && budget.remaining > 0 {
            let Some((rel, is_closing, part_start)) =
                find_anchored_boundary(raw, delim, search_from)
            else {
                break;
            };
            if let Some(start) = current_start {
                let mut end = rel;
                if end >= 2 && &raw[end - 2..end] == b"\r\n" {
                    end -= 2;
                } else if end >= 1 && raw[end - 1] == b'\n' {
                    end -= 1;
                }
                if end > start
                    && max_part_bytes > 0
                    && let Some((name, mime, data, part_trunc)) =
                        parse_mime_part_capped(&raw[start..end], idx, false, max_part_bytes)
                {
                    idx += 1;
                    if !on_part(name, mime, data, part_trunc, budget) {
                        stop = true;
                        break;
                    }
                }
            }
            if is_closing {
                closed = true;
                current_start = None;
                break;
            }
            current_start = Some(part_start);
            search_from = part_start;
        }
        // Flush a final part when the multipart payload has no closing boundary
        // (truncated stream or malformed sender).
        if !closed
            && !stop
            && idx < max_attachments
            && budget.can_push()
            && budget.remaining > 0
            && max_part_bytes > 0
            && let Some(start) = current_start
            && start < raw.len()
            && let Some((name, mime, data, part_trunc)) =
                parse_mime_part_capped(&raw[start..], idx, false, max_part_bytes)
        {
            let _ = on_part(name, mime, data, part_trunc, budget);
        }
    } else if max_attachments > 0 && budget.can_push() && budget.remaining > 0 {
        let eff_cap = max_part_bytes;
        if let Some((name, mime, data, part_trunc)) = parse_mime_part_capped(raw, 0, true, eff_cap)
        {
            let _ = on_part(name, mime, data, part_trunc, budget);
        }
    }
}

#[cfg(test)]
#[allow(dead_code)]
fn parse_smtp_attachments(
    raw: &[u8],
    max_part_bytes: usize,
    max_attachments: usize,
    remaining_global_bytes: usize,
) -> Vec<(String, String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut budget = ArtifactBudget::new(remaining_global_bytes);
    for_each_smtp_attachment(
        raw,
        max_part_bytes,
        max_attachments,
        &mut budget,
        |n, m, d, _trunc, b| {
            b.remaining = b.remaining.saturating_sub(d.len());
            out.push((n, m, d));
            true
        },
    );
    out
}

fn stream_is_smtp(index: &CaptureIndex, stream: &StreamSummary) -> bool {
    if stream.proto != TransportProto::Tcp {
        return false;
    }
    if stream
        .app_proto
        .as_deref()
        .is_some_and(|a| a.eq_ignore_ascii_case("SMTP"))
    {
        return true;
    }
    if matches!(stream.src_port, 25 | 587) || matches!(stream.dst_port, 25 | 587) {
        return true;
    }
    index.packets_for_stream(stream.id).iter().any(|&idx| {
        index
            .packets
            .get(idx as usize)
            .is_some_and(|p| (p.proto_flags & proto::SMTP) != 0)
    })
}

fn extract_smtp(
    index: &CaptureIndex,
    file: &mut std::fs::File,
    scratch: &mut Vec<u8>,
    max_file_bytes: usize,
    budget: &mut ArtifactBudget,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    diag: &mut ExtractDiagnostics,
) -> Vec<ExtractedArtifact> {
    let mut out = Vec::new();
    for stream in &index.streams {
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            diag.cancelled = true;
            break;
        }
        if !budget.can_push() || budget.remaining == 0 {
            break;
        }
        if !stream_is_smtp(index, stream) {
            continue;
        }
        let follow_limit = max_file_bytes
            .saturating_mul(2)
            .max(64 * 1024)
            .min(budget.remaining.saturating_add(64 * 1024));
        let payload = match index.follow_stream_from(file, scratch, stream.id, follow_limit) {
            Ok(p) => p,
            Err(_) => {
                diag.read_errors = diag.read_errors.saturating_add(1);
                diag.truncated = true;
                continue;
            }
        };
        let payload_bytes: usize = payload.segments.iter().map(|seg| seg.data.len()).sum();
        let stream_truncated = payload.truncated;
        let payload_reserved = budget.reserve_temp(payload_bytes);
        let split_reserved = budget.reserve_temp(payload_bytes);
        let mut a2b = Vec::new();
        let mut b2a = Vec::new();
        for seg in payload.segments {
            if seg.is_b2a {
                b2a.extend_from_slice(&seg.data);
            } else {
                a2b.extend_from_slice(&seg.data);
            }
        }
        budget.release_temp(payload_reserved);
        for buf in [a2b, b2a] {
            if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                diag.cancelled = true;
                budget.release_temp(split_reserved);
                return out;
            }
            if buf.is_empty() || !budget.can_push() || budget.remaining == 0 {
                continue;
            }
            let unstuff_reserved = budget.reserve_temp(buf.len());
            let unstuffed = unstuff_smtp_dots(&buf);
            drop(buf);
            let has_marker = find_subslice_ascii_ci(&unstuffed, b"content-disposition:").is_some()
                || find_subslice_ascii_ci(&unstuffed, b"content-type:").is_some()
                || find_subslice_ascii_ci(&unstuffed, b"filename=").is_some()
                || find_subslice_ascii_ci(&unstuffed, b"filename*=").is_some();
            if !has_marker {
                budget.release_temp(unstuff_reserved);
                continue;
            }
            let rem_slots = budget.max_artifacts.saturating_sub(budget.built);
            let max_att = MAX_SMTP_ATTACHMENTS_PER_STREAM.min(rem_slots);
            for_each_smtp_attachment(
                &unstuffed,
                max_file_bytes,
                max_att,
                budget,
                |name, mime, data, part_trunc, b| {
                    if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                        diag.cancelled = true;
                        return false;
                    }
                    let id = out.len();
                    let Some(mut artifact) = b.build_owned(
                        id,
                        None,
                        stream.id,
                        ArtifactSource::SmtpAttachment,
                        name,
                        mime,
                        data,
                        max_file_bytes,
                    ) else {
                        return false;
                    };
                    if part_trunc || stream_truncated {
                        artifact.truncated = true;
                    }
                    out.push(artifact);
                    b.can_push() && b.remaining > 0
                },
            );
            budget.release_temp(unstuff_reserved);
        }
        budget.release_temp(split_reserved);
    }
    out
}

/// Extract artifacts from HTTP responses/uploads, FTP transfers, and SMTP MIME attachments.
pub fn extract_artifacts(
    index: &CaptureIndex,
    txns: &[HttpTransaction],
    max_file_bytes: usize,
) -> Vec<ExtractedArtifact> {
    extract_artifacts_cancellable(index, txns, max_file_bytes, None).0
}

/// Cancellable variant of [`extract_artifacts`] returning extraction diagnostics.
pub fn extract_artifacts_cancellable(
    index: &CaptureIndex,
    txns: &[HttpTransaction],
    max_file_bytes: usize,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> (Vec<ExtractedArtifact>, ExtractDiagnostics) {
    let mut diag = ExtractDiagnostics::default();
    if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
        diag.cancelled = true;
        return (Vec::new(), diag);
    }
    let http_retained_bytes: usize = txns
        .iter()
        .map(|t| {
            let uploads_bytes: usize = t.uploads.iter().map(|u| u.data.len()).sum();
            t.req_body
                .len()
                .saturating_add(t.resp_body.len())
                .saturating_add(uploads_bytes)
        })
        .sum();
    let mut budget =
        ArtifactBudget::new(index.max_global_bytes.saturating_sub(http_retained_bytes));
    let mut out = extract_http(index, txns, max_file_bytes, &mut budget, cancel);
    if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
        diag.cancelled = true;
        return (out, diag);
    }
    if budget.can_push() && budget.remaining > 0 {
        let needs_stream_io = index
            .streams
            .iter()
            .any(|s| stream_is_ftp(index, s) || stream_is_smtp(index, s));
        if needs_stream_io {
            match index.open_verified_capture_file() {
                Ok(mut file) => {
                    let mut scratch = Vec::new();
                    if budget.can_push() && budget.remaining > 0 {
                        out.extend(extract_ftp(
                            index,
                            &mut file,
                            &mut scratch,
                            max_file_bytes,
                            &mut budget,
                            cancel,
                            &mut diag,
                        ));
                    }
                    if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                        diag.cancelled = true;
                        return (out, diag);
                    }
                    if budget.can_push() && budget.remaining > 0 {
                        out.extend(extract_smtp(
                            index,
                            &mut file,
                            &mut scratch,
                            max_file_bytes,
                            &mut budget,
                            cancel,
                            &mut diag,
                        ));
                    }
                }
                Err(err) => {
                    diag.open_error = Some(err.to_string());
                    diag.read_errors = diag.read_errors.saturating_add(1);
                }
            }
        }
    }
    for (i, artifact) in out.iter_mut().enumerate() {
        artifact.id = i;
    }
    (out, diag)
}

fn strip_extension(name: &str) -> &str {
    match name.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => stem,
        _ => name,
    }
}

/// Carve child artifacts from trailing data and embedded second-layer magics,
/// re-running all validation on each carved slice.
pub fn carve_polyglot_children(parent: &ExtractedArtifact) -> Vec<ExtractedArtifact> {
    carve_polyglot_children_with_base_id(parent, parent.id.saturating_add(1))
}

/// Same as [`carve_polyglot_children`], assigning sequential non-colliding IDs starting at `base_id` (N-20).
pub fn carve_polyglot_children_with_base_id(
    parent: &ExtractedArtifact,
    base_id: usize,
) -> Vec<ExtractedArtifact> {
    let mut rem_bytes = MAX_CARVED_TOTAL_BYTES;
    let mut rem_slots = MAX_CARVED_PER_ARTIFACT;
    carve_polyglot_children_with_budget(parent, base_id, &mut rem_bytes, &mut rem_slots)
}

/// Carve embedded polyglot children while enforcing both per-parent and caller-shared
/// global byte/count budgets (DS3-03).
pub fn carve_polyglot_children_with_budget(
    parent: &ExtractedArtifact,
    base_id: usize,
    global_remaining_bytes: &mut usize,
    global_remaining_slots: &mut usize,
) -> Vec<ExtractedArtifact> {
    if parent.data.is_empty() || *global_remaining_bytes == 0 || *global_remaining_slots == 0 {
        return Vec::new();
    }
    let mut starts = BTreeSet::new();
    if let Some(off) = parent.tail_offset
        && off < parent.data.len()
    {
        starts.insert(off);
    }
    for off in embedded_magic_offsets(
        &parent.data,
        is_php_source(&parent.filename, &parent.declared_mime, &parent.data),
    ) {
        if off < parent.data.len() {
            starts.insert(off);
        }
    }
    let mut children = Vec::new();
    let mut seen_slices: BTreeSet<String> = BTreeSet::new();
    let mut carved_bytes = 0usize;
    for start in starts {
        if children.len() >= MAX_CARVED_PER_ARTIFACT || *global_remaining_slots == 0 {
            break;
        }
        let per_parent_rem = MAX_CARVED_TOTAL_BYTES.saturating_sub(carved_bytes);
        let remaining = per_parent_rem.min(*global_remaining_bytes);
        if remaining == 0 {
            break;
        }
        let Some(raw_slice) = parent.data.get(start..) else {
            continue;
        };
        let slice = &raw_slice[..raw_slice.len().min(remaining)];
        if slice.is_empty() {
            continue;
        }
        let slice_hash = hex_sha256(slice);
        if !seen_slices.insert(slice_hash) {
            continue;
        }
        let detected_pre = detect_real_type(slice).1.unwrap_or("bin");
        let stem = strip_extension(&parent.filename);
        let child_idx = children.len() + 1;
        let filename = format!("{stem}_carved{child_idx}.{detected_pre}");
        let id = base_id.saturating_add(child_idx - 1);
        let original_slice_len = raw_slice.len();
        let mut child = build_artifact(
            id,
            Some(parent.id),
            parent.stream_id,
            ArtifactSource::CarvedPolyglot,
            filename,
            String::new(),
            raw_slice,
            slice.len().max(1),
        );
        if parent.truncated || original_slice_len > slice.len() {
            child.truncated = true;
        }
        let used = child.data.len();
        carved_bytes = carved_bytes.saturating_add(used);
        *global_remaining_bytes = global_remaining_bytes.saturating_sub(used);
        *global_remaining_slots = global_remaining_slots.saturating_sub(1);
        children.push(child);
    }
    children
}

/// Default quarantine directory under the system temporary directory.
pub fn default_quarantine_dir() -> PathBuf {
    std::env::temp_dir().join("futilewire_quarantine")
}

fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path
}

fn normalize_dir_path_checked(path: &Path) -> Result<PathBuf, CoreError> {
    if let Ok(c) = std::fs::canonicalize(path) {
        return Ok(strip_verbatim_prefix(c));
    }
    if path.exists() {
        return Err(CoreError::Malformed(format!(
            "无法规范化已存在路径（安全拒绝）：{}",
            path.display()
        )));
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    // Do NOT lexically collapse `..` before resolving symlinks (R2-01).
    // When `canonicalize` fails (e.g. target does not exist yet), reject any `..`
    // component outright (fail-closed) so symlink+`..` cannot disagree with OS semantics.
    if abs.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(CoreError::Malformed(format!(
            "安全拒绝：未解析路径中包含 `..`，无法可靠判定目录边界：{}",
            path.display()
        )));
    }
    let mut suffix = Vec::new();
    let mut cur = abs.as_path();
    while !cur.exists() {
        match cur.components().next_back() {
            Some(Component::ParentDir) => {
                return Err(CoreError::Malformed(format!(
                    "安全拒绝：不存在路径后缀中包含 `..`，无法可靠判定目录边界：{}",
                    path.display()
                )));
            }
            Some(Component::CurDir) => {}
            Some(other) => suffix.push(other.as_os_str().to_os_string()),
            None => break,
        }
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => {
                return Err(CoreError::Malformed(format!(
                    "无法定位已存在祖先目录（安全拒绝）：{}",
                    path.display()
                )));
            }
        }
    }
    let mut base = std::fs::canonicalize(cur)
        .map(strip_verbatim_prefix)
        .map_err(|e| CoreError::Malformed(format!("无法规范化祖先目录 {}：{e}", cur.display())))?;
    for part in suffix.into_iter().rev() {
        base.push(part);
    }
    Ok(base)
}

/// Fail-closed containment check: returns true when `candidate` is `base` or nested inside it,
/// or returns `Err` when an existing path/ancestor cannot be canonicalized.
pub fn try_is_same_or_inside_dir(base: &Path, candidate: &Path) -> Result<bool, CoreError> {
    let base_norm = normalize_dir_path_checked(base)?;
    let cand_norm = normalize_dir_path_checked(candidate)?;
    Ok(cand_norm == base_norm || cand_norm.starts_with(&base_norm))
}

/// Returns true when `candidate` is the same directory as `base` or nested inside it.
/// Fails closed (returns `true`) if canonicalization fails on an existing path/ancestor.
pub fn is_same_or_inside_dir(base: &Path, candidate: &Path) -> bool {
    try_is_same_or_inside_dir(base, candidate).unwrap_or(true)
}

/// Returns true when `candidate` is inside either the raw capture directory or the
/// canonical target directory (handles symlinked capture files, P2-3).
/// Fails closed (returns `Err`) when an existing or symlinked capture path cannot be canonicalized.
pub fn try_is_inside_capture_tree(
    capture_path: &Path,
    candidate: &Path,
) -> Result<bool, CoreError> {
    let cand_norm = normalize_dir_path_checked(candidate)?;
    let raw_parent = capture_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let raw_norm = normalize_dir_path_checked(raw_parent)?;
    if cand_norm == raw_norm || cand_norm.starts_with(&raw_norm) {
        return Ok(true);
    }
    match std::fs::symlink_metadata(capture_path) {
        Ok(meta) => {
            let canon_cap = std::fs::canonicalize(capture_path).map_err(|err| {
                CoreError::Malformed(format!(
                    "无法规范化抓包路径 {}（{}）：拒绝绕过边界校验",
                    capture_path.display(),
                    if meta.file_type().is_symlink() {
                        format!("悬空或不可访问的符号链接：{err}")
                    } else {
                        err.to_string()
                    }
                ))
            })?;
            if let Some(canon_parent) = canon_cap.parent().filter(|p| !p.as_os_str().is_empty()) {
                let canon_norm = normalize_dir_path_checked(canon_parent)?;
                if cand_norm == canon_norm || cand_norm.starts_with(&canon_norm) {
                    return Ok(true);
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    Ok(false)
}

#[cfg(unix)]
fn check_private_dir_permissions(meta: &std::fs::Metadata, dir: &Path) -> Result<(), CoreError> {
    use std::os::unix::fs::MetadataExt as _;
    // SAFETY: POSIX `geteuid()` takes no arguments, has no preconditions, and returns the calling process's effective UID.
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    let mode = meta.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(CoreError::Malformed(format!(
            "隔离目录权限过宽（0o{mode:03o}），必须为 0700 私有目录：{}",
            dir.display()
        )));
    }
    // SAFETY: `geteuid()` is a trivial POSIX getter with no pointer arguments or memory-safety preconditions.
    let euid = unsafe { geteuid() };
    if meta.uid() != euid {
        return Err(CoreError::Malformed(format!(
            "隔离目录属主与当前进程不匹配：{}",
            dir.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private_dir_permissions(_meta: &std::fs::Metadata, _dir: &Path) -> Result<(), CoreError> {
    Ok(())
}

fn remove_temp_file_best_effort(path: &Path) {
    #[cfg(windows)]
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_file()
        && !meta.file_type().is_symlink()
    {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
    let _ = std::fs::remove_file(path);
}

fn set_file_handle_readonly(file: &std::fs::File) -> Result<(), CoreError> {
    let mut perms = file.metadata()?.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        perms.set_mode(0o400);
    }
    #[cfg(not(unix))]
    {
        perms.set_readonly(true);
    }
    file.set_permissions(perms)?;
    Ok(())
}

#[cfg(windows)]
fn set_path_readonly_no_follow(path: &Path) -> Result<(), CoreError> {
    use std::os::windows::fs::OpenOptionsExt as _;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    let link_meta = std::fs::symlink_metadata(path)?;
    if !link_meta.file_type().is_file() || crate::fs_safe::is_symlink_or_reparse(&link_meta) {
        return Err(CoreError::Malformed(format!(
            "目标不是普通非重解析点文件：{}",
            path.display()
        )));
    }
    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let file_meta = file.metadata()?;
    if !file_meta.file_type().is_file() || crate::fs_safe::is_symlink_or_reparse(&file_meta) {
        return Err(CoreError::Malformed(format!(
            "目标打开后不是普通非重解析点文件：{}",
            path.display()
        )));
    }
    set_file_handle_readonly(&file)
}

#[cfg(windows)]
fn finalize_placed_readonly(path: &Path) -> Result<(), CoreError> {
    if let Err(err) = set_path_readonly_no_follow(path) {
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && !crate::fs_safe::is_symlink_or_reparse(&meta)
            && meta.file_type().is_file()
        {
            remove_temp_file_best_effort(path);
        }
        return Err(err);
    }
    Ok(())
}

/// Write an artifact into a content-addressed quarantine file, refusing to
/// write into the original capture's directory tree.
pub fn write_quarantined_artifact(
    artifact: &ExtractedArtifact,
    capture_path: &Path,
    quarantine_dir: &Path,
) -> Result<PathBuf, CoreError> {
    crate::fs_safe::validate_ancestors_real_dirs(quarantine_dir, "隔离目录")?;
    if try_is_inside_capture_tree(capture_path, quarantine_dir)? {
        return Err(CoreError::Malformed(
            "隔离目录不能位于原抓包文件所在目录及其子目录内".to_string(),
        ));
    }
    match std::fs::symlink_metadata(quarantine_dir) {
        Ok(meta) => {
            if crate::fs_safe::is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                return Err(CoreError::Malformed(
                    "隔离目录路径为符号链接、重解析点或非目录，拒绝写入".to_string(),
                ));
            }
            check_private_dir_permissions(&meta, quarantine_dir)?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut db = std::fs::DirBuilder::new();
            db.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                db.mode(0o700);
            }
            db.create(quarantine_dir)?;
        }
        Err(err) => return Err(err.into()),
    }
    crate::fs_safe::validate_ancestors_real_dirs(quarantine_dir, "隔离目录")?;
    if try_is_inside_capture_tree(capture_path, quarantine_dir)? {
        return Err(CoreError::Malformed(
            "隔离目录不能位于原抓包文件所在目录及其子目录内".to_string(),
        ));
    }
    let sha_is_valid =
        artifact.sha256.len() == 64 && artifact.sha256.bytes().all(|b| b.is_ascii_hexdigit());
    let data_sha = hex_sha256(&artifact.data);
    let truncated_empty = artifact.truncated && artifact.data.is_empty();
    if sha_is_valid {
        if !truncated_empty && !artifact.sha256.eq_ignore_ascii_case(&data_sha) {
            return Err(CoreError::Malformed(format!(
                "工件 SHA-256 与数据不一致：声明 {}，实际 {data_sha}",
                artifact.sha256
            )));
        }
    } else if truncated_empty {
        return Err(CoreError::Malformed(
            "截断且无数据的制品缺少有效 SHA-256".to_string(),
        ));
    }
    let sha = if sha_is_valid {
        artifact.sha256.clone()
    } else {
        data_sha.clone()
    };
    let target_sha = sha.to_ascii_lowercase();
    let dest = quarantine_dir.join(format!("{sha}.bin"));
    let dest_matches = |path: &Path| -> Result<bool, CoreError> {
        use std::io::Read as _;
        let mut file = crate::fs_safe::open_readonly_regular_no_follow(path, None, "隔离目标文件")?;
        let file_meta = file.metadata()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if file_meta.nlink() != 1 {
                return Err(CoreError::Malformed(format!(
                    "隔离目标存在硬链接（nlink={}），拒绝复用：{}",
                    file_meta.nlink(),
                    path.display()
                )));
            }
            if file_meta.mode() & 0o222 != 0 {
                return Err(CoreError::Malformed(format!(
                    "隔离目标非只读（mode=0o{:o}），拒绝复用：{}",
                    file_meta.mode() & 0o777,
                    path.display()
                )));
            }
        }
        let max_verify_bytes = if truncated_empty {
            (artifact.size as u64).min(512 * 1024 * 1024)
        } else {
            artifact.data.len() as u64
        };
        if (!truncated_empty && file_meta.len() != max_verify_bytes)
            || file_meta.len() > max_verify_bytes
        {
            return Ok(false);
        }
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut read_total = 0u64;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            read_total = read_total.saturating_add(n as u64);
            if read_total > max_verify_bytes {
                return Ok(false);
            }
            hasher.update(&buf[..n]);
        }
        Ok(hex::encode(hasher.finalize()).eq_ignore_ascii_case(&target_sha))
    };
    match std::fs::symlink_metadata(&dest) {
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                return Err(CoreError::Malformed(format!(
                    "隔离目标不是普通文件，拒绝覆盖：{}",
                    dest.display()
                )));
            }
            if dest_matches(&dest)? {
                return Ok(dest);
            }
            return Err(CoreError::Malformed(format!(
                "隔离文件哈希不匹配：{}",
                dest.display()
            )));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    if truncated_empty && !data_sha.eq_ignore_ascii_case(&target_sha) {
        return Err(CoreError::Malformed(
            "截断制品缺少可写入数据，拒绝写入空文件".to_string(),
        ));
    }
    static TEMP_SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut created: Option<(PathBuf, std::fs::File)> = None;
    for _ in 0..8 {
        let serial = TEMP_SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = quarantine_dir.join(format!(
            "{sha}.tmp.{}.{}.{}",
            std::process::id(),
            nanos,
            serial
        ));
        match options.open(&candidate) {
            Ok(file) => {
                created = Some((candidate, file));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        }
    }
    let Some((tmp, mut file)) = created else {
        return Err(CoreError::Malformed(
            "无法创建唯一的隔离临时文件".to_string(),
        ));
    };
    let write_res = file
        .write_all(&artifact.data)
        .and_then(|_| file.flush())
        .map_err(CoreError::from);
    #[cfg(unix)]
    let write_res = write_res.and_then(|_| set_file_handle_readonly(&file));
    if let Err(err) = write_res {
        drop(file);
        remove_temp_file_best_effort(&tmp);
        return Err(err);
    }
    drop(file);
    // Prefer atomic no-overwrite hard_link so concurrent races cannot clobber an
    // existing quarantine file (eliminating the narrow Windows rename TOCTOU window).
    match std::fs::hard_link(&tmp, &dest) {
        Ok(()) => {
            remove_temp_file_best_effort(&tmp);
            #[cfg(windows)]
            finalize_placed_readonly(&dest)?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            remove_temp_file_best_effort(&tmp);
            let meta = std::fs::symlink_metadata(&dest)?;
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                return Err(CoreError::Malformed(format!(
                    "隔离目标不是普通文件，拒绝覆盖：{}",
                    dest.display()
                )));
            }
            if dest_matches(&dest)? {
                return Ok(dest);
            }
            return Err(CoreError::Malformed(format!(
                "隔离文件哈希不匹配：{}",
                dest.display()
            )));
        }
        Err(err) if err.kind() == std::io::ErrorKind::Unsupported => {
            // Fall back to rename only when the filesystem does not support hard links.
            match std::fs::rename(&tmp, &dest) {
                Ok(()) => {
                    #[cfg(windows)]
                    finalize_placed_readonly(&dest)?;
                }
                Err(ren_err) => {
                    remove_temp_file_best_effort(&tmp);
                    match std::fs::symlink_metadata(&dest) {
                        Ok(meta) => {
                            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                                return Err(CoreError::Malformed(format!(
                                    "隔离目标不是普通文件，拒绝覆盖：{}",
                                    dest.display()
                                )));
                            }
                            if dest_matches(&dest)? {
                                return Ok(dest);
                            }
                            return Err(CoreError::Malformed(format!(
                                "隔离文件哈希不匹配：{}",
                                dest.display()
                            )));
                        }
                        Err(meta_err) if meta_err.kind() == std::io::ErrorKind::NotFound => {
                            return Err(ren_err.into());
                        }
                        Err(meta_err) => return Err(meta_err.into()),
                    }
                }
            }
        }
        Err(err) => {
            remove_temp_file_best_effort(&tmp);
            return Err(err.into());
        }
    }
    Ok(dest)
}

/// Whether a filename carries an executable, script, or server-side template
/// extension that should be treated as dangerous on export.
pub fn is_dangerous_extension(name: &str) -> bool {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let trimmed = base.trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    let Some((_, ext)) = trimmed.rsplit_once('.') else {
        return false;
    };
    let ext = ext
        .split(':')
        .next()
        .unwrap_or(ext)
        .trim_matches(|c: char| c.is_whitespace() || c == '.');
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "exe"
            | "dll"
            | "bat"
            | "cmd"
            | "ps1"
            | "vbs"
            | "js"
            | "jse"
            | "wsf"
            | "hta"
            | "msi"
            | "scr"
            | "pif"
            | "com"
            | "php"
            | "phtml"
            | "jsp"
            | "jspx"
            | "asp"
            | "aspx"
            | "sh"
            | "py"
            | "pl"
            | "rb"
            | "jar"
            | "war"
            | "apk"
            | "elf"
            | "so"
            | "dylib"
            | "svg"
            | "html"
            | "htm"
            | "mjs"
            | "cjs"
            | "lnk"
            | "vbe"
            | "ps2"
            | "psm1"
            | "msc"
            | "cpl"
            | "chm"
            | "reg"
    )
}

fn truncate_filename(name: &str, max_chars: usize) -> String {
    if name.chars().count() <= max_chars {
        return name.to_string();
    }
    if let Some((stem, ext)) = name.rsplit_once('.')
        && !stem.is_empty()
        && !ext.is_empty()
    {
        let ext_len = ext.chars().count() + 1;
        if ext_len < max_chars {
            let keep = max_chars - ext_len;
            let truncated_stem: String = stem.chars().take(keep).collect();
            if !truncated_stem.is_empty() {
                return format!("{truncated_stem}.{ext}");
            }
        }
    }
    name.chars().take(max_chars).collect()
}

fn truncate_filename_bytes(name: &str, max_bytes: usize) -> String {
    if name.len() <= max_bytes {
        return name.to_string();
    }
    if let Some((stem, ext)) = name.rsplit_once('.')
        && !stem.is_empty()
        && !ext.is_empty()
    {
        let suffix_len = ext.len() + 1;
        if suffix_len < max_bytes {
            let keep = max_bytes - suffix_len;
            let mut end = keep.min(stem.len());
            while end > 0 && !stem.is_char_boundary(end) {
                end -= 1;
            }
            if end > 0 {
                return format!("{}.{ext}", &stem[..end]);
            }
        }
    }
    let mut end = max_bytes.min(name.len());
    while end > 0 && !name.is_char_boundary(end) {
        end -= 1;
    }
    name[..end].to_string()
}

fn sanitize_filename(name: &str) -> String {
    let mut s = String::with_capacity(name.len().min(512));
    for ch in name.chars() {
        if ch == '/'
            || ch == '\\'
            || ch.is_control()
            || matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*')
        {
            s.push('_');
        } else {
            s.push(ch);
        }
    }
    // Collapse dot runs in a single pass so `....` / `..` cannot survive and cannot trigger O(n^2).
    let mut cleaned = String::with_capacity(s.len());
    let mut prev_dot = false;
    for ch in s.chars() {
        if ch == '.' {
            if prev_dot {
                continue;
            }
            prev_dot = true;
            cleaned.push('.');
        } else {
            prev_dot = false;
            cleaned.push(ch);
        }
    }
    // A single leading/trailing `.` may remain; strip traversal sequences that contain `..`.
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", "");
    }
    let trimmed = cleaned.trim().trim_end_matches(['.', ' ']);
    let mut result = if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "artifact.bin".to_string()
    } else {
        trimmed.to_string()
    };
    // Truncate by UTF-8 byte budget BEFORE reserved-device-name checks so the checked
    // prefix cannot be extended into a Windows device file name later.
    result = truncate_filename_bytes(&result, 200);
    let stem = result
        .split('.')
        .next()
        .unwrap_or(&result)
        .to_ascii_uppercase();
    let reserved = matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || (stem.len() == 4
        && (stem.starts_with("COM") || stem.starts_with("LPT"))
        && stem.as_bytes()[3].is_ascii_digit());
    if reserved {
        result.insert(0, '_');
        if result.len() > 200 {
            result = truncate_filename_bytes(&result, 200);
        }
    }
    result
}

fn split_name_for_collision(name: &str) -> (&str, &str) {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => (stem, ext),
        _ => (name, ""),
    }
}

/// Export an artifact into `dest_dir` with a sanitized, collision-free name.
/// Uses atomic temp-file write + rename + handle-level read-only permissions and
/// refuses to write a 0-byte file for artifacts whose body was dropped by budget limits.
pub fn export_artifact(
    artifact: &ExtractedArtifact,
    dest_dir: &Path,
    preserve_name: bool,
) -> Result<PathBuf, CoreError> {
    export_artifact_checked(artifact, dest_dir, None, preserve_name)
}

fn ensure_artifact_exportable(artifact: &ExtractedArtifact) -> Result<(), CoreError> {
    if !artifact.content_retained || (artifact.truncated && artifact.data.is_empty()) {
        return Err(CoreError::Malformed(format!(
            "工件 `{}` 因内存预算未保留正文内容（原大小 {} 字节），拒绝导出 0 字节文件",
            artifact.filename, artifact.size
        )));
    }
    Ok(())
}

fn validate_export_dir(dest_dir: &Path, capture_path: Option<&Path>) -> Result<(), CoreError> {
    crate::fs_safe::validate_ancestors_real_dirs(dest_dir, "导出目录")?;
    if let Some(cap) = capture_path
        && try_is_inside_capture_tree(cap, dest_dir)?
    {
        return Err(CoreError::Malformed(
            "导出目录不能位于原抓包文件所在目录及其子目录内".to_string(),
        ));
    }
    match std::fs::symlink_metadata(dest_dir) {
        Ok(meta) => {
            if crate::fs_safe::is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                return Err(CoreError::Malformed(
                    "导出目录为符号链接、重解析点或非目录，拒绝写入".to_string(),
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dest_dir)?;
            crate::fs_safe::validate_ancestors_real_dirs(dest_dir, "导出目录")?;
            if let Some(cap) = capture_path
                && try_is_inside_capture_tree(cap, dest_dir)?
            {
                return Err(CoreError::Malformed(
                    "导出目录不能位于原抓包文件所在目录及其子目录内".to_string(),
                ));
            }
            {
                let meta = std::fs::symlink_metadata(dest_dir)?;
                if crate::fs_safe::is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                    return Err(CoreError::Malformed(
                        "导出目录为符号链接、重解析点或非目录，拒绝写入".to_string(),
                    ));
                }
            }
        }
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

/// Library-checked variant of [`export_artifact`] that also refuses `dest_dir` inside
/// `capture_path`'s directory tree when `capture_path` is provided.
pub fn export_artifact_checked(
    artifact: &ExtractedArtifact,
    dest_dir: &Path,
    capture_path: Option<&Path>,
    preserve_name: bool,
) -> Result<PathBuf, CoreError> {
    ensure_artifact_exportable(artifact)?;
    validate_export_dir(dest_dir, capture_path)?;
    export_artifact_in_validated_dir(artifact, dest_dir, preserve_name)
}

/// Batch export helper that validates `dest_dir` and the capture-tree boundary
/// once for the whole batch, then reuses the validated directory for each artifact.
pub fn export_artifacts_checked(
    artifacts: &[ExtractedArtifact],
    dest_dir: &Path,
    capture_path: Option<&Path>,
    preserve_name: bool,
) -> Result<Vec<PathBuf>, CoreError> {
    validate_export_dir(dest_dir, capture_path)?;
    let mut exported = Vec::with_capacity(artifacts.len());
    for artifact in artifacts {
        ensure_artifact_exportable(artifact)?;
        exported.push(export_artifact_in_validated_dir(
            artifact,
            dest_dir,
            preserve_name,
        )?);
    }
    Ok(exported)
}

fn export_artifact_in_validated_dir(
    artifact: &ExtractedArtifact,
    dest_dir: &Path,
    preserve_name: bool,
) -> Result<PathBuf, CoreError> {
    let base_name = if preserve_name {
        let raw = if artifact.filename.trim().is_empty() {
            format!("artifact_{}.bin", artifact.id)
        } else {
            artifact.filename.clone()
        };
        sanitize_filename(&raw)
    } else {
        let ext_raw = if artifact.detected_ext.is_empty() {
            "bin"
        } else {
            artifact.detected_ext.as_str()
        };
        let sanitized_ext = sanitize_filename(ext_raw);
        let ext = if sanitized_ext.is_empty()
            || is_dangerous_extension(&format!("artifact.{sanitized_ext}"))
        {
            "bin".to_string()
        } else {
            sanitized_ext
        };
        let sha = hex_sha256(&artifact.data);
        format!("{sha}.{ext}")
    };
    let (stem, ext) = split_name_for_collision(&base_name);

    static EXPORT_TMP_SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut tmp_opts = std::fs::OpenOptions::new();
    tmp_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        tmp_opts.mode(0o600);
    }
    let mut tmp_created = None;
    for _ in 0..16 {
        let serial = EXPORT_TMP_SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_path = dest_dir.join(format!(
            ".futilewire_export.{}.{}.{}",
            std::process::id(),
            nanos,
            serial
        ));
        match tmp_opts.open(&tmp_path) {
            Ok(f) => {
                tmp_created = Some((tmp_path, f));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        }
    }
    let Some((tmp_path, mut tmp_file)) = tmp_created else {
        return Err(CoreError::Malformed(
            "无法创建唯一的导出临时文件".to_string(),
        ));
    };
    let write_res = tmp_file
        .write_all(&artifact.data)
        .and_then(|_| tmp_file.flush())
        .map_err(CoreError::from);
    #[cfg(unix)]
    let write_res = write_res.and_then(|_| set_file_handle_readonly(&tmp_file));
    if let Err(err) = write_res {
        drop(tmp_file);
        remove_temp_file_best_effort(&tmp_path);
        return Err(err);
    }
    drop(tmp_file);

    for n in 0..MAX_EXPORT_COLLISIONS {
        let candidate_name = if n == 0 {
            base_name.clone()
        } else if ext.is_empty() {
            format!("{stem}_{n}")
        } else {
            format!("{stem}_{n}.{ext}")
        };
        let candidate = dest_dir.join(candidate_name);
        match std::fs::symlink_metadata(&candidate) {
            Ok(_) => continue,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                remove_temp_file_best_effort(&tmp_path);
                return Err(err.into());
            }
        }
        // Use hard_link (atomic no-overwrite on both Unix & Windows) then unlink tmp,
        // falling back to rename only when hard_link is unsupported by the filesystem.
        match std::fs::hard_link(&tmp_path, &candidate) {
            Ok(()) => {
                remove_temp_file_best_effort(&tmp_path);
                #[cfg(windows)]
                finalize_placed_readonly(&candidate)?;
                return Ok(candidate);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                if err.kind() == std::io::ErrorKind::Unsupported {
                    if std::fs::symlink_metadata(&candidate).is_ok() {
                        continue;
                    }
                    if let Err(ren_err) = std::fs::rename(&tmp_path, &candidate) {
                        remove_temp_file_best_effort(&tmp_path);
                        return Err(ren_err.into());
                    }
                    #[cfg(windows)]
                    finalize_placed_readonly(&candidate)?;
                    return Ok(candidate);
                }
                remove_temp_file_best_effort(&tmp_path);
                return Err(err.into());
            }
        }
    }
    remove_temp_file_best_effort(&tmp_path);
    Err(CoreError::Malformed(format!(
        "导出文件名冲突超过上限 {MAX_EXPORT_COLLISIONS} 次：{base_name}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    use crate::model::{CaptureFormat, CaptureStats, PacketRecord, ReassemblyConfig};

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_base(label: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "futilewire_extract_test_{}_{}_{}",
            std::process::id(),
            n,
            label
        ))
    }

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
        stream_id: u32,
        is_b2a: bool,
        bytes: Vec<u8>,
    }

    fn stream_summary(
        id: u32,
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        app_proto: Option<&str>,
        packets: u32,
    ) -> StreamSummary {
        StreamSummary {
            id,
            proto_stream_ord: id,
            proto: TransportProto::Tcp,
            src_ip: IpAddr::V4(Ipv4Addr::from(src)),
            dst_ip: IpAddr::V4(Ipv4Addr::from(dst)),
            src_port: sport,
            dst_port: dport,
            packet_count: packets,
            bytes_a2b: 0,
            bytes_b2a: 0,
            first_pkt: 0,
            last_pkt: packets.saturating_sub(1),
            truncated: false,
            app_proto: app_proto.map(str::to_string),
        }
    }

    fn build_index(frames: &[FrameSpec], streams: Vec<StreamSummary>) -> CaptureIndex {
        let path = temp_base("capture.bin");
        let mut file = std::fs::File::create(&path).expect("create temp capture");
        let mut records = Vec::new();
        let mut offset = 0u64;
        let mut dir_b2a = vec![0u8; frames.len().div_ceil(8)];
        for (i, spec) in frames.iter().enumerate() {
            file.write_all(&spec.bytes).expect("write frame");
            records.push(PacketRecord {
                file_offset: offset,
                ts_rel_us: i as i64,
                caplen: spec.bytes.len() as u32,
                origlen: spec.bytes.len() as u32,
                stream_id: spec.stream_id,
                proto_flags: proto::TCP,
                link_type: 1,
            });
            offset += spec.bytes.len() as u64;
            if spec.is_b2a {
                dir_b2a[i / 8] |= 1 << (i % 8);
            }
        }
        let mut stream_packets = vec![Vec::new(); streams.len()];
        for (i, spec) in frames.iter().enumerate() {
            if let Some(list) = stream_packets.get_mut(spec.stream_id as usize) {
                list.push(i as u32);
            }
        }
        CaptureIndex {
            path,
            format: CaptureFormat::Pcap,
            base_ts_us: 0,
            packets: records,
            dir_b2a,
            streams,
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
            max_global_bytes: ReassemblyConfig::default().max_global_bytes,
            capture_identity: None,
        }
    }

    fn multipart_smtp_payload() -> Vec<u8> {
        b"From: a@b\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"BOUND\"\r\n\r\n--BOUND\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"att.bin\"\r\nContent-Transfer-Encoding: base64\r\n\r\nQUJDRA==\r\n--BOUND--\r\n".to_vec()
    }

    #[test]
    fn extract_artifacts_budget_is_enforced_incrementally_across_sources() {
        let client = [10, 0, 0, 1];
        let server = [10, 0, 0, 2];
        let smtp_client = [10, 0, 0, 3];
        let smtp_server = [10, 0, 0, 4];
        let frames = vec![
            FrameSpec {
                stream_id: 0,
                is_b2a: false,
                bytes: tcp_frame(client, server, 40000, 21, 1, b"RETR file.bin\r\n"),
            },
            FrameSpec {
                stream_id: 0,
                is_b2a: true,
                bytes: tcp_frame(
                    server,
                    client,
                    21,
                    40000,
                    1,
                    b"227 Entering Passive Mode (10,0,0,2,200,1)\r\n",
                ),
            },
            FrameSpec {
                stream_id: 1,
                is_b2a: false,
                bytes: tcp_frame(server, client, 51201, 40001, 1, b"FTPDAT"),
            },
            FrameSpec {
                stream_id: 2,
                is_b2a: false,
                bytes: tcp_frame(
                    smtp_client,
                    smtp_server,
                    45000,
                    25,
                    1,
                    &multipart_smtp_payload(),
                ),
            },
        ];
        let streams = vec![
            stream_summary(0, client, server, 40000, 21, Some("FTP"), 2),
            stream_summary(1, server, client, 51201, 40001, None, 1),
            stream_summary(2, smtp_client, smtp_server, 45000, 25, Some("SMTP"), 1),
        ];
        let mut index = build_index(&frames, streams);
        index.max_global_bytes = 20;
        let txn = HttpTransaction {
            stream_id: 0,
            path: "/a.bin".to_string(),
            content_type: "application/octet-stream".to_string(),
            resp_body: b"HTTP12".to_vec(),
            ..Default::default()
        };
        let artifacts = extract_artifacts(&index, &[txn], 4096);
        assert!(artifacts.len() >= 3, "artifacts={artifacts:?}");
        assert!(
            artifacts
                .iter()
                .any(|a| a.source == ArtifactSource::HttpResponse)
        );
        assert!(
            artifacts
                .iter()
                .any(|a| a.source == ArtifactSource::FtpData)
        );
        assert!(
            artifacts
                .iter()
                .any(|a| a.source == ArtifactSource::SmtpAttachment)
        );
        let retained: usize = artifacts.iter().map(|a| a.data.len()).sum();
        assert!(retained <= 20 - 6, "retained={retained}");
        assert!(artifacts.iter().any(|a| !a.content_retained && a.truncated));
        let _ = std::fs::remove_file(&index.path);
    }

    #[test]
    fn carve_polyglot_children_are_bounded_for_repeated_magic() {
        let mut data = b"HEADER".to_vec();
        let unit = b"PK\x03\x04";
        while data.len() < 2_500_000 {
            data.extend_from_slice(unit);
        }
        let parent =
            build_obex_artifact(1, 0, "parent.bin".to_string(), String::new(), data, false);
        let started = Instant::now();
        let children = carve_polyglot_children(&parent);
        let elapsed = started.elapsed();
        assert!(!children.is_empty());
        assert!(children.len() <= MAX_CARVED_PER_ARTIFACT);
        let total: usize = children.iter().map(|c| c.data.len()).sum();
        assert!(total <= MAX_CARVED_TOTAL_BYTES, "total={total}");
        assert!(elapsed.as_secs() < 10, "elapsed={elapsed:?}");
    }

    fn create_private_test_dir(dir: &Path) {
        std::fs::create_dir_all(dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    #[test]
    fn quarantine_refuses_directory_target_without_touching_it() {
        let base = temp_base("qdir");
        let cap_dir = base.join("caps");
        let qdir = base.join("q");
        std::fs::create_dir_all(&cap_dir).unwrap();
        create_private_test_dir(&qdir);
        let artifact = build_obex_artifact(
            1,
            0,
            "x.bin".to_string(),
            String::new(),
            b"quarantine-test".to_vec(),
            false,
        );
        let dest = qdir.join(format!("{}.bin", artifact.sha256));
        std::fs::create_dir(&dest).unwrap();
        let err = write_quarantined_artifact(&artifact, &cap_dir.join("cap.pcap"), &qdir)
            .expect_err("directory target must be rejected");
        assert!(err.to_string().contains("普通文件"), "err={err}");
        assert!(dest.is_dir());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn quarantine_refuses_symlink_target_without_touching_victim() {
        let base = temp_base("qsymlink");
        let cap_dir = base.join("caps");
        let qdir = base.join("q");
        std::fs::create_dir_all(&cap_dir).unwrap();
        create_private_test_dir(&qdir);
        let artifact = build_obex_artifact(
            1,
            0,
            "x.bin".to_string(),
            String::new(),
            b"quarantine-test".to_vec(),
            false,
        );
        let dest = qdir.join(format!("{}.bin", artifact.sha256));
        let victim = base.join("victim.txt");
        std::fs::write(&victim, b"victim-data").unwrap();
        std::os::unix::fs::symlink(&victim, &dest).unwrap();
        let err = write_quarantined_artifact(&artifact, &cap_dir.join("cap.pcap"), &qdir)
            .expect_err("symlink target must be rejected");
        assert!(err.to_string().contains("普通文件"), "err={err}");
        assert_eq!(std::fs::read(&victim).unwrap(), b"victim-data");
        assert!(std::fs::symlink_metadata(&dest).unwrap().is_symlink());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn default_export_strips_dangerous_extensions_to_bin() {
        let base = temp_base("safe_ext");
        std::fs::create_dir_all(&base).unwrap();
        let php_art = build_artifact(
            1,
            None,
            0,
            ArtifactSource::HttpResponse,
            "shell.php".to_string(),
            "text/plain".to_string(),
            b"<?php echo 'hello'; ?>",
            1024,
        );
        assert_eq!(php_art.detected_ext, "php");
        let exported = export_artifact(&php_art, &base, false).expect("default export");
        assert_eq!(
            exported.extension().and_then(|s| s.to_str()),
            Some("bin"),
            "default export must strip dangerous .php extension: {}",
            exported.display()
        );
        let preserved = export_artifact(&php_art, &base, true).expect("preserve name export");
        assert_eq!(
            preserved.extension().and_then(|s| s.to_str()),
            Some("php"),
            "explicit preserve_name should keep .php extension: {}",
            preserved.display()
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn carve_polyglot_with_budget_enforces_global_cap() {
        let mut data = vec![0xAA; 16];
        data.extend_from_slice(b"%PDF-1.4\n");
        data.extend_from_slice(&[0xBB; 100]);
        data.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        data.extend_from_slice(&[0xCC; 100]);
        let parent = build_artifact(
            1,
            None,
            0,
            ArtifactSource::HttpResponse,
            "poly.jpg".to_string(),
            "image/jpeg".to_string(),
            &data,
            1024,
        );
        let mut rem_bytes = 64usize;
        let mut rem_slots = 1usize;
        let children =
            carve_polyglot_children_with_budget(&parent, 10, &mut rem_bytes, &mut rem_slots);
        assert_eq!(children.len(), 1);
        assert!(children[0].data.len() <= 64);
        assert_eq!(rem_slots, 0);
        let none = carve_polyglot_children_with_budget(&parent, 20, &mut rem_bytes, &mut rem_slots);
        assert!(none.is_empty());
    }

    #[test]
    fn containment_fails_closed_on_parent_dir_in_nonexistent_suffix_and_export_sanitizes_sha() {
        let base = temp_base("r2_sec");
        std::fs::create_dir_all(&base).unwrap();
        let tricky = base.join("does_not_exist").join("..").join("escape");
        assert!(
            try_is_same_or_inside_dir(&base, &tricky).is_err(),
            "nonexistent suffix containing `..` must fail closed"
        );
        assert!(is_same_or_inside_dir(&base, &tricky));

        let mut bad_sha = build_artifact(
            1,
            None,
            0,
            ArtifactSource::HttpResponse,
            "ok.txt".to_string(),
            "text/plain".to_string(),
            b"hello",
            1024,
        );
        bad_sha.sha256 = "../evil".to_string();
        let exported = export_artifact(&bad_sha, &base, false).expect("safe recomputed sha export");
        assert_eq!(exported.parent(), Some(base.as_path()));
        assert!(!exported.to_string_lossy().contains("evil"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn smtp_base64_cap_is_exact_and_export_checked_blocks_capture_dir() {
        let b64_5bytes = base64::engine::general_purpose::STANDARD.encode(b"12345");
        let part = format!(
            "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"exact.bin\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{b64_5bytes}\r\n"
        );
        let (_, _, data, part_trunc) =
            parse_mime_part(part.as_bytes(), 0, false, 4).expect("mime part");
        assert!(part_trunc);
        assert_eq!(data.len(), 4);
        assert_eq!(data, b"1234");

        let cap_dir = temp_base("export_checked_cap");
        std::fs::create_dir_all(&cap_dir).unwrap();
        let cap_file = cap_dir.join("ev.pcap");
        std::fs::write(&cap_file, b"pcap").unwrap();
        let art = build_artifact(
            0,
            None,
            0,
            ArtifactSource::HttpResponse,
            "ok.txt".to_string(),
            "text/plain".to_string(),
            b"abc",
            1024,
        );
        assert!(export_artifact_checked(&art, &cap_dir, Some(&cap_file), false).is_err());

        let out_dir = temp_base("export_checked_out");
        let saved =
            export_artifact_checked(&art, &out_dir, Some(&cap_file), false).expect("export");
        assert!(std::fs::metadata(&saved).unwrap().permissions().readonly());
        let entries: Vec<_> = std::fs::read_dir(&out_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(entries.len(), 1, "orphan temp file leaked: {entries:?}");
        assert_eq!(entries[0], saved);
        let _ = std::fs::remove_dir_all(&cap_dir);
        let _ = std::fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn budget_zero_stops_placeholder_flood() {
        let mut idx = build_index(&[], Vec::new());
        idx.max_global_bytes = 0;
        let txns: Vec<HttpTransaction> = (0..200)
            .map(|i| HttpTransaction {
                stream_id: i,
                path: format!("/f{i}.bin"),
                content_type: "application/octet-stream".to_string(),
                resp_body: b"PAYLOAD".to_vec(),
                ..Default::default()
            })
            .collect();
        let artifacts = extract_artifacts(&idx, &txns, 1024);
        assert!(artifacts.len() <= MAX_DROPPED_PLACEHOLDERS);
        assert!(
            artifacts
                .iter()
                .all(|a| !a.content_retained && a.sha256.is_empty())
        );
        let _ = std::fs::remove_file(&idx.path);
    }

    #[test]
    fn quarantine_hard_link_refuses_overwrite_and_leaves_no_temp_file() {
        let base = temp_base("q_hardlink_no_overwrite");
        let cap_dir = base.join("caps");
        let qdir = base.join("q");
        std::fs::create_dir_all(&cap_dir).unwrap();
        create_private_test_dir(&qdir);
        let artifact = build_obex_artifact(
            1,
            0,
            "sample.bin".to_string(),
            String::new(),
            b"expected-quarantine-content".to_vec(),
            false,
        );
        let cap_file = cap_dir.join("cap.pcap");
        let dest = qdir.join(format!("{}.bin", artifact.sha256));
        std::fs::write(&dest, b"existing-different-content").unwrap();

        let err = write_quarantined_artifact(&artifact, &cap_file, &qdir)
            .expect_err("must refuse overwriting mismatched quarantine destination");
        assert!(
            err.to_string().contains("哈希不匹配") || err.to_string().contains("只读"),
            "unexpected error: {err}"
        );
        assert_eq!(std::fs::read(&dest).unwrap(), b"existing-different-content");
        let entries: Vec<_> = std::fs::read_dir(&qdir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec![format!("{}.bin", artifact.sha256)]);

        // Now place fresh file and verify idempotent reuse leaves no temp file.
        std::fs::remove_file(&dest).unwrap();
        let placed = write_quarantined_artifact(&artifact, &cap_file, &qdir).expect("place");
        assert_eq!(placed, dest);
        let reused = write_quarantined_artifact(&artifact, &cap_file, &qdir).expect("reuse");
        assert_eq!(reused, dest);
        assert!(std::fs::metadata(&dest).unwrap().permissions().readonly());
        let entries_after: Vec<_> = std::fs::read_dir(&qdir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries_after, vec![format!("{}.bin", artifact.sha256)]);

        let _ = std::fs::remove_dir_all(&base);
    }
}
