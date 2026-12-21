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

/// Where an extracted artifact originated from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArtifactSource {
    HttpResponse,
    HttpUpload,
    FtpData,
    SmtpAttachment,
    CarvedPolyglot,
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

fn image_end_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| AhoCorasick::new(IMAGE_END_PATTERNS).expect("valid image end patterns"))
}

fn embed_magic_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasick::new(EMBED_MAGIC_PATTERNS).expect("valid embedded magic patterns")
    })
}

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

fn hex_sha256(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

fn hex_md5(data: &[u8]) -> String {
    let digest = md5::Md5::digest(data);
    hex::encode(digest)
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
    } else {
        let kind = match detected_ext {
            "jpg" | "jpeg" => 0usize,
            "png" => 1usize,
            _ => {
                if data.starts_with(&[0xFF, 0xD8]) {
                    0
                } else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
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

    let entropy = shannon_entropy(data);
    if entropy > 7.4 && data.len() >= 256 {
        risks.push(ArtifactRisk::HighEntropy);
        notes.push(format!("高熵内容：{entropy:.3} bits/byte"));
    }

    Analysis {
        detected_mime,
        detected_ext,
        entropy,
        sha256: hex_sha256(data),
        md5: hex_md5(data),
        risks,
        notes,
        tail_offset,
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
) -> Vec<ExtractedArtifact> {
    let mut out = Vec::new();
    for txn in txns {
        if should_keep_http_response(txn) {
            let id = out.len();
            let filename = guess_response_filename(txn, id);
            out.push(build_artifact(
                id,
                None,
                txn.stream_id,
                ArtifactSource::HttpResponse,
                filename,
                txn.content_type.clone(),
                &txn.resp_body,
                max_file_bytes,
            ));
        }
        for upload in &txn.uploads {
            let id = out.len();
            let filename = if upload.filename.trim().is_empty() {
                format!("upload_{id}.bin")
            } else {
                upload.filename.clone()
            };
            out.push(build_artifact(
                id,
                None,
                txn.stream_id,
                ArtifactSource::HttpUpload,
                filename,
                upload.content_type.clone(),
                &upload.data,
                max_file_bytes,
            ));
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

fn find_subslice_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return None;
    }
    haystack.windows(needle_lower.len()).position(|w| {
        w.iter()
            .zip(needle_lower)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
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

struct FtpCtrlSeg {
    seq: Option<u32>,
    pkt_idx: u32,
    data: Vec<u8>,
}

/// Reassemble one direction of an FTP control stream by wrapping TCP sequence
/// number, trimming retransmitted/overlapping bytes (including merged/resegmented
/// retransmits), and returning `(line_start_pkt_idx, line)` pairs in strict sequence order.
fn assemble_ftp_control_lines(segments: &[FtpCtrlSeg]) -> Vec<(u32, String)> {
    if segments.is_empty() {
        return Vec::new();
    }
    let has_seq = segments.iter().all(|s| s.seq.is_some());
    type FtpChunk = (Vec<u8>, Vec<(usize, u32)>);
    let mut chunks: Vec<FtpChunk> = Vec::new();

    if has_seq {
        let base = segments[0].seq.expect("checked all some");
        let mut refs: Vec<&FtpCtrlSeg> = segments.iter().collect();
        refs.sort_by_key(|seg| {
            (
                seg.seq.expect("checked all some").wrapping_sub(base) as i32,
                seg.pkt_idx,
            )
        });

        let mut cur_bytes: Vec<u8> = Vec::new();
        let mut cur_offsets: Vec<(usize, u32)> = Vec::new();
        let mut started = false;
        let mut next_seq = 0u32;

        for seg in refs {
            if seg.data.is_empty() {
                continue;
            }
            let seq = seg.seq.expect("checked all some");
            if !started {
                cur_offsets.push((0, seg.pkt_idx));
                cur_bytes.extend_from_slice(&seg.data);
                next_seq = seq.wrapping_add(seg.data.len() as u32);
                started = true;
                continue;
            }
            let diff = seq.wrapping_sub(next_seq) as i32;
            if diff < 0 {
                // Retransmission or overlap (including resegmented / merged segments):
                // skip already-covered prefix.
                let skip = next_seq.wrapping_sub(seq) as usize;
                if skip < seg.data.len() {
                    let tail = &seg.data[skip..];
                    cur_offsets.push((cur_bytes.len(), seg.pkt_idx));
                    cur_bytes.extend_from_slice(tail);
                    next_seq = next_seq.wrapping_add(tail.len() as u32);
                }
            } else if diff == 0 {
                cur_offsets.push((cur_bytes.len(), seg.pkt_idx));
                cur_bytes.extend_from_slice(&seg.data);
                next_seq = next_seq.wrapping_add(seg.data.len() as u32);
            } else {
                // Sequence gap: flush previous contiguous chunk so partial lines do not fuse.
                if !cur_bytes.is_empty() {
                    chunks.push((
                        std::mem::take(&mut cur_bytes),
                        std::mem::take(&mut cur_offsets),
                    ));
                }
                cur_offsets.push((0, seg.pkt_idx));
                cur_bytes.extend_from_slice(&seg.data);
                next_seq = seq.wrapping_add(seg.data.len() as u32);
            }
        }
        if !cur_bytes.is_empty() {
            chunks.push((cur_bytes, cur_offsets));
        }
    } else {
        let mut cur_bytes = Vec::new();
        let mut cur_offsets = Vec::new();
        for seg in segments {
            if !seg.data.is_empty() {
                cur_offsets.push((cur_bytes.len(), seg.pkt_idx));
                cur_bytes.extend_from_slice(&seg.data);
            }
        }
        if !cur_bytes.is_empty() {
            chunks.push((cur_bytes, cur_offsets));
        }
    }

    let lookup_pkt = |offsets: &[(usize, u32)], byte_pos: usize| -> u32 {
        match offsets.binary_search_by_key(&byte_pos, |(off, _)| *off) {
            Ok(i) => offsets[i].1,
            Err(0) => offsets.first().map(|(_, p)| *p).unwrap_or(0),
            Err(i) => offsets[i - 1].1,
        }
    };

    let mut lines = Vec::new();
    let chunk_count = chunks.len();
    for (chunk_idx, (bytes, offsets)) in chunks.into_iter().enumerate() {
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

fn extract_ftp(index: &CaptureIndex, max_file_bytes: usize) -> Vec<ExtractedArtifact> {
    let mut out = Vec::new();
    let mut consumed_streams: BTreeSet<u32> = BTreeSet::new();

    for control in &index.streams {
        if !stream_is_ftp(index, control) {
            continue;
        }
        // Collect control segments per direction, reassemble by wrapping TCP sequence
        // number with overlap/resegmentation trimming, then merge client/server lines
        // while preserving each direction's strict TCP sequence order (L-09, N-02, R-02).
        let pkt_indices = index.packets_for_stream(control.id);

        let mut pending_data_port: Option<u16> = None;
        let mut waiting_cmds: std::collections::VecDeque<PendingFtpCmd> =
            std::collections::VecDeque::new();
        let mut transfers: Vec<(bool, String, u16, u32)> = Vec::new(); // (is_retr, filename, port, cmd_pkt)
        let mut pending_dir_cmd = false;
        let mut seen_list_data_ports: Vec<(u16, u32)> = Vec::new();
        let mut server_ip: Option<std::net::IpAddr> = if control.dst_port == 21 {
            Some(control.dst_ip)
        } else if control.src_port == 21 {
            Some(control.src_ip)
        } else {
            None
        };
        let mut a2b_segs: Vec<FtpCtrlSeg> = Vec::new();
        let mut b2a_segs: Vec<FtpCtrlSeg> = Vec::new();

        for &pkt_idx in pkt_indices {
            let rec = match index.packets.get(pkt_idx as usize) {
                Some(r) => r,
                None => continue,
            };
            let Ok(bytes) = index.read_packet_bytes(pkt_idx as usize) else {
                continue;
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
            let is_b2a = index.packet_is_b2a_fast(pkt_idx as usize);
            let seg = FtpCtrlSeg {
                seq: parsed.tcp_seq,
                pkt_idx,
                data: payload.to_vec(),
            };
            if is_b2a {
                b2a_segs.push(seg);
            } else {
                a2b_segs.push(seg);
            }
        }

        let a2b_lines = assemble_ftp_control_lines(&a2b_segs);
        let b2a_lines = assemble_ftp_control_lines(&b2a_segs);

        // Two-pointer merge keeps each direction strictly in TCP sequence order
        // while interleaving client commands and server replies by packet index.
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
                        }) => transfers.push((is_retr, filename, p, cmd_pkt)),
                        Some(PendingFtpCmd::List { cmd_pkt }) => {
                            seen_list_data_ports.push((p, cmd_pkt))
                        }
                        None => pending_data_port = Some(p),
                    }
                    continue;
                }
                if pending_dir_cmd && trimmed.starts_with("226") {
                    pending_dir_cmd = false;
                }
                // Never treat server lines (e.g. `211-Features: ... MLSD`) as client commands!
                continue;
            }

            if let Some(p) = parse_port_command(trimmed).or_else(|| parse_eprt_command(trimmed)) {
                match waiting_cmds.pop_front() {
                    Some(PendingFtpCmd::Transfer {
                        is_retr,
                        filename,
                        cmd_pkt,
                    }) => transfers.push((is_retr, filename, p, cmd_pkt)),
                    Some(PendingFtpCmd::List { cmd_pkt }) => {
                        seen_list_data_ports.push((p, cmd_pkt))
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
                    seen_list_data_ports.push((p, pkt_idx));
                } else {
                    waiting_cmds.push_back(PendingFtpCmd::List { cmd_pkt: pkt_idx });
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
                        transfers.push((is_retr, name, port, pkt_idx));
                    } else {
                        waiting_cmds.push_back(PendingFtpCmd::Transfer {
                            is_retr,
                            filename: name,
                            cmd_pkt: pkt_idx,
                        });
                    }
                }
                continue;
            }
        }

        // Mark directory listing data streams as consumed so later fallback never picks them.
        for (list_port, list_cmd_pkt) in seen_list_data_ports {
            let listing_stream = index
                .streams
                .iter()
                .filter(|s| {
                    !consumed_streams.contains(&s.id)
                        && s.id != control.id
                        && s.proto == TransportProto::Tcp
                        && (s.src_port == list_port || s.dst_port == list_port)
                        && ((s.src_ip == control.src_ip && s.dst_ip == control.dst_ip)
                            || (s.src_ip == control.dst_ip && s.dst_ip == control.src_ip))
                })
                .min_by_key(|s| {
                    if s.first_pkt >= list_cmd_pkt {
                        (0u8, s.first_pkt - list_cmd_pkt)
                    } else {
                        (1u8, list_cmd_pkt - s.first_pkt)
                    }
                });
            if let Some(ds) = listing_stream {
                consumed_streams.insert(ds.id);
            }
        }

        for (is_retr, filename, port, cmd_pkt) in transfers {
            let matches_port_and_host = |s: &&StreamSummary| -> bool {
                !consumed_streams.contains(&s.id)
                    && s.id != control.id
                    && s.proto == TransportProto::Tcp
                    && (s.src_port == port || s.dst_port == port)
                    && ((s.src_ip == control.src_ip && s.dst_ip == control.dst_ip)
                        || (s.src_ip == control.dst_ip && s.dst_ip == control.src_ip))
            };
            // Prefer the closest unconsumed data stream near/after cmd_pkt.
            let data_stream = index
                .streams
                .iter()
                .filter(matches_port_and_host)
                .min_by_key(|s| {
                    if s.first_pkt >= cmd_pkt {
                        (0u8, s.first_pkt - cmd_pkt)
                    } else {
                        (1u8, cmd_pkt - s.first_pkt)
                    }
                });
            let Some(data_stream) = data_stream else {
                continue;
            };
            consumed_streams.insert(data_stream.id);
            let Ok(data_payload) = index.follow_stream(data_stream.id, max_file_bytes) else {
                continue;
            };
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
            for seg in &data_payload.segments {
                if seg.is_b2a == want_b2a && bytes.len() < max_file_bytes {
                    let take = seg.data.len().min(max_file_bytes - bytes.len());
                    bytes.extend_from_slice(&seg.data[..take]);
                }
            }
            if bytes.is_empty() {
                for seg in &data_payload.segments {
                    if bytes.len() >= max_file_bytes {
                        break;
                    }
                    let take = seg.data.len().min(max_file_bytes - bytes.len());
                    bytes.extend_from_slice(&seg.data[..take]);
                }
            }
            if bytes.is_empty() {
                continue;
            }
            let id = out.len();
            out.push(build_artifact(
                id,
                None,
                data_stream.id,
                ArtifactSource::FtpData,
                filename,
                String::new(),
                &bytes,
                max_file_bytes,
            ));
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
    let cleaned: String = raw
        .iter()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| *b as char)
        .collect();
    if cleaned.is_empty() {
        return Some(Vec::new());
    }
    let engine = base64::engine::general_purpose::STANDARD;
    if let Ok(v) = engine.decode(cleaned.as_bytes()) {
        return Some(v);
    }
    let mut padded = cleaned;
    while !padded.len().is_multiple_of(4) {
        padded.push('=');
    }
    base64::engine::general_purpose::STANDARD
        .decode(padded.as_bytes())
        .ok()
}

fn parse_mime_part(
    part: &[u8],
    fallback_index: usize,
    strip_terminal_dot: bool,
) -> Option<(String, String, Vec<u8>)> {
    let sep = find_subslice(part, b"\r\n\r\n")
        .map(|p| (p, 4))
        .or_else(|| find_subslice(part, b"\n\n").map(|p| (p, 2)))?;
    let headers_raw = &part[..sep.0];
    let body_raw = &part[sep.0 + sep.1..];
    let headers_text = String::from_utf8_lossy(headers_raw);
    let mut disposition = String::new();
    let mut content_type = String::new();
    let mut transfer_encoding = String::new();
    for line in headers_text.lines() {
        let line = line.trim_end_matches('\r');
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
    let mut body = body_raw.to_vec();
    // Trim the CRLF that precedes the next MIME boundary or the SMTP end-of-data dot.
    while body.last().is_some_and(|b| *b == b'\r' || *b == b'\n') {
        body.pop();
    }
    if strip_terminal_dot
        && body.last() == Some(&b'.')
        && body.len() >= 2
        && body[body.len() - 2] == b'\n'
    {
        body.pop();
        while body.last().is_some_and(|b| *b == b'\r' || *b == b'\n') {
            body.pop();
        }
    }
    let data = if transfer_encoding.contains("base64") {
        decode_base64_text(&body).unwrap_or(body)
    } else if transfer_encoding.contains("quoted-printable") {
        decode_quoted_printable(&body)
    } else {
        body
    };
    let name = filename.unwrap_or_else(|| format!("smtp_attachment_{fallback_index}.bin"));
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    Some((name, mime, data))
}

fn parse_smtp_attachments(raw: &[u8]) -> Vec<(String, String, Vec<u8>)> {
    let mut attachments = Vec::new();
    let mut boundary: Option<String> = None;
    if let Some(header_end) = find_subslice(raw, b"\r\n\r\n") {
        let top = String::from_utf8_lossy(&raw[..header_end]);
        for line in top.lines() {
            let line = line.trim_end_matches('\r');
            if let Some((name, value)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("content-type")
                && value.to_ascii_lowercase().contains("multipart")
            {
                boundary = extract_header_param(value, "boundary");
            }
        }
    }
    if let Some(boundary) = boundary {
        let delim = format!("--{boundary}");
        let delim = delim.as_bytes();
        let mut search_from = 0usize;
        let mut current_start: Option<usize> = None;
        let mut idx = 0usize;
        while let Some(rel) = find_subslice_from(raw, delim, search_from) {
            let after = rel + delim.len();
            let is_closing = raw.get(after..after + 2) == Some(b"--");
            if let Some(start) = current_start {
                let mut end = rel;
                if end >= 2 && &raw[end - 2..end] == b"\r\n" {
                    end -= 2;
                } else if end >= 1 && raw[end - 1] == b'\n' {
                    end -= 1;
                }
                if end > start
                    && let Some((name, mime, data)) = parse_mime_part(&raw[start..end], idx, false)
                {
                    idx += 1;
                    attachments.push((name, mime, data));
                }
            }
            if is_closing {
                break;
            }
            let mut part_start = after;
            if raw.get(part_start..part_start + 2) == Some(b"\r\n") {
                part_start += 2;
            } else if raw.get(part_start) == Some(&b'\n') {
                part_start += 1;
            }
            current_start = Some(part_start);
            search_from = part_start;
        }
    } else if let Some((name, mime, data)) = parse_mime_part(raw, 0, true) {
        attachments.push((name, mime, data));
    }
    attachments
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

fn extract_smtp(index: &CaptureIndex, max_file_bytes: usize) -> Vec<ExtractedArtifact> {
    let mut out = Vec::new();
    for stream in &index.streams {
        if !stream_is_smtp(index, stream) {
            continue;
        }
        let follow_limit = max_file_bytes.saturating_mul(4).max(1024 * 1024);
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
        for buf in [&a2b, &b2a] {
            let unstuffed = unstuff_smtp_dots(buf);
            let has_marker = find_subslice_ascii_ci(&unstuffed, b"content-disposition:").is_some()
                || find_subslice_ascii_ci(&unstuffed, b"content-type:").is_some()
                || find_subslice_ascii_ci(&unstuffed, b"filename=").is_some()
                || find_subslice_ascii_ci(&unstuffed, b"filename*=").is_some();
            if !has_marker {
                continue;
            }
            for (name, mime, data) in parse_smtp_attachments(&unstuffed) {
                let id = out.len();
                out.push(build_artifact(
                    id,
                    None,
                    stream.id,
                    ArtifactSource::SmtpAttachment,
                    name,
                    mime,
                    &data,
                    max_file_bytes,
                ));
            }
        }
    }
    out
}

/// Extract artifacts from HTTP responses/uploads, FTP transfers, and SMTP MIME attachments.
pub fn extract_artifacts(
    index: &CaptureIndex,
    txns: &[HttpTransaction],
    max_file_bytes: usize,
) -> Vec<ExtractedArtifact> {
    let mut out = extract_http(index, txns, max_file_bytes);
    out.extend(extract_ftp(index, max_file_bytes));
    out.extend(extract_smtp(index, max_file_bytes));
    for (i, artifact) in out.iter_mut().enumerate() {
        artifact.id = i;
    }
    // Share the single global memory budget with HTTP transactions already retained (N-16).
    let http_retained_bytes: usize = txns
        .iter()
        .map(|t| t.req_body.len().saturating_add(t.resp_body.len()))
        .sum();
    let mut global_used = 0usize;
    let budget = index.max_global_bytes.saturating_sub(http_retained_bytes);
    let mut exhausted = false;
    for artifact in &mut out {
        if exhausted || global_used.saturating_add(artifact.data.len()) > budget {
            artifact.data.clear();
            artifact.truncated = true;
            artifact.content_retained = false;
            global_used = budget;
            exhausted = true;
        } else {
            global_used += artifact.data.len();
        }
    }
    out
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
    if parent.data.is_empty() {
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
    for start in starts {
        let slice = &parent.data[start..];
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
        let child = build_artifact(
            id,
            Some(parent.id),
            parent.stream_id,
            ArtifactSource::CarvedPolyglot,
            filename,
            String::new(),
            slice,
            slice.len().max(1),
        );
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

fn normalize_dir_path(path: &Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(path) {
        return strip_verbatim_prefix(c);
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut clean = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                clean.pop();
            }
            other => clean.push(other.as_os_str()),
        }
    }
    // Walk up to the nearest existing ancestor so nonexistent child paths
    // still match canonicalized Windows/Unix prefixes (L-15).
    let mut suffix = Vec::new();
    let mut cur = clean.as_path();
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            suffix.push(name.to_os_string());
        }
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => return strip_verbatim_prefix(clean),
        }
    }
    let mut base = std::fs::canonicalize(cur)
        .map(strip_verbatim_prefix)
        .unwrap_or_else(|_| strip_verbatim_prefix(cur.to_path_buf()));
    for part in suffix.into_iter().rev() {
        base.push(part);
    }
    base
}

/// Returns true when `candidate` is the same directory as `base` or nested inside it.
pub fn is_same_or_inside_dir(base: &Path, candidate: &Path) -> bool {
    let base_norm = normalize_dir_path(base);
    let cand_norm = normalize_dir_path(candidate);
    cand_norm == base_norm || cand_norm.starts_with(&base_norm)
}

/// Write an artifact into a content-addressed quarantine file, refusing to
/// write into the original capture's directory tree.
pub fn write_quarantined_artifact(
    artifact: &ExtractedArtifact,
    capture_path: &Path,
    quarantine_dir: &Path,
) -> Result<PathBuf, CoreError> {
    if let Some(capture_parent) = capture_path.parent() {
        let capture_dir = if capture_parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            capture_parent
        };
        if is_same_or_inside_dir(capture_dir, quarantine_dir) {
            return Err(CoreError::Malformed(
                "隔离目录不能位于原抓包文件所在目录及其子目录内".to_string(),
            ));
        }
    }
    std::fs::create_dir_all(quarantine_dir)?;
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
        let bytes = std::fs::read(path)?;
        Ok(hex_sha256(&bytes).eq_ignore_ascii_case(&target_sha))
    };
    if dest.exists() {
        if dest_matches(&dest)? {
            return Ok(dest);
        }
        return Err(CoreError::Malformed(format!(
            "隔离文件哈希不匹配：{}",
            dest.display()
        )));
    }
    if truncated_empty && !data_sha.eq_ignore_ascii_case(&target_sha) {
        return Err(CoreError::Malformed(
            "截断制品缺少可写入数据，拒绝写入空文件".to_string(),
        ));
    }
    static TEMP_SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let serial = TEMP_SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = quarantine_dir.join(format!("{sha}.tmp.{}.{}", std::process::id(), serial));
    {
        let mut file = std::fs::File::create(&tmp)?;
        if let Err(err) = file.write_all(&artifact.data).and_then(|_| file.flush()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(err.into());
        }
    }
    match std::fs::rename(&tmp, &dest) {
        Ok(()) => {}
        Err(err) => {
            let _ = std::fs::remove_file(&tmp);
            if dest.exists() {
                if dest_matches(&dest)? {
                    return Ok(dest);
                }
                return Err(CoreError::Malformed(format!(
                    "隔离文件哈希不匹配：{}",
                    dest.display()
                )));
            }
            return Err(err.into());
        }
    }
    if let Ok(metadata) = std::fs::metadata(&dest) {
        let mut perms = metadata.permissions();
        perms.set_readonly(true);
        let _ = std::fs::set_permissions(&dest, perms);
    }
    Ok(dest)
}

/// Whether a filename carries an executable, script, or server-side template
/// extension that should be treated as dangerous on export.
pub fn is_dangerous_extension(name: &str) -> bool {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let Some((_, ext)) = base.rsplit_once('.') else {
        return false;
    };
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

fn sanitize_filename(name: &str) -> String {
    let mut s = String::with_capacity(name.len());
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
    while s.contains("..") {
        s = s.replace("..", "");
    }
    let s = s.trim().trim_end_matches(['.', ' ']).to_string();
    let mut result = if s.is_empty() || s == "." || s == ".." {
        "artifact.bin".to_string()
    } else {
        s
    };
    let stem = result
        .split('.')
        .next()
        .unwrap_or(&result)
        .to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit());
    if reserved {
        result.insert(0, '_');
    }
    truncate_filename(&result, 120)
}

fn split_name_for_collision(name: &str) -> (&str, &str) {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => (stem, ext),
        _ => (name, ""),
    }
}

/// Export an artifact into `dest_dir` with a sanitized, collision-free name.
/// Refuses to write a 0-byte file for artifacts whose body was dropped by budget limits (N-01).
pub fn export_artifact(
    artifact: &ExtractedArtifact,
    dest_dir: &Path,
    preserve_name: bool,
) -> Result<PathBuf, CoreError> {
    if !artifact.content_retained || (artifact.truncated && artifact.data.is_empty()) {
        return Err(CoreError::Malformed(format!(
            "工件 `{}` 因内存预算未保留正文内容（原大小 {} 字节），拒绝导出 0 字节文件",
            artifact.filename, artifact.size
        )));
    }
    std::fs::create_dir_all(dest_dir)?;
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
        let ext = sanitize_filename(ext_raw);
        let sha = if artifact.sha256.is_empty() {
            hex_sha256(&artifact.data)
        } else {
            artifact.sha256.clone()
        };
        format!("{sha}.{ext}")
    };
    let (stem, ext) = split_name_for_collision(&base_name);
    let mut n = 0usize;
    loop {
        let candidate_name = if n == 0 {
            base_name.clone()
        } else if ext.is_empty() {
            format!("{stem}_{n}")
        } else {
            format!("{stem}_{n}.{ext}")
        };
        let candidate = dest_dir.join(candidate_name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(mut file) => {
                file.write_all(&artifact.data)?;
                file.flush()?;
                return Ok(candidate);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                n += 1;
            }
            Err(err) => return Err(err.into()),
        }
    }
}
