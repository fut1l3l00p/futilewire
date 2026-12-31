//! Pure-Rust, read-only, strictly bounded artifact inline preview helpers.
//!
//! Covers sanitized UTF-8 text preview, paged hex + ASCII dumps, bounded
//! PE32/PE32+ section table + Shannon entropy parsing, and header-only image
//! dimension/limit inspection (PNG, JPEG, GIF, BMP, WebP). Never executes bytes or
//! touches the filesystem.

use serde::{Deserialize, Serialize};

use crate::extract::shannon_entropy;
use crate::model::{sanitize_terminal_inline, sanitize_terminal_text};

/// Maximum bytes inspected for text preview (64 KiB).
pub const MAX_PREVIEW_TEXT_BYTES: usize = 64 * 1024;
/// Maximum lines returned in a text preview.
pub const MAX_PREVIEW_TEXT_LINES: usize = 500;
/// Default and maximum bytes rendered per hex preview page (16 KiB).
pub const MAX_PREVIEW_HEX_PAGE_BYTES: usize = 16 * 1024;
/// Maximum image byte size permitted for preview/decoding (8 MiB).
pub const MAX_PREVIEW_IMAGE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum image width or height (pixels).
pub const MAX_PREVIEW_IMAGE_DIM: u32 = 4096;
/// Maximum total decoded image pixel count (`width * height`).
pub const MAX_PREVIEW_IMAGE_PIXELS: u64 = 4_000_000;
/// Maximum PE section headers parsed from a single file.
pub const MAX_PE_SECTIONS: usize = 96;
/// Minimum fixed Optional Header size (excluding data directories) for PE32.
const PE32_OPT_HEADER_MIN: usize = 96;
/// Minimum fixed Optional Header size (excluding data directories) for PE32+.
const PE32_PLUS_OPT_HEADER_MIN: usize = 112;
/// Total byte budget across all PE section entropy scans (16 MiB).
pub const MAX_PE_ENTROPY_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Shannon entropy threshold (bits/byte) marking a PE section as high-entropy.
pub const PE_HIGH_ENTROPY_THRESHOLD: f32 = 7.0;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextPreview {
    pub text: String,
    pub byte_len: usize,
    pub total_bytes: usize,
    pub truncated: bool,
    pub lossy_utf8: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HexPreviewPage {
    pub offset: usize,
    pub end_offset: usize,
    pub total_bytes: usize,
    pub page_size: usize,
    pub lines: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PeSectionInfo {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_addr: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
    pub entropy: f32,
    pub high_entropy: bool,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PePreview {
    pub is_pe32_plus: bool,
    pub machine: u16,
    pub num_sections_declared: u16,
    pub sections_truncated: bool,
    pub sections: Vec<PeSectionInfo>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImagePreviewMeta {
    pub format: String,
    pub width: u32,
    pub height: u32,
    pub byte_len: usize,
    pub within_limits: bool,
    pub reject_reason: Option<String>,
}

/// Build a bounded, control-character-sanitized text preview from artifact bytes.
pub fn preview_text(data: &[u8], max_bytes: usize, max_lines: usize) -> TextPreview {
    let byte_cap = max_bytes.min(MAX_PREVIEW_TEXT_BYTES);
    let line_cap = max_lines.min(MAX_PREVIEW_TEXT_LINES);
    let total_bytes = data.len();
    let mut truncated = total_bytes > byte_cap;
    let slice = &data[..total_bytes.min(byte_cap)];

    let (raw, lossy_utf8, used_bytes) = match std::str::from_utf8(slice) {
        Ok(s) => (s.to_string(), false, slice.len()),
        Err(err) => {
            // If truncation split a trailing UTF-8 codepoint, keep the valid prefix cleanly.
            // This also covers a cut inside the very first multi-byte codepoint
            // (`valid_up_to == 0`), which must yield an empty lossless preview rather
            // than a replacement character.
            let valid_up_to = err.valid_up_to();
            let trailing_split = truncated && err.error_len().is_none();
            if trailing_split {
                let s = std::str::from_utf8(&slice[..valid_up_to]).unwrap_or("");
                (s.to_string(), false, valid_up_to)
            } else {
                (
                    String::from_utf8_lossy(slice).into_owned(),
                    true,
                    slice.len(),
                )
            }
        }
    };

    let sanitized = sanitize_terminal_text(&raw, true);
    let mut kept = Vec::new();
    for (idx, line) in sanitized.split('\n').enumerate() {
        if idx >= line_cap {
            truncated = true;
            break;
        }
        kept.push(line);
    }
    let text = kept.join("\n");

    TextPreview {
        text,
        byte_len: used_bytes,
        total_bytes,
        truncated,
        lossy_utf8,
    }
}

/// Render one bounded hex + ASCII page from `data`.
pub fn preview_hex_page(data: &[u8], offset: usize, page_size: usize) -> HexPreviewPage {
    let effective_page = page_size.clamp(16, MAX_PREVIEW_HEX_PAGE_BYTES);
    let total_bytes = data.len();
    let start = offset.min(total_bytes);
    let end = start.saturating_add(effective_page).min(total_bytes);
    let slice = &data[start..end];

    let mut lines = Vec::with_capacity(slice.len().div_ceil(16));
    let mut rel = 0usize;
    while rel < slice.len() {
        let row_end = rel.saturating_add(16).min(slice.len());
        let chunk = &slice[rel..row_end];
        let abs_off = start.saturating_add(rel);
        let mut line = String::with_capacity(80);
        use std::fmt::Write as _;
        let _ = write!(line, "{abs_off:08x}  ");
        for i in 0..16 {
            if i == 8 {
                line.push(' ');
            }
            if let Some(b) = chunk.get(i) {
                let _ = write!(line, "{b:02x} ");
            } else {
                line.push_str("   ");
            }
        }
        line.push_str(" |");
        for b in chunk {
            let ch = if b.is_ascii_graphic() || *b == b' ' {
                *b as char
            } else {
                '.'
            };
            line.push(ch);
        }
        for _ in chunk.len()..16 {
            line.push(' ');
        }
        line.push('|');
        lines.push(line);
        rel = row_end;
    }

    HexPreviewPage {
        offset: start,
        end_offset: end,
        total_bytes,
        page_size: effective_page,
        lines,
    }
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let slice = data.get(off..end)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let slice = data.get(off..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Strictly bounded pure-Rust PE32/PE32+ section table and Shannon entropy parser.
///
/// Returns `None` if `data` does not start with a valid `MZ` -> `PE\0\0` header
/// with a recognized optional header magic (`0x010b` or `0x020b`). All offsets
/// and sizes are guarded with `checked_*` arithmetic and slice bounds checks.
pub fn parse_pe_sections(data: &[u8]) -> Option<PePreview> {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = read_u32_le(data, 0x3c)? as usize;
    let pe_sig_end = e_lfanew.checked_add(4)?;
    if data.get(e_lfanew..pe_sig_end)? != b"PE\0\0" {
        return None;
    }

    let coff_off = pe_sig_end;
    let coff_end = coff_off.checked_add(20)?;
    if coff_end > data.len() {
        return None;
    }

    let machine = read_u16_le(data, coff_off)?;
    let num_sections_declared = read_u16_le(data, coff_off.checked_add(2)?)?;
    let size_of_opt_header = read_u16_le(data, coff_off.checked_add(16)?)? as usize;

    let opt_off = coff_end;
    let opt_end = opt_off.checked_add(size_of_opt_header)?;
    if size_of_opt_header < 2 || opt_end > data.len() {
        return None;
    }
    let opt_magic = read_u16_le(data, opt_off)?;
    let is_pe32_plus = match opt_magic {
        0x010b => false,
        0x020b => true,
        _ => return None,
    };
    // Reject optional headers too small to contain the fixed fields for their
    // magic; otherwise section parsing would start inside optional-header bytes.
    let min_opt_header = if is_pe32_plus {
        PE32_PLUS_OPT_HEADER_MIN
    } else {
        PE32_OPT_HEADER_MIN
    };
    if size_of_opt_header < min_opt_header {
        return None;
    }

    let mut warnings = Vec::new();
    let total_sec = num_sections_declared as usize;
    let sections_truncated = total_sec > MAX_PE_SECTIONS;
    let sec_limit = total_sec.min(MAX_PE_SECTIONS);
    if sections_truncated {
        warnings.push(format!(
            "节数量 {total_sec} 超过解析上限 {MAX_PE_SECTIONS}，仅显示前 {MAX_PE_SECTIONS} 个节"
        ));
    }

    let mut sections = Vec::with_capacity(sec_limit);
    let mut pos = opt_end;
    let mut entropy_budget_rem = MAX_PE_ENTROPY_TOTAL_BYTES;
    let mut entropy_budget_warned = false;
    for idx in 0..sec_limit {
        let Some(entry_end) = pos.checked_add(40) else {
            warnings.push(format!("第 {idx} 个节头偏移溢出，已停止解析"));
            break;
        };
        if entry_end > data.len() {
            warnings.push(format!(
                "节表在偏移 0x{pos:x} 处截断（实际解析 {idx}/{sec_limit} 个节）"
            ));
            break;
        }
        let name_bytes = &data[pos..pos + 8];
        let trimmed_end = name_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_bytes.len());
        let raw_name = String::from_utf8_lossy(&name_bytes[..trimmed_end]);
        let name = sanitize_terminal_inline(&raw_name);
        let virtual_size = read_u32_le(data, pos + 8).unwrap_or(0);
        let virtual_addr = read_u32_le(data, pos + 12).unwrap_or(0);
        let raw_size = read_u32_le(data, pos + 16).unwrap_or(0);
        let raw_offset = read_u32_le(data, pos + 20).unwrap_or(0);
        let characteristics = read_u32_le(data, pos + 36).unwrap_or(0);

        let roff = raw_offset as usize;
        let rsize = raw_size as usize;
        let (entropy, sec_truncated) = if rsize == 0 {
            (0.0, false)
        } else if roff >= data.len() {
            warnings.push(format!(
                "节 `{name}` 原始偏移 0x{raw_offset:x} 超出文件长度 {} 字节",
                data.len()
            ));
            (0.0, true)
        } else {
            let (available_end, out_of_bounds) = match roff.checked_add(rsize) {
                Some(end) if end <= data.len() => (end, false),
                _ => (data.len(), true),
            };
            let available_len = available_end.saturating_sub(roff);
            if entropy_budget_rem == 0 {
                if !entropy_budget_warned {
                    warnings.push(format!(
                        "PE 节熵扫描累计字节已达上限 {MAX_PE_ENTROPY_TOTAL_BYTES} B，后续节已跳过熵计算"
                    ));
                    entropy_budget_warned = true;
                }
                (0.0, true)
            } else {
                let scan_len = available_len.min(entropy_budget_rem);
                let budget_cut = scan_len < available_len;
                if out_of_bounds {
                    warnings.push(format!(
                        "节 `{name}` 原始区间 [0x{raw_offset:x}, +0x{raw_size:x}) 超出文件边界，已按可用字节计算熵"
                    ));
                }
                if budget_cut && !entropy_budget_warned {
                    warnings.push(format!(
                        "PE 节熵扫描累计字节已达上限 {MAX_PE_ENTROPY_TOTAL_BYTES} B，后续熵计算已截断"
                    ));
                    entropy_budget_warned = true;
                }
                entropy_budget_rem = entropy_budget_rem.saturating_sub(scan_len);
                (
                    shannon_entropy(&data[roff..roff + scan_len]),
                    out_of_bounds || budget_cut,
                )
            }
        };
        let high_entropy = entropy >= PE_HIGH_ENTROPY_THRESHOLD;
        sections.push(PeSectionInfo {
            name,
            virtual_size,
            virtual_addr,
            raw_offset,
            raw_size,
            characteristics,
            entropy,
            high_entropy,
            truncated: sec_truncated,
        });
        pos = entry_end;
    }

    Some(PePreview {
        is_pe32_plus,
        machine,
        num_sections_declared,
        sections_truncated,
        sections,
        warnings,
    })
}

fn read_u16_be(data: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let slice = data.get(off..end)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_u32_be(data: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let slice = data.get(off..end)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_i32_le(data: &[u8], off: usize) -> Option<i32> {
    let end = off.checked_add(4)?;
    let slice = data.get(off..end)?;
    Some(i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

const MAX_JPEG_HEADER_SCAN_BYTES: usize = 64 * 1024;

fn parse_jpeg_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() < 4 || data[0] != 0xFF || data[1] != 0xD8 {
        return None;
    }
    let scan_len = data.len().min(MAX_JPEG_HEADER_SCAN_BYTES);
    let data = &data[..scan_len];
    let mut pos = 2usize;
    let mut markers_seen = 0usize;
    while pos < data.len() && markers_seen < 4096 {
        markers_seen += 1;
        // Skip fill bytes before marker
        while pos < data.len() && data[pos] != 0xFF {
            pos += 1;
        }
        while pos < data.len() && data[pos] == 0xFF {
            pos += 1;
        }
        let marker = *data.get(pos)?;
        pos = pos.checked_add(1)?;
        // Standalone markers without length field
        if marker == 0xD9 || marker == 0xDA {
            return None;
        }
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            continue;
        }
        let seg_len = read_u16_be(data, pos)? as usize;
        if seg_len < 2 {
            return None;
        }
        let seg_end = pos.checked_add(seg_len)?;
        if seg_end > data.len() {
            return None;
        }
        // SOF0..SOF15 excluding DHT (C4), JPG (C8), DAC (CC)
        let is_sof = matches!(
            marker,
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
        );
        if is_sof {
            // Segment payload: len(2) + precision(1) + height(2) + width(2)
            if seg_len < 7 {
                return None;
            }
            let height = read_u16_be(data, pos.checked_add(3)?)? as u32;
            let width = read_u16_be(data, pos.checked_add(5)?)? as u32;
            return Some((width, height));
        }
        pos = seg_end;
    }
    None
}

fn read_u24_le(data: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(3)?;
    let slice = data.get(off..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], 0]))
}

fn parse_webp_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() < 20 || &data[0..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        return None;
    }
    let chunk_size = read_u32_le(data, 16)? as usize;
    match &data[12..16] {
        b"VP8 " => {
            if chunk_size < 10 || data.len() < 30 {
                return None;
            }
            // Bit 0 of frame tag is 0 for keyframe.
            if (data[20] & 0x01) != 0 {
                return None;
            }
            if data.get(23..26) != Some(&[0x9d, 0x01, 0x2a]) {
                return None;
            }
            let width = (read_u16_le(data, 26)? & 0x3fff) as u32;
            let height = (read_u16_le(data, 28)? & 0x3fff) as u32;
            Some((width, height))
        }
        b"VP8L" => {
            if chunk_size < 5 || data.len() < 25 || data[20] != 0x2f {
                return None;
            }
            let bits = read_u32_le(data, 21)?;
            let width = (bits & 0x3fff) + 1;
            let height = ((bits >> 14) & 0x3fff) + 1;
            Some((width, height))
        }
        b"VP8X" => {
            if chunk_size < 10 || data.len() < 30 {
                return None;
            }
            let width = read_u24_le(data, 24)?.checked_add(1)?;
            let height = read_u24_le(data, 27)?.checked_add(1)?;
            Some((width, height))
        }
        _ => None,
    }
}

/// Inspect PNG / JPEG / GIF / BMP / WebP headers without performing full pixel decode,
/// enforcing [`MAX_PREVIEW_IMAGE_BYTES`], [`MAX_PREVIEW_IMAGE_DIM`], and
/// [`MAX_PREVIEW_IMAGE_PIXELS`].
pub fn inspect_image_metadata(data: &[u8]) -> Option<ImagePreviewMeta> {
    let byte_len = data.len();
    let oversized = byte_len > MAX_PREVIEW_IMAGE_BYTES;
    let (format, width, height) = if data.len() >= 24
        && &data[..8] == b"\x89PNG\r\n\x1a\n"
        && data.get(12..16) == Some(b"IHDR")
    {
        ("PNG", read_u32_be(data, 16)?, read_u32_be(data, 20)?)
    } else if data.len() >= 10 && (&data[..6] == b"GIF87a" || &data[..6] == b"GIF89a") {
        (
            "GIF",
            read_u16_le(data, 6)? as u32,
            read_u16_le(data, 8)? as u32,
        )
    } else if data.len() >= 26 && &data[..2] == b"BM" {
        let dib_size = read_u32_le(data, 14)?;
        if dib_size == 12 {
            // BITMAPCOREHEADER
            (
                "BMP",
                read_u16_le(data, 18)? as u32,
                read_u16_le(data, 20)? as u32,
            )
        } else if dib_size >= 40 {
            let w = read_i32_le(data, 18)?.unsigned_abs();
            let h = read_i32_le(data, 22)?.unsigned_abs();
            ("BMP", w, h)
        } else {
            return None;
        }
    } else if let Some((w, h)) = parse_webp_dimensions(data) {
        ("WEBP", w, h)
    } else if !oversized && let Some((w, h)) = parse_jpeg_dimensions(data) {
        ("JPEG", w, h)
    } else if oversized && data.len() >= 2 && data[0] == 0xFF && data[1] == 0xD8 {
        // Oversized JPEG is rejected before scanning segments/dimensions.
        ("JPEG", 0, 0)
    } else {
        return None;
    };

    let reject_reason = if oversized {
        Some(format!(
            "图片体积 {byte_len} B 超过预览上限 {MAX_PREVIEW_IMAGE_BYTES} B"
        ))
    } else if width == 0 || height == 0 {
        Some("图片尺寸为 0，无法预览".to_string())
    } else if width > MAX_PREVIEW_IMAGE_DIM || height > MAX_PREVIEW_IMAGE_DIM {
        Some(format!(
            "图片分辨率 {width}×{height} 超过单边上限 {MAX_PREVIEW_IMAGE_DIM} px"
        ))
    } else {
        match (width as u64).checked_mul(height as u64) {
            Some(px) if px <= MAX_PREVIEW_IMAGE_PIXELS => None,
            Some(px) => Some(format!(
                "图片总像素 {px} 超过预览上限 {MAX_PREVIEW_IMAGE_PIXELS}"
            )),
            None => Some("图片像素计数溢出".to_string()),
        }
    };

    Some(ImagePreviewMeta {
        format: format.to_string(),
        width,
        height,
        byte_len,
        within_limits: reject_reason.is_none(),
        reject_reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_pe(is_pe32_plus: bool, section_payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 0x200];
        // DOS header
        buf[0] = b'M';
        buf[1] = b'Z';
        buf[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        // PE signature
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        // COFF header (20 bytes at 0x84..0x98)
        let machine: u16 = if is_pe32_plus { 0x8664 } else { 0x014c };
        buf[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        buf[0x86..0x88].copy_from_slice(&2u16.to_le_bytes()); // 2 sections
        let opt_size: u16 = if is_pe32_plus { 0xf0 } else { 0xe0 };
        buf[0x94..0x96].copy_from_slice(&opt_size.to_le_bytes());
        // Optional header magic at 0x98
        let magic: u16 = if is_pe32_plus { 0x020b } else { 0x010b };
        buf[0x98..0x9a].copy_from_slice(&magic.to_le_bytes());
        // Ensure buffer holds section headers
        let sec_off = 0x98 + opt_size as usize;
        let data_off = sec_off + 2 * 40;
        let aligned_off = (data_off + 0xff) & !0xff;
        if buf.len() < aligned_off + section_payload.len() {
            buf.resize(aligned_off + section_payload.len(), 0);
        }
        // Section 1: .text (uniform zeros -> entropy 0.0)
        buf[sec_off..sec_off + 5].copy_from_slice(b".text");
        buf[sec_off + 8..sec_off + 12].copy_from_slice(&256u32.to_le_bytes());
        buf[sec_off + 12..sec_off + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[sec_off + 16..sec_off + 20].copy_from_slice(&64u32.to_le_bytes());
        buf[sec_off + 20..sec_off + 24].copy_from_slice(&(aligned_off as u32).to_le_bytes());
        buf[sec_off + 36..sec_off + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        // Section 2: .packed (high entropy pseudo-bytes)
        let s2 = sec_off + 40;
        buf[s2..s2 + 7].copy_from_slice(b".packed");
        let p_off = aligned_off + 64;
        if buf.len() < p_off + section_payload.len() {
            buf.resize(p_off + section_payload.len(), 0);
        }
        buf[p_off..p_off + section_payload.len()].copy_from_slice(section_payload);
        buf[s2 + 8..s2 + 12].copy_from_slice(&(section_payload.len() as u32).to_le_bytes());
        buf[s2 + 12..s2 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        buf[s2 + 16..s2 + 20].copy_from_slice(&(section_payload.len() as u32).to_le_bytes());
        buf[s2 + 20..s2 + 24].copy_from_slice(&(p_off as u32).to_le_bytes());
        buf[s2 + 36..s2 + 40].copy_from_slice(&0xe000_0020u32.to_le_bytes());
        buf
    }

    #[test]
    fn text_preview_caps_bytes_lines_and_sanitizes_control_chars() {
        let mut raw = String::from("line1\x1b[31mred\nline2\r\n");
        for i in 3..=600 {
            raw.push_str(&format!("l{i}\n"));
        }
        let p = preview_text(raw.as_bytes(), MAX_PREVIEW_TEXT_BYTES, 10);
        assert!(p.truncated);
        assert!(!p.lossy_utf8);
        assert!(!p.text.contains('\x1b'));
        assert!(p.text.contains("\\x1b"));
        assert_eq!(p.text.lines().count(), 10);

        // Multi-byte UTF-8 boundary split should not introduce replacement chars
        let cn = "中文测试".repeat(20);
        let p2 = preview_text(cn.as_bytes(), 5, 10);
        assert!(p2.truncated);
        assert!(!p2.lossy_utf8);
        assert_eq!(p2.text, "中");
        assert_eq!(p2.byte_len, 3);

        // Cut inside the first multi-byte codepoint yields empty lossless preview.
        let p3 = preview_text("中".as_bytes(), 1, 10);
        assert!(p3.truncated);
        assert!(!p3.lossy_utf8);
        assert!(p3.text.is_empty());
        assert_eq!(p3.byte_len, 0);

        // Invalid UTF-8 triggers lossy flag
        let bad = preview_text(&[0xff, 0xfe, b'A'], 100, 10);
        assert!(bad.lossy_utf8);
        assert!(bad.text.contains('A'));
    }

    #[test]
    fn hex_preview_pages_cleanly_within_bounds() {
        let data: Vec<u8> = (0u8..=255).cycle().take(512).collect();
        let p0 = preview_hex_page(&data, 0, 128);
        assert_eq!(p0.offset, 0);
        assert_eq!(p0.end_offset, 128);
        assert_eq!(p0.lines.len(), 8);
        assert!(p0.lines[0].starts_with("00000000  00 01 02 03"));

        let p1 = preview_hex_page(&data, 480, 128);
        assert_eq!(p1.offset, 480);
        assert_eq!(p1.end_offset, 512);
        assert_eq!(p1.lines.len(), 2);

        let p_past = preview_hex_page(&data, 9999, 64);
        assert!(p_past.lines.is_empty());
        assert_eq!(p_past.offset, 512);
    }

    #[test]
    fn pe_parser_handles_pe32_pe32_plus_and_high_entropy() {
        let high: Vec<u8> = (0u8..=255).cycle().take(512).collect();
        for is_64 in [false, true] {
            let pe = build_synthetic_pe(is_64, &high);
            let parsed = parse_pe_sections(&pe).expect("valid synthetic PE");
            assert_eq!(parsed.is_pe32_plus, is_64);
            assert_eq!(parsed.sections.len(), 2);
            assert_eq!(parsed.sections[0].name, ".text");
            assert_eq!(parsed.sections[0].entropy, 0.0);
            assert!(!parsed.sections[0].high_entropy);
            assert_eq!(parsed.sections[1].name, ".packed");
            assert!(parsed.sections[1].entropy > 7.9);
            assert!(parsed.sections[1].high_entropy);
            assert!(parsed.warnings.is_empty());
        }
    }

    #[test]
    fn pe_parser_never_panics_on_malformed_or_overflowing_inputs() {
        assert!(parse_pe_sections(b"").is_none());
        assert!(parse_pe_sections(b"MZ").is_none());
        assert!(parse_pe_sections(b"NOT_A_PE").is_none());

        // Huge e_lfanew overflow
        let mut huge = vec![0u8; 0x50];
        huge[0..2].copy_from_slice(b"MZ");
        huge[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_pe_sections(&huge).is_none());

        // Bad optional header magic
        let mut bad_magic = build_synthetic_pe(false, b"ABCD");
        bad_magic[0x98..0x9a].copy_from_slice(&0x9999u16.to_le_bytes());
        assert!(parse_pe_sections(&bad_magic).is_none());

        // Optional header smaller than the fixed PE32/PE32+ fields must be rejected
        // instead of parsing optional-header bytes as the section table.
        let mut short_opt = build_synthetic_pe(false, b"ABCD");
        short_opt[0x94..0x96].copy_from_slice(&40u16.to_le_bytes());
        assert!(parse_pe_sections(&short_opt).is_none());
        let mut short_opt64 = build_synthetic_pe(true, b"ABCD");
        short_opt64[0x94..0x96].copy_from_slice(&96u16.to_le_bytes());
        assert!(parse_pe_sections(&short_opt64).is_none());

        // Truncated section table + overflowing raw_offset/raw_size + excessive section count
        let mut nasty = build_synthetic_pe(true, b"ABCD");
        nasty[0x86..0x88].copy_from_slice(&500u16.to_le_bytes());
        let s_off = 0x98 + 0xf0;
        nasty[s_off + 16..s_off + 20].copy_from_slice(&u32::MAX.to_le_bytes());
        nasty[s_off + 20..s_off + 24].copy_from_slice(&u32::MAX.to_le_bytes());
        let parsed = parse_pe_sections(&nasty).expect("tolerates malformed sections");
        assert!(parsed.sections_truncated);
        assert!(!parsed.warnings.is_empty());
        assert!(parsed.sections.len() <= MAX_PE_SECTIONS);
        assert!(parsed.sections[0].truncated);
    }

    #[test]
    fn image_metadata_inspects_formats_and_enforces_limits() {
        // Minimal PNG header
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&128u32.to_be_bytes());
        png.extend_from_slice(&64u32.to_be_bytes());
        png.extend_from_slice(&[8, 6, 0, 0, 0]);
        let m = inspect_image_metadata(&png).expect("png meta");
        assert_eq!(m.format, "PNG");
        assert_eq!((m.width, m.height), (128, 64));
        assert!(m.within_limits);

        // Oversized PNG dimensions rejected
        let mut big_png = png.clone();
        big_png[16..20].copy_from_slice(&10_000u32.to_be_bytes());
        big_png[20..24].copy_from_slice(&10_000u32.to_be_bytes());
        let mb = inspect_image_metadata(&big_png).expect("oversized png meta");
        assert!(!mb.within_limits);
        assert!(mb.reject_reason.is_some());

        // Minimal GIF header
        let gif = b"GIF89a\x20\x00\x10\x00\x00\x00\x00";
        let mg = inspect_image_metadata(gif).expect("gif meta");
        assert_eq!((mg.format.as_str(), mg.width, mg.height), ("GIF", 32, 16));
        assert!(mg.within_limits);

        // Minimal JPEG header with SOF0
        let jpeg = [
            0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00,
            0x30, 0x00, 0x40, 0x01, 0x01, 0x11, 0x00,
        ];
        let mj = inspect_image_metadata(&jpeg).expect("jpeg meta");
        assert_eq!((mj.format.as_str(), mj.width, mj.height), ("JPEG", 64, 48));
        assert!(mj.within_limits);

        // Minimal BMP header (BITMAPINFOHEADER 40 bytes)
        let mut bmp = vec![0u8; 54];
        bmp[0..2].copy_from_slice(b"BM");
        bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
        bmp[18..22].copy_from_slice(&80i32.to_le_bytes());
        bmp[22..26].copy_from_slice(&(-40i32).to_le_bytes());
        let mbmp = inspect_image_metadata(&bmp).expect("bmp meta");
        assert_eq!(
            (mbmp.format.as_str(), mbmp.width, mbmp.height),
            ("BMP", 80, 40)
        );
        assert!(mbmp.within_limits);

        // Malformed JPEG with length < 2 returns None without panic
        assert!(inspect_image_metadata(&[0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x01]).is_none());

        // N-05: Malformed JPEG SOF segment with seg_len < 7 must NOT read into the next segment.
        let malformed_sof = [
            0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x05, 0x08, 0x00,
            0x30, // SOF0 claims seg_len=5 (too short)
            0x00, 0x40, 0xFF, 0xD9, // trailing bytes in next segment
        ];
        assert!(inspect_image_metadata(&malformed_sof).is_none());

        // H-07: JPEG fill-byte / standalone marker cap returns None cleanly.
        let mut many_markers = vec![0xFF, 0xD8];
        for _ in 0..4200 {
            many_markers.extend_from_slice(&[0xFF, 0x01]);
        }
        many_markers.extend_from_slice(&[
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x10, 0x00, 0x10, 0x01, 0x01, 0x11, 0x00,
        ]);
        assert!(inspect_image_metadata(&many_markers).is_none());

        // H-07: BMP height = i32::MIN must not overflow or panic.
        let mut bmp_min_h = vec![0u8; 54];
        bmp_min_h[0..2].copy_from_slice(b"BM");
        bmp_min_h[14..18].copy_from_slice(&40u32.to_le_bytes());
        bmp_min_h[18..22].copy_from_slice(&16i32.to_le_bytes());
        bmp_min_h[22..26].copy_from_slice(&i32::MIN.to_le_bytes());
        let mbmp_min = inspect_image_metadata(&bmp_min_h).expect("bmp i32::MIN handled");
        assert_eq!(mbmp_min.format, "BMP");
        assert_eq!(mbmp_min.height, (i32::MIN).unsigned_abs());
        assert!(!mbmp_min.within_limits);

        // WebP VP8 (lossy) header
        let mut webp_vp8 = vec![0u8; 30];
        webp_vp8[0..4].copy_from_slice(b"RIFF");
        webp_vp8[4..8].copy_from_slice(&22u32.to_le_bytes());
        webp_vp8[8..12].copy_from_slice(b"WEBP");
        webp_vp8[12..16].copy_from_slice(b"VP8 ");
        webp_vp8[16..20].copy_from_slice(&10u32.to_le_bytes());
        webp_vp8[20] = 0x00; // keyframe
        webp_vp8[23..26].copy_from_slice(&[0x9d, 0x01, 0x2a]);
        webp_vp8[26..28].copy_from_slice(&320u16.to_le_bytes());
        webp_vp8[28..30].copy_from_slice(&240u16.to_le_bytes());
        let mw_vp8 = inspect_image_metadata(&webp_vp8).expect("webp vp8 meta");
        assert_eq!(
            (mw_vp8.format.as_str(), mw_vp8.width, mw_vp8.height),
            ("WEBP", 320, 240)
        );
        assert!(mw_vp8.within_limits);

        // WebP VP8L (lossless) header: width=64 (stored 63), height=48 (stored 47)
        let mut webp_vp8l = vec![0u8; 25];
        webp_vp8l[0..4].copy_from_slice(b"RIFF");
        webp_vp8l[4..8].copy_from_slice(&17u32.to_le_bytes());
        webp_vp8l[8..12].copy_from_slice(b"WEBP");
        webp_vp8l[12..16].copy_from_slice(b"VP8L");
        webp_vp8l[16..20].copy_from_slice(&5u32.to_le_bytes());
        webp_vp8l[20] = 0x2f;
        let bits: u32 = 63 | (47 << 14);
        webp_vp8l[21..25].copy_from_slice(&bits.to_le_bytes());
        let mw_vp8l = inspect_image_metadata(&webp_vp8l).expect("webp vp8l meta");
        assert_eq!(
            (mw_vp8l.format.as_str(), mw_vp8l.width, mw_vp8l.height),
            ("WEBP", 64, 48)
        );
        assert!(mw_vp8l.within_limits);

        // WebP VP8X (extended) header with oversized dimensions rejected before decode
        let mut webp_vp8x = vec![0u8; 30];
        webp_vp8x[0..4].copy_from_slice(b"RIFF");
        webp_vp8x[4..8].copy_from_slice(&22u32.to_le_bytes());
        webp_vp8x[8..12].copy_from_slice(b"WEBP");
        webp_vp8x[12..16].copy_from_slice(b"VP8X");
        webp_vp8x[16..20].copy_from_slice(&10u32.to_le_bytes());
        let w_minus_1 = 9_999u32.to_le_bytes();
        let h_minus_1 = 9_999u32.to_le_bytes();
        webp_vp8x[24..27].copy_from_slice(&w_minus_1[..3]);
        webp_vp8x[27..30].copy_from_slice(&h_minus_1[..3]);
        let mw_vp8x = inspect_image_metadata(&webp_vp8x).expect("webp vp8x meta");
        assert_eq!(mw_vp8x.format, "WEBP");
        assert_eq!((mw_vp8x.width, mw_vp8x.height), (10_000, 10_000));
        assert!(!mw_vp8x.within_limits);
        assert!(mw_vp8x.reject_reason.is_some());

        // Truncated/malformed WebP rejected cleanly
        assert!(inspect_image_metadata(b"RIFF\x10\x00\x00\x00WEBPVP8 ").is_none());
    }

    #[test]
    fn pe_parser_enforces_total_entropy_byte_budget_on_overlapping_sections() {
        let payload_len = 256 * 1024usize;
        let payload: Vec<u8> = (0u8..=255).cycle().take(payload_len).collect();
        let mut pe = build_synthetic_pe(true, &payload);
        let opt_size = 0xf0usize;
        let sec_off = 0x98 + opt_size;
        let data_off = sec_off + MAX_PE_SECTIONS * 40;
        let aligned_off = (data_off + 0xff) & !0xff;
        if pe.len() < aligned_off + payload_len {
            pe.resize(aligned_off + payload_len, 0);
        }
        pe[aligned_off..aligned_off + payload_len].copy_from_slice(&payload);
        // 96 overlapping sections all pointing to the same 256 KiB slice (96 * 256 KiB = 24 MiB > 16 MiB budget)
        pe[0x86..0x88].copy_from_slice(&(MAX_PE_SECTIONS as u16).to_le_bytes());
        for i in 0..MAX_PE_SECTIONS {
            let s = sec_off + i * 40;
            let name = format!(".ov{i:02}");
            pe[s..s + 8].fill(0);
            pe[s..s + name.len()].copy_from_slice(name.as_bytes());
            pe[s + 8..s + 12].copy_from_slice(&(payload_len as u32).to_le_bytes());
            pe[s + 12..s + 16].copy_from_slice(&(0x1000u32 + (i as u32) * 0x1000).to_le_bytes());
            pe[s + 16..s + 20].copy_from_slice(&(payload_len as u32).to_le_bytes());
            pe[s + 20..s + 24].copy_from_slice(&(aligned_off as u32).to_le_bytes());
            pe[s + 36..s + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        }
        let parsed = parse_pe_sections(&pe).expect("overlapping PE parses cleanly");
        assert_eq!(parsed.sections.len(), MAX_PE_SECTIONS);
        // First 64 sections consume 64 * 256 KiB = 16 MiB; sections 64..96 must be truncated with 0.0 entropy.
        assert!(!parsed.sections[0].truncated);
        assert!(parsed.sections[0].entropy > 7.9);
        assert!(parsed.sections[63].entropy > 7.9);
        assert!(!parsed.sections[63].truncated);
        assert!(parsed.sections[64].truncated);
        assert_eq!(parsed.sections[64].entropy, 0.0);
        assert!(parsed.sections[MAX_PE_SECTIONS - 1].truncated);
        assert!(parsed.warnings.iter().any(|w| w.contains("上限")));
    }
}
