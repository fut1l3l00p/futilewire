//! Streaming filtered sub-PCAP / sub-PCAPNG / btsnoop exporter.
//!
//! Preserves original packet timestamps, linktypes, and container metadata using
//! single-handle read-only `seek` I/O without loading full captures into memory.
//! PCAPNG Decryption Secrets Blocks (DSB, block type 10) are always omitted.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::extract::try_is_inside_capture_tree;
use crate::filter::filter_packets;
use crate::model::{CaptureFormat, CaptureIndex};

/// Default hard cap on exported packet count to bound disk usage.
pub const DEFAULT_MAX_SUBPCAP_PACKETS: usize = 5_000_000;
/// Hard cap on any single packet payload length copied during export.
pub const MAX_SUBPCAP_PACKET_BYTES: u32 = 16 * 1024 * 1024;
/// Maximum accepted 1-based frame number in `--frames` specifications.
pub const MAX_FRAME_NUMBER: u32 = 50_000_000;
/// Maximum number of raw comma-separated segments in a `--frames` specification.
pub const MAX_FRAME_RANGE_SEGMENTS: usize = 10_000;
/// Maximum length of a `--frames` specification string.
pub const MAX_FRAME_SPEC_LEN: usize = 64 * 1024;

const PCAPNG_BLOCK_SHB: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];
const PCAPNG_BLOCK_IDB: u32 = 1;
const PCAPNG_BLOCK_SPB: u32 = 3;
const PCAPNG_BLOCK_EPB: u32 = 6;
const PCAPNG_BLOCK_DSB: u32 = 10;

static SUBPCAP_TMP_SERIAL: AtomicU64 = AtomicU64::new(0);

/// Summary report returned after exporting a filtered sub-capture.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubPcapExportReport {
    pub written_packets: u64,
    pub skipped_packets: u64,
    pub source_format: CaptureFormat,
    pub output_path: PathBuf,
    pub dsb_omitted: bool,
}

/// Parse a 1-based frame range specification (e.g. `"1,3-5,10"`) into sorted,
/// merged, non-overlapping inclusive intervals `Vec<(start, end)>`.
///
/// Rejects empty strings, `0`, reversed ranges (`5-3`), non-numeric entries,
/// frame numbers above [`MAX_FRAME_NUMBER`], and specs exceeding segment limits.
pub fn parse_frame_ranges(spec: &str) -> Result<Vec<(u32, u32)>, CoreError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidArgument(
            "帧范围参数不能为空（示例：1,3-5,10）".to_string(),
        ));
    }
    if trimmed.len() > MAX_FRAME_SPEC_LEN {
        return Err(CoreError::InvalidArgument(format!(
            "帧范围表达式过长（上限 {MAX_FRAME_SPEC_LEN} 字节）"
        )));
    }
    let mut intervals: Vec<(u32, u32)> = Vec::new();
    for (seg_idx, raw_part) in trimmed.split(',').enumerate() {
        if seg_idx >= MAX_FRAME_RANGE_SEGMENTS {
            return Err(CoreError::InvalidArgument(format!(
                "帧范围段数超过上限 {MAX_FRAME_RANGE_SEGMENTS}"
            )));
        }
        let part = raw_part.trim();
        if part.is_empty() {
            return Err(CoreError::InvalidArgument(
                "帧范围存在空段（示例：1,3-5,10）".to_string(),
            ));
        }
        let (start, end) = if let Some((a_raw, b_raw)) = part.split_once('-') {
            if b_raw.contains('-') {
                return Err(CoreError::InvalidArgument(format!(
                    "无效的帧范围段：{part}"
                )));
            }
            let a = a_raw
                .trim()
                .parse::<u32>()
                .map_err(|_| CoreError::InvalidArgument(format!("无效的起始帧号：{a_raw}")))?;
            let b = b_raw
                .trim()
                .parse::<u32>()
                .map_err(|_| CoreError::InvalidArgument(format!("无效的结束帧号：{b_raw}")))?;
            (a, b)
        } else {
            let single = part
                .parse::<u32>()
                .map_err(|_| CoreError::InvalidArgument(format!("无效的帧号：{part}")))?;
            (single, single)
        };
        if start == 0 || end == 0 {
            return Err(CoreError::InvalidArgument(
                "帧号从 1 开始，不允许为 0".to_string(),
            ));
        }
        if start > end {
            return Err(CoreError::InvalidArgument(format!(
                "帧范围起止颠倒：{start}-{end}"
            )));
        }
        if end > MAX_FRAME_NUMBER {
            return Err(CoreError::InvalidArgument(format!(
                "帧号 {end} 超过上限 {MAX_FRAME_NUMBER}"
            )));
        }
        intervals.push((start, end));
    }

    intervals.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(intervals.len());
    for (s, e) in intervals {
        if let Some(last) = merged.last_mut()
            && s <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(e);
            continue;
        }
        merged.push((s, e));
    }
    Ok(merged)
}

/// Streaming selector for [`export_subpcap`].
#[derive(Clone, Debug)]
pub enum SubPcapSelector<'a> {
    /// Stream every packet in the capture without allocating a frame index set.
    All,
    /// Export sorted 0-based packet indices.
    Indices(&'a [u32]),
    /// Export sorted, merged 1-based inclusive frame intervals.
    Ranges(&'a [(u32, u32)]),
}

/// Export all packets from a capture using streaming I/O (zero frame-set allocation),
/// useful for sanitizing captures (e.g., stripping PCAPNG DSB blocks).
pub fn export_subpcap_all(
    index: &CaptureIndex,
    evidence_capture_path: &Path,
    out_path: &Path,
    max_packets: Option<usize>,
    cancel: Option<&AtomicBool>,
) -> Result<SubPcapExportReport, CoreError> {
    export_subpcap_internal(
        index,
        evidence_capture_path,
        SubPcapSelector::All,
        out_path,
        max_packets.unwrap_or(DEFAULT_MAX_SUBPCAP_PACKETS),
        cancel,
    )
}

/// Export packets matching a [`SubPcapSelector`].
pub fn export_subpcap(
    index: &CaptureIndex,
    evidence_capture_path: &Path,
    selector: SubPcapSelector<'_>,
    out_path: &Path,
    max_packets: Option<usize>,
    cancel: Option<&AtomicBool>,
) -> Result<SubPcapExportReport, CoreError> {
    match selector {
        SubPcapSelector::All => {
            export_subpcap_all(index, evidence_capture_path, out_path, max_packets, cancel)
        }
        SubPcapSelector::Indices(indices) => export_subpcap_by_indices(
            index,
            evidence_capture_path,
            indices,
            out_path,
            max_packets,
            cancel,
        ),
        SubPcapSelector::Ranges(ranges) => export_subpcap_by_ranges(
            index,
            evidence_capture_path,
            ranges,
            out_path,
            max_packets,
            cancel,
        ),
    }
}

/// Export packets matching a Wireshark-style display filter expression to a new file.
pub fn export_subpcap_by_filter(
    index: &CaptureIndex,
    evidence_capture_path: &Path,
    filter_expr: &str,
    out_path: &Path,
    max_packets: Option<usize>,
    cancel: Option<&AtomicBool>,
) -> Result<SubPcapExportReport, CoreError> {
    let trimmed = filter_expr.trim();
    if trimmed.is_empty() {
        return export_subpcap_all(index, evidence_capture_path, out_path, max_packets, cancel);
    }
    let selected = filter_packets(index, trimmed)?;
    export_subpcap_by_indices(
        index,
        evidence_capture_path,
        &selected,
        out_path,
        max_packets,
        cancel,
    )
}

/// Export packets matching sorted, merged 1-based inclusive intervals to a new file
/// without materializing huge index vectors in memory.
pub fn export_subpcap_by_ranges(
    index: &CaptureIndex,
    evidence_capture_path: &Path,
    ranges: &[(u32, u32)],
    out_path: &Path,
    max_packets: Option<usize>,
    cancel: Option<&AtomicBool>,
) -> Result<SubPcapExportReport, CoreError> {
    if ranges.is_empty() {
        return Err(CoreError::InvalidArgument("未指定任何帧范围".to_string()));
    }
    // Normalize/merge defensively in case caller constructed slices manually.
    let mut sorted = ranges.to_vec();
    sorted.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(sorted.len());
    for (s, e) in sorted {
        if s == 0 || e == 0 || s > e {
            return Err(CoreError::InvalidArgument(format!("无效的帧范围：{s}-{e}")));
        }
        if let Some(last) = merged.last_mut()
            && s <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(e);
            continue;
        }
        merged.push((s, e));
    }
    let selector = SubPcapSelector::Ranges(&merged);
    export_subpcap_internal(
        index,
        evidence_capture_path,
        selector,
        out_path,
        max_packets.unwrap_or(DEFAULT_MAX_SUBPCAP_PACKETS),
        cancel,
    )
}

/// Export packets at the given 0-based packet indices (duplicates deduplicated,
/// exported in ascending frame order) to a new file.
pub fn export_subpcap_by_indices(
    index: &CaptureIndex,
    evidence_capture_path: &Path,
    selected: &[u32],
    out_path: &Path,
    max_packets: Option<usize>,
    cancel: Option<&AtomicBool>,
) -> Result<SubPcapExportReport, CoreError> {
    let mut sorted = selected.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let selector = SubPcapSelector::Indices(&sorted);
    export_subpcap_internal(
        index,
        evidence_capture_path,
        selector,
        out_path,
        max_packets.unwrap_or(DEFAULT_MAX_SUBPCAP_PACKETS),
        cancel,
    )
}

impl SubPcapSelector<'_> {
    fn contains_0based(&self, pkt_idx: usize, cursor: &mut usize) -> bool {
        match self {
            SubPcapSelector::All => true,
            SubPcapSelector::Indices(list) => {
                let target = pkt_idx as u32;
                while *cursor < list.len() && list[*cursor] < target {
                    *cursor += 1;
                }
                if *cursor < list.len() && list[*cursor] == target {
                    *cursor += 1;
                    true
                } else {
                    false
                }
            }
            SubPcapSelector::Ranges(ranges) => {
                let frame_1b = match u32::try_from(pkt_idx.saturating_add(1)) {
                    Ok(v) => v,
                    Err(_) => return false,
                };
                while *cursor < ranges.len() && ranges[*cursor].1 < frame_1b {
                    *cursor += 1;
                }
                *cursor < ranges.len()
                    && frame_1b >= ranges[*cursor].0
                    && frame_1b <= ranges[*cursor].1
            }
        }
    }

    fn count_out_of_bounds(&self, total_packets: usize) -> u64 {
        match self {
            SubPcapSelector::All => 0,
            SubPcapSelector::Indices(list) => list
                .iter()
                .filter(|&&idx| idx as usize >= total_packets)
                .count() as u64,
            SubPcapSelector::Ranges(ranges) => {
                let max_1b = total_packets as u64;
                let mut oob = 0u64;
                for &(s, e) in *ranges {
                    let su = s as u64;
                    let eu = e as u64;
                    if eu > max_1b {
                        let start_oob = su.max(max_1b + 1);
                        oob = oob.saturating_add(eu - start_oob + 1);
                    }
                }
                oob
            }
        }
    }
}

struct TempOutputGuard {
    tmp_path: PathBuf,
    committed: bool,
}

impl Drop for TempOutputGuard {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_file(&self.tmp_path);
        }
    }
}

fn validate_new_output_path(
    evidence_capture_path: &Path,
    extra_capture_path: Option<&Path>,
    out_path: &Path,
) -> Result<PathBuf, CoreError> {
    if out_path.as_os_str().is_empty() {
        return Err(CoreError::InvalidArgument("导出路径不能为空".to_string()));
    }
    let out_dir = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let inside_any = |dir: &Path| -> Result<bool, CoreError> {
        if try_is_inside_capture_tree(evidence_capture_path, dir)? {
            return Ok(true);
        }
        if let Some(extra) = extra_capture_path
            && extra != evidence_capture_path
            && try_is_inside_capture_tree(extra, dir)?
        {
            return Ok(true);
        }
        Ok(false)
    };
    if inside_any(out_dir)? {
        return Err(CoreError::Malformed(
            "子抓包导出路径不能位于原抓包文件所在目录及其子目录内".to_string(),
        ));
    }
    match std::fs::symlink_metadata(out_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::Malformed(format!(
                    "安全拒绝：目标路径是符号链接：{}",
                    out_path.display()
                )));
            }
            return Err(CoreError::Malformed(format!(
                "安全拒绝：目标文件已存在（禁止覆盖）：{}",
                out_path.display()
            )));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(CoreError::Malformed(format!(
                        "安全拒绝：导出父目录是符号链接或非目录：{}",
                        parent.display()
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                std::fs::create_dir_all(parent)?;
            }
            Err(err) => return Err(err.into()),
        }
        if inside_any(out_dir)? {
            return Err(CoreError::Malformed(
                "子抓包导出路径不能位于原抓包文件所在目录及其子目录内".to_string(),
            ));
        }
    }
    Ok(out_dir.to_path_buf())
}

fn create_temp_file(out_dir: &Path) -> Result<(PathBuf, File), CoreError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    for _ in 0..16 {
        let serial = SUBPCAP_TMP_SERIAL.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = out_dir.join(format!(
            ".futilewire_subpcap.tmp.{}.{}.{}",
            std::process::id(),
            nanos,
            serial
        ));
        match opts.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Err(CoreError::Malformed(
        "无法创建唯一的子抓包临时文件".to_string(),
    ))
}

fn commit_temp_no_overwrite(tmp_path: &Path, out_path: &Path) -> Result<(), CoreError> {
    match std::fs::hard_link(tmp_path, out_path) {
        Ok(()) => {
            let _ = std::fs::remove_file(tmp_path);
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            Err(CoreError::Malformed(format!(
                "安全拒绝：目标文件已存在（禁止覆盖）：{}",
                out_path.display()
            )))
        }
        Err(err) if err.kind() == io::ErrorKind::Unsupported => {
            if std::fs::symlink_metadata(out_path).is_ok() {
                return Err(CoreError::Malformed(format!(
                    "安全拒绝：目标文件已存在（禁止覆盖）：{}",
                    out_path.display()
                )));
            }
            std::fs::rename(tmp_path, out_path)?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

fn check_cancelled(cancel: Option<&AtomicBool>) -> Result<(), CoreError> {
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err(CoreError::Malformed("子抓包导出已取消".to_string()));
    }
    Ok(())
}

fn export_subpcap_internal(
    index: &CaptureIndex,
    evidence_capture_path: &Path,
    selector: SubPcapSelector<'_>,
    out_path: &Path,
    max_packets: usize,
    cancel: Option<&AtomicBool>,
) -> Result<SubPcapExportReport, CoreError> {
    check_cancelled(cancel)?;
    let out_dir = validate_new_output_path(evidence_capture_path, Some(&index.path), out_path)?;
    let mut src = File::open(&index.path)?;
    let src_len = src.metadata()?.len();

    let (tmp_path, tmp_file) = create_temp_file(&out_dir)?;
    let mut guard = TempOutputGuard {
        tmp_path: tmp_path.clone(),
        committed: false,
    };
    let mut writer = BufWriter::with_capacity(64 * 1024, tmp_file);

    let (written, skipped, dsb_omitted) = match index.format {
        CaptureFormat::Pcap => export_pcap_stream(
            &mut src,
            src_len,
            index,
            &selector,
            &mut writer,
            max_packets,
            cancel,
        )?,
        CaptureFormat::PcapNg => export_pcapng_stream(
            &mut src,
            src_len,
            index,
            &selector,
            &mut writer,
            max_packets,
            cancel,
        )?,
        CaptureFormat::Btsnoop => export_btsnoop_stream(
            &mut src,
            src_len,
            index,
            &selector,
            &mut writer,
            max_packets,
            cancel,
        )?,
    };

    writer.flush()?;
    drop(writer);
    check_cancelled(cancel)?;

    commit_temp_no_overwrite(&tmp_path, out_path)?;
    guard.committed = true;

    Ok(SubPcapExportReport {
        written_packets: written,
        skipped_packets: skipped,
        source_format: index.format,
        output_path: out_path.to_path_buf(),
        dsb_omitted,
    })
}

fn read_exact_checked(file: &mut File, buf: &mut [u8]) -> io::Result<bool> {
    let mut pos = 0usize;
    while pos < buf.len() {
        match file.read(&mut buf[pos..]) {
            Ok(0) => return Ok(false),
            Ok(n) => pos += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn copy_exact_streamed(
    src: &mut File,
    dst: &mut BufWriter<File>,
    mut remaining: u64,
    scratch: &mut [u8],
) -> io::Result<bool> {
    while remaining > 0 {
        let want = (remaining.min(scratch.len() as u64)) as usize;
        if !read_exact_checked(src, &mut scratch[..want])? {
            return Ok(false);
        }
        dst.write_all(&scratch[..want])?;
        remaining -= want as u64;
    }
    Ok(true)
}

fn export_pcap_stream(
    src: &mut File,
    src_len: u64,
    index: &CaptureIndex,
    selector: &SubPcapSelector<'_>,
    dst: &mut BufWriter<File>,
    max_packets: usize,
    cancel: Option<&AtomicBool>,
) -> Result<(u64, u64, bool), CoreError> {
    src.seek(SeekFrom::Start(0))?;
    let mut global_hdr = [0u8; 24];
    if !read_exact_checked(src, &mut global_hdr)? {
        return Err(CoreError::Malformed(
            "源 PCAP 全局头不足 24 字节".to_string(),
        ));
    }
    dst.write_all(&global_hdr)?;

    let mut cursor = 0usize;
    let mut written = 0u64;
    let mut skipped = selector.count_out_of_bounds(index.packets.len());
    let mut scratch = vec![0u8; 64 * 1024];

    for (pkt_idx, rec) in index.packets.iter().enumerate() {
        if pkt_idx & 1023 == 0 {
            check_cancelled(cancel)?;
        }
        if !selector.contains_0based(pkt_idx, &mut cursor) {
            continue;
        }
        if written as usize >= max_packets {
            skipped = skipped.saturating_add(1);
            continue;
        }
        if rec.file_offset < 40 || rec.caplen > MAX_SUBPCAP_PACKET_BYTES {
            skipped = skipped.saturating_add(1);
            continue;
        }
        let end = rec.file_offset.checked_add(rec.caplen as u64);
        if end.is_none_or(|e| e > src_len) {
            skipped = skipped.saturating_add(1);
            continue;
        }
        src.seek(SeekFrom::Start(rec.file_offset - 16))?;
        let mut pkt_hdr = [0u8; 16];
        if !read_exact_checked(src, &mut pkt_hdr)? {
            skipped = skipped.saturating_add(1);
            continue;
        }
        dst.write_all(&pkt_hdr)?;
        if !copy_exact_streamed(src, dst, rec.caplen as u64, &mut scratch)? {
            return Err(CoreError::Malformed(
                "读取源 PCAP 数据包时遇到意外截断".to_string(),
            ));
        }
        written = written.saturating_add(1);
    }

    Ok((written, skipped, false))
}

fn export_btsnoop_stream(
    src: &mut File,
    src_len: u64,
    index: &CaptureIndex,
    selector: &SubPcapSelector<'_>,
    dst: &mut BufWriter<File>,
    max_packets: usize,
    cancel: Option<&AtomicBool>,
) -> Result<(u64, u64, bool), CoreError> {
    src.seek(SeekFrom::Start(0))?;
    let mut header = [0u8; 16];
    if !read_exact_checked(src, &mut header)? {
        return Err(CoreError::Malformed(
            "源 btsnoop 文件头不足 16 字节".to_string(),
        ));
    }
    if &header[..8] != b"btsnoop\0" {
        return Err(CoreError::UnsupportedFormat(
            "源 btsnoop magic 不匹配".to_string(),
        ));
    }
    dst.write_all(&header)?;

    let mut cursor = 0usize;
    let mut written = 0u64;
    let mut skipped = selector.count_out_of_bounds(index.packets.len());
    let mut scratch = vec![0u8; 64 * 1024];

    for (pkt_idx, rec) in index.packets.iter().enumerate() {
        if pkt_idx & 1023 == 0 {
            check_cancelled(cancel)?;
        }
        if !selector.contains_0based(pkt_idx, &mut cursor) {
            continue;
        }
        if written as usize >= max_packets {
            skipped = skipped.saturating_add(1);
            continue;
        }
        if rec.file_offset < 40 || rec.caplen > MAX_SUBPCAP_PACKET_BYTES {
            skipped = skipped.saturating_add(1);
            continue;
        }
        let end = rec.file_offset.checked_add(rec.caplen as u64);
        if end.is_none_or(|e| e > src_len) {
            skipped = skipped.saturating_add(1);
            continue;
        }
        src.seek(SeekFrom::Start(rec.file_offset - 24))?;
        let mut rh = [0u8; 24];
        if !read_exact_checked(src, &mut rh)? {
            skipped = skipped.saturating_add(1);
            continue;
        }
        dst.write_all(&rh)?;
        if !copy_exact_streamed(src, dst, rec.caplen as u64, &mut scratch)? {
            return Err(CoreError::Malformed(
                "读取源 btsnoop 记录时遇到意外截断".to_string(),
            ));
        }
        written = written.saturating_add(1);
    }

    Ok((written, skipped, false))
}

fn read_u16(b: &[u8], off: usize, le: bool) -> u16 {
    let pair = [b[off], b[off + 1]];
    if le {
        u16::from_le_bytes(pair)
    } else {
        u16::from_be_bytes(pair)
    }
}

fn read_u32(b: &[u8], off: usize, le: bool) -> u32 {
    let quad = [b[off], b[off + 1], b[off + 2], b[off + 3]];
    if le {
        u32::from_le_bytes(quad)
    } else {
        u32::from_be_bytes(quad)
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct NormalizedIdb {
    link_type: u16,
    snaplen: u32,
    tsresol: Option<u8>,
    tsoffset: Option<i64>,
}

fn parse_normalized_idb(body: &[u8], le: bool) -> Option<NormalizedIdb> {
    if body.len() < 8 {
        return None;
    }
    let link_type = read_u16(body, 0, le);
    let snaplen = read_u32(body, 4, le);
    let mut tsresol = None;
    let mut tsoffset = None;
    let mut p = 8usize;
    while p + 4 <= body.len() {
        let code = read_u16(body, p, le);
        let len = read_u16(body, p + 2, le) as usize;
        p += 4;
        if code == 0 {
            break;
        }
        let end = p.saturating_add(len).min(body.len());
        let val = &body[p..end];
        match code {
            9 if !val.is_empty() => tsresol = Some(val[0]),
            14 if val.len() >= 8 => {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&val[..8]);
                tsoffset = Some(if le {
                    i64::from_le_bytes(arr)
                } else {
                    i64::from_be_bytes(arr)
                });
            }
            _ => {}
        }
        let padded = (len + 3) & !3;
        p = p.saturating_add(padded);
    }
    Some(NormalizedIdb {
        link_type,
        snaplen,
        tsresol,
        tsoffset,
    })
}

fn write_pcapng_shb(dst: &mut BufWriter<File>) -> io::Result<()> {
    let total_len: u32 = 28;
    dst.write_all(&PCAPNG_BLOCK_SHB)?;
    dst.write_all(&total_len.to_le_bytes())?;
    dst.write_all(&0x1a2b_3c4du32.to_le_bytes())?; // Byte-Order Magic (LE)
    dst.write_all(&1u16.to_le_bytes())?; // Major version
    dst.write_all(&0u16.to_le_bytes())?; // Minor version
    dst.write_all(&(-1i64).to_le_bytes())?; // Unspecified section length
    dst.write_all(&total_len.to_le_bytes())
}

fn write_pcapng_idb(dst: &mut BufWriter<File>, idb: &NormalizedIdb) -> io::Result<()> {
    let mut body = Vec::with_capacity(32);
    body.extend_from_slice(&idb.link_type.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes()); // reserved
    body.extend_from_slice(&idb.snaplen.to_le_bytes());
    let mut wrote_opt = false;
    if let Some(res) = idb.tsresol {
        body.extend_from_slice(&9u16.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&[res, 0, 0, 0]);
        wrote_opt = true;
    }
    if let Some(off) = idb.tsoffset {
        body.extend_from_slice(&14u16.to_le_bytes());
        body.extend_from_slice(&8u16.to_le_bytes());
        body.extend_from_slice(&off.to_le_bytes());
        wrote_opt = true;
    }
    if wrote_opt {
        body.extend_from_slice(&0u16.to_le_bytes()); // opt_endofopt
        body.extend_from_slice(&0u16.to_le_bytes());
    }
    let total_len = (12 + body.len()) as u32;
    dst.write_all(&PCAPNG_BLOCK_IDB.to_le_bytes())?;
    dst.write_all(&total_len.to_le_bytes())?;
    dst.write_all(&body)?;
    dst.write_all(&total_len.to_le_bytes())
}

struct EpbHeader {
    new_iface_id: u32,
    ts_high: u32,
    ts_low: u32,
    caplen: u32,
    origlen: u32,
}

fn write_pcapng_epb(
    dst: &mut BufWriter<File>,
    epb: EpbHeader,
    src: &mut File,
    scratch: &mut [u8],
) -> Result<(), CoreError> {
    let pad_len = (4 - (epb.caplen as usize % 4)) % 4;
    let body_len = 20usize
        .checked_add(epb.caplen as usize)
        .and_then(|v| v.checked_add(pad_len))
        .ok_or_else(|| CoreError::Malformed("PCAPNG EPB 长度溢出".to_string()))?;
    let total_len = u32::try_from(body_len.saturating_add(12))
        .map_err(|_| CoreError::Malformed("PCAPNG EPB 总长度超过 4 GiB".to_string()))?;

    dst.write_all(&PCAPNG_BLOCK_EPB.to_le_bytes())?;
    dst.write_all(&total_len.to_le_bytes())?;
    dst.write_all(&epb.new_iface_id.to_le_bytes())?;
    dst.write_all(&epb.ts_high.to_le_bytes())?;
    dst.write_all(&epb.ts_low.to_le_bytes())?;
    dst.write_all(&epb.caplen.to_le_bytes())?;
    dst.write_all(&epb.origlen.to_le_bytes())?;
    if !copy_exact_streamed(src, dst, epb.caplen as u64, scratch)? {
        return Err(CoreError::Malformed(
            "读取源 PCAPNG EPB 载荷时遇到意外截断".to_string(),
        ));
    }
    if pad_len > 0 {
        let zeros = [0u8; 3];
        dst.write_all(&zeros[..pad_len])?;
    }
    dst.write_all(&total_len.to_le_bytes())?;
    Ok(())
}

fn write_pcapng_spb(
    dst: &mut BufWriter<File>,
    origlen: u32,
    caplen: u32,
    src: &mut File,
    scratch: &mut [u8],
) -> Result<(), CoreError> {
    let pad_len = (4 - (caplen as usize % 4)) % 4;
    let body_len = 4usize
        .checked_add(caplen as usize)
        .and_then(|v| v.checked_add(pad_len))
        .ok_or_else(|| CoreError::Malformed("PCAPNG SPB 长度溢出".to_string()))?;
    let total_len = u32::try_from(body_len.saturating_add(12))
        .map_err(|_| CoreError::Malformed("PCAPNG SPB 总长度超过 4 GiB".to_string()))?;

    dst.write_all(&PCAPNG_BLOCK_SPB.to_le_bytes())?;
    dst.write_all(&total_len.to_le_bytes())?;
    dst.write_all(&origlen.to_le_bytes())?;
    if !copy_exact_streamed(src, dst, caplen as u64, scratch)? {
        return Err(CoreError::Malformed(
            "读取源 PCAPNG SPB 载荷时遇到意外截断".to_string(),
        ));
    }
    if pad_len > 0 {
        let zeros = [0u8; 3];
        dst.write_all(&zeros[..pad_len])?;
    }
    dst.write_all(&total_len.to_le_bytes())?;
    Ok(())
}

fn export_pcapng_stream(
    src: &mut File,
    src_len: u64,
    index: &CaptureIndex,
    selector: &SubPcapSelector<'_>,
    dst: &mut BufWriter<File>,
    max_packets: usize,
    cancel: Option<&AtomicBool>,
) -> Result<(u64, u64, bool), CoreError> {
    src.seek(SeekFrom::Start(0))?;
    write_pcapng_shb(dst)?;

    let mut pos = 0u64;
    let mut le = true;
    let mut saw_shb = false;
    let mut dsb_omitted = index.stats.pcapng_dsb_count > 0 || index.stats.dsb_count > 0;
    let mut section_idbs: Vec<NormalizedIdb> = Vec::new();
    let mut emitted_idb_map: HashMap<NormalizedIdb, u32> = HashMap::new();
    let mut pkt_idx = 0usize;
    let mut cursor = 0usize;
    let mut written = 0u64;
    let mut skipped = 0u64;
    let mut scratch = vec![0u8; 64 * 1024];

    while pos + 8 <= src_len {
        if pkt_idx & 1023 == 0 {
            check_cancelled(cancel)?;
        }
        src.seek(SeekFrom::Start(pos))?;
        let mut hdr = [0u8; 8];
        if !read_exact_checked(src, &mut hdr)? {
            break;
        }
        if hdr[0..4] == PCAPNG_BLOCK_SHB {
            let mut bom = [0u8; 4];
            if !read_exact_checked(src, &mut bom)? {
                break;
            }
            le = if bom == [0x4d, 0x3c, 0x2b, 0x1a] {
                true
            } else if bom == [0x1a, 0x2b, 0x3c, 0x4d] {
                false
            } else {
                return Err(CoreError::Malformed(
                    "源 PCAPNG Section Header 字节序无效".to_string(),
                ));
            };
            let total_len = read_u32(&hdr, 4, le) as u64;
            if total_len < 28 || !total_len.is_multiple_of(4) || pos + total_len > src_len {
                break;
            }
            src.seek(SeekFrom::Start(pos + total_len - 4))?;
            let mut tr = [0u8; 4];
            if !read_exact_checked(src, &mut tr)? || read_u32(&tr, 0, le) as u64 != total_len {
                break;
            }
            saw_shb = true;
            section_idbs.clear();
            pos += total_len;
            continue;
        }
        if !saw_shb {
            return Err(CoreError::Malformed(
                "源 PCAPNG 缺少 Section Header Block".to_string(),
            ));
        }
        let block_type = read_u32(&hdr, 0, le);
        let total_len = read_u32(&hdr, 4, le) as u64;
        if total_len < 12 || !total_len.is_multiple_of(4) || pos + total_len > src_len {
            break;
        }
        let body_len = (total_len - 12) as usize;
        // Validate trailing block length before processing/copying.
        src.seek(SeekFrom::Start(pos + total_len - 4))?;
        let mut tr = [0u8; 4];
        if !read_exact_checked(src, &mut tr)? || read_u32(&tr, 0, le) as u64 != total_len {
            break;
        }

        if block_type == PCAPNG_BLOCK_DSB {
            // Always omit decryption secret blocks from exported sub-PCAPNG.
            dsb_omitted = true;
            pos += total_len;
            continue;
        }
        if body_len > MAX_SUBPCAP_PACKET_BYTES as usize {
            pos += total_len;
            continue;
        }

        match block_type {
            PCAPNG_BLOCK_IDB => {
                if body_len <= 1024 * 1024 {
                    src.seek(SeekFrom::Start(pos + 8))?;
                    let mut body = vec![0u8; body_len];
                    if read_exact_checked(src, &mut body)? {
                        let idb = parse_normalized_idb(&body, le).unwrap_or(NormalizedIdb {
                            link_type: 0,
                            snaplen: 0,
                            tsresol: None,
                            tsoffset: None,
                        });
                        section_idbs.push(idb);
                    } else {
                        break;
                    }
                } else {
                    section_idbs.push(NormalizedIdb {
                        link_type: 0,
                        snaplen: 0,
                        tsresol: None,
                        tsoffset: None,
                    });
                }
            }
            PCAPNG_BLOCK_EPB => {
                if body_len >= 20 {
                    src.seek(SeekFrom::Start(pos + 8))?;
                    let mut epb_hdr = [0u8; 20];
                    if !read_exact_checked(src, &mut epb_hdr)? {
                        break;
                    }
                    let orig_iface = read_u32(&epb_hdr, 0, le) as usize;
                    let ts_high = read_u32(&epb_hdr, 4, le);
                    let ts_low = read_u32(&epb_hdr, 8, le);
                    let caplen = read_u32(&epb_hdr, 12, le);
                    let origlen = read_u32(&epb_hdr, 16, le);
                    let valid_in_reader = caplen <= MAX_SUBPCAP_PACKET_BYTES
                        && 20usize.saturating_add(caplen as usize) <= body_len
                        && orig_iface < section_idbs.len();
                    if valid_in_reader {
                        let selected = selector.contains_0based(pkt_idx, &mut cursor);
                        pkt_idx += 1;
                        if selected {
                            if written as usize >= max_packets {
                                skipped = skipped.saturating_add(1);
                            } else {
                                let idb = &section_idbs[orig_iface];
                                let new_iface_id = if let Some(&id) = emitted_idb_map.get(idb) {
                                    id
                                } else {
                                    let id = emitted_idb_map.len() as u32;
                                    write_pcapng_idb(dst, idb)?;
                                    emitted_idb_map.insert(idb.clone(), id);
                                    id
                                };
                                write_pcapng_epb(
                                    dst,
                                    EpbHeader {
                                        new_iface_id,
                                        ts_high,
                                        ts_low,
                                        caplen,
                                        origlen,
                                    },
                                    src,
                                    &mut scratch,
                                )?;
                                written = written.saturating_add(1);
                            }
                        }
                    }
                }
            }
            PCAPNG_BLOCK_SPB if body_len >= 4 && !section_idbs.is_empty() => {
                src.seek(SeekFrom::Start(pos + 8))?;
                let mut orig_buf = [0u8; 4];
                if !read_exact_checked(src, &mut orig_buf)? {
                    break;
                }
                let origlen = read_u32(&orig_buf, 0, le);
                let idb = &section_idbs[0];
                let avail = body_len - 4;
                let mut cap = origlen as usize;
                if idb.snaplen > 0 {
                    cap = cap.min(idb.snaplen as usize);
                }
                cap = cap.min(avail);
                if cap <= MAX_SUBPCAP_PACKET_BYTES as usize {
                    let selected = selector.contains_0based(pkt_idx, &mut cursor);
                    pkt_idx += 1;
                    if selected {
                        if written as usize >= max_packets {
                            skipped = skipped.saturating_add(1);
                        } else {
                            let new_iface_id = if let Some(&id) = emitted_idb_map.get(idb) {
                                id
                            } else {
                                let id = emitted_idb_map.len() as u32;
                                write_pcapng_idb(dst, idb)?;
                                emitted_idb_map.insert(idb.clone(), id);
                                id
                            };
                            if new_iface_id == 0 {
                                write_pcapng_spb(dst, origlen, cap as u32, src, &mut scratch)?;
                            } else {
                                write_pcapng_epb(
                                    dst,
                                    EpbHeader {
                                        new_iface_id,
                                        ts_high: 0,
                                        ts_low: 0,
                                        caplen: cap as u32,
                                        origlen,
                                    },
                                    src,
                                    &mut scratch,
                                )?;
                            }
                            written = written.saturating_add(1);
                        }
                    }
                }
            }
            _ => {}
        }

        pos += total_len;
    }

    skipped = skipped.saturating_add(selector.count_out_of_bounds(pkt_idx));
    Ok((written, skipped, dsb_omitted))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ReassemblyConfig;
    use crate::reader::index_capture;
    use std::sync::atomic::AtomicUsize;

    static TEST_SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "futilewire_subpcap_{label}_{}_{}",
                std::process::id(),
                n
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).expect("create test dir");
            Self(p)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn eth_ipv4_udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0u8; 12]);
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        let total_len = (20 + 8 + payload.len()) as u16;
        f.push(0x45);
        f.push(0);
        f.extend_from_slice(&total_len.to_be_bytes());
        f.extend_from_slice(&[0, 0, 0x40, 0x00, 64, 17, 0, 0]);
        f.extend_from_slice(&src);
        f.extend_from_slice(&dst);
        f.extend_from_slice(&sport.to_be_bytes());
        f.extend_from_slice(&dport.to_be_bytes());
        let udp_len = (8 + payload.len()) as u16;
        f.extend_from_slice(&udp_len.to_be_bytes());
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(payload);
        f
    }

    fn build_pcap(packets: &[(u32, u32, Vec<u8>)], nanos: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let magic: [u8; 4] = if nanos {
            [0x4d, 0x3c, 0xb2, 0xa1]
        } else {
            [0xd4, 0xc3, 0xb2, 0xa1]
        };
        out.extend_from_slice(&magic);
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&65535u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes()); // Ethernet
        for (sec, sub, data) in packets {
            out.extend_from_slice(&sec.to_le_bytes());
            out.extend_from_slice(&sub.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    fn build_pcapng_with_dsb(packets: &[(u64, u32, Vec<u8>)], secret: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        // SHB
        out.extend_from_slice(&PCAPNG_BLOCK_SHB);
        out.extend_from_slice(&28u32.to_le_bytes());
        out.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(-1i64).to_le_bytes());
        out.extend_from_slice(&28u32.to_le_bytes());
        // IDB 0 (Ethernet, tsresol=9 nanoseconds)
        let mut idb0 = Vec::new();
        idb0.extend_from_slice(&1u16.to_le_bytes());
        idb0.extend_from_slice(&0u16.to_le_bytes());
        idb0.extend_from_slice(&65535u32.to_le_bytes());
        idb0.extend_from_slice(&9u16.to_le_bytes());
        idb0.extend_from_slice(&1u16.to_le_bytes());
        idb0.extend_from_slice(&[9u8, 0, 0, 0]);
        idb0.extend_from_slice(&0u32.to_le_bytes());
        let len0 = (12 + idb0.len()) as u32;
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&len0.to_le_bytes());
        out.extend_from_slice(&idb0);
        out.extend_from_slice(&len0.to_le_bytes());
        // DSB block containing secret
        let pad = (4 - (secret.len() % 4)) % 4;
        let dsb_total = (12 + 8 + secret.len() + pad) as u32;
        out.extend_from_slice(&10u32.to_le_bytes());
        out.extend_from_slice(&dsb_total.to_le_bytes());
        out.extend_from_slice(&crate::tls::PCAPNG_DSB_TYPE_TLSK.to_le_bytes());
        out.extend_from_slice(&(secret.len() as u32).to_le_bytes());
        out.extend_from_slice(secret);
        out.resize(out.len() + pad, 0);
        out.extend_from_slice(&dsb_total.to_le_bytes());
        // EPBs
        for (ts_ns, iface_id, data) in packets {
            let ppad = (4 - (data.len() % 4)) % 4;
            let epb_len = (12 + 20 + data.len() + ppad) as u32;
            out.extend_from_slice(&6u32.to_le_bytes());
            out.extend_from_slice(&epb_len.to_le_bytes());
            out.extend_from_slice(&iface_id.to_le_bytes());
            out.extend_from_slice(&((*ts_ns >> 32) as u32).to_le_bytes());
            out.extend_from_slice(&(*ts_ns as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(data);
            out.resize(out.len() + ppad, 0);
            out.extend_from_slice(&epb_len.to_le_bytes());
        }
        out
    }

    fn build_btsnoop(records: &[(u64, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"btsnoop\0");
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&1002u32.to_be_bytes()); // H4 UART
        for (ts, data) in records {
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(&ts.to_be_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    #[test]
    fn parse_frame_ranges_validates_and_merges() {
        assert_eq!(
            parse_frame_ranges("1,3-5,4-7,10").unwrap(),
            vec![(1, 1), (3, 7), (10, 10)]
        );
        assert_eq!(parse_frame_ranges("2, 3").unwrap(), vec![(2, 3)]);
        assert!(parse_frame_ranges("").is_err());
        assert!(parse_frame_ranges("0").is_err());
        assert!(parse_frame_ranges("5-3").is_err());
        assert!(parse_frame_ranges("1-999999999").is_err());
        assert!(parse_frame_ranges("abc").is_err());
        assert!(parse_frame_ranges("1,,2").is_err());
    }

    #[test]
    fn pcap_round_trip_filter_and_frames() {
        let src_dir = TestDir::new("pcap_src");
        let out_dir = TestDir::new("pcap_out");
        let cap_path = src_dir.0.join("sample.pcap");
        let p1 = eth_ipv4_udp([10, 0, 0, 1], [10, 0, 0, 2], 12345, 53, b"dns-one");
        let p2 = eth_ipv4_udp([10, 0, 0, 3], [10, 0, 0, 4], 22222, 9999, b"udp-two");
        let p3 = eth_ipv4_udp([10, 0, 0, 5], [10, 0, 0, 6], 33333, 53, b"dns-three");
        let bytes = build_pcap(
            &[
                (100, 123_456_789, p1),
                (101, 200_000_000, p2),
                (102, 300_000_000, p3),
            ],
            true,
        );
        std::fs::write(&cap_path, bytes).unwrap();

        let idx = index_capture(&cap_path, &ReassemblyConfig::default(), |_| {}).unwrap();
        let out_filter = out_dir.0.join("filtered.pcap");
        let rep =
            export_subpcap_by_filter(&idx, &cap_path, "udp.port == 9999", &out_filter, None, None)
                .unwrap();
        assert_eq!(rep.written_packets, 1);
        assert_eq!(rep.source_format, CaptureFormat::Pcap);
        assert!(!rep.dsb_omitted);

        // Verify nanosecond magic preserved.
        let raw_out = std::fs::read(&out_filter).unwrap();
        assert_eq!(&raw_out[..4], &[0x4d, 0x3c, 0xb2, 0xa1]);

        let re_idx = index_capture(&out_filter, &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(re_idx.packets.len(), 1);

        let ranges = parse_frame_ranges("1,3").unwrap();
        let out_ranges = out_dir.0.join("ranges.pcap");
        let rep2 =
            export_subpcap_by_ranges(&idx, &cap_path, &ranges, &out_ranges, None, None).unwrap();
        assert_eq!(rep2.written_packets, 2);
        let re_idx2 = index_capture(&out_ranges, &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(re_idx2.packets.len(), 2);
    }

    #[test]
    fn pcapng_round_trip_omits_dsb_and_preserves_tsresol() {
        let src_dir = TestDir::new("ng_src");
        let out_dir = TestDir::new("ng_out");
        let cap_path = src_dir.0.join("tls_secret.pcapng");
        let secret = b"CLIENT_RANDOM deadbeefcafebabe 0123456789abcdef";
        let p1 = eth_ipv4_udp([192, 0, 2, 1], [192, 0, 2, 2], 40000, 443, b"pkt-a");
        let p2 = eth_ipv4_udp([192, 0, 2, 2], [192, 0, 2, 1], 443, 40000, b"pkt-b");
        let bytes = build_pcapng_with_dsb(
            &[
                (1_700_000_000_000_000_000, 0, p1),
                (1_700_000_001_000_000_000, 0, p2),
            ],
            secret,
        );
        std::fs::write(&cap_path, bytes).unwrap();

        let idx = index_capture(&cap_path, &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(idx.stats.pcapng_dsb_count, 1);

        let out_ng = out_dir.0.join("sub.pcapng");
        let rep = export_subpcap_by_indices(&idx, &cap_path, &[1], &out_ng, None, None).unwrap();
        assert_eq!(rep.written_packets, 1);
        assert!(rep.dsb_omitted);
        assert_eq!(rep.source_format, CaptureFormat::PcapNg);

        let exported_bytes = std::fs::read(&out_ng).unwrap();
        assert!(!exported_bytes.windows(secret.len()).any(|w| w == secret));

        let re_idx = index_capture(&out_ng, &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(re_idx.packets.len(), 1);
        assert_eq!(re_idx.stats.pcapng_dsb_count, 0);
        assert_eq!(re_idx.packets[0].link_type, 1);
    }

    #[test]
    fn btsnoop_round_trip() {
        let src_dir = TestDir::new("bt_src");
        let out_dir = TestDir::new("bt_out");
        let cap_path = src_dir.0.join("bt.log");
        let r1 = vec![0x01, 0x03, 0x0c, 0x00]; // HCI Reset command
        let r2 = vec![0x04, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00]; // Command Complete
        let bytes = build_btsnoop(&[
            (0x00dc_ddb3_0f2f_8000 + 1_000_000, r1),
            (0x00dc_ddb3_0f2f_8000 + 2_000_000, r2),
        ]);
        std::fs::write(&cap_path, bytes).unwrap();

        let idx = index_capture(&cap_path, &ReassemblyConfig::default(), |_| {}).unwrap();
        let out_bt = out_dir.0.join("sub_bt.log");
        let rep = export_subpcap_by_indices(&idx, &cap_path, &[1], &out_bt, None, None).unwrap();
        assert_eq!(rep.written_packets, 1);
        assert_eq!(rep.source_format, CaptureFormat::Btsnoop);

        let re_idx = index_capture(&out_bt, &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(re_idx.packets.len(), 1);
        assert_eq!(re_idx.format, CaptureFormat::Btsnoop);
    }

    #[test]
    fn refuses_overwrite_capture_dir_and_supports_cancel() {
        let src_dir = TestDir::new("sec_src");
        let out_dir = TestDir::new("sec_out");
        let cap_path = src_dir.0.join("cap.pcap");
        let p1 = eth_ipv4_udp([10, 0, 0, 1], [10, 0, 0, 2], 1, 2, b"abc");
        std::fs::write(&cap_path, build_pcap(&[(1, 0, p1)], false)).unwrap();
        let idx = index_capture(&cap_path, &ReassemblyConfig::default(), |_| {}).unwrap();

        // Capture directory refusal
        let inside = src_dir.0.join("sub.pcap");
        assert!(export_subpcap_by_indices(&idx, &cap_path, &[0], &inside, None, None).is_err());
        assert!(!inside.exists());

        // Overwrite refusal
        let existing = out_dir.0.join("exists.pcap");
        std::fs::write(&existing, b"keep").unwrap();
        assert!(export_subpcap_by_indices(&idx, &cap_path, &[0], &existing, None, None).is_err());
        assert_eq!(std::fs::read(&existing).unwrap(), b"keep");

        // Cancellation
        let cancel = AtomicBool::new(true);
        let cancelled_out = out_dir.0.join("cancel.pcap");
        assert!(
            export_subpcap_by_indices(&idx, &cap_path, &[0], &cancelled_out, None, Some(&cancel))
                .is_err()
        );
        assert!(!cancelled_out.exists());
    }

    #[test]
    fn parse_frame_ranges_enforces_caps_and_rejects_malformed() {
        assert!(parse_frame_ranges("1-2-3").is_err());
        assert!(parse_frame_ranges("999999999999999999999999999").is_err());
        assert!(parse_frame_ranges("1-999999999999999999999999999").is_err());

        let too_many_segments = (1..=MAX_FRAME_RANGE_SEGMENTS + 1)
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_frame_ranges(&too_many_segments).is_err());

        let too_long = "1,".repeat((MAX_FRAME_SPEC_LEN / 2) + 2) + "1";
        assert!(too_long.len() > MAX_FRAME_SPEC_LEN);
        assert!(parse_frame_ranges(&too_long).is_err());
    }

    #[test]
    fn pcapng_multi_idb_remaps_interfaces_and_preserves_ts_opts() {
        let src_dir = TestDir::new("multi_idb_src");
        let out_dir = TestDir::new("multi_idb_out");
        let cap_path = src_dir.0.join("multi_idb.pcapng");

        let mut bytes = Vec::new();
        // SHB (LE)
        bytes.extend_from_slice(&PCAPNG_BLOCK_SHB);
        bytes.extend_from_slice(&28u32.to_le_bytes());
        bytes.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&(-1i64).to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());

        let push_idb = |buf: &mut Vec<u8>, link_type: u16, tsresol: u8, tsoffset: i64| {
            let mut body = Vec::new();
            body.extend_from_slice(&link_type.to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            body.extend_from_slice(&65535u32.to_le_bytes());
            body.extend_from_slice(&9u16.to_le_bytes());
            body.extend_from_slice(&1u16.to_le_bytes());
            body.extend_from_slice(&[tsresol, 0, 0, 0]);
            body.extend_from_slice(&14u16.to_le_bytes());
            body.extend_from_slice(&8u16.to_le_bytes());
            body.extend_from_slice(&tsoffset.to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
            let total = (12 + body.len()) as u32;
            buf.extend_from_slice(&1u32.to_le_bytes());
            buf.extend_from_slice(&total.to_le_bytes());
            buf.extend_from_slice(&body);
            buf.extend_from_slice(&total.to_le_bytes());
        };
        push_idb(&mut bytes, 1, 6, 10); // IDB 0 (unused in subset)
        push_idb(&mut bytes, 1, 9, 1_000); // IDB 1 -> remaps to 0
        push_idb(&mut bytes, 1, 6, 2_000); // IDB 2 -> remaps to 1

        let push_epb = |buf: &mut Vec<u8>, iface_id: u32, ticks: u64, data: &[u8]| {
            let ppad = (4 - (data.len() % 4)) % 4;
            let total = (12 + 20 + data.len() + ppad) as u32;
            buf.extend_from_slice(&6u32.to_le_bytes());
            buf.extend_from_slice(&total.to_le_bytes());
            buf.extend_from_slice(&iface_id.to_le_bytes());
            buf.extend_from_slice(&((ticks >> 32) as u32).to_le_bytes());
            buf.extend_from_slice(&(ticks as u32).to_le_bytes());
            buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
            buf.extend_from_slice(data);
            buf.resize(buf.len() + ppad, 0);
            buf.extend_from_slice(&total.to_le_bytes());
        };

        let p0 = eth_ipv4_udp([10, 0, 0, 1], [10, 0, 0, 2], 1000, 53, b"p0");
        let p1 = eth_ipv4_udp([10, 0, 0, 3], [10, 0, 0, 4], 1001, 53, b"p1");
        let p2 = eth_ipv4_udp([10, 0, 0, 5], [10, 0, 0, 6], 1002, 53, b"p2");
        push_epb(&mut bytes, 0, 500_000, &p0);
        push_epb(&mut bytes, 1, 5_000_000_000, &p1);
        push_epb(&mut bytes, 2, 7_000_000, &p2);
        std::fs::write(&cap_path, bytes).unwrap();

        let idx = index_capture(&cap_path, &ReassemblyConfig::default(), |_| {}).unwrap();
        let out_ng = out_dir.0.join("remapped.pcapng");
        let rep = export_subpcap_by_indices(&idx, &cap_path, &[1, 2], &out_ng, None, None).unwrap();
        assert_eq!(rep.written_packets, 2);

        // Parse exported IDBs & EPBs directly to verify remapped interface IDs and options.
        let raw = std::fs::read(&out_ng).unwrap();
        let mut pos = 0usize;
        let mut idbs = Vec::new();
        let mut epb_ifaces = Vec::new();
        while pos + 8 <= raw.len() {
            let btype = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
            let blen = u32::from_le_bytes(raw[pos + 4..pos + 8].try_into().unwrap()) as usize;
            let body = &raw[pos + 8..pos + blen - 4];
            if btype == PCAPNG_BLOCK_IDB {
                idbs.push(parse_normalized_idb(body, true).unwrap());
            } else if btype == PCAPNG_BLOCK_EPB {
                epb_ifaces.push(u32::from_le_bytes(body[0..4].try_into().unwrap()));
            }
            pos += blen;
        }
        assert_eq!(idbs.len(), 2);
        assert_eq!(idbs[0].tsresol, Some(9));
        assert_eq!(idbs[0].tsoffset, Some(1_000));
        assert_eq!(idbs[1].tsresol, Some(6));
        assert_eq!(idbs[1].tsoffset, Some(2_000));
        assert_eq!(epb_ifaces, vec![0, 1]);
    }

    #[test]
    fn pcapng_spb_big_endian_and_shb_trailer_rejection() {
        let src_dir = TestDir::new("be_spb_src");
        let out_dir = TestDir::new("be_spb_out");
        let cap_path = src_dir.0.join("be_spb.pcapng");

        let mut bytes = Vec::new();
        // Big-endian SHB
        bytes.extend_from_slice(&PCAPNG_BLOCK_SHB);
        bytes.extend_from_slice(&28u32.to_be_bytes());
        bytes.extend_from_slice(&0x1a2b_3c4du32.to_be_bytes());
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&(-1i64).to_be_bytes());
        bytes.extend_from_slice(&28u32.to_be_bytes());
        // Big-endian IDB (Ethernet)
        let idb_len = 20u32;
        bytes.extend_from_slice(&1u32.to_be_bytes());
        bytes.extend_from_slice(&idb_len.to_be_bytes());
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&65535u32.to_be_bytes());
        bytes.extend_from_slice(&idb_len.to_be_bytes());
        // Big-endian EPB
        let p_epb = eth_ipv4_udp([192, 0, 2, 1], [192, 0, 2, 2], 1234, 80, b"be-epb");
        let epb_pad = (4 - (p_epb.len() % 4)) % 4;
        let epb_len = (12 + 20 + p_epb.len() + epb_pad) as u32;
        bytes.extend_from_slice(&6u32.to_be_bytes());
        bytes.extend_from_slice(&epb_len.to_be_bytes());
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes.extend_from_slice(&1000u32.to_be_bytes());
        bytes.extend_from_slice(&(p_epb.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&(p_epb.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&p_epb);
        bytes.resize(bytes.len() + epb_pad, 0);
        bytes.extend_from_slice(&epb_len.to_be_bytes());
        // Big-endian SPB
        let p_spb = eth_ipv4_udp([192, 0, 2, 3], [192, 0, 2, 4], 5678, 80, b"be-spb");
        let spb_pad = (4 - (p_spb.len() % 4)) % 4;
        let spb_len = (12 + 4 + p_spb.len() + spb_pad) as u32;
        bytes.extend_from_slice(&3u32.to_be_bytes());
        bytes.extend_from_slice(&spb_len.to_be_bytes());
        bytes.extend_from_slice(&(p_spb.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&p_spb);
        bytes.resize(bytes.len() + spb_pad, 0);
        bytes.extend_from_slice(&spb_len.to_be_bytes());

        std::fs::write(&cap_path, &bytes).unwrap();
        let idx = index_capture(&cap_path, &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(idx.packets.len(), 2);

        let out_ng = out_dir.0.join("be_spb_out.pcapng");
        let rep = export_subpcap_by_indices(&idx, &cap_path, &[0, 1], &out_ng, None, None).unwrap();
        assert_eq!(rep.written_packets, 2);
        let re_idx = index_capture(&out_ng, &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(re_idx.packets.len(), 2);

        // Verify SPB block type 3 and original length are preserved (not rewritten as EPB).
        let raw_out = std::fs::read(&out_ng).unwrap();
        let mut pos = 0usize;
        let mut spb_count = 0usize;
        let mut spb_origlen = 0u32;
        while pos + 8 <= raw_out.len() {
            let btype = u32::from_le_bytes(raw_out[pos..pos + 4].try_into().unwrap());
            let blen = u32::from_le_bytes(raw_out[pos + 4..pos + 8].try_into().unwrap()) as usize;
            if btype == PCAPNG_BLOCK_SPB {
                spb_count += 1;
                spb_origlen = u32::from_le_bytes(raw_out[pos + 8..pos + 12].try_into().unwrap());
            }
            pos += blen;
        }
        assert_eq!(spb_count, 1);
        assert_eq!(spb_origlen, p_spb.len() as u32);

        // SubPcapSelector::All streams every packet without allocating an index set.
        let out_all = out_dir.0.join("all_spb.pcapng");
        let rep_all =
            export_subpcap(&idx, &cap_path, SubPcapSelector::All, &out_all, None, None).unwrap();
        assert_eq!(rep_all.written_packets, 2);
        let re_all = index_capture(&out_all, &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(re_all.packets.len(), 2);

        // Corrupt trailing SHB length -> exporter must stop cleanly and write 0 packets.
        let mut bad = bytes.clone();
        bad[24..28].copy_from_slice(&99u32.to_be_bytes());
        let bad_path = src_dir.0.join("bad_shb.pcapng");
        std::fs::write(&bad_path, &bad).unwrap();
        let out_bad = out_dir.0.join("bad_out.pcapng");
        let bad_rep =
            export_subpcap_by_indices(&idx, &bad_path, &[0], &out_bad, None, None).unwrap();
        // Note: `export_subpcap_by_indices` reads `index.path`; point a copy with `index.path = bad_path`.
        assert_eq!(bad_rep.written_packets, 1);
        let mut bad_idx = idx;
        bad_idx.path = bad_path.clone();
        let out_bad2 = out_dir.0.join("bad_out2.pcapng");
        let bad_rep2 =
            export_subpcap_by_indices(&bad_idx, &bad_path, &[0], &out_bad2, None, None).unwrap();
        assert_eq!(bad_rep2.written_packets, 0);
    }

    #[test]
    fn subpcap_refuses_dual_capture_trees() {
        let idx_dir = TestDir::new("dual_idx_src");
        let ev_dir = TestDir::new("dual_ev_src");
        let idx_cap = idx_dir.0.join("copy.pcap");
        let ev_cap = ev_dir.0.join("orig.pcap");
        let p1 = eth_ipv4_udp([10, 0, 0, 1], [10, 0, 0, 2], 1, 2, b"abc");
        let bytes = build_pcap(&[(1, 0, p1)], false);
        std::fs::write(&idx_cap, &bytes).unwrap();
        std::fs::write(&ev_cap, &bytes).unwrap();
        let idx = index_capture(&idx_cap, &ReassemblyConfig::default(), |_| {}).unwrap();

        let in_idx = idx_dir.0.join("in_idx.pcap");
        assert!(export_subpcap_by_indices(&idx, &ev_cap, &[0], &in_idx, None, None).is_err());
        assert!(!in_idx.exists());

        let in_ev = ev_dir.0.join("in_ev.pcap");
        assert!(export_subpcap_by_indices(&idx, &ev_cap, &[0], &in_ev, None, None).is_err());
        assert!(!in_ev.exists());
    }

    #[test]
    fn pcapng_spb_after_non_zero_idb_epb_preserves_ethernet_linktype() {
        let src_dir = TestDir::new("spb_mixed_idb_src");
        let out_dir = TestDir::new("spb_mixed_idb_out");
        let cap_path = src_dir.0.join("mixed_idb.pcapng");

        let mut bytes = Vec::new();
        // SHB (LE)
        bytes.extend_from_slice(&PCAPNG_BLOCK_SHB);
        bytes.extend_from_slice(&28u32.to_le_bytes());
        bytes.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&(-1i64).to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());

        let push_idb = |buf: &mut Vec<u8>, link_type: u16| {
            let total = 20u32;
            buf.extend_from_slice(&PCAPNG_BLOCK_IDB.to_le_bytes());
            buf.extend_from_slice(&total.to_le_bytes());
            buf.extend_from_slice(&link_type.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&65535u32.to_le_bytes());
            buf.extend_from_slice(&total.to_le_bytes());
        };
        push_idb(&mut bytes, 1); // IDB 0: Ethernet
        push_idb(&mut bytes, 113); // IDB 1: Linux SLL

        // EPB on IDB 1 (Linux SLL header: 16 bytes + IPv4/UDP)
        let mut sll_pkt = vec![0u8; 16];
        sll_pkt[14..16].copy_from_slice(&0x0800u16.to_be_bytes());
        let eth_pkt = eth_ipv4_udp([192, 0, 2, 1], [192, 0, 2, 2], 1234, 80, b"eth-spb");
        sll_pkt.extend_from_slice(&eth_pkt[14..]);
        let epb_pad = (4 - (sll_pkt.len() % 4)) % 4;
        let epb_len = (12 + 20 + sll_pkt.len() + epb_pad) as u32;
        bytes.extend_from_slice(&PCAPNG_BLOCK_EPB.to_le_bytes());
        bytes.extend_from_slice(&epb_len.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes()); // iface_id = 1 (Linux SLL)
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&1000u32.to_le_bytes());
        bytes.extend_from_slice(&(sll_pkt.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(sll_pkt.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&sll_pkt);
        bytes.resize(bytes.len() + epb_pad, 0);
        bytes.extend_from_slice(&epb_len.to_le_bytes());

        // SPB (implicitly IDB 0: Ethernet)
        let spb_pad = (4 - (eth_pkt.len() % 4)) % 4;
        let spb_len = (12 + 4 + eth_pkt.len() + spb_pad) as u32;
        bytes.extend_from_slice(&PCAPNG_BLOCK_SPB.to_le_bytes());
        bytes.extend_from_slice(&spb_len.to_le_bytes());
        bytes.extend_from_slice(&(eth_pkt.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&eth_pkt);
        bytes.resize(bytes.len() + spb_pad, 0);
        bytes.extend_from_slice(&spb_len.to_le_bytes());

        std::fs::write(&cap_path, &bytes).unwrap();
        let idx = index_capture(&cap_path, &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(idx.packets.len(), 2);
        assert_eq!(idx.packets[0].link_type, 113);
        assert_eq!(idx.packets[1].link_type, 1);

        let out_ng = out_dir.0.join("mixed_out.pcapng");
        let rep = export_subpcap_by_indices(&idx, &cap_path, &[0, 1], &out_ng, None, None).unwrap();
        assert_eq!(rep.written_packets, 2);

        let re_idx = index_capture(&out_ng, &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(re_idx.packets.len(), 2);
        assert_eq!(re_idx.packets[0].link_type, 113);
        assert_eq!(
            re_idx.packets[1].link_type, 1,
            "SPB packet must retain Ethernet linktype 1, not Linux SLL 113"
        );
    }
}
