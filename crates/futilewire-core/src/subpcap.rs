//! Streaming filtered sub-PCAP / sub-PCAPNG / btsnoop exporter.
//!
//! Preserves original packet timestamps, linktypes, and container metadata using
//! single-handle read-only `seek` I/O without loading full captures into memory.
//! PCAPNG Decryption Secrets Blocks (DSB, block type 10) are always omitted.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::extract::try_is_inside_capture_tree;
use crate::filter::filter_packets_with_cancel;
use crate::model::{CaptureFormat, CaptureIndex};

/// Default hard cap on exported packet count to bound disk usage.
pub const DEFAULT_MAX_SUBPCAP_PACKETS: usize = 5_000_000;
/// Hard cap on any single packet payload length copied during export.
pub const MAX_SUBPCAP_PACKET_BYTES: u32 = 16 * 1024 * 1024;
/// Hard cap on PCAPNG interfaces accepted/emitted during sub-PCAPNG export.
pub const MAX_SUBPCAP_INTERFACES: usize = 4_096;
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
const MAX_SUBPCAP_IDB_BODY_BYTES: usize = 1024 * 1024;
const SEQUENTIAL_SKIP_MAX_BYTES: u64 = 64 * 1024;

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
    let selected = filter_packets_with_cancel(index, trimmed, cancel)?;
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
    if ranges.len() > MAX_FRAME_RANGE_SEGMENTS {
        return Err(CoreError::InvalidArgument(format!(
            "帧范围段数超过上限 {MAX_FRAME_RANGE_SEGMENTS}"
        )));
    }
    for &(s, e) in ranges {
        if s == 0 || e == 0 {
            return Err(CoreError::InvalidArgument(
                "帧号从 1 开始，不允许为 0".to_string(),
            ));
        }
        if s > e {
            return Err(CoreError::InvalidArgument(format!("无效的帧范围：{s}-{e}")));
        }
        if e > MAX_FRAME_NUMBER {
            return Err(CoreError::InvalidArgument(format!(
                "帧号 {e} 超过上限 {MAX_FRAME_NUMBER}"
            )));
        }
    }
    // Only copy/sort/merge defensively when the caller did not already pass
    // sorted, non-overlapping intervals.
    let already_normalized = ranges.windows(2).all(|w| w[0].1 < w[1].0);
    let normalized;
    let merged: &[(u32, u32)] = if already_normalized {
        ranges
    } else {
        let mut sorted = ranges.to_vec();
        sorted.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(sorted.len());
        for (s, e) in sorted {
            if let Some(last) = merged.last_mut()
                && s <= last.1.saturating_add(1)
            {
                last.1 = last.1.max(e);
                continue;
            }
            merged.push((s, e));
        }
        normalized = merged;
        &normalized
    };
    let selector = SubPcapSelector::Ranges(merged);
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
    let already_normalized = selected.windows(2).all(|w| w[0] < w[1]);
    let normalized;
    let indices: &[u32] = if already_normalized {
        selected
    } else {
        let mut sorted = selected.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        normalized = sorted;
        &normalized
    };
    let selector = SubPcapSelector::Indices(indices);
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

fn is_inside_capture_tree(
    evidence_capture_path: &Path,
    extra_capture_path: Option<&Path>,
    dir: &Path,
) -> Result<bool, CoreError> {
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
}

/// Strictly read-only pre-flight validation of the sub-PCAP output path.
/// Never creates directories so a failed source open leaves no filesystem side effects.
fn validate_new_output_path_readonly(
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
    if is_inside_capture_tree(evidence_capture_path, extra_capture_path, out_dir)? {
        return Err(CoreError::Malformed(
            "子抓包导出路径不能位于原抓包文件所在目录及其子目录内".to_string(),
        ));
    }
    crate::fs_safe::validate_ancestors_real_dirs(out_path, "子抓包导出")?;
    match std::fs::symlink_metadata(out_path) {
        Ok(meta) => {
            if crate::fs_safe::is_symlink_or_reparse(&meta) {
                return Err(CoreError::Malformed(format!(
                    "安全拒绝：目标路径是符号链接或重解析点：{}",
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
    Ok(out_dir.to_path_buf())
}

/// Create and re-verify the output parent directory only after the source capture
/// has been opened successfully.
fn ensure_output_dir(
    evidence_capture_path: &Path,
    extra_capture_path: Option<&Path>,
    out_path: &Path,
    out_dir: &Path,
) -> Result<(), CoreError> {
    crate::fs_safe::validate_ancestors_real_dirs(out_path, "子抓包导出")?;
    match std::fs::symlink_metadata(out_dir) {
        Ok(meta) => {
            if crate::fs_safe::is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                return Err(CoreError::Malformed(format!(
                    "安全拒绝：导出父目录是符号链接、重解析点或非目录：{}",
                    out_dir.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            std::fs::create_dir_all(out_dir)?;
            crate::fs_safe::validate_ancestors_real_dirs(out_path, "子抓包导出")?;
            match std::fs::symlink_metadata(out_dir) {
                Ok(meta) => {
                    if crate::fs_safe::is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                        return Err(CoreError::Malformed(format!(
                            "安全拒绝：导出父目录是符号链接、重解析点或非目录：{}",
                            out_dir.display()
                        )));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    return Err(CoreError::Malformed(format!(
                        "安全拒绝：导出父目录创建后消失：{}",
                        out_dir.display()
                    )));
                }
                Err(err) => return Err(err.into()),
            }
        }
        Err(err) => return Err(err.into()),
    }
    if is_inside_capture_tree(evidence_capture_path, extra_capture_path, out_dir)? {
        return Err(CoreError::Malformed(
            "子抓包导出路径不能位于原抓包文件所在目录及其子目录内".to_string(),
        ));
    }
    Ok(())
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
    crate::fs_safe::commit_temp_file_no_overwrite(tmp_path, out_path).map_err(|err| {
        if err.kind() == io::ErrorKind::AlreadyExists {
            CoreError::Malformed(format!(
                "安全拒绝：目标文件已存在（禁止覆盖）：{}",
                out_path.display()
            ))
        } else {
            err.into()
        }
    })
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
    let out_dir =
        validate_new_output_path_readonly(evidence_capture_path, Some(&index.path), out_path)?;
    let mut src = StreamReader::new(index.open_verified_capture_file()?)?;
    let src_len = src.len();
    ensure_output_dir(evidence_capture_path, Some(&index.path), out_path, &out_dir)?;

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
    if let Err(err) = crate::fs_safe::set_path_readonly_no_follow_checked(out_path) {
        let _ = std::fs::remove_file(out_path);
        return Err(err.into());
    }

    Ok(SubPcapExportReport {
        written_packets: written,
        skipped_packets: skipped,
        source_format: index.format,
        output_path: out_path.to_path_buf(),
        dsb_omitted,
    })
}

const STREAM_READER_BUF_BYTES: usize = 64 * 1024;

/// Sequential buffering reader wrapper that tracks the absolute stream position
/// and avoids per-packet `seek` calls that would discard `BufReader` buffers.
struct StreamReader {
    inner: BufReader<File>,
    pos: u64,
    len: u64,
}

impl StreamReader {
    fn new(file: File) -> io::Result<Self> {
        let len = file.metadata()?.len();
        Ok(Self {
            inner: BufReader::with_capacity(STREAM_READER_BUF_BYTES, file),
            pos: 0,
            len,
        })
    }

    fn len(&self) -> u64 {
        self.len
    }

    fn position(&self) -> u64 {
        self.pos
    }

    fn reset_to_start(&mut self) -> io::Result<()> {
        if self.pos != 0 {
            self.inner.seek(SeekFrom::Start(0))?;
            self.pos = 0;
        }
        Ok(())
    }

    fn skip_sequential(&mut self, mut remaining: u64) -> io::Result<()> {
        let mut buf = [0u8; 8 * 1024];
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = loop {
                match self.inner.read(&mut buf[..want]) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "stream truncated while skipping",
                        ));
                    }
                    Ok(n) => break n,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err),
                }
            };
            remaining -= n as u64;
            self.pos = self.pos.saturating_add(n as u64);
        }
        Ok(())
    }

    /// Move to an absolute offset, preferring sequential buffered reads for
    /// adjacent/short-span forward skips to preserve `BufReader` locality.
    fn seek_to(&mut self, target: u64) -> io::Result<()> {
        if target == self.pos {
            return Ok(());
        }
        if target > self.pos {
            let delta = target - self.pos;
            if delta <= SEQUENTIAL_SKIP_MAX_BYTES {
                return self.skip_sequential(delta);
            }
        }
        self.inner.seek(SeekFrom::Start(target))?;
        self.pos = target;
        Ok(())
    }

    fn read_exact_checked(&mut self, buf: &mut [u8]) -> io::Result<bool> {
        let mut pos = 0usize;
        while pos < buf.len() {
            match self.inner.read(&mut buf[pos..]) {
                Ok(0) => {
                    self.pos = self.pos.saturating_add(pos as u64);
                    return Ok(false);
                }
                Ok(n) => pos += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        self.pos = self.pos.saturating_add(pos as u64);
        Ok(true)
    }

    fn copy_exact_to(
        &mut self,
        dst: &mut BufWriter<File>,
        mut remaining: u64,
        scratch: &mut [u8],
    ) -> io::Result<bool> {
        while remaining > 0 {
            let want = (remaining.min(scratch.len() as u64)) as usize;
            if !self.read_exact_checked(&mut scratch[..want])? {
                return Ok(false);
            }
            dst.write_all(&scratch[..want])?;
            remaining -= want as u64;
        }
        Ok(true)
    }

    /// Consume any unread block-body bytes (preferring sequential buffered
    /// consumption for small spans) and validate the 4-byte trailing length.
    fn finish_block(&mut self, block_end: u64, total_len: u64, le: bool) -> Result<(), CoreError> {
        let trailer_pos = block_end
            .checked_sub(4)
            .ok_or_else(|| CoreError::Malformed("PCAPNG 块长度无效".to_string()))?;
        if self.pos > trailer_pos {
            return Err(CoreError::Malformed(
                "PCAPNG 块体越界越过尾部长度".to_string(),
            ));
        }
        self.seek_to(trailer_pos)
            .map_err(|err| CoreError::Malformed(format!("PCAPNG 块体读取截断：{err}")))?;
        let mut tr = [0u8; 4];
        if !self
            .read_exact_checked(&mut tr)
            .map_err(|err| CoreError::Malformed(format!("PCAPNG 块尾部读取失败：{err}")))?
        {
            return Err(CoreError::Malformed("PCAPNG 块尾部长度缺失".to_string()));
        }
        if read_u32(&tr, 0, le) as u64 != total_len {
            return Err(CoreError::Malformed(format!(
                "PCAPNG 块首尾长度不匹配（期望 {total_len}）"
            )));
        }
        Ok(())
    }
}

fn export_pcap_stream(
    src: &mut StreamReader,
    src_len: u64,
    index: &CaptureIndex,
    selector: &SubPcapSelector<'_>,
    dst: &mut BufWriter<File>,
    max_packets: usize,
    cancel: Option<&AtomicBool>,
) -> Result<(u64, u64, bool), CoreError> {
    src.reset_to_start()?;
    let mut global_hdr = [0u8; 24];
    if !src.read_exact_checked(&mut global_hdr)? {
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
        src.seek_to(rec.file_offset - 16)
            .map_err(|err| CoreError::Malformed(format!("源 PCAP 数据包偏移不可读：{err}")))?;
        let mut pkt_hdr = [0u8; 16];
        if !src.read_exact_checked(&mut pkt_hdr)? {
            return Err(CoreError::Malformed(
                "读取源 PCAP 数据包头时遇到意外截断".to_string(),
            ));
        }
        dst.write_all(&pkt_hdr)?;
        if !src.copy_exact_to(dst, rec.caplen as u64, &mut scratch)? {
            return Err(CoreError::Malformed(
                "读取源 PCAP 数据包时遇到意外截断".to_string(),
            ));
        }
        written = written.saturating_add(1);
    }

    Ok((written, skipped, false))
}

fn export_btsnoop_stream(
    src: &mut StreamReader,
    src_len: u64,
    index: &CaptureIndex,
    selector: &SubPcapSelector<'_>,
    dst: &mut BufWriter<File>,
    max_packets: usize,
    cancel: Option<&AtomicBool>,
) -> Result<(u64, u64, bool), CoreError> {
    src.reset_to_start()?;
    let mut header = [0u8; 16];
    if !src.read_exact_checked(&mut header)? {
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
        src.seek_to(rec.file_offset - 24)
            .map_err(|err| CoreError::Malformed(format!("源 btsnoop 记录偏移不可读：{err}")))?;
        let mut rh = [0u8; 24];
        if !src.read_exact_checked(&mut rh)? {
            return Err(CoreError::Malformed(
                "读取源 btsnoop 记录头时遇到意外截断".to_string(),
            ));
        }
        dst.write_all(&rh)?;
        if !src.copy_exact_to(dst, rec.caplen as u64, &mut scratch)? {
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
    while p < body.len() {
        if p + 4 > body.len() {
            return None;
        }
        let code = read_u16(body, p, le);
        let len = read_u16(body, p + 2, le) as usize;
        p += 4;
        if code == 0 {
            if len != 0 {
                return None;
            }
            break;
        }
        let end = p.checked_add(len)?;
        if end > body.len() {
            return None;
        }
        let val = &body[p..end];
        match code {
            9 => {
                if len != 1 {
                    return None;
                }
                tsresol = Some(val[0]);
            }
            14 => {
                if len != 8 {
                    return None;
                }
                let mut arr = [0u8; 8];
                arr.copy_from_slice(val);
                tsoffset = Some(if le {
                    i64::from_le_bytes(arr)
                } else {
                    i64::from_be_bytes(arr)
                });
            }
            _ => {}
        }
        let padded = (len + 3) & !3;
        p = p.checked_add(padded)?;
        if p > body.len() {
            return None;
        }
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
    src: &mut StreamReader,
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
    if !src.copy_exact_to(dst, epb.caplen as u64, scratch)? {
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
    src: &mut StreamReader,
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
    if !src.copy_exact_to(dst, caplen as u64, scratch)? {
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

fn ensure_emitted_idb(
    dst: &mut BufWriter<File>,
    idb: &NormalizedIdb,
    emitted_idb_map: &mut HashMap<NormalizedIdb, u32>,
) -> Result<u32, CoreError> {
    if let Some(&id) = emitted_idb_map.get(idb) {
        return Ok(id);
    }
    if emitted_idb_map.len() >= MAX_SUBPCAP_INTERFACES {
        return Err(CoreError::Malformed(format!(
            "子 PCAPNG 输出接口数超过上限 {MAX_SUBPCAP_INTERFACES}"
        )));
    }
    let id = emitted_idb_map.len() as u32;
    write_pcapng_idb(dst, idb)?;
    emitted_idb_map.insert(idb.clone(), id);
    Ok(id)
}

fn export_pcapng_stream(
    src: &mut StreamReader,
    src_len: u64,
    index: &CaptureIndex,
    selector: &SubPcapSelector<'_>,
    dst: &mut BufWriter<File>,
    max_packets: usize,
    cancel: Option<&AtomicBool>,
) -> Result<(u64, u64, bool), CoreError> {
    src.reset_to_start()?;
    write_pcapng_shb(dst)?;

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

    while src.position() < src_len {
        if pkt_idx & 1023 == 0 {
            check_cancelled(cancel)?;
        }
        let block_start = src.position();
        if src_len - block_start < 8 {
            return Err(CoreError::Malformed(format!(
                "PCAPNG 块头在偏移 {block_start} 处截断"
            )));
        }
        let mut hdr = [0u8; 8];
        if !src.read_exact_checked(&mut hdr)? {
            return Err(CoreError::Malformed(format!(
                "PCAPNG 块头在偏移 {block_start} 处截断"
            )));
        }
        if hdr[0..4] == PCAPNG_BLOCK_SHB {
            let mut bom = [0u8; 4];
            if !src.read_exact_checked(&mut bom)? {
                return Err(CoreError::Malformed(
                    "PCAPNG Section Header 字节序标记截断".to_string(),
                ));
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
            let block_end = block_start
                .checked_add(total_len)
                .ok_or_else(|| CoreError::Malformed("PCAPNG SHB 块长度溢出".to_string()))?;
            if total_len < 28 || !total_len.is_multiple_of(4) || block_end > src_len {
                return Err(CoreError::Malformed(format!(
                    "PCAPNG SHB 块长度无效或截断：{total_len}"
                )));
            }
            src.finish_block(block_end, total_len, le)?;
            saw_shb = true;
            section_idbs.clear();
            continue;
        }
        if !saw_shb {
            return Err(CoreError::Malformed(
                "源 PCAPNG 缺少 Section Header Block".to_string(),
            ));
        }
        let block_type = read_u32(&hdr, 0, le);
        let total_len = read_u32(&hdr, 4, le) as u64;
        let block_end = block_start
            .checked_add(total_len)
            .ok_or_else(|| CoreError::Malformed("PCAPNG 块长度溢出".to_string()))?;
        if total_len < 12 || !total_len.is_multiple_of(4) || block_end > src_len {
            return Err(CoreError::Malformed(format!(
                "PCAPNG 块长度无效或截断：{total_len}"
            )));
        }
        let body_len = (total_len - 12) as usize;

        if block_type == PCAPNG_BLOCK_DSB {
            // Always omit decryption secret blocks from exported sub-PCAPNG.
            dsb_omitted = true;
            src.finish_block(block_end, total_len, le)?;
            continue;
        }
        if block_type != PCAPNG_BLOCK_EPB && body_len > MAX_SUBPCAP_PACKET_BYTES as usize {
            src.finish_block(block_end, total_len, le)?;
            continue;
        }

        match block_type {
            PCAPNG_BLOCK_IDB => {
                if body_len < 8 {
                    return Err(CoreError::Malformed(format!(
                        "PCAPNG IDB 块体长度不足：{body_len}"
                    )));
                }
                if body_len > MAX_SUBPCAP_IDB_BODY_BYTES {
                    return Err(CoreError::Malformed(format!(
                        "PCAPNG IDB 块体过大（{body_len} 字节，上限 {MAX_SUBPCAP_IDB_BODY_BYTES} 字节）"
                    )));
                }
                if section_idbs.len() >= MAX_SUBPCAP_INTERFACES {
                    return Err(CoreError::Malformed(format!(
                        "源 PCAPNG 接口描述块 (IDB) 数量超过上限 {MAX_SUBPCAP_INTERFACES}"
                    )));
                }
                let mut body = vec![0u8; body_len];
                if !src.read_exact_checked(&mut body)? {
                    return Err(CoreError::Malformed("PCAPNG IDB 块体截断".to_string()));
                }
                let idb = parse_normalized_idb(&body, le).ok_or_else(|| {
                    CoreError::Malformed(format!(
                        "PCAPNG IDB 块畸形或选项越界（块体 {body_len} 字节）"
                    ))
                })?;
                src.finish_block(block_end, total_len, le)?;
                section_idbs.push(idb);
            }
            PCAPNG_BLOCK_EPB => {
                if body_len < 20 {
                    return Err(CoreError::Malformed(format!(
                        "PCAPNG EPB 块体长度不足：{body_len}"
                    )));
                }
                let mut epb_hdr = [0u8; 20];
                if !src.read_exact_checked(&mut epb_hdr)? {
                    return Err(CoreError::Malformed("PCAPNG EPB 头截断".to_string()));
                }
                let orig_iface = read_u32(&epb_hdr, 0, le) as usize;
                let ts_high = read_u32(&epb_hdr, 4, le);
                let ts_low = read_u32(&epb_hdr, 8, le);
                let caplen = read_u32(&epb_hdr, 12, le);
                let origlen = read_u32(&epb_hdr, 16, le);
                let valid_in_reader = caplen <= MAX_SUBPCAP_PACKET_BYTES
                    && 20usize
                        .checked_add(caplen as usize)
                        .is_some_and(|need| need <= body_len)
                    && orig_iface < section_idbs.len();
                if !valid_in_reader {
                    return Err(CoreError::Malformed(format!(
                        "PCAPNG EPB 数据无效（接口 {orig_iface}，caplen {caplen}，块体 {body_len} 字节）"
                    )));
                }
                let selected = selector.contains_0based(pkt_idx, &mut cursor);
                pkt_idx += 1;
                if !selected {
                    src.finish_block(block_end, total_len, le)?;
                } else if written as usize >= max_packets {
                    skipped = skipped.saturating_add(1);
                    src.finish_block(block_end, total_len, le)?;
                } else {
                    let idb = &section_idbs[orig_iface];
                    let new_iface_id = ensure_emitted_idb(dst, idb, &mut emitted_idb_map)?;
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
                    src.finish_block(block_end, total_len, le)?;
                    written = written.saturating_add(1);
                }
            }
            PCAPNG_BLOCK_SPB => {
                if body_len < 4 {
                    return Err(CoreError::Malformed(format!(
                        "PCAPNG SPB 块体长度不足：{body_len}"
                    )));
                }
                let Some(idb) = section_idbs.first().cloned() else {
                    return Err(CoreError::Malformed(
                        "PCAPNG SPB 出现在 IDB 之前".to_string(),
                    ));
                };
                let mut orig_buf = [0u8; 4];
                if !src.read_exact_checked(&mut orig_buf)? {
                    return Err(CoreError::Malformed(
                        "PCAPNG SPB 原始长度字段截断".to_string(),
                    ));
                }
                let origlen = read_u32(&orig_buf, 0, le);
                let avail = body_len - 4;
                let mut cap = origlen as usize;
                if idb.snaplen > 0 {
                    cap = cap.min(idb.snaplen as usize);
                }
                cap = cap.min(avail);
                if cap > MAX_SUBPCAP_PACKET_BYTES as usize {
                    src.finish_block(block_end, total_len, le)?;
                    continue;
                }
                let selected = selector.contains_0based(pkt_idx, &mut cursor);
                pkt_idx += 1;
                if !selected {
                    src.finish_block(block_end, total_len, le)?;
                } else if written as usize >= max_packets {
                    skipped = skipped.saturating_add(1);
                    src.finish_block(block_end, total_len, le)?;
                } else {
                    let new_iface_id = ensure_emitted_idb(dst, &idb, &mut emitted_idb_map)?;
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
                    src.finish_block(block_end, total_len, le)?;
                    written = written.saturating_add(1);
                }
            }
            _ => {
                src.finish_block(block_end, total_len, le)?;
            }
        }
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

        // Corrupt trailing SHB length -> exporter must fail explicitly instead of
        // silently returning success with zero packets.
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
        bad_idx.capture_identity = None;
        let out_bad2 = out_dir.0.join("bad_out2.pcapng");
        assert!(
            export_subpcap_by_indices(&bad_idx, &bad_path, &[0], &out_bad2, None, None).is_err()
        );
        assert!(!out_bad2.exists());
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
