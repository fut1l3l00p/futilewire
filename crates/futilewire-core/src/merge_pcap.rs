//! Streaming k-way min-heap merge of multiple PCAP / PCAPNG / btsnoop captures
//! into a single standard PCAPNG file with per-input millisecond clock-skew offsets.
//!
//! Safety guarantees:
//! - Strictly read-only on all input captures; holds at most one packet record per input in memory.
//! - Always strips PCAPNG Decryption Secrets Blocks (DSB, block type 10).
//! - Refuses to write inside ANY input capture directory tree or overwrite existing files.
//! - Rejects symlinks / Windows reparse points on output path and output parent directory.
//! - Commits atomically via temp file + `hard_link` (`ErrorKind::Unsupported`-only `rename` fallback).

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::CoreError;
use crate::extract::try_is_inside_capture_tree;
use crate::model::linktype;

/// Minimum input captures required by [`merge_captures_cancellable`].
pub const MIN_MERGE_INPUTS: usize = 2;
/// Maximum input captures permitted in one merge operation.
pub const MAX_MERGE_INPUTS: usize = 64;
/// Hard single-packet payload size cap during streaming merge (16 MiB).
pub const MAX_MERGE_PACKET_BYTES: u32 = 16 * 1024 * 1024;
/// Hard cross-input pending heap payload budget during streaming merge (128 MiB).
pub const MAX_MERGE_TOTAL_PENDING_BYTES: usize = 128 * 1024 * 1024;
/// Hard cap on deduplicated PCAPNG interfaces emitted into the merged file.
pub const MAX_MERGE_INTERFACES: usize = 4_096;

const PCAP_MAGIC_LE_US: [u8; 4] = [0xd4, 0xc3, 0xb2, 0xa1];
const PCAP_MAGIC_BE_US: [u8; 4] = [0xa1, 0xb2, 0xc3, 0xd4];
const PCAP_MAGIC_LE_NS: [u8; 4] = [0x4d, 0x3c, 0xb2, 0xa1];
const PCAP_MAGIC_BE_NS: [u8; 4] = [0xa1, 0xb2, 0x3c, 0x4d];
const BTSNOOP_MAGIC: &[u8; 8] = b"btsnoop\0";
const BTSNOOP_EPOCH_DELTA: i64 = 0x00dc_ddb3_0f2f_8000;
const PCAPNG_BLOCK_SHB: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];
const PCAPNG_BLOCK_IDB: u32 = 1;
const PCAPNG_BLOCK_SPB: u32 = 3;
const PCAPNG_BLOCK_EPB: u32 = 6;
const PCAPNG_BLOCK_DSB: u32 = 10;

static MERGE_TMP_SERIAL: AtomicU64 = AtomicU64::new(0);

/// Per-input clock-skew adjustment in milliseconds (`input_index` is 1-based).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeOffset {
    pub input_index: usize,
    pub offset_ms: i64,
}

/// Summary statistics for one input capture participating in a merge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeInputSummary {
    pub index: usize,
    pub path: String,
    pub format: String,
    pub offset_ms: i64,
    pub packets_written: u64,
    pub packets_skipped: u64,
    pub dsb_stripped: u64,
    pub clamped_timestamps: u64,
    #[serde(default)]
    pub skipped_untimestamped_spb: u64,
}

/// Report returned upon successful streaming merge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergePcapReport {
    pub output_path: String,
    pub output_sha256: String,
    pub output_bytes: u64,
    pub total_packets_written: u64,
    pub total_packets_skipped: u64,
    pub total_dsb_stripped: u64,
    pub total_clamped_timestamps: u64,
    #[serde(default)]
    pub total_skipped_untimestamped_spb: u64,
    pub interface_count: usize,
    pub inputs: Vec<MergeInputSummary>,
    #[serde(default)]
    pub notes: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Parse a CLI clock-skew offset specification `<IDX=MS>` (1-based input index).
pub fn parse_merge_offset(spec: &str, input_count: usize) -> Result<MergeOffset, CoreError> {
    let trimmed = spec.trim();
    let (idx_raw, ms_raw) = trimmed.split_once('=').ok_or_else(|| {
        CoreError::InvalidArgument(format!(
            "无效的 --offset 格式：{spec}（期望 IDX=MS，如 2=+1500）"
        ))
    })?;
    let input_index = idx_raw
        .trim()
        .parse::<usize>()
        .map_err(|_| CoreError::InvalidArgument(format!("无效的输入索引：{idx_raw}")))?;
    if input_index == 0 || input_index > input_count {
        return Err(CoreError::InvalidArgument(format!(
            "--offset 索引 {input_index} 超出范围（1..={input_count}）"
        )));
    }
    let ms_str = ms_raw.trim();
    if ms_str.is_empty() {
        return Err(CoreError::InvalidArgument(format!(
            "--offset 毫秒偏移为空：{spec}"
        )));
    }
    let offset_ms = ms_str
        .parse::<i64>()
        .map_err(|_| CoreError::InvalidArgument(format!("无效的毫秒偏移值：{ms_str}")))?;
    Ok(MergeOffset {
        input_index,
        offset_ms,
    })
}

fn check_outside_all_inputs(inputs: &[PathBuf], dir: &Path) -> Result<(), CoreError> {
    for inp in inputs {
        if try_is_inside_capture_tree(inp, dir)? {
            return Err(CoreError::Malformed(format!(
                "安全拒绝：合并输出路径不能位于任一输入抓包所在目录及其子目录内（冲突输入：{}）",
                inp.display()
            )));
        }
    }
    Ok(())
}

fn verify_output_dir_not_symlink(out_dir: &Path) -> Result<(), CoreError> {
    match std::fs::symlink_metadata(out_dir) {
        Ok(meta) => {
            if crate::fs_safe::is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                return Err(CoreError::Malformed(format!(
                    "安全拒绝：输出父目录是符号链接、重解析点或非目录：{}",
                    out_dir.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(CoreError::Malformed(format!(
                "安全拒绝：输出父目录不存在：{}",
                out_dir.display()
            )));
        }
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

/// Strictly read-only pre-flight validation of the merge output path.
/// Never creates directories so failed input validation leaves no filesystem side effects.
fn validate_merge_output_path_readonly(
    inputs: &[PathBuf],
    out_path: &Path,
) -> Result<PathBuf, CoreError> {
    if out_path.as_os_str().is_empty() {
        return Err(CoreError::InvalidArgument("输出路径不能为空".to_string()));
    }
    let out_dir = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    crate::fs_safe::validate_ancestors_real_dirs(out_path, "合并输出")?;
    check_outside_all_inputs(inputs, out_dir)?;

    match std::fs::symlink_metadata(out_path) {
        Ok(meta) => {
            if crate::fs_safe::is_symlink_or_reparse(&meta) {
                return Err(CoreError::Malformed(format!(
                    "安全拒绝：输出路径是符号链接或重解析点：{}",
                    out_path.display()
                )));
            }
            return Err(CoreError::Malformed(format!(
                "安全拒绝：输出文件已存在（禁止覆盖）：{}",
                out_path.display()
            )));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    Ok(out_dir.to_path_buf())
}

/// Create the validated merge output directory (only after all inputs open cleanly)
/// and re-verify non-symlink/reparse and capture-tree boundary guarantees.
fn ensure_merge_output_dir(inputs: &[PathBuf], out_dir: &Path) -> Result<(), CoreError> {
    crate::fs_safe::validate_ancestors_real_dirs(out_dir, "合并输出")?;
    match std::fs::symlink_metadata(out_dir) {
        Ok(meta) => {
            if crate::fs_safe::is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                return Err(CoreError::Malformed(format!(
                    "安全拒绝：输出父目录是符号链接、重解析点或非目录：{}",
                    out_dir.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            std::fs::create_dir_all(out_dir)?;
            crate::fs_safe::validate_ancestors_real_dirs(out_dir, "合并输出")?;
            verify_output_dir_not_symlink(out_dir)?;
        }
        Err(err) => return Err(err.into()),
    }
    check_outside_all_inputs(inputs, out_dir)?;
    Ok(())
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

fn create_temp_file(out_dir: &Path) -> Result<(PathBuf, File), CoreError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    for _ in 0..16 {
        let serial = MERGE_TMP_SERIAL.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = out_dir.join(format!(
            ".futilewire_merge.tmp.{}.{}.{}",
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
        "无法创建唯一的合并输出临时文件".to_string(),
    ))
}

fn commit_temp_no_overwrite(tmp_path: &Path, out_path: &Path) -> Result<(), CoreError> {
    crate::fs_safe::commit_temp_file_no_overwrite(tmp_path, out_path).map_err(|err| {
        if err.kind() == io::ErrorKind::AlreadyExists {
            CoreError::Malformed(format!(
                "安全拒绝：输出文件已存在（禁止覆盖）：{}",
                out_path.display()
            ))
        } else {
            err.into()
        }
    })
}

struct Sha256Writer<W: Write> {
    inner: W,
    hasher: Sha256,
    written: u64,
}

impl<W: Write> Sha256Writer<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
        }
    }

    fn finish(mut self) -> io::Result<(u64, String)> {
        self.inner.flush()?;
        Ok((self.written, hex::encode(self.hasher.finalize())))
    }
}

impl<W: Write> Write for Sha256Writer<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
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

fn read_u64(b: &[u8], off: usize, le: bool) -> u64 {
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&b[off..off + 8]);
    if le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    }
}

fn read_exact_or_eof(r: &mut BufReader<File>, buf: &mut [u8]) -> io::Result<Option<()>> {
    let mut pos = 0usize;
    while pos < buf.len() {
        match r.read(&mut buf[pos..]) {
            Ok(0) => {
                if pos == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated record",
                ));
            }
            Ok(n) => pos += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(Some(()))
}

fn skip_bytes(r: &mut BufReader<File>, count: u64) -> io::Result<()> {
    if count == 0 {
        return Ok(());
    }
    const SEQUENTIAL_SKIP_MAX_BYTES: u64 = 64 * 1024;
    if count <= SEQUENTIAL_SKIP_MAX_BYTES {
        let mut scratch = [0u8; 8 * 1024];
        let mut remaining = count;
        while remaining > 0 {
            let want = remaining.min(scratch.len() as u64) as usize;
            match r.read(&mut scratch[..want]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated record while skipping",
                    ));
                }
                Ok(n) => remaining -= n as u64,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        return Ok(());
    }
    let cur = r.stream_position()?;
    let file_len = r.get_ref().metadata()?.len();
    let target = cur
        .checked_add(count)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "skip offset overflow"))?;
    if target > file_len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated record while skipping",
        ));
    }
    r.seek(SeekFrom::Start(target))?;
    Ok(())
}

fn read_ng_trailer_and_skip(
    reader: &mut BufReader<File>,
    remaining_body: u64,
    total_len: u64,
    le: bool,
) -> Result<(), CoreError> {
    skip_bytes(reader, remaining_body)
        .map_err(|e| CoreError::Malformed(format!("PCAPNG 块截断：{e}")))?;
    let mut tr = [0u8; 4];
    if !matches!(read_exact_or_eof(reader, &mut tr), Ok(Some(()))) {
        return Err(CoreError::Malformed("PCAPNG 块尾部长度缺失".to_string()));
    }
    if read_u32(&tr, 0, le) as u64 != total_len {
        return Err(CoreError::Malformed("PCAPNG 块首尾长度不匹配".to_string()));
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct NgIface {
    link_type: u16,
    snaplen: u32,
    tsresol: u8,
    binary_res: bool,
    tsoffset_sec: i64,
}

impl Default for NgIface {
    fn default() -> Self {
        Self {
            link_type: 1,
            snaplen: 0,
            tsresol: 6,
            binary_res: false,
            tsoffset_sec: 0,
        }
    }
}

impl NgIface {
    fn is_sub_microsecond(&self) -> bool {
        if self.binary_res {
            (self.tsresol & 0x7f) >= 20
        } else {
            (self.tsresol & 0x7f) > 6
        }
    }

    fn convert_ts(&self, ticks: u64) -> i64 {
        let exp = (self.tsresol & 0x7f) as u32;
        let us: u128 = if self.binary_res {
            if exp >= 64 {
                0
            } else {
                ((ticks as u128).saturating_mul(1_000_000)) >> exp
            }
        } else if exp <= 18 {
            let denom = 10u128.pow(exp);
            (ticks as u128).saturating_mul(1_000_000) / denom
        } else {
            0
        };
        let total = us as i128 + (self.tsoffset_sec as i128) * 1_000_000i128;
        total.clamp(i64::MIN as i128, i64::MAX as i128) as i64
    }
}

fn parse_ng_idb(body: &[u8], le: bool) -> Result<NgIface, CoreError> {
    if body.len() < 8 {
        return Err(CoreError::Malformed(
            "PCAPNG IDB 块体不足 8 字节".to_string(),
        ));
    }
    let link_type = read_u16(body, 0, le);
    let snaplen = read_u32(body, 4, le);
    let mut iface = NgIface {
        link_type,
        snaplen,
        ..NgIface::default()
    };
    let mut p = 8usize;
    while p + 4 <= body.len() {
        let code = read_u16(body, p, le);
        let len = read_u16(body, p + 2, le) as usize;
        p += 4;
        if code == 0 {
            if len != 0 {
                return Err(CoreError::Malformed(
                    "PCAPNG IDB opt_endofopt 长度必须为 0".to_string(),
                ));
            }
            break;
        }
        let val_end = p
            .checked_add(len)
            .ok_or_else(|| CoreError::Malformed("PCAPNG IDB 选项长度溢出".to_string()))?;
        if val_end > body.len() {
            return Err(CoreError::Malformed(format!(
                "PCAPNG IDB 选项 {code} 长度 ({len}) 越界"
            )));
        }
        let val = &body[p..val_end];
        match code {
            9 => {
                if len != 1 {
                    return Err(CoreError::Malformed(format!(
                        "PCAPNG IDB if_tsresol 长度无效：{len}（期望 1）"
                    )));
                }
                let binary_res = val[0] & 0x80 != 0;
                let exp = val[0] & 0x7f;
                if (binary_res && exp >= 64) || (!binary_res && exp > 18) {
                    return Err(CoreError::Malformed(format!(
                        "PCAPNG IDB if_tsresol 指数超出支持范围（binary={binary_res}, exp={exp}）"
                    )));
                }
                iface.binary_res = binary_res;
                iface.tsresol = exp;
            }
            14 => {
                if len != 8 {
                    return Err(CoreError::Malformed(format!(
                        "PCAPNG IDB if_tsoffset 长度无效：{len}（期望 8）"
                    )));
                }
                iface.tsoffset_sec = read_u64(val, 0, le) as i64;
            }
            _ => {}
        }
        let padded = (len + 3) & !3;
        p = p
            .checked_add(padded)
            .ok_or_else(|| CoreError::Malformed("PCAPNG IDB 选项偏移溢出".to_string()))?;
        if p > body.len() {
            return Err(CoreError::Malformed(
                "PCAPNG IDB 选项对齐后超出块边界".to_string(),
            ));
        }
    }
    Ok(iface)
}

fn normalize_emitted_snaplen(snaplen: u32, caplen: usize) -> u32 {
    if snaplen == 0 || (snaplen as usize) < caplen {
        0
    } else {
        snaplen
    }
}

fn verify_shb_and_skip(
    reader: &mut BufReader<File>,
    total_len: u64,
    le: bool,
) -> Result<(), CoreError> {
    if total_len < 28 || total_len > MAX_MERGE_PACKET_BYTES as u64 || !total_len.is_multiple_of(4) {
        return Err(CoreError::Malformed(format!(
            "PCAPNG SHB 长度无效或超出上限：{total_len}"
        )));
    }
    skip_bytes(reader, total_len - 16)
        .map_err(|e| CoreError::Malformed(format!("PCAPNG SHB 块体截断：{e}")))?;
    let mut tr = [0u8; 4];
    if !matches!(read_exact_or_eof(reader, &mut tr), Ok(Some(()))) {
        return Err(CoreError::Malformed("PCAPNG SHB 尾部长度缺失".to_string()));
    }
    if read_u32(&tr, 0, le) as u64 != total_len {
        return Err(CoreError::Malformed(
            "PCAPNG SHB 首尾块长度不匹配".to_string(),
        ));
    }
    Ok(())
}

enum CursorKind {
    Pcap {
        le: bool,
        nanos: bool,
        link_type: u16,
        snaplen: u32,
    },
    PcapNg {
        le: bool,
        saw_shb: bool,
        interfaces: Vec<NgIface>,
    },
    Btsnoop {
        link_type: u16,
        datalink: u32,
    },
}

struct PendingPacket {
    adjusted_ts_us: i64,
    link_type: u16,
    snaplen: u32,
    origlen: u32,
    data: Vec<u8>,
}

struct StreamCursor {
    index_1b: usize,
    path: PathBuf,
    format_name: &'static str,
    reader: BufReader<File>,
    kind: CursorKind,
    offset_ms: i64,
    next_seq: u64,
    packets_written: u64,
    packets_skipped: u64,
    dsb_stripped: u64,
    clamped_timestamps: u64,
    skipped_untimestamped_spb: u64,
    has_sub_us_precision: bool,
    eof: bool,
    recycle_payload: Vec<u8>,
}

impl StreamCursor {
    fn open(index_1b: usize, path: &Path, offset_ms: i64) -> Result<Self, CoreError> {
        let file = File::open(path)?;
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut head = [0u8; 4];
        if read_exact_or_eof(&mut reader, &mut head)
            .map_err(|e| CoreError::Malformed(format!("无法读取抓包头 {}：{e}", path.display())))?
            .is_none()
        {
            return Err(CoreError::UnsupportedFormat(format!(
                "输入文件为空：{}",
                path.display()
            )));
        }

        let (format_name, kind) = if head == PCAP_MAGIC_LE_US
            || head == PCAP_MAGIC_BE_US
            || head == PCAP_MAGIC_LE_NS
            || head == PCAP_MAGIC_BE_NS
        {
            let le = head == PCAP_MAGIC_LE_US || head == PCAP_MAGIC_LE_NS;
            let nanos = head == PCAP_MAGIC_LE_NS || head == PCAP_MAGIC_BE_NS;
            let mut rest = [0u8; 20];
            if read_exact_or_eof(&mut reader, &mut rest)
                .map_err(|e| CoreError::Malformed(format!("PCAP 全局头截断：{e}")))?
                .is_none()
            {
                return Err(CoreError::Malformed("PCAP 全局头不足 24 字节".to_string()));
            }
            let snaplen = read_u32(&rest, 12, le);
            let link_raw = read_u32(&rest, 16, le);
            let link_type = (link_raw & 0x0fff_ffff).min(u16::MAX as u32) as u16;
            (
                "Pcap",
                CursorKind::Pcap {
                    le,
                    nanos,
                    link_type,
                    snaplen,
                },
            )
        } else if head == PCAPNG_BLOCK_SHB {
            // Re-open header block by parsing SHB body starting after the 4-byte type we read.
            let mut hdr_rest = [0u8; 8]; // total_len + bom
            if read_exact_or_eof(&mut reader, &mut hdr_rest)
                .map_err(|e| CoreError::Malformed(format!("PCAPNG SHB 头截断：{e}")))?
                .is_none()
            {
                return Err(CoreError::Malformed(
                    "PCAPNG SHB 头不足 12 字节".to_string(),
                ));
            }
            let bom = [hdr_rest[4], hdr_rest[5], hdr_rest[6], hdr_rest[7]];
            let le = if bom == [0x4d, 0x3c, 0x2b, 0x1a] {
                true
            } else if bom == [0x1a, 0x2b, 0x3c, 0x4d] {
                false
            } else {
                return Err(CoreError::Malformed(
                    "PCAPNG Section Header 字节序标记无效".to_string(),
                ));
            };
            let total_len = read_u32(&hdr_rest, 0, le) as u64;
            verify_shb_and_skip(&mut reader, total_len, le)?;
            (
                "PcapNg",
                CursorKind::PcapNg {
                    le,
                    saw_shb: true,
                    interfaces: Vec::new(),
                },
            )
        } else if &head == b"btsn" {
            let mut rest = [0u8; 12];
            if read_exact_or_eof(&mut reader, &mut rest)
                .map_err(|e| CoreError::Malformed(format!("btsnoop 文件头截断：{e}")))?
                .is_none()
                || rest[..4] != BTSNOOP_MAGIC[4..]
            {
                return Err(CoreError::UnsupportedFormat(
                    "btsnoop magic 不匹配".to_string(),
                ));
            }
            let version = read_u32(&rest, 4, false);
            if version != 1 {
                return Err(CoreError::UnsupportedFormat(format!(
                    "不支持的 btsnoop 版本：{version}"
                )));
            }
            let datalink = read_u32(&rest, 8, false);
            let link_type = match datalink {
                1001 | 1002 => linktype::BLUETOOTH_HCI_H4,
                2001 => linktype::BLUETOOTH_LINUX_MONITOR,
                other => {
                    return Err(CoreError::UnsupportedFormat(format!(
                        "不支持的 btsnoop datalink 类型：{other}"
                    )));
                }
            };
            (
                "Btsnoop",
                CursorKind::Btsnoop {
                    link_type,
                    datalink,
                },
            )
        } else {
            return Err(CoreError::UnsupportedFormat(format!(
                "无法识别的抓包文件头：{}",
                path.display()
            )));
        };

        let has_sub_us_precision = matches!(kind, CursorKind::Pcap { nanos: true, .. });
        Ok(Self {
            index_1b,
            path: path.to_path_buf(),
            format_name,
            reader,
            kind,
            offset_ms,
            next_seq: 0,
            packets_written: 0,
            packets_skipped: 0,
            dsb_stripped: 0,
            clamped_timestamps: 0,
            skipped_untimestamped_spb: 0,
            has_sub_us_precision,
            eof: false,
            recycle_payload: Vec::new(),
        })
    }

    fn recycle_payload(&mut self, mut buf: Vec<u8>) {
        if buf.capacity() > MAX_MERGE_PACKET_BYTES as usize {
            return;
        }
        buf.clear();
        self.recycle_payload = buf;
    }

    fn adjust_ts(&mut self, orig_ts_us: i64) -> i64 {
        let delta = (self.offset_ms as i128).saturating_mul(1_000i128);
        let raw = (orig_ts_us as i128).saturating_add(delta);
        if raw < 0 {
            self.clamped_timestamps = self.clamped_timestamps.saturating_add(1);
            0
        } else if raw > i64::MAX as i128 {
            self.clamped_timestamps = self.clamped_timestamps.saturating_add(1);
            i64::MAX
        } else {
            raw as i64
        }
    }

    fn next_packet(
        &mut self,
        cancel: Option<&AtomicBool>,
    ) -> Result<Option<(PendingPacket, u64)>, CoreError> {
        if self.eof {
            return Ok(None);
        }
        let mut recycled_buf = std::mem::take(&mut self.recycle_payload);
        let mut skip_steps = 0u64;
        loop {
            if skip_steps & 1023 == 0 {
                check_cancelled(cancel)?;
            }
            skip_steps = skip_steps.wrapping_add(1);
            match &mut self.kind {
                CursorKind::Pcap {
                    le,
                    nanos,
                    link_type,
                    snaplen,
                } => {
                    let le = *le;
                    let nanos = *nanos;
                    let link_type = *link_type;
                    let snaplen = *snaplen;
                    let mut rh = [0u8; 16];
                    match read_exact_or_eof(&mut self.reader, &mut rh) {
                        Ok(Some(())) => {}
                        Ok(None) => {
                            self.eof = true;
                            return Ok(None);
                        }
                        Err(err) => {
                            return Err(CoreError::Malformed(format!(
                                "输入 #{} PCAP 记录头截断：{err}",
                                self.index_1b
                            )));
                        }
                    }
                    let ts_sec = read_u32(&rh, 0, le) as i64;
                    let ts_sub_raw = read_u32(&rh, 4, le);
                    let caplen = read_u32(&rh, 8, le);
                    let origlen = read_u32(&rh, 12, le);
                    let sub_limit = if nanos {
                        1_000_000_000u32
                    } else {
                        1_000_000u32
                    };
                    if caplen > MAX_MERGE_PACKET_BYTES {
                        self.packets_skipped = self.packets_skipped.saturating_add(1);
                        skip_bytes(&mut self.reader, caplen as u64).map_err(|err| {
                            CoreError::Malformed(format!(
                                "输入 #{} PCAP 超限记录载荷截断：{err}",
                                self.index_1b
                            ))
                        })?;
                        continue;
                    }
                    if ts_sub_raw >= sub_limit {
                        self.packets_skipped = self.packets_skipped.saturating_add(1);
                        skip_bytes(&mut self.reader, caplen as u64).map_err(|err| {
                            CoreError::Malformed(format!(
                                "输入 #{} PCAP 异常时间戳记录载荷截断：{err}",
                                self.index_1b
                            ))
                        })?;
                        continue;
                    }
                    let ts_sub = ts_sub_raw as i64;
                    let mut data = std::mem::take(&mut recycled_buf);
                    data.clear();
                    data.resize(caplen as usize, 0);
                    if !matches!(read_exact_or_eof(&mut self.reader, &mut data), Ok(Some(()))) {
                        return Err(CoreError::Malformed(format!(
                            "输入 #{} PCAP 数据包载荷截断（caplen={caplen}）",
                            self.index_1b
                        )));
                    }
                    let orig_ts = ts_sec.saturating_mul(1_000_000).saturating_add(if nanos {
                        ts_sub / 1000
                    } else {
                        ts_sub
                    });
                    let adjusted = self.adjust_ts(orig_ts);
                    let seq = self.next_seq;
                    self.next_seq = self.next_seq.saturating_add(1);
                    let out_snaplen = normalize_emitted_snaplen(snaplen, data.len());
                    self.recycle_payload = recycled_buf;
                    return Ok(Some((
                        PendingPacket {
                            adjusted_ts_us: adjusted,
                            link_type,
                            snaplen: out_snaplen,
                            origlen,
                            data,
                        },
                        seq,
                    )));
                }
                CursorKind::PcapNg {
                    le,
                    saw_shb,
                    interfaces,
                } => {
                    let mut hdr = [0u8; 8];
                    match read_exact_or_eof(&mut self.reader, &mut hdr) {
                        Ok(Some(())) => {}
                        Ok(None) => {
                            self.eof = true;
                            return Ok(None);
                        }
                        Err(err) => {
                            return Err(CoreError::Malformed(format!(
                                "输入 #{} PCAPNG 块头截断：{err}",
                                self.index_1b
                            )));
                        }
                    }
                    let raw_type = [hdr[0], hdr[1], hdr[2], hdr[3]];
                    if raw_type == PCAPNG_BLOCK_SHB {
                        let mut bom = [0u8; 4];
                        if !matches!(read_exact_or_eof(&mut self.reader, &mut bom), Ok(Some(()))) {
                            return Err(CoreError::Malformed(
                                "PCAPNG SHB 字节序标记截断".to_string(),
                            ));
                        }
                        let new_le = if bom == [0x4d, 0x3c, 0x2b, 0x1a] {
                            true
                        } else if bom == [0x1a, 0x2b, 0x3c, 0x4d] {
                            false
                        } else {
                            return Err(CoreError::Malformed(
                                "PCAPNG Section Header 字节序标记无效".to_string(),
                            ));
                        };
                        let total_len = read_u32(&hdr, 4, new_le) as u64;
                        verify_shb_and_skip(&mut self.reader, total_len, new_le)?;
                        *le = new_le;
                        *saw_shb = true;
                        interfaces.clear();
                        continue;
                    }
                    if !*saw_shb {
                        return Err(CoreError::Malformed(
                            "PCAPNG 块出现在 Section Header Block 之前".to_string(),
                        ));
                    }
                    let cur_le = *le;
                    let block_type = read_u32(&hdr, 0, cur_le);
                    let total_len = read_u32(&hdr, 4, cur_le) as u64;
                    if total_len < 12 || !total_len.is_multiple_of(4) {
                        return Err(CoreError::Malformed(format!(
                            "PCAPNG 块长度无效：{total_len}"
                        )));
                    }
                    let body_len = (total_len - 12) as usize;
                    if block_type == PCAPNG_BLOCK_DSB {
                        skip_bytes(&mut self.reader, body_len as u64 + 4)
                            .map_err(|e| CoreError::Malformed(format!("PCAPNG DSB 块截断：{e}")))?;
                        self.dsb_stripped = self.dsb_stripped.saturating_add(1);
                        continue;
                    }
                    if body_len > (MAX_MERGE_PACKET_BYTES as usize).saturating_add(1024) {
                        self.packets_skipped = self.packets_skipped.saturating_add(1);
                        skip_bytes(&mut self.reader, body_len as u64 + 4)
                            .map_err(|e| CoreError::Malformed(format!("PCAPNG 超大块截断：{e}")))?;
                        continue;
                    }
                    if !matches!(
                        block_type,
                        PCAPNG_BLOCK_IDB | PCAPNG_BLOCK_SPB | PCAPNG_BLOCK_EPB
                    ) {
                        skip_bytes(&mut self.reader, body_len as u64 + 4)
                            .map_err(|e| CoreError::Malformed(format!("PCAPNG 块截断：{e}")))?;
                        continue;
                    }
                    if block_type == PCAPNG_BLOCK_EPB {
                        // Stream EPB: read only the fixed 20-byte header + caplen payload
                        // instead of buffering the entire block body (avoids double 16 MiB alloc).
                        if body_len < 20 {
                            self.packets_skipped = self.packets_skipped.saturating_add(1);
                            read_ng_trailer_and_skip(
                                &mut self.reader,
                                body_len as u64,
                                total_len,
                                cur_le,
                            )?;
                            continue;
                        }
                        let mut fixed = [0u8; 20];
                        if !matches!(
                            read_exact_or_eof(&mut self.reader, &mut fixed),
                            Ok(Some(()))
                        ) {
                            return Err(CoreError::Malformed(format!(
                                "输入 #{} PCAPNG EPB 固定头截断",
                                self.index_1b
                            )));
                        }
                        let iface_id = read_u32(&fixed, 0, cur_le) as usize;
                        let ts_high = read_u32(&fixed, 4, cur_le) as u64;
                        let ts_low = read_u32(&fixed, 8, cur_le) as u64;
                        let caplen = read_u32(&fixed, 12, cur_le);
                        let origlen = read_u32(&fixed, 16, cur_le);
                        let iface = interfaces.get(iface_id).copied();
                        let caplen_ok = caplen <= MAX_MERGE_PACKET_BYTES
                            && 20usize.saturating_add(caplen as usize) <= body_len;
                        if iface.is_none() || !caplen_ok {
                            self.packets_skipped = self.packets_skipped.saturating_add(1);
                            let remaining = (body_len - 20) as u64;
                            read_ng_trailer_and_skip(
                                &mut self.reader,
                                remaining,
                                total_len,
                                cur_le,
                            )?;
                            continue;
                        }
                        let mut data = std::mem::take(&mut recycled_buf);
                        data.clear();
                        data.resize(caplen as usize, 0);
                        if !matches!(read_exact_or_eof(&mut self.reader, &mut data), Ok(Some(()))) {
                            return Err(CoreError::Malformed(format!(
                                "输入 #{} PCAPNG EPB 载荷截断（caplen={caplen}）",
                                self.index_1b
                            )));
                        }
                        let remaining = body_len - 20 - caplen as usize;
                        if remaining <= 3 {
                            if remaining > 0 {
                                let mut pad = [0u8; 3];
                                if !matches!(
                                    read_exact_or_eof(&mut self.reader, &mut pad[..remaining]),
                                    Ok(Some(()))
                                ) {
                                    return Err(CoreError::Malformed(format!(
                                        "输入 #{} PCAPNG EPB 填充字节截断",
                                        self.index_1b
                                    )));
                                }
                            }
                            let mut tr = [0u8; 4];
                            if !matches!(read_exact_or_eof(&mut self.reader, &mut tr), Ok(Some(())))
                            {
                                return Err(CoreError::Malformed(format!(
                                    "输入 #{} PCAPNG EPB 尾部长度缺失",
                                    self.index_1b
                                )));
                            }
                            if read_u32(&tr, 0, cur_le) as u64 != total_len {
                                return Err(CoreError::Malformed(format!(
                                    "输入 #{} PCAPNG EPB 首尾长度不匹配",
                                    self.index_1b
                                )));
                            }
                        } else {
                            read_ng_trailer_and_skip(
                                &mut self.reader,
                                remaining as u64,
                                total_len,
                                cur_le,
                            )?;
                        }
                        let Some(iface) = iface else {
                            self.packets_skipped = self.packets_skipped.saturating_add(1);
                            continue;
                        };
                        let orig_ts = iface.convert_ts((ts_high << 32) | ts_low);
                        let adjusted = self.adjust_ts(orig_ts);
                        let seq = self.next_seq;
                        self.next_seq = self.next_seq.saturating_add(1);
                        let out_snaplen = normalize_emitted_snaplen(iface.snaplen, data.len());
                        self.recycle_payload = recycled_buf;
                        return Ok(Some((
                            PendingPacket {
                                adjusted_ts_us: adjusted,
                                link_type: iface.link_type,
                                snaplen: out_snaplen,
                                origlen,
                                data,
                            },
                            seq,
                        )));
                    }
                    let mut body = vec![0u8; body_len];
                    if !matches!(read_exact_or_eof(&mut self.reader, &mut body), Ok(Some(()))) {
                        return Err(CoreError::Malformed(format!(
                            "输入 #{} PCAPNG 块体截断（body_len={body_len}）",
                            self.index_1b
                        )));
                    }
                    read_ng_trailer_and_skip(&mut self.reader, 0, total_len, cur_le)?;
                    match block_type {
                        PCAPNG_BLOCK_IDB => {
                            if interfaces.len() >= MAX_MERGE_INTERFACES {
                                return Err(CoreError::Malformed(format!(
                                    "输入 PCAPNG 接口描述块 (IDB) 数量超过上限 {MAX_MERGE_INTERFACES}"
                                )));
                            }
                            let iface = parse_ng_idb(&body, cur_le)?;
                            if iface.is_sub_microsecond() {
                                self.has_sub_us_precision = true;
                            }
                            interfaces.push(iface);
                        }
                        PCAPNG_BLOCK_SPB => {
                            self.skipped_untimestamped_spb =
                                self.skipped_untimestamped_spb.saturating_add(1);
                            self.packets_skipped = self.packets_skipped.saturating_add(1);
                            continue;
                        }
                        _ => {}
                    }
                }
                CursorKind::Btsnoop {
                    link_type,
                    datalink,
                } => {
                    let link_type = *link_type;
                    let datalink = *datalink;
                    let mut rh = [0u8; 24];
                    match read_exact_or_eof(&mut self.reader, &mut rh) {
                        Ok(Some(())) => {}
                        Ok(None) => {
                            self.eof = true;
                            return Ok(None);
                        }
                        Err(err) => {
                            return Err(CoreError::Malformed(format!(
                                "输入 #{} btsnoop 记录头截断：{err}",
                                self.index_1b
                            )));
                        }
                    }
                    let origlen = read_u32(&rh, 0, false);
                    let inclen = read_u32(&rh, 4, false);
                    let flags = read_u32(&rh, 8, false);
                    let raw_ts = read_u64(&rh, 16, false);
                    if inclen > MAX_MERGE_PACKET_BYTES {
                        self.packets_skipped = self.packets_skipped.saturating_add(1);
                        skip_bytes(&mut self.reader, inclen as u64).map_err(|err| {
                            CoreError::Malformed(format!(
                                "输入 #{} btsnoop 超限记录截断：{err}",
                                self.index_1b
                            ))
                        })?;
                        continue;
                    }
                    let mut raw = std::mem::take(&mut recycled_buf);
                    raw.clear();
                    raw.resize(inclen as usize, 0);
                    if !matches!(read_exact_or_eof(&mut self.reader, &mut raw), Ok(Some(()))) {
                        return Err(CoreError::Malformed(format!(
                            "输入 #{} btsnoop 记录载荷截断（inclen={inclen}）",
                            self.index_1b
                        )));
                    }
                    let normalized =
                        crate::protocols::normalize_btsnoop_record(datalink, flags, &raw);
                    let data = match normalized {
                        std::borrow::Cow::Borrowed(_) => raw,
                        std::borrow::Cow::Owned(owned) => {
                            recycled_buf = raw;
                            owned
                        }
                    };
                    let prepended = (data.len().saturating_sub(inclen as usize)) as u32;
                    let origlen = origlen.saturating_add(prepended);
                    let unix_ts = (raw_ts as i128 - BTSNOOP_EPOCH_DELTA as i128)
                        .clamp(i64::MIN as i128, i64::MAX as i128)
                        as i64;
                    let adjusted = self.adjust_ts(unix_ts);
                    let seq = self.next_seq;
                    self.next_seq = self.next_seq.saturating_add(1);
                    self.recycle_payload = recycled_buf;
                    return Ok(Some((
                        PendingPacket {
                            adjusted_ts_us: adjusted,
                            link_type,
                            snaplen: 0,
                            origlen,
                            data,
                        },
                        seq,
                    )));
                }
            }
        }
    }
}

struct HeapEntry {
    ts_us: i64,
    input_idx: usize,
    seq: u64,
    pkt: PendingPacket,
}

impl PartialEq for HeapEntry {
    fn eq(&self, other: &Self) -> bool {
        (self.ts_us, self.input_idx, self.seq) == (other.ts_us, other.input_idx, other.seq)
    }
}
impl Eq for HeapEntry {}

impl PartialOrd for HeapEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HeapEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.ts_us, self.input_idx, self.seq).cmp(&(other.ts_us, other.input_idx, other.seq))
    }
}

fn write_shb<W: Write>(dst: &mut W) -> io::Result<()> {
    let total_len: u32 = 28;
    dst.write_all(&PCAPNG_BLOCK_SHB)?;
    dst.write_all(&total_len.to_le_bytes())?;
    dst.write_all(&0x1a2b_3c4du32.to_le_bytes())?;
    dst.write_all(&1u16.to_le_bytes())?;
    dst.write_all(&0u16.to_le_bytes())?;
    dst.write_all(&(-1i64).to_le_bytes())?;
    dst.write_all(&total_len.to_le_bytes())
}

fn write_idb<W: Write>(dst: &mut W, link_type: u16, snaplen: u32) -> io::Result<()> {
    // 8-byte header + 8-byte fixed body + 8-byte if_tsresol(6) option + 4-byte endofopt + 4-byte trailer = 32 bytes.
    let total_len: u32 = 32;
    dst.write_all(&PCAPNG_BLOCK_IDB.to_le_bytes())?;
    dst.write_all(&total_len.to_le_bytes())?;
    dst.write_all(&link_type.to_le_bytes())?;
    dst.write_all(&0u16.to_le_bytes())?;
    dst.write_all(&snaplen.to_le_bytes())?;
    // Option: if_tsresol = 6 (microseconds)
    dst.write_all(&9u16.to_le_bytes())?;
    dst.write_all(&1u16.to_le_bytes())?;
    dst.write_all(&[6u8, 0, 0, 0])?;
    // Option: opt_endofopt
    dst.write_all(&0u16.to_le_bytes())?;
    dst.write_all(&0u16.to_le_bytes())?;
    dst.write_all(&total_len.to_le_bytes())
}

fn write_epb<W: Write>(dst: &mut W, iface_id: u32, pkt: &PendingPacket) -> Result<(), CoreError> {
    let caplen = pkt.data.len();
    let pad_len = (4 - (caplen % 4)) % 4;
    let body_len = 20usize
        .checked_add(caplen)
        .and_then(|v| v.checked_add(pad_len))
        .ok_or_else(|| CoreError::Malformed("PCAPNG EPB 长度溢出".to_string()))?;
    let total_len = u32::try_from(body_len.saturating_add(12))
        .map_err(|_| CoreError::Malformed("PCAPNG EPB 总长度超过 4 GiB".to_string()))?;
    let ts_u64 = pkt.adjusted_ts_us.max(0) as u64;
    let ts_high = (ts_u64 >> 32) as u32;
    let ts_low = ts_u64 as u32;

    dst.write_all(&PCAPNG_BLOCK_EPB.to_le_bytes())?;
    dst.write_all(&total_len.to_le_bytes())?;
    dst.write_all(&iface_id.to_le_bytes())?;
    dst.write_all(&ts_high.to_le_bytes())?;
    dst.write_all(&ts_low.to_le_bytes())?;
    dst.write_all(&(caplen as u32).to_le_bytes())?;
    dst.write_all(&pkt.origlen.to_le_bytes())?;
    dst.write_all(&pkt.data)?;
    if pad_len > 0 {
        let zeros = [0u8; 3];
        dst.write_all(&zeros[..pad_len])?;
    }
    dst.write_all(&total_len.to_le_bytes())?;
    Ok(())
}

fn check_cancelled(cancel: Option<&AtomicBool>) -> Result<(), CoreError> {
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err(CoreError::Malformed("多包合并已取消".to_string()));
    }
    Ok(())
}

/// Merge `2..=64` PCAP/PCAPNG/btsnoop files chronologically into a standard PCAPNG file
/// using a bounded k-way min-heap (at most one packet record per input in memory).
pub fn merge_captures_cancellable(
    inputs: &[PathBuf],
    output_path: &Path,
    offsets: &[MergeOffset],
    cancel: Option<&AtomicBool>,
) -> Result<MergePcapReport, CoreError> {
    check_cancelled(cancel)?;
    if inputs.len() < MIN_MERGE_INPUTS || inputs.len() > MAX_MERGE_INPUTS {
        return Err(CoreError::InvalidArgument(format!(
            "merge-pcap 支持 {MIN_MERGE_INPUTS}..={MAX_MERGE_INPUTS} 个输入抓包文件（当前 {} 个）",
            inputs.len()
        )));
    }

    let mut offset_map = vec![0i64; inputs.len()];
    let mut seen_offsets = HashSet::new();
    for off in offsets {
        if off.input_index == 0 || off.input_index > inputs.len() {
            return Err(CoreError::InvalidArgument(format!(
                "--offset 索引 {} 超出范围（1..={}）",
                off.input_index,
                inputs.len()
            )));
        }
        if !seen_offsets.insert(off.input_index) {
            return Err(CoreError::InvalidArgument(format!(
                "--offset 索引 {} 重复指定",
                off.input_index
            )));
        }
        offset_map[off.input_index - 1] = off.offset_ms;
    }

    let out_dir = validate_merge_output_path_readonly(inputs, output_path)?;

    let mut cursors = Vec::with_capacity(inputs.len());
    for (i, path) in inputs.iter().enumerate() {
        cursors.push(StreamCursor::open(i + 1, path, offset_map[i])?);
    }

    ensure_merge_output_dir(inputs, &out_dir)?;

    let (tmp_path, tmp_file) = create_temp_file(&out_dir)?;
    let mut guard = TempOutputGuard {
        tmp_path: tmp_path.clone(),
        committed: false,
    };
    let mut writer = Sha256Writer::new(BufWriter::with_capacity(64 * 1024, tmp_file));
    write_shb(&mut writer)?;

    let mut iface_map: HashMap<(u16, u32), u32> = HashMap::new();
    let mut heap: BinaryHeap<Reverse<HeapEntry>> = BinaryHeap::with_capacity(cursors.len());
    let mut pending_heap_bytes: usize = 0;

    for (idx, cursor) in cursors.iter_mut().enumerate() {
        if let Some((pkt, seq)) = cursor.next_packet(cancel)? {
            pending_heap_bytes = pending_heap_bytes.saturating_add(pkt.data.len());
            if pending_heap_bytes > MAX_MERGE_TOTAL_PENDING_BYTES {
                return Err(CoreError::Malformed(format!(
                    "多包合并跨输入待归并字节数超过安全上限 {MAX_MERGE_TOTAL_PENDING_BYTES} B"
                )));
            }
            heap.push(Reverse(HeapEntry {
                ts_us: pkt.adjusted_ts_us,
                input_idx: idx,
                seq,
                pkt,
            }));
        }
    }

    let mut tick = 0u64;
    let mut total_written = 0u64;
    let mut last_out_ts: Vec<Option<i64>> = vec![None; cursors.len()];
    let mut non_monotonic_regressions: Vec<u64> = vec![0; cursors.len()];
    let mut max_backward_us: Vec<i64> = vec![0; cursors.len()];
    while let Some(Reverse(entry)) = heap.pop() {
        pending_heap_bytes = pending_heap_bytes.saturating_sub(entry.pkt.data.len());
        if tick & 1023 == 0 {
            check_cancelled(cancel)?;
        }
        tick = tick.wrapping_add(1);

        let input_idx = entry.input_idx;
        if let Some(prev_ts) = last_out_ts[input_idx]
            && entry.pkt.adjusted_ts_us < prev_ts
        {
            non_monotonic_regressions[input_idx] =
                non_monotonic_regressions[input_idx].saturating_add(1);
            let backward = prev_ts.saturating_sub(entry.pkt.adjusted_ts_us);
            if backward > max_backward_us[input_idx] {
                max_backward_us[input_idx] = backward;
            }
        }
        last_out_ts[input_idx] = Some(entry.pkt.adjusted_ts_us);

        let key = (entry.pkt.link_type, entry.pkt.snaplen);
        let iface_id = if let Some(&id) = iface_map.get(&key) {
            id
        } else {
            if iface_map.len() >= MAX_MERGE_INTERFACES {
                return Err(CoreError::Malformed(format!(
                    "合并接口类型数超过上限 {MAX_MERGE_INTERFACES}"
                )));
            }
            let id = iface_map.len() as u32;
            write_idb(&mut writer, key.0, key.1)?;
            iface_map.insert(key, id);
            id
        };

        write_epb(&mut writer, iface_id, &entry.pkt)?;
        cursors[input_idx].packets_written = cursors[input_idx].packets_written.saturating_add(1);
        total_written = total_written.saturating_add(1);

        let recycled_payload = entry.pkt.data;
        cursors[input_idx].recycle_payload(recycled_payload);
        if let Some((next_pkt, seq)) = cursors[input_idx].next_packet(cancel)? {
            pending_heap_bytes = pending_heap_bytes.saturating_add(next_pkt.data.len());
            if pending_heap_bytes > MAX_MERGE_TOTAL_PENDING_BYTES {
                return Err(CoreError::Malformed(format!(
                    "多包合并跨输入待归并字节数超过安全上限 {MAX_MERGE_TOTAL_PENDING_BYTES} B"
                )));
            }
            heap.push(Reverse(HeapEntry {
                ts_us: next_pkt.adjusted_ts_us,
                input_idx,
                seq,
                pkt: next_pkt,
            }));
        }
    }

    let (output_bytes, output_sha256) = writer.finish()?;
    check_cancelled(cancel)?;
    commit_temp_no_overwrite(&tmp_path, output_path)?;
    guard.committed = true;
    if let Err(err) = crate::fs_safe::set_path_readonly_no_follow_checked(output_path) {
        let _ = std::fs::remove_file(output_path);
        return Err(err.into());
    }

    let mut total_skipped = 0u64;
    let mut total_dsb_stripped = 0u64;
    let mut total_clamped = 0u64;
    let mut total_skipped_spb = 0u64;
    let mut any_sub_us = false;
    let summaries: Vec<MergeInputSummary> = cursors
        .into_iter()
        .map(|c| {
            total_skipped = total_skipped.saturating_add(c.packets_skipped);
            total_dsb_stripped = total_dsb_stripped.saturating_add(c.dsb_stripped);
            total_clamped = total_clamped.saturating_add(c.clamped_timestamps);
            total_skipped_spb = total_skipped_spb.saturating_add(c.skipped_untimestamped_spb);
            any_sub_us |= c.has_sub_us_precision;
            MergeInputSummary {
                index: c.index_1b,
                path: crate::sanitize_terminal_inline(&c.path.display().to_string()),
                format: c.format_name.to_string(),
                offset_ms: c.offset_ms,
                packets_written: c.packets_written,
                packets_skipped: c.packets_skipped,
                dsb_stripped: c.dsb_stripped,
                clamped_timestamps: c.clamped_timestamps,
                skipped_untimestamped_spb: c.skipped_untimestamped_spb,
            }
        })
        .collect();

    let mut notes = Vec::new();
    if total_skipped_spb > 0 {
        notes.push(format!(
            "已跳过 {total_skipped_spb} 个无时间戳的 PCAPNG Simple Packet Block (SPB)，避免伪造 1970-01-01 时间戳影响时序合并"
        ));
    }
    if any_sub_us {
        notes.push(
            "检测到亚微秒/纳秒级时间戳输入（PCAP 纳秒魔数或 PCAPNG if_tsresol > 6），已统一归一化为微秒精度（if_tsresol = 6）"
                .to_string(),
        );
    }
    let mut warnings = Vec::new();
    for (idx, &count) in non_monotonic_regressions.iter().enumerate() {
        if count > 0 {
            let summary = &summaries[idx];
            warnings.push(format!(
                "输入 #{}（{}）时间戳非单调：检测到 {} 处时间戳倒退，最大倒退 {} µs；未静默掩盖，已按文件顺序继续合并",
                summary.index, summary.path, count, max_backward_us[idx]
            ));
        }
    }

    Ok(MergePcapReport {
        output_path: crate::sanitize_terminal_inline(&output_path.display().to_string()),
        output_sha256,
        output_bytes,
        total_packets_written: total_written,
        total_packets_skipped: total_skipped,
        total_dsb_stripped,
        total_clamped_timestamps: total_clamped,
        total_skipped_untimestamped_spb: total_skipped_spb,
        interface_count: iface_map.len(),
        inputs: summaries,
        notes,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::model::ReassemblyConfig;
    use crate::reader::index_capture;

    fn write_pcap(path: &Path, link_type: u32, frames: &[(u32, u32, Vec<u8>)]) {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&4u16.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&65535u32.to_le_bytes());
        buf.extend_from_slice(&link_type.to_le_bytes());
        for (ts_sec, ts_usec, data) in frames {
            buf.extend_from_slice(&ts_sec.to_le_bytes());
            buf.extend_from_slice(&ts_usec.to_le_bytes());
            buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
            buf.extend_from_slice(data);
        }
        fs::write(path, buf).unwrap();
    }

    fn write_pcapng_with_dsb(path: &Path, link_type: u16, ts_us: u64, payload: &[u8]) {
        let mut buf = Vec::new();
        // SHB
        buf.extend_from_slice(&PCAPNG_BLOCK_SHB);
        buf.extend_from_slice(&28u32.to_le_bytes());
        buf.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&(-1i64).to_le_bytes());
        buf.extend_from_slice(&28u32.to_le_bytes());
        // IDB
        write_idb(&mut buf, link_type, 65535).unwrap();
        // DSB (must be stripped during merge)
        let secret = b"CLIENT_RANDOM 00 11\n";
        let pad = (4 - (secret.len() % 4)) % 4;
        let dsb_total = (12 + 8 + secret.len() + pad) as u32;
        buf.extend_from_slice(&PCAPNG_BLOCK_DSB.to_le_bytes());
        buf.extend_from_slice(&dsb_total.to_le_bytes());
        buf.extend_from_slice(&crate::tls::PCAPNG_DSB_TYPE_TLSK.to_le_bytes());
        buf.extend_from_slice(&(secret.len() as u32).to_le_bytes());
        buf.extend_from_slice(secret);
        buf.extend_from_slice(&vec![0u8; pad]);
        buf.extend_from_slice(&dsb_total.to_le_bytes());
        // EPB
        let pkt = PendingPacket {
            adjusted_ts_us: ts_us as i64,
            link_type,
            snaplen: 65535,
            origlen: payload.len() as u32,
            data: payload.to_vec(),
        };
        write_epb(&mut buf, 0, &pkt).unwrap();
        fs::write(path, buf).unwrap();
    }

    fn eth_frame(tag: u8) -> Vec<u8> {
        let mut f = vec![0u8; 34];
        f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        f[14] = 0x45;
        f[16..18].copy_from_slice(&20u16.to_be_bytes());
        f[23] = 17;
        f[26..30].copy_from_slice(&[10, 0, 0, tag]);
        f[30..34].copy_from_slice(&[10, 0, 1, tag]);
        f
    }

    fn raw_ip_frame(tag: u8) -> Vec<u8> {
        let mut f = vec![0u8; 20];
        f[0] = 0x45;
        f[2..4].copy_from_slice(&20u16.to_be_bytes());
        f[9] = 17;
        f[12..16].copy_from_slice(&[10, 2, 0, tag]);
        f[16..20].copy_from_slice(&[10, 3, 0, tag]);
        f
    }

    #[test]
    fn merge_mixed_linktypes_offsets_and_strips_dsb() {
        let base = std::env::temp_dir().join(format!("fw_merge_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let in_a = base.join("in_a");
        let in_b = base.join("in_b");
        let out_dir = base.join("out");
        fs::create_dir_all(&in_a).unwrap();
        fs::create_dir_all(&in_b).unwrap();
        fs::create_dir_all(&out_dir).unwrap();

        let p1 = in_a.join("a.pcap");
        let p2 = in_b.join("b.pcapng");
        write_pcap(&p1, 1, &[(100, 0, eth_frame(1)), (104, 0, eth_frame(3))]);
        // Second input starts at 103s, shifted -2000ms -> 101s (between frame 1 and frame 3!)
        write_pcapng_with_dsb(&p2, linktype::RAW_IP, 103_000_000, &raw_ip_frame(2));

        let out_path = out_dir.join("merged.pcapng");
        let off = parse_merge_offset("2=-2000", 2).unwrap();
        let rep =
            merge_captures_cancellable(&[p1.clone(), p2.clone()], &out_path, &[off], None).unwrap();
        assert_eq!(rep.total_packets_written, 3);
        assert_eq!(rep.total_dsb_stripped, 1);
        assert_eq!(rep.interface_count, 2);

        // Verify output is cleanly readable back and sorted chronologically.
        let idx = index_capture(&out_path, &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(idx.packets.len(), 3);
        assert_eq!(idx.stats.pcapng_dsb_count, 0);
        assert_eq!(idx.packets[0].link_type, 1);
        assert_eq!(idx.packets[1].link_type, linktype::RAW_IP);
        assert_eq!(idx.packets[2].link_type, 1);
        assert!(idx.packets[0].ts_rel_us <= idx.packets[1].ts_rel_us);
        assert!(idx.packets[1].ts_rel_us <= idx.packets[2].ts_rel_us);

        // Refuse overwriting existing output.
        assert!(
            merge_captures_cancellable(&[p1.clone(), p2.clone()], &out_path, &[], None).is_err()
        );
        // Refuse writing inside input capture directory.
        let bad_out = in_a.join("bad.pcapng");
        assert!(merge_captures_cancellable(&[p1, p2], &bad_out, &[], None).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn offset_validation_and_clamping() {
        assert!(parse_merge_offset("0=100", 2).is_err());
        assert!(parse_merge_offset("3=100", 2).is_err());
        assert!(parse_merge_offset("1=abc", 2).is_err());
        assert!(parse_merge_offset("bad", 2).is_err());
        assert_eq!(
            parse_merge_offset("2=+1500", 2).unwrap(),
            MergeOffset {
                input_index: 2,
                offset_ms: 1500,
            }
        );
    }

    fn write_pcap_with_magic(
        path: &Path,
        magic: u32,
        snaplen: u32,
        link_type: u32,
        frames: &[(u32, u32, Vec<u8>)],
    ) {
        let mut buf = Vec::new();
        buf.extend_from_slice(&magic.to_le_bytes());
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&4u16.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&snaplen.to_le_bytes());
        buf.extend_from_slice(&link_type.to_le_bytes());
        for (ts_sec, ts_sub, data) in frames {
            buf.extend_from_slice(&ts_sec.to_le_bytes());
            buf.extend_from_slice(&ts_sub.to_le_bytes());
            buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
            buf.extend_from_slice(data);
        }
        fs::write(path, buf).unwrap();
    }

    fn write_btsnoop(path: &Path, datalink: u32, records: &[(u32, u64, Vec<u8>)]) {
        let mut buf = Vec::new();
        buf.extend_from_slice(BTSNOOP_MAGIC);
        buf.extend_from_slice(&1u32.to_be_bytes());
        buf.extend_from_slice(&datalink.to_be_bytes());
        for (flags, unix_ts_us, data) in records {
            let bt_ts = (*unix_ts_us as i128 + BTSNOOP_EPOCH_DELTA as i128) as u64;
            buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
            buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
            buf.extend_from_slice(&flags.to_be_bytes());
            buf.extend_from_slice(&0u32.to_be_bytes());
            buf.extend_from_slice(&bt_ts.to_be_bytes());
            buf.extend_from_slice(data);
        }
        fs::write(path, buf).unwrap();
    }

    fn push_shb_section(buf: &mut Vec<u8>, le: bool) {
        buf.extend_from_slice(&PCAPNG_BLOCK_SHB);
        let len_b = if le {
            28u32.to_le_bytes()
        } else {
            28u32.to_be_bytes()
        };
        let bom_b = if le {
            0x1a2b_3c4du32.to_le_bytes()
        } else {
            0x1a2b_3c4du32.to_be_bytes()
        };
        let maj_b = if le {
            1u16.to_le_bytes()
        } else {
            1u16.to_be_bytes()
        };
        let min_b = 0u16.to_le_bytes();
        let sl_b = (-1i64).to_le_bytes();
        buf.extend_from_slice(&len_b);
        buf.extend_from_slice(&bom_b);
        buf.extend_from_slice(&maj_b);
        buf.extend_from_slice(&min_b);
        buf.extend_from_slice(&sl_b);
        buf.extend_from_slice(&len_b);
    }

    fn push_idb_with_tsresol(
        buf: &mut Vec<u8>,
        le: bool,
        link_type: u16,
        snaplen: u32,
        tsresol: u8,
    ) {
        let total = 32u32;
        let u32b = |v: u32| if le { v.to_le_bytes() } else { v.to_be_bytes() };
        let u16b = |v: u16| if le { v.to_le_bytes() } else { v.to_be_bytes() };
        buf.extend_from_slice(&u32b(PCAPNG_BLOCK_IDB));
        buf.extend_from_slice(&u32b(total));
        buf.extend_from_slice(&u16b(link_type));
        buf.extend_from_slice(&u16b(0));
        buf.extend_from_slice(&u32b(snaplen));
        buf.extend_from_slice(&u16b(9));
        buf.extend_from_slice(&u16b(1));
        buf.extend_from_slice(&[tsresol, 0, 0, 0]);
        buf.extend_from_slice(&u16b(0));
        buf.extend_from_slice(&u16b(0));
        buf.extend_from_slice(&u32b(total));
    }

    fn push_epb_raw(buf: &mut Vec<u8>, le: bool, iface_id: u32, ts: u64, payload: &[u8]) {
        let pad = (4 - (payload.len() % 4)) % 4;
        let total = (12 + 20 + payload.len() + pad) as u32;
        let u32b = |v: u32| if le { v.to_le_bytes() } else { v.to_be_bytes() };
        buf.extend_from_slice(&u32b(PCAPNG_BLOCK_EPB));
        buf.extend_from_slice(&u32b(total));
        buf.extend_from_slice(&u32b(iface_id));
        buf.extend_from_slice(&u32b((ts >> 32) as u32));
        buf.extend_from_slice(&u32b(ts as u32));
        buf.extend_from_slice(&u32b(payload.len() as u32));
        buf.extend_from_slice(&u32b(payload.len() as u32));
        buf.extend_from_slice(payload);
        buf.extend_from_slice(&vec![0u8; pad]);
        buf.extend_from_slice(&u32b(total));
    }

    fn unique_tmp(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let d =
            std::env::temp_dir().join(format!("fw_merge_{name}_{}_{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn merge_nanosecond_pcap_emits_normalization_note_and_clamps_negative_skew() {
        let base = unique_tmp("nano_clamp");
        let in_a = base.join("in_a");
        let in_b = base.join("in_b");
        let out_dir = base.join("out");
        fs::create_dir_all(&in_a).unwrap();
        fs::create_dir_all(&in_b).unwrap();
        fs::create_dir_all(&out_dir).unwrap();

        let p1 = in_a.join("nano.pcap");
        let p2 = in_b.join("micro.pcap");
        // Nanosecond magic (0xa1b23c4d) with snaplen=0 (unlimited) preserved.
        write_pcap_with_magic(&p1, 0xa1b2_3c4d, 0, 1, &[(10, 500_000_000, eth_frame(1))]);
        // Very small timestamp shifted negative -> clamped to 0.
        write_pcap_with_magic(
            &p2,
            0xa1b2_c3d4,
            10, // smaller than eth_frame(2).len() (34) -> normalized to 0
            1,
            &[(1, 0, eth_frame(2))],
        );

        let out_path = out_dir.join("merged.pcapng");
        let off = parse_merge_offset("2=-5000", 2).unwrap();
        let rep = merge_captures_cancellable(&[p1, p2], &out_path, &[off], None).unwrap();
        assert_eq!(rep.total_packets_written, 2);
        assert_eq!(rep.total_clamped_timestamps, 1);
        assert!(
            rep.notes.iter().any(|n| n.contains("微秒精度")),
            "expected nanosecond normalization note, got {:?}",
            rep.notes
        );

        // Re-index roundtrip verifies valid PCAPNG and snaplen normalized to 0 (unlimited).
        let idx = index_capture(&out_path, &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(idx.packets.len(), 2);
        assert_eq!(rep.interface_count, 1);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn merge_btsnoop_h1_and_bluez_monitor_normalize_and_reindex() {
        let base = unique_tmp("btsnoop");
        let in_a = base.join("in_a");
        let in_b = base.join("in_b");
        let out_dir = base.join("out");
        fs::create_dir_all(&in_a).unwrap();
        fs::create_dir_all(&in_b).unwrap();
        fs::create_dir_all(&out_dir).unwrap();

        let p1 = in_a.join("h1.log");
        let p2 = in_b.join("mon.log");
        // H1 (1001): flags=0x03 (RX event) -> prepends 0x04
        write_btsnoop(
            &p1,
            1001,
            &[(
                0x03,
                1_700_000_001_000_000,
                vec![0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00],
            )],
        );
        // BlueZ Monitor (2001): flags=(0<<16)|0x0003 -> prepends 4-byte BE (adapter=0, opcode=3)
        write_btsnoop(
            &p2,
            2001,
            &[(
                0x0000_0003,
                1_700_000_002_000_000,
                vec![0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00],
            )],
        );

        let out_path = out_dir.join("bt.pcapng");
        let rep = merge_captures_cancellable(&[p1, p2], &out_path, &[], None).unwrap();
        assert_eq!(rep.total_packets_written, 2);
        assert_eq!(rep.interface_count, 2);

        let idx = index_capture(&out_path, &ReassemblyConfig::default(), |_| {}).unwrap();
        assert_eq!(idx.packets.len(), 2);
        assert_eq!(idx.packets[0].link_type, linktype::BLUETOOTH_HCI_H4);
        assert_eq!(idx.packets[0].origlen, 7); // 6 + 1 prepended H4 byte
        assert_eq!(idx.packets[1].link_type, linktype::BLUETOOTH_LINUX_MONITOR);
        assert_eq!(idx.packets[1].origlen, 10); // 6 + 4 prepended monitor header bytes
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn merge_multisection_pcapng_spb_skip_and_malformed_rejections() {
        let base = unique_tmp("ng_cases");
        let in_a = base.join("in_a");
        let in_b = base.join("in_b");
        let out_dir = base.join("out");
        fs::create_dir_all(&in_a).unwrap();
        fs::create_dir_all(&in_b).unwrap();
        fs::create_dir_all(&out_dir).unwrap();

        let p_ok = in_a.join("ok.pcap");
        write_pcap(&p_ok, 1, &[(100, 0, eth_frame(1))]);

        // 1. Multi-section LE -> BE PCAPNG with an untimestamped SPB.
        let p_multi = in_b.join("multi.pcapng");
        let mut ng = Vec::new();
        push_shb_section(&mut ng, true);
        push_idb_with_tsresol(&mut ng, true, 1, 0, 6);
        push_epb_raw(&mut ng, true, 0, 101_000_000, &eth_frame(2));
        // SPB (type 3): 12-byte header/trailer + 4-byte origlen + 4-byte payload = 20 bytes
        let spb_payload = eth_frame(99);
        let spb_pad = (4 - (spb_payload.len() % 4)) % 4;
        let spb_total = (12 + 4 + spb_payload.len() + spb_pad) as u32;
        ng.extend_from_slice(&PCAPNG_BLOCK_SPB.to_le_bytes());
        ng.extend_from_slice(&spb_total.to_le_bytes());
        ng.extend_from_slice(&(spb_payload.len() as u32).to_le_bytes());
        ng.extend_from_slice(&spb_payload);
        ng.extend_from_slice(&vec![0u8; spb_pad]);
        ng.extend_from_slice(&spb_total.to_le_bytes());
        // Second section (Big Endian!)
        push_shb_section(&mut ng, false);
        push_idb_with_tsresol(&mut ng, false, linktype::RAW_IP, 0, 6);
        push_epb_raw(&mut ng, false, 0, 102_000_000, &raw_ip_frame(3));
        fs::write(&p_multi, &ng).unwrap();

        let out_multi = out_dir.join("multi.pcapng");
        let rep =
            merge_captures_cancellable(&[p_ok.clone(), p_multi], &out_multi, &[], None).unwrap();
        assert_eq!(rep.total_packets_written, 3);
        assert_eq!(rep.total_skipped_untimestamped_spb, 1);
        assert!(rep.notes.iter().any(|n| n.contains("SPB")));

        // 2. Truncated SHB rejected (without creating non-existent nested output dir).
        let p_trunc_shb = in_b.join("trunc_shb.pcapng");
        let mut trunc = Vec::new();
        trunc.extend_from_slice(&PCAPNG_BLOCK_SHB);
        trunc.extend_from_slice(&28u32.to_le_bytes());
        trunc.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
        trunc.extend_from_slice(&[1, 0, 0, 0]); // truncated before trailer
        fs::write(&p_trunc_shb, &trunc).unwrap();
        let nested_out = out_dir.join("should_not_exist").join("out.pcapng");
        assert!(
            merge_captures_cancellable(&[p_ok.clone(), p_trunc_shb], &nested_out, &[], None)
                .is_err()
        );
        assert!(!out_dir.join("should_not_exist").exists());

        // 3. Excessive IDB flood rejected.
        let p_flood = in_b.join("idb_flood.pcapng");
        let mut flood = Vec::new();
        push_shb_section(&mut flood, true);
        for _ in 0..=MAX_MERGE_INTERFACES {
            push_idb_with_tsresol(&mut flood, true, 1, 0, 6);
        }
        fs::write(&p_flood, &flood).unwrap();
        assert!(
            merge_captures_cancellable(
                &[p_ok.clone(), p_flood],
                &out_dir.join("flood.pcapng"),
                &[],
                None
            )
            .is_err()
        );

        // 4. Malformed if_tsresol (decimal exp=19 > 18, binary exp=64 >= 64) rejected.
        let p_bad_res = in_b.join("bad_tsresol.pcapng");
        let mut bad_res = Vec::new();
        push_shb_section(&mut bad_res, true);
        push_idb_with_tsresol(&mut bad_res, true, 1, 0, 19);
        fs::write(&p_bad_res, &bad_res).unwrap();
        assert!(
            merge_captures_cancellable(
                &[p_ok.clone(), p_bad_res],
                &out_dir.join("bad_res.pcapng"),
                &[],
                None
            )
            .is_err()
        );
        let p_bad_bin = in_b.join("bad_bin_tsresol.pcapng");
        let mut bad_bin = Vec::new();
        push_shb_section(&mut bad_bin, true);
        push_idb_with_tsresol(&mut bad_bin, true, 1, 0, 0x80 | 64);
        fs::write(&p_bad_bin, &bad_bin).unwrap();
        assert!(
            merge_captures_cancellable(
                &[p_ok, p_bad_bin],
                &out_dir.join("bad_bin.pcapng"),
                &[],
                None
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn merge_rejects_ancestor_symlink_output() {
        let base = unique_tmp("symlink");
        let in_a = base.join("in_a");
        let in_b = base.join("in_b");
        let real_dir = base.join("real");
        let link_dir = base.join("link_dir");
        fs::create_dir_all(&in_a).unwrap();
        fs::create_dir_all(&in_b).unwrap();
        fs::create_dir_all(&real_dir).unwrap();
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        let p1 = in_a.join("a.pcap");
        let p2 = in_b.join("b.pcap");
        write_pcap(&p1, 1, &[(100, 0, eth_frame(1))]);
        write_pcap(&p2, 1, &[(101, 0, eth_frame(2))]);

        let through_symlink = link_dir.join("nested").join("out.pcapng");
        assert!(merge_captures_cancellable(&[p1, p2], &through_symlink, &[], None).is_err());
        assert!(!real_dir.join("nested").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn next_packet_checks_cancel_token_while_skipping_blocks() {
        let base = unique_tmp("cancel_skip");
        let in_a = base.join("in_a");
        let in_b = base.join("in_b");
        fs::create_dir_all(&in_a).unwrap();
        fs::create_dir_all(&in_b).unwrap();
        let p1 = in_a.join("a.pcap");
        let p2 = in_b.join("b.pcap");
        write_pcap(&p1, 1, &[(100, 0, eth_frame(1)), (101, 0, eth_frame(2))]);
        write_pcap(&p2, 1, &[(102, 0, eth_frame(3))]);

        let mut cursor = StreamCursor::open(1, &p1, 0).expect("open cursor");
        let cancel = AtomicBool::new(false);
        assert!(cursor.next_packet(Some(&cancel)).unwrap().is_some());
        cancel.store(true, Ordering::Relaxed);
        let err = match cursor.next_packet(Some(&cancel)) {
            Ok(_) => panic!("cancel token must abort next_packet loop"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("取消"), "err={err}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn merge_warns_on_per_input_non_monotonic_timestamps() {
        let base = unique_tmp("non_monotonic");
        let in_a = base.join("in_a");
        let in_b = base.join("in_b");
        let out_dir = base.join("out");
        fs::create_dir_all(&in_a).unwrap();
        fs::create_dir_all(&in_b).unwrap();
        fs::create_dir_all(&out_dir).unwrap();

        let p1 = in_a.join("backwards.pcap");
        let p2 = in_b.join("normal.pcap");
        // Input #1 regresses from 100s to 99s; input #2 is monotonic.
        write_pcap(&p1, 1, &[(100, 0, eth_frame(1)), (99, 0, eth_frame(2))]);
        write_pcap(&p2, 1, &[(100, 500_000, eth_frame(3))]);

        let out_path = out_dir.join("merged.pcapng");
        let rep = merge_captures_cancellable(&[p1, p2], &out_path, &[], None).unwrap();
        assert_eq!(rep.total_packets_written, 3);
        assert_eq!(rep.warnings.len(), 1, "warnings={:?}", rep.warnings);
        assert!(
            rep.warnings[0].contains("输入 #1") && rep.warnings[0].contains("非单调"),
            "warnings={:?}",
            rep.warnings
        );
        assert!(
            rep.warnings[0].contains("1 处时间戳倒退"),
            "warnings={:?}",
            rep.warnings
        );
        let _ = fs::remove_dir_all(&base);
    }
}
