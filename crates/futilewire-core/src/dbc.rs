//! Safe, read-only DBC (CAN database) loader, parser, and signal decoder.
//!
//! Enforces bounded single-handle file reads, symlink/reparse-point rejection,
//! hard message/signal limits, and exact Intel/Motorola bit extraction.

use std::io::Read as _;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// Hard upper bound for a `.dbc` file read from disk (4 MiB).
pub const MAX_DBC_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Hard upper bound on parsed messages.
pub const MAX_DBC_MESSAGES: usize = 4_096;
/// Hard upper bound on parsed signals across all messages.
pub const MAX_DBC_SIGNALS: usize = 16_384;

const MAX_DBC_WARNINGS: usize = 256;

/// DBC bit numbering order (`@1` = Intel little-endian, `@0` = Motorola big-endian).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DbcByteOrder {
    Intel,
    Motorola,
}

/// Multiplexer role of a DBC signal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DbcMux {
    /// Multiplexor selector (`M`).
    Selector,
    /// Multiplexed signal active when the selector equals this value (`m<n>`).
    Value(u64),
}

/// One DBC signal definition.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DbcSignal {
    pub name: String,
    pub start_bit: u16,
    pub bit_len: u8,
    pub byte_order: DbcByteOrder,
    pub is_signed: bool,
    pub scale: f64,
    pub offset: f64,
    pub min: f64,
    pub max: f64,
    pub unit: String,
    pub multiplexer: Option<DbcMux>,
}

/// One DBC message definition.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DbcMessage {
    pub id: u32,
    pub is_extended: bool,
    pub name: String,
    pub dlc: u8,
    pub transmitter: String,
    pub signals: Vec<DbcSignal>,
}

/// Bounded in-memory DBC database.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DbcDatabase {
    pub messages: Vec<DbcMessage>,
    pub message_count: usize,
    pub signal_count: usize,
    pub truncated: bool,
    pub warnings: Vec<String>,
}

impl DbcDatabase {
    /// Find a message by CAN id and addressing mode (11-bit standard vs 29-bit extended).
    pub fn find_message(&self, can_id: u32, is_extended: bool) -> Option<&DbcMessage> {
        self.messages
            .iter()
            .find(|msg| msg.id == can_id && msg.is_extended == is_extended)
    }
}

/// One decoded physical signal value.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DecodedDbcSignal {
    pub signal_name: String,
    pub raw_value: i128,
    pub physical_value: f64,
    pub unit: String,
}

#[cfg(windows)]
fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    meta.file_type().is_symlink() || (meta.file_attributes() & 0x0400) != 0
}

#[cfg(not(windows))]
fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

fn validate_dbc_ancestors(path: &Path) -> Result<(), CoreError> {
    let check_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| CoreError::Malformed(format!("无法获取当前工作目录：{e}")))?
            .join(path)
    };
    for ancestor in check_path.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        match std::fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                    return Err(CoreError::Malformed(format!(
                        "安全拒绝：DBC 路径祖先是符号链接、重解析点或非目录：{}",
                        ancestor.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(CoreError::Io(err)),
        }
    }
    Ok(())
}

#[cfg(all(
    unix,
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    )
))]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(
    unix,
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    unix,
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    )
))]
const O_NONBLOCK: i32 = 0o4000;
#[cfg(all(
    unix,
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    )
))]
const O_NOCTTY: i32 = 0o400;
#[cfg(all(unix, target_os = "macos"))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(unix, target_os = "macos"))]
const O_NONBLOCK: i32 = 0x0004;
#[cfg(all(unix, target_os = "macos"))]
const O_NOCTTY: i32 = 0x20000;
#[cfg(all(
    unix,
    any(target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")
))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    unix,
    any(target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")
))]
const O_NONBLOCK: i32 = 0x0004;
#[cfg(all(
    unix,
    any(target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")
))]
const O_NOCTTY: i32 = 0x8000;
#[cfg(all(
    unix,
    not(any(
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "loongarch64"
            )
        ),
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))
))]
const O_NOFOLLOW: i32 = 0;
#[cfg(all(
    unix,
    not(any(
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "loongarch64"
            )
        ),
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))
))]
const O_NONBLOCK: i32 = 0;
#[cfg(all(
    unix,
    not(any(
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "loongarch64"
            )
        ),
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))
))]
const O_NOCTTY: i32 = 0;

#[cfg(windows)]
mod win_file_id {
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::io::AsRawHandle as _;
    use std::path::Path;

    use crate::error::CoreError;

    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    const OPEN_EXISTING: u32 = 3;
    const INVALID_HANDLE_VALUE: isize = -1;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *mut c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: *mut c_void,
        ) -> *mut c_void;
        fn GetFileInformationByHandle(file: *mut c_void, info: *mut ByHandleFileInformation)
        -> i32;
        fn CloseHandle(object: *mut c_void) -> i32;
    }

    struct RawHandleGuard(*mut c_void);

    impl Drop for RawHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 as isize != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an owned valid handle opened by `CreateFileW`.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct WinFileId {
        volume_serial_number: u32,
        file_index_high: u32,
        file_index_low: u32,
        attributes: u32,
    }

    impl WinFileId {
        pub(super) fn identity_tuple(self) -> (u32, u32, u32) {
            (
                self.volume_serial_number,
                self.file_index_high,
                self.file_index_low,
            )
        }

        pub(super) fn is_regular_non_reparse(self) -> bool {
            (self.attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) == 0
        }
    }

    fn to_wide_null(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn id_from_info(info: ByHandleFileInformation) -> WinFileId {
        WinFileId {
            volume_serial_number: info.volume_serial_number,
            file_index_high: info.file_index_high,
            file_index_low: info.file_index_low,
            attributes: info.file_attributes,
        }
    }

    pub(super) fn id_from_handle(file: &File) -> Result<WinFileId, CoreError> {
        let raw = file.as_raw_handle();
        let mut info = ByHandleFileInformation::default();
        // SAFETY: `raw` is a valid open File handle and `info` is initialized.
        let ok = unsafe { GetFileInformationByHandle(raw, &mut info) };
        if ok == 0 {
            return Err(CoreError::Malformed(format!(
                "无法读取 DBC 文件 Windows 句柄标识：{}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(id_from_info(info))
    }

    pub(super) fn id_from_path_no_reparse(path: &Path) -> Result<WinFileId, CoreError> {
        let wide = to_wide_null(path);
        // SAFETY: `wide` is NUL-terminated UTF-16; open without following reparse points.
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if h.is_null() || h as isize == INVALID_HANDLE_VALUE {
            return Err(CoreError::Malformed(format!(
                "无法查询 DBC 文件句柄标识 {}：{}",
                path.display(),
                std::io::Error::last_os_error()
            )));
        }
        let _guard = RawHandleGuard(h);
        let mut info = ByHandleFileInformation::default();
        // SAFETY: `h` is a valid handle owned by `_guard`.
        let ok = unsafe { GetFileInformationByHandle(h, &mut info) };
        if ok == 0 {
            return Err(CoreError::Malformed(format!(
                "无法读取 DBC 文件标识 {}：{}",
                path.display(),
                std::io::Error::last_os_error()
            )));
        }
        Ok(id_from_info(info))
    }
}

fn validate_dbc_post_open(
    path: &Path,
    file: &std::fs::File,
    open_meta: &std::fs::Metadata,
) -> Result<(), CoreError> {
    let _ = (file, open_meta);
    validate_dbc_ancestors(path)?;
    let canonical = std::fs::canonicalize(path).map_err(|e| {
        CoreError::Malformed(format!("无法规范化 DBC 路径 {}：{e}", path.display()))
    })?;
    validate_dbc_ancestors(&canonical)?;
    let canonical_meta = std::fs::symlink_metadata(&canonical)?;
    if is_symlink_or_reparse(&canonical_meta) || !canonical_meta.file_type().is_file() {
        return Err(CoreError::Malformed(format!(
            "安全拒绝：规范化后的 DBC 文件不是普通非符号链接文件：{}",
            canonical.display()
        )));
    }
    if canonical_meta.len() > MAX_DBC_FILE_BYTES as u64 {
        return Err(CoreError::Malformed(format!(
            "DBC 文件超过大小上限 {MAX_DBC_FILE_BYTES} B：{}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if open_meta.dev() != canonical_meta.dev() || open_meta.ino() != canonical_meta.ino() {
            return Err(CoreError::Malformed(format!(
                "安全拒绝：DBC 文件规范化路径与已打开句柄身份不一致：{}",
                path.display()
            )));
        }
    }
    #[cfg(windows)]
    {
        let open_id = win_file_id::id_from_handle(file)?;
        let canonical_id = win_file_id::id_from_path_no_reparse(&canonical)?;
        if !open_id.is_regular_non_reparse()
            || !canonical_id.is_regular_non_reparse()
            || open_id.identity_tuple() != canonical_id.identity_tuple()
        {
            return Err(CoreError::Malformed(format!(
                "安全拒绝：DBC 文件规范化路径与已打开句柄身份不一致：{}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Safely load and parse a `.dbc` file (read-only, single handle, bounded to 4 MiB).
pub fn load_dbc_file(path: &Path) -> Result<DbcDatabase, CoreError> {
    validate_dbc_ancestors(path)?;
    let link_meta = std::fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&link_meta) || !link_meta.file_type().is_file() {
        return Err(CoreError::Malformed(format!(
            "安全拒绝：DBC 文件必须是普通非符号链接文件：{}",
            path.display()
        )));
    }
    if link_meta.len() > MAX_DBC_FILE_BYTES as u64 {
        return Err(CoreError::Malformed(format!(
            "DBC 文件超过大小上限 {MAX_DBC_FILE_BYTES} B：{}",
            path.display()
        )));
    }
    #[cfg(windows)]
    let pre_id = win_file_id::id_from_path_no_reparse(path)?;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(O_NOFOLLOW | O_NONBLOCK | O_NOCTTY);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // FILE_FLAG_OPEN_REPARSE_POINT.
        opts.custom_flags(0x0020_0000);
    }
    let file = opts.open(path)?;
    let open_meta = file.metadata()?;
    if is_symlink_or_reparse(&open_meta) || !open_meta.file_type().is_file() {
        return Err(CoreError::Malformed(format!(
            "安全拒绝：DBC 文件打开后不是普通非符号链接文件：{}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if open_meta.dev() != link_meta.dev() || open_meta.ino() != link_meta.ino() {
            return Err(CoreError::Malformed(format!(
                "安全拒绝：DBC 文件在读前校验后发生替换：{}",
                path.display()
            )));
        }
    }
    #[cfg(windows)]
    {
        let open_id = win_file_id::id_from_handle(&file)?;
        if !pre_id.is_regular_non_reparse()
            || !open_id.is_regular_non_reparse()
            || pre_id.identity_tuple() != open_id.identity_tuple()
        {
            return Err(CoreError::Malformed(format!(
                "安全拒绝：DBC 文件校验失败或发生替换：{}",
                path.display()
            )));
        }
    }
    validate_dbc_post_open(path, &file, &open_meta)?;

    let mut buf = Vec::new();
    file.take(MAX_DBC_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_DBC_FILE_BYTES {
        return Err(CoreError::Malformed(format!(
            "DBC 文件超过读取上限 {MAX_DBC_FILE_BYTES} B：{}",
            path.display()
        )));
    }
    let (text, had_invalid_utf8) = match std::str::from_utf8(&buf) {
        Ok(s) => (std::borrow::Cow::Borrowed(s), false),
        Err(_) => (String::from_utf8_lossy(&buf), true),
    };
    let stripped = text.strip_prefix('\u{feff}').unwrap_or(text.as_ref());
    let mut db = parse_dbc_str(stripped)?;
    if had_invalid_utf8 {
        push_warning(
            &mut db.warnings,
            "DBC 文件含非 UTF-8 字节，已使用 lossy 解码替代".to_string(),
        );
    }
    Ok(db)
}

fn push_warning(warnings: &mut Vec<String>, message: String) {
    if warnings.len() < MAX_DBC_WARNINGS {
        warnings.push(message);
    }
}

fn split_first_token(s: &str) -> Option<(&str, &str)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    match s.char_indices().find(|(_, c)| c.is_whitespace()) {
        Some((idx, _)) => Some((&s[..idx], s[idx..].trim_start())),
        None => Some((s, "")),
    }
}

fn decode_dbc_message_id(raw_id: u32) -> Option<(u32, bool)> {
    if raw_id == 0xC000_0000 {
        return None;
    }
    if raw_id & 0x8000_0000 != 0 {
        if raw_id & 0x6000_0000 != 0 {
            return None;
        }
        Some((raw_id & 0x1FFF_FFFF, true))
    } else {
        if raw_id > 0x7FF {
            return None;
        }
        Some((raw_id & 0x07FF, false))
    }
}

fn parse_bo_line(rest: &str) -> Option<(u32, String, u8, String)> {
    let (raw_id_s, after_id) = split_first_token(rest)?;
    let raw_id: u32 = raw_id_s.parse().ok()?;
    let colon = after_id.find(':')?;
    let name = after_id[..colon].trim();
    if name.is_empty() || name.split_whitespace().count() != 1 {
        return None;
    }
    let after_colon = after_id[colon + 1..].trim();
    let mut toks = after_colon.split_whitespace();
    let dlc: u8 = toks.next()?.parse().ok()?;
    let transmitter = toks.next().unwrap_or("").to_string();
    Some((raw_id, name.to_string(), dlc, transmitter))
}

fn parse_mux_token(token: &str) -> Option<(DbcMux, bool)> {
    if token == "M" {
        return Some((DbcMux::Selector, false));
    }
    let digits = token.strip_prefix('m')?;
    let (digits, extended) = match digits.strip_suffix('M') {
        Some(rest) => (rest, true),
        None => (digits, false),
    };
    digits
        .parse::<u64>()
        .ok()
        .map(|value| (DbcMux::Value(value), extended))
}

fn parse_sg_layout(layout: &str) -> Option<(u16, u8, DbcByteOrder, bool)> {
    let (bits, order_sign) = layout.split_once('@')?;
    let (start_s, len_s) = bits.split_once('|')?;
    let start_bit: u16 = start_s.trim().parse().ok()?;
    let bit_len: u8 = len_s.trim().parse().ok()?;
    if !(1..=64).contains(&bit_len) {
        return None;
    }
    let bytes = order_sign.as_bytes();
    if bytes.len() < 2 {
        return None;
    }
    let byte_order = match bytes[0] {
        b'0' => DbcByteOrder::Motorola,
        b'1' => DbcByteOrder::Intel,
        _ => return None,
    };
    let is_signed = match bytes[1] {
        b'+' => false,
        b'-' => true,
        _ => return None,
    };
    Some((start_bit, bit_len, byte_order, is_signed))
}

fn extract_dbc_unit(s: &str) -> String {
    if let Some(start) = s.find('"') {
        let rest = &s[start + 1..];
        if let Some(end) = rest.find('"') {
            return rest[..end].to_string();
        }
    }
    String::new()
}

fn parse_sg_line(rest: &str) -> Option<(DbcSignal, bool)> {
    let (name, mut tail) = split_first_token(rest)?;
    if name.is_empty() {
        return None;
    }
    let mut multiplexer = None;
    let mut extended_mux = false;
    if !tail.starts_with(':') {
        let (mux_tok, after_mux) = split_first_token(tail)?;
        let (mux, extended) = parse_mux_token(mux_tok)?;
        multiplexer = Some(mux);
        extended_mux = extended;
        if !after_mux.starts_with(':') {
            return None;
        }
        tail = after_mux;
    }
    let tail = tail.strip_prefix(':')?.trim();
    let (layout, after_layout) = split_first_token(tail)?;
    let (start_bit, bit_len, byte_order, is_signed) = parse_sg_layout(layout)?;

    let paren_start = after_layout.find('(')?;
    let paren_end = paren_start + 1 + after_layout[paren_start + 1..].find(')')?;
    let (scale_s, offset_s) = after_layout[paren_start + 1..paren_end].split_once(',')?;
    let scale: f64 = scale_s.trim().parse().ok()?;
    let offset: f64 = offset_s.trim().parse().ok()?;
    if !scale.is_finite() || !offset.is_finite() {
        return None;
    }

    let after_bounds = &after_layout[paren_end + 1..];
    let (min, max) = match (
        after_bounds.find('['),
        after_bounds.find('[').and_then(|lb| {
            after_bounds[lb + 1..]
                .find(']')
                .map(|rel| (lb, lb + 1 + rel))
        }),
    ) {
        (Some(_), Some((lb, rb))) => match after_bounds[lb + 1..rb].split_once('|') {
            Some((a, b)) => {
                let min = a.trim().parse::<f64>().unwrap_or(0.0);
                let max = b.trim().parse::<f64>().unwrap_or(0.0);
                (
                    if min.is_finite() { min } else { 0.0 },
                    if max.is_finite() { max } else { 0.0 },
                )
            }
            None => (0.0, 0.0),
        },
        _ => (0.0, 0.0),
    };
    let unit = extract_dbc_unit(after_bounds);
    Some((
        DbcSignal {
            name: name.to_string(),
            start_bit,
            bit_len,
            byte_order,
            is_signed,
            scale,
            offset,
            min,
            max,
            unit,
            multiplexer,
        },
        extended_mux,
    ))
}

/// Parse DBC text into a bounded [`DbcDatabase`].
pub fn parse_dbc_str(input: &str) -> Result<DbcDatabase, CoreError> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut db = DbcDatabase::default();
    let mut current: Option<usize> = None;
    let mut total_signals = 0usize;
    let mut warned_sg_mul_val = false;
    let mut warned_extended_mux = false;

    for (line_no, raw_line) in input.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("SG_MUL_VAL_") {
            if !warned_sg_mul_val {
                warned_sg_mul_val = true;
                push_warning(
                    &mut db.warnings,
                    "检测到扩展多路复用范围定义 SG_MUL_VAL_，当前解析器仅支持基础单级多路复用"
                        .to_string(),
                );
            }
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("BO_")
            .filter(|rest| rest.chars().next().is_some_and(char::is_whitespace))
        {
            current = None;
            let Some((raw_id, name, dlc, transmitter)) = parse_bo_line(rest) else {
                push_warning(
                    &mut db.warnings,
                    format!("第 {} 行：忽略无法解析的 BO_ 定义", line_no + 1),
                );
                continue;
            };
            if name == "VECTOR__INDEPENDENT_SIG_MSG" || raw_id == 0xC000_0000 {
                continue;
            }
            let Some((id, is_extended)) = decode_dbc_message_id(raw_id) else {
                push_warning(
                    &mut db.warnings,
                    format!("第 {} 行：跳过无效报文 ID {raw_id}", line_no + 1),
                );
                continue;
            };
            if db.messages.len() >= MAX_DBC_MESSAGES {
                db.truncated = true;
                continue;
            }
            db.messages.push(DbcMessage {
                id,
                is_extended,
                name,
                dlc,
                transmitter,
                signals: Vec::new(),
            });
            current = Some(db.messages.len() - 1);
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("SG_")
            .filter(|rest| rest.chars().next().is_some_and(char::is_whitespace))
        {
            let Some(msg_idx) = current else {
                push_warning(
                    &mut db.warnings,
                    format!("第 {} 行：忽略没有归属报文的 SG_ 定义", line_no + 1),
                );
                continue;
            };
            match parse_sg_line(rest) {
                Some((signal, extended_mux)) => {
                    if extended_mux && !warned_extended_mux {
                        warned_extended_mux = true;
                        push_warning(
                            &mut db.warnings,
                            "检测到扩展子多路复用定义 m<n>M，当前解析器仅按基础 m<n> 解码，未解析子多路复用层级"
                                .to_string(),
                        );
                    }
                    if total_signals >= MAX_DBC_SIGNALS {
                        db.truncated = true;
                        continue;
                    }
                    if let Some(msg) = db.messages.get_mut(msg_idx) {
                        msg.signals.push(signal);
                        total_signals += 1;
                    }
                }
                None => push_warning(
                    &mut db.warnings,
                    format!("第 {} 行：忽略无法解析的 SG_ 定义", line_no + 1),
                ),
            }
        }
    }
    db.message_count = db.messages.len();
    db.signal_count = total_signals;
    Ok(db)
}

/// Extract the raw integer value of one DBC signal from CAN payload bytes.
///
/// Returns `None` when `bit_len` is outside `1..=64` or any referenced bit is
/// outside `data` (no panic on malformed signal definitions or short payloads).
pub fn extract_signal_raw(
    data: &[u8],
    start_bit: u16,
    bit_len: u8,
    byte_order: DbcByteOrder,
    is_signed: bool,
) -> Option<i128> {
    if bit_len == 0 || bit_len > 64 {
        return None;
    }
    let mut raw = 0u64;
    match byte_order {
        DbcByteOrder::Intel => {
            for i in 0..bit_len as usize {
                let pos = usize::from(start_bit) + i;
                let byte_idx = pos / 8;
                let bit_idx = pos % 8;
                let byte = *data.get(byte_idx)?;
                let bit = (byte >> bit_idx) & 1;
                raw |= u64::from(bit) << i;
            }
        }
        DbcByteOrder::Motorola => {
            let mut byte_idx = usize::from(start_bit / 8);
            let mut bit_idx = (start_bit % 8) as u8;
            for _ in 0..bit_len {
                let byte = *data.get(byte_idx)?;
                let bit = (byte >> bit_idx) & 1;
                raw = (raw << 1) | u64::from(bit);
                if bit_idx == 0 {
                    byte_idx += 1;
                    bit_idx = 7;
                } else {
                    bit_idx -= 1;
                }
            }
        }
    }
    if is_signed {
        if bit_len == 64 {
            Some(i128::from(raw as i64))
        } else {
            let sign_bit = 1u64 << (bit_len - 1);
            if raw & sign_bit != 0 {
                Some(i128::from(raw) - (1i128 << bit_len))
            } else {
                Some(i128::from(raw))
            }
        }
    } else {
        Some(i128::from(raw))
    }
}

/// Decode all applicable signals (including multiplexor filtering) for a message payload.
pub fn decode_can_signals(msg: &DbcMessage, data: &[u8]) -> Vec<DecodedDbcSignal> {
    let selector_raw = msg
        .signals
        .iter()
        .find(|sig| matches!(sig.multiplexer, Some(DbcMux::Selector)))
        .and_then(|sig| {
            extract_signal_raw(data, sig.start_bit, sig.bit_len, sig.byte_order, false)
        });

    let mut out = Vec::new();
    for sig in &msg.signals {
        match &sig.multiplexer {
            None | Some(DbcMux::Selector) => {}
            Some(DbcMux::Value(expected)) => {
                let active = selector_raw
                    .and_then(|raw| u64::try_from(raw).ok())
                    .is_some_and(|raw| raw == *expected);
                if !active {
                    continue;
                }
            }
        }
        let Some(raw_value) = extract_signal_raw(
            data,
            sig.start_bit,
            sig.bit_len,
            sig.byte_order,
            sig.is_signed,
        ) else {
            continue;
        };
        let physical_value = (raw_value as f64) * sig.scale + sig.offset;
        if !physical_value.is_finite() {
            continue;
        }
        out.push(DecodedDbcSignal {
            signal_name: sig.name.clone(),
            raw_value,
            physical_value,
            unit: sig.unit.clone(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn tmp_dbc_path(label: &str) -> std::path::PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "fw_dbc_test_{}_{}_{}.dbc",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
            label
        ))
    }

    #[test]
    fn extracts_intel_cross_byte_and_rejects_oob() {
        let data = [0xABu8, 0xCD];
        assert_eq!(
            extract_signal_raw(&data, 0, 16, DbcByteOrder::Intel, false),
            Some(0xCDAB)
        );
        assert_eq!(
            extract_signal_raw(&data, 4, 8, DbcByteOrder::Intel, false),
            Some(0xDA)
        );
        assert_eq!(
            extract_signal_raw(&data, 12, 8, DbcByteOrder::Intel, false),
            None
        );
        assert_eq!(
            extract_signal_raw(&data, 0, 0, DbcByteOrder::Intel, false),
            None
        );
        assert_eq!(
            extract_signal_raw(&data, 0, 65, DbcByteOrder::Intel, false),
            None
        );
    }

    #[test]
    fn extracts_motorola_sawtooth_cross_byte() {
        let data = [0xABu8, 0xCD];
        // Start bit 3 is MSB; low nibble of byte 0 then high nibble of byte 1.
        assert_eq!(
            extract_signal_raw(&data, 3, 8, DbcByteOrder::Motorola, false),
            Some(0xBC)
        );
        assert_eq!(
            extract_signal_raw(&data, 7, 16, DbcByteOrder::Motorola, false),
            Some(0xABCD)
        );
        assert_eq!(
            extract_signal_raw(&data, 7, 17, DbcByteOrder::Motorola, false),
            None
        );
    }

    #[test]
    fn sign_extends_8_12_16_and_64_bit_values() {
        assert_eq!(
            extract_signal_raw(&[0xFF], 0, 8, DbcByteOrder::Intel, true),
            Some(-1)
        );
        assert_eq!(
            extract_signal_raw(&[0x00, 0x08], 0, 12, DbcByteOrder::Intel, true),
            Some(-2048)
        );
        assert_eq!(
            extract_signal_raw(&[0xFF, 0x0F], 0, 12, DbcByteOrder::Intel, true),
            Some(-1)
        );
        assert_eq!(
            extract_signal_raw(&[0x00, 0x80], 0, 16, DbcByteOrder::Intel, true),
            Some(-32768)
        );
        assert_eq!(
            extract_signal_raw(&[0xFF; 8], 0, 64, DbcByteOrder::Intel, true),
            Some(-1)
        );
        assert_eq!(
            extract_signal_raw(
                &[0, 0, 0, 0, 0, 0, 0, 0x80],
                0,
                64,
                DbcByteOrder::Intel,
                true
            ),
            Some(i128::from(i64::MIN))
        );
        assert_eq!(
            extract_signal_raw(&[0xFF; 8], 0, 64, DbcByteOrder::Intel, false),
            Some(i128::from(u64::MAX))
        );
    }

    #[test]
    fn ignores_non_definition_bo_and_sg_keywords() {
        let input = r#"
BO_ 256 Engine: 8 ECU
 SG_ RPM : 0|16@1+ (0.25,0) [0|16383.75] "RPM" ECU
BO_TX_BU_ 256 : ECU,ECU2;
SG_MUL_VAL_ 256 RPM Mux 1-2;
 SG_ Temp : 16|8@1+ (1,-40) [-40|215] "degC" ECU
"#;
        let db = parse_dbc_str(input).unwrap();
        assert_eq!(db.message_count, 1);
        assert_eq!(db.signal_count, 2);
        assert_eq!(db.messages[0].signals[0].name, "RPM");
        assert_eq!(db.messages[0].signals[1].name, "Temp");
        assert_eq!(db.warnings.len(), 1);
        assert!(db.warnings[0].contains("SG_MUL_VAL_"));
    }

    #[test]
    fn extended_mux_samples_warn_once_without_silent_downgrade() {
        let input = r#"
BO_ 256 MuxMsg: 8 ECU
 SG_ Sel M : 0|4@1+ (1,0) [0|15] "" ECU
 SG_ ExtSub m0M : 4|8@1+ (1,0) [0|255] "" ECU
 SG_ ExtSub2 m1M : 8|8@1+ (1,0) [0|255] "" ECU
SG_MUL_VAL_ 256 ExtSub Sel 0-1;
SG_MUL_VAL_ 256 ExtSub2 Sel 1-2;
"#;
        let db = parse_dbc_str(input).unwrap();
        let sg_warnings = db.warnings.iter().filter(|w| w.contains("m<n>M")).count();
        assert_eq!(sg_warnings, 1, "warnings: {:?}", db.warnings);
        let mul_warnings = db
            .warnings
            .iter()
            .filter(|w| w.contains("SG_MUL_VAL_"))
            .count();
        assert_eq!(mul_warnings, 1, "warnings: {:?}", db.warnings);
        let msg = db.find_message(0x100, false).unwrap();
        assert_eq!(
            msg.signals[1].multiplexer,
            Some(DbcMux::Value(0)),
            "extended sub-mux should still decode at base level"
        );
        let decoded = decode_can_signals(msg, &[0x00, 0x2A, 0, 0, 0, 0, 0, 0]);
        assert!(decoded.iter().any(|d| d.signal_name == "ExtSub"));
        assert!(!decoded.iter().any(|d| d.signal_name == "ExtSub2"));
    }

    #[test]
    fn signed_mux_selector_uses_unsigned_bit_pattern() {
        let db = parse_dbc_str(
            r#"
BO_ 256 MuxMsg: 8 ECU
 SG_ Sel M : 0|8@1- (1,0) [0|255] "" ECU
 SG_ High m129 : 8|8@1+ (1,0) [0|255] "" ECU
"#,
        )
        .unwrap();
        let msg = db.find_message(0x100, false).unwrap();
        let decoded = decode_can_signals(msg, &[0x81, 0x2A, 0, 0, 0, 0, 0, 0]);
        let names: Vec<&str> = decoded.iter().map(|d| d.signal_name.as_str()).collect();
        assert_eq!(names, vec!["Sel", "High"]);
        assert_eq!(decoded[0].raw_value, -127);
        assert_eq!(decoded[1].raw_value, 42);
    }

    #[test]
    fn non_finite_physical_values_are_skipped_in_dbc_decoder() {
        let db = parse_dbc_str(
            r#"
BO_ 256 Engine: 8 ECU
 SG_ Huge : 0|16@1+ (1e308,0) [0|0] "" ECU
 SG_ Fine : 16|8@1+ (1,0) [0|255] "" ECU
"#,
        )
        .unwrap();
        let msg = db.find_message(0x100, false).unwrap();
        let decoded = decode_can_signals(msg, &[0xFF, 0xFF, 7, 0, 0, 0, 0, 0]);
        let names: Vec<&str> = decoded.iter().map(|d| d.signal_name.as_str()).collect();
        assert_eq!(names, vec!["Fine"]);
        assert_eq!(decoded[0].raw_value, 7);
    }

    #[test]
    fn parses_and_decodes_multiplexed_signals() {
        let db = parse_dbc_str(
            r#"
VERSION ""
BO_ 256 MuxMsg: 8 ECU
 SG_ MuxSel M : 0|4@1+ (1,0) [0|15] "" ECU
 SG_ WheelSpeed m1 : 4|12@1+ (0.1,0) [0|409.5] "km/h" ECU
 SG_ Temperature m2 : 8|8@1- (1,-40) [-40|215] "degC" ECU
 SG_ Always : 24|8@1+ (1,0) [0|255] "" ECU
"#,
        )
        .unwrap();
        assert_eq!(db.message_count, 1);
        assert_eq!(db.signal_count, 4);
        assert!(!db.truncated);
        let msg = db.find_message(0x100, false).unwrap();
        assert_eq!(msg.name, "MuxMsg");
        assert_eq!(msg.dlc, 8);
        assert_eq!(msg.transmitter, "ECU");
        assert_eq!(msg.signals[0].multiplexer, Some(DbcMux::Selector));
        assert_eq!(msg.signals[1].multiplexer, Some(DbcMux::Value(1)));
        assert_eq!(msg.signals[1].unit, "km/h");
        assert_eq!(msg.signals[1].scale, 0.1);
        assert!(msg.signals[2].is_signed);
        assert_eq!(msg.signals[2].offset, -40.0);

        let frame_m1 = [0x01, 0x10, 0x00, 0x2A, 0, 0, 0, 0];
        let decoded = decode_can_signals(msg, &frame_m1);
        let names: Vec<&str> = decoded.iter().map(|d| d.signal_name.as_str()).collect();
        assert_eq!(names, vec!["MuxSel", "WheelSpeed", "Always"]);
        assert_eq!(decoded[0].raw_value, 1);
        assert_eq!(decoded[1].raw_value, 256);
        assert!((decoded[1].physical_value - 25.6).abs() < 1e-9);
        assert_eq!(decoded[2].raw_value, 42);

        let frame_m2 = [0x02, 0x05, 0x00, 0x2A, 0, 0, 0, 0];
        let decoded = decode_can_signals(msg, &frame_m2);
        let names: Vec<&str> = decoded.iter().map(|d| d.signal_name.as_str()).collect();
        assert_eq!(names, vec!["MuxSel", "Temperature", "Always"]);
        assert_eq!(decoded[1].raw_value, 5);
        assert!((decoded[1].physical_value - (-35.0)).abs() < 1e-9);
        assert_eq!(decoded[1].unit, "degC");
    }

    #[test]
    fn parses_extended_id_and_64_byte_canfd_signal() {
        let raw_id = 0x8000_0000u32 | 0x18FE_F100;
        let input = format!(
            "BO_ {raw_id} FdMsg: 64 ECU\n SG_ Counter : 448|64@1+ (1,0) [0|1000000] \"\" ECU\n"
        );
        let db = parse_dbc_str(&input).unwrap();
        let msg = db.find_message(0x18FE_F100, true).unwrap();
        assert!(msg.is_extended);
        assert_eq!(msg.dlc, 64);
        assert_eq!(msg.signals.len(), 1);

        let mut data = vec![0u8; 64];
        let value = 0x0102_0304_0506_0708u64;
        data[56..64].copy_from_slice(&value.to_le_bytes());
        let decoded = decode_can_signals(msg, &data);
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].raw_value, i128::from(value));
        assert!(decoded[0].physical_value > 0.0);
        assert!(db.find_message(0x18FE_F100, false).is_none());
    }

    #[test]
    fn tolerates_invalid_lines_skips_vector_and_enforces_limits() {
        let input = r#"
BO_ notanumber Bad: 8 ECU
SG_ Orphan : 0|8@1+ (1,0) [0|1] "" ECU
BO_ 3221225472 VECTOR__INDEPENDENT_SIG_MSG: 0 Vector__XXX
BO_ 4096 TooBig: 8 ECU
BO_ 100 Good: 8 ECU
 SG_ BadLen : 0|65@1+ (1,0) [0|1] "" ECU
 SG_ BadScale : 0|8@1+ (NaN,0) [0|1] "" ECU
 SG_ Ok : 0|8@1+ (1,0) [0|255] "x" ECU
"#;
        let db = parse_dbc_str(input).unwrap();
        assert_eq!(db.message_count, 1);
        assert_eq!(db.signal_count, 1);
        assert_eq!(db.messages[0].id, 100);
        assert_eq!(db.messages[0].signals[0].name, "Ok");
        assert!(db.warnings.len() >= 4);

        // Message limit: append at most MAX_DBC_MESSAGES and mark truncated.
        let mut many_msgs = String::new();
        for _ in 0..=MAX_DBC_MESSAGES {
            many_msgs.push_str("BO_ 0 M: 8 ECU\n");
        }
        let db_msgs = parse_dbc_str(&many_msgs).unwrap();
        assert_eq!(db_msgs.messages.len(), MAX_DBC_MESSAGES);
        assert_eq!(db_msgs.message_count, MAX_DBC_MESSAGES);
        assert!(db_msgs.truncated);

        // Signal limit: append at most MAX_DBC_SIGNALS and mark truncated.
        let mut many_sigs = String::from("BO_ 1 M: 64 ECU\n");
        for _ in 0..=MAX_DBC_SIGNALS {
            many_sigs.push_str(" SG_ S : 0|8@1+ (1,0) [0|255] \"\" ECU\n");
        }
        let db_sigs = parse_dbc_str(&many_sigs).unwrap();
        assert_eq!(db_sigs.signal_count, MAX_DBC_SIGNALS);
        assert_eq!(db_sigs.messages[0].signals.len(), MAX_DBC_SIGNALS);
        assert!(db_sigs.truncated);
    }

    #[test]
    fn loads_dbc_file_with_bom_lossy_and_rejects_oversized() {
        let path = tmp_dbc_path("ok");
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes
            .extend_from_slice(b"BO_ 123 Test: 8 ECU\n SG_ Sig : 0|8@1+ (1,0) [0|255] \"V\" ECU\n");
        std::fs::write(&path, &bytes).unwrap();
        let db = load_dbc_file(&path).unwrap();
        assert_eq!(db.message_count, 1);
        assert_eq!(db.messages[0].id, 123);
        assert_eq!(db.messages[0].signals[0].name, "Sig");
        assert!(!db.truncated);
        let _ = std::fs::remove_file(&path);

        let lossy_path = tmp_dbc_path("lossy");
        let mut lossy = b"// caf\xe9 comment\n".to_vec();
        lossy
            .extend_from_slice(b"BO_ 124 Lossy: 8 ECU\n SG_ Sig : 0|8@1+ (1,0) [0|255] \"\" ECU\n");
        std::fs::write(&lossy_path, &lossy).unwrap();
        let db = load_dbc_file(&lossy_path).unwrap();
        assert_eq!(db.message_count, 1);
        assert!(db.warnings.iter().any(|w| w.contains("UTF-8")));
        let _ = std::fs::remove_file(&lossy_path);

        let big_path = tmp_dbc_path("big");
        std::fs::write(&big_path, vec![b' '; MAX_DBC_FILE_BYTES + 1]).unwrap();
        let err = load_dbc_file(&big_path).unwrap_err();
        assert!(matches!(err, CoreError::Malformed(_)));
        let _ = std::fs::remove_file(&big_path);
    }
}
