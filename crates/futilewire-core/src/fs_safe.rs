//! Shared cross-platform safe filesystem helpers.
//!
//! Centralizes symlink / Windows reparse-point rejection, ancestor directory
//! validation, single-handle TOCTOU-checked read-only opens, bounded reads,
//! and no-overwrite atomic commits.

use std::io::Read as _;
use std::path::Path;

use crate::error::CoreError;

/// Returns `true` when `meta` describes a symbolic link or (on Windows) any
/// NTFS reparse point (`FILE_ATTRIBUTE_REPARSE_POINT`, `0x0400`).
#[cfg(windows)]
pub fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    meta.file_type().is_symlink() || (meta.file_attributes() & 0x0400) != 0
}

/// Returns `true` when `meta` describes a symbolic link.
#[cfg(not(windows))]
pub fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Cross-platform stable identity of an open file.
///
/// On Unix this is `(device, inode)`; on Windows this is
/// `(volume serial, file index)`. On other platforms it is an opaque marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(windows)]
    volume_serial: u32,
    #[cfg(windows)]
    file_index: u64,
    #[cfg(not(any(unix, windows)))]
    _private: (),
}

impl FileIdentity {
    #[cfg(unix)]
    pub fn dev(&self) -> u64 {
        self.dev
    }

    #[cfg(unix)]
    pub fn ino(&self) -> u64 {
        self.ino
    }

    #[cfg(windows)]
    pub fn volume_serial(&self) -> u32 {
        self.volume_serial
    }

    #[cfg(windows)]
    pub fn file_index(&self) -> u64 {
        self.file_index
    }
}

/// Verify that every existing ancestor directory of `path` is a real directory
/// (neither a symlink nor a Windows reparse point).
///
/// On macOS the immutable OS root symlinks `/var`, `/tmp`, and `/etc` (which
/// point to `/private/...`, and where `std::env::temp_dir()` lives) are
/// explicitly exempted.
pub fn validate_ancestors_no_symlink(path: &Path, label: &str) -> Result<(), CoreError> {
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
        // On macOS, `/var`, `/tmp`, and `/etc` are immutable OS root symlinks
        // to `/private/...` (and `std::env::temp_dir()` lives under `/var/folders`).
        #[cfg(target_os = "macos")]
        if matches!(ancestor.to_str(), Some("/var" | "/tmp" | "/etc")) {
            continue;
        }
        match std::fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                    return Err(CoreError::Malformed(format!(
                        "安全拒绝：{label} 路径祖先是符号链接、重解析点或非目录：{}",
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

/// Backwards-compatible alias for [`validate_ancestors_no_symlink`].
pub fn validate_ancestors_real_dirs(path: &Path, label: &str) -> Result<(), CoreError> {
    validate_ancestors_no_symlink(path, label)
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
// Unknown Unix platforms must not silently downgrade `O_NOFOLLOW` /
// `O_NONBLOCK` / `O_NOCTTY` to 0 (which would weaken symlink and blocking
// protections). Fail at compile time instead of building an unsafe fallback.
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
compile_error!(
    "fs_safe: 未识别的 Unix 平台/架构，无法确定 O_NOFOLLOW/O_NONBLOCK/O_NOCTTY 常量；拒绝静默降级为 0"
);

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
        fn MoveFileExW(
            existing_file_name: *const u16,
            new_file_name: *const u16,
            flags: u32,
        ) -> i32;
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
        number_of_links: u32,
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

        pub(super) fn link_count(self) -> u64 {
            u64::from(self.number_of_links)
        }

        pub(super) fn volume_serial(self) -> u32 {
            self.volume_serial_number
        }

        pub(super) fn file_index(self) -> u64 {
            (u64::from(self.file_index_high) << 32) | u64::from(self.file_index_low)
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
            number_of_links: info.number_of_links,
        }
    }

    pub(super) fn id_from_handle(file: &File, label: &str) -> Result<WinFileId, CoreError> {
        let raw = file.as_raw_handle();
        let mut info = ByHandleFileInformation::default();
        // SAFETY: `raw` is a valid open File handle and `info` is initialized.
        let ok = unsafe { GetFileInformationByHandle(raw, &mut info) };
        if ok == 0 {
            return Err(CoreError::Malformed(format!(
                "无法读取 {label} Windows 句柄标识：{}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(id_from_info(info))
    }

    pub(super) fn id_from_path_no_reparse(
        path: &Path,
        label: &str,
    ) -> Result<WinFileId, CoreError> {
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
                "无法查询 {label} 句柄标识 {}：{}",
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
                "无法读取 {label} 文件标识 {}：{}",
                path.display(),
                std::io::Error::last_os_error()
            )));
        }
        Ok(id_from_info(info))
    }

    /// Move `src` to `dst` without `MOVEFILE_REPLACE_EXISTING` (fails if `dst` exists).
    pub(super) fn move_no_replace(src: &Path, dst: &Path) -> std::io::Result<()> {
        let w_src = to_wide_null(src);
        let w_dst = to_wide_null(dst);
        // SAFETY: Both buffers are NUL-terminated UTF-16; flags = 0 forbids replacing existing dst.
        let ok = unsafe { MoveFileExW(w_src.as_ptr(), w_dst.as_ptr(), 0) };
        if ok == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

/// Extract the cross-platform [`FileIdentity`] of an already-open file handle.
pub fn file_identity_from_file(file: &std::fs::File) -> std::io::Result<FileIdentity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let meta = file.metadata()?;
        Ok(FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(windows)]
    {
        let id = win_file_id::id_from_handle(file, "目标文件").map_err(|err| match err {
            CoreError::Io(io_err) => io_err,
            other => std::io::Error::new(std::io::ErrorKind::InvalidInput, other.to_string()),
        })?;
        if !id.is_regular_non_reparse() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "安全拒绝：目标文件为符号链接、重解析点或目录",
            ));
        }
        Ok(FileIdentity {
            volume_serial: id.volume_serial(),
            file_index: id.file_index(),
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        Ok(FileIdentity { _private: () })
    }
}

/// Return the hard-link count of an already-open file handle.
///
/// On Windows this queries `BY_HANDLE_FILE_INFORMATION::nNumberOfLinks`; on
/// Unix it uses `MetadataExt::nlink()`. Unknown platforms report `1` (no
/// hard-link metadata available).
pub fn hard_link_count_from_file(file: &std::fs::File) -> std::io::Result<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        Ok(file.metadata()?.nlink())
    }
    #[cfg(windows)]
    {
        let id = win_file_id::id_from_handle(file, "目标文件").map_err(|err| match err {
            CoreError::Io(io_err) => io_err,
            other => std::io::Error::new(std::io::ErrorKind::InvalidInput, other.to_string()),
        })?;
        Ok(id.link_count())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        Ok(1)
    }
}

/// Open a regular, non-symlink, non-reparse file read-only with single-handle
/// ancestor and file-identity TOCTOU verification.
pub fn open_readonly_regular_no_follow(
    path: &Path,
    max_bytes: Option<usize>,
    label: &str,
) -> Result<std::fs::File, CoreError> {
    // Single ancestor traversal for this open; post-open identity checks below
    // detect leaf/ancestor swap without re-walking the whole path again.
    validate_ancestors_no_symlink(path, label)?;
    let link_meta = std::fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&link_meta) || !link_meta.file_type().is_file() {
        return Err(CoreError::Malformed(format!(
            "安全拒绝：{label} 必须是普通非符号链接文件：{}",
            path.display()
        )));
    }
    if let Some(limit) = max_bytes
        && link_meta.len() > limit as u64
    {
        return Err(CoreError::Malformed(format!(
            "{label} 文件过大，超过大小上限 {limit} B：{}",
            path.display()
        )));
    }
    #[cfg(unix)]
    let pre_identity = {
        use std::os::unix::fs::MetadataExt as _;
        (link_meta.dev(), link_meta.ino())
    };
    #[cfg(windows)]
    let pre_id = win_file_id::id_from_path_no_reparse(path, label)?;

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
            "安全拒绝：{label} 打开后不是普通非符号链接文件：{}",
            path.display()
        )));
    }
    if let Some(limit) = max_bytes
        && open_meta.len() > limit as u64
    {
        return Err(CoreError::Malformed(format!(
            "{label} 文件过大，超过大小上限 {limit} B：{}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if open_meta.dev() != pre_identity.0 || open_meta.ino() != pre_identity.1 {
            return Err(CoreError::Malformed(format!(
                "安全拒绝：{label} 在读前校验后发生替换：{}",
                path.display()
            )));
        }
    }
    #[cfg(windows)]
    let open_id = {
        let open_id = win_file_id::id_from_handle(&file, label)?;
        if !pre_id.is_regular_non_reparse()
            || !open_id.is_regular_non_reparse()
            || pre_id.identity_tuple() != open_id.identity_tuple()
        {
            return Err(CoreError::Malformed(format!(
                "安全拒绝：{label} 句柄标识与打开前不一致：{}",
                path.display()
            )));
        }
        open_id
    };

    // Post-open canonical identity re-check (ancestors were already validated
    // once before opening; the open handle must match the canonical path).
    let canonical = std::fs::canonicalize(path).map_err(|e| {
        CoreError::Malformed(format!("无法规范化 {label} 路径 {}：{e}", path.display()))
    })?;
    let canonical_meta = std::fs::symlink_metadata(&canonical)?;
    if is_symlink_or_reparse(&canonical_meta) || !canonical_meta.file_type().is_file() {
        return Err(CoreError::Malformed(format!(
            "安全拒绝：规范化后的 {label} 不是普通非符号链接文件：{}",
            canonical.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if open_meta.dev() != canonical_meta.dev() || open_meta.ino() != canonical_meta.ino() {
            return Err(CoreError::Malformed(format!(
                "安全拒绝：{label} 规范化路径与已打开句柄身份不一致：{}",
                path.display()
            )));
        }
    }
    #[cfg(windows)]
    {
        let canonical_id = win_file_id::id_from_path_no_reparse(&canonical, label)?;
        if !open_id.is_regular_non_reparse()
            || !canonical_id.is_regular_non_reparse()
            || open_id.identity_tuple() != canonical_id.identity_tuple()
        {
            return Err(CoreError::Malformed(format!(
                "安全拒绝：{label} 规范化路径与已打开句柄身份不一致：{}",
                path.display()
            )));
        }
    }
    Ok(file)
}

/// Safely read a regular non-symlink file up to `max_bytes`; returns an error if larger.
pub fn read_bounded_regular_file(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, CoreError> {
    let file = open_readonly_regular_no_follow(path, Some(max_bytes), label)?;
    let expected_prealloc = file
        .metadata()
        .map(|m| {
            usize::try_from(m.len())
                .unwrap_or(usize::MAX)
                .min(max_bytes.saturating_add(1))
        })
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(expected_prealloc);
    file.take(max_bytes.saturating_add(1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(CoreError::Malformed(format!(
            "{label} 文件过大，超过大小上限 {max_bytes} B：{}",
            path.display()
        )));
    }
    Ok(buf)
}

/// Safely read a regular non-symlink file capped at `max_bytes`, returning
/// `(bytes, truncated)` without failing when the file exceeds `max_bytes`.
pub fn read_bounded_regular_file_capped(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<(Vec<u8>, bool), CoreError> {
    let file = open_readonly_regular_no_follow(path, None, label)?;
    let expected_prealloc = file
        .metadata()
        .map(|m| {
            usize::try_from(m.len())
                .unwrap_or(usize::MAX)
                .min(max_bytes.saturating_add(1))
        })
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(expected_prealloc);
    file.take(max_bytes.saturating_add(1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        buf.truncate(max_bytes);
        Ok((buf, true))
    } else {
        Ok((buf, false))
    }
}

/// Mark `path` read-only via an opened no-follow file handle after verifying
/// it is a regular non-symlink, non-reparse file (avoiding path-based `chmod` TOCTOU).
pub fn set_path_readonly_no_follow_checked(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let file =
            open_readonly_regular_no_follow(path, None, "目标文件").map_err(|e| match e {
                CoreError::Io(io_err) => io_err,
                other => {
                    std::io::Error::new(std::io::ErrorKind::PermissionDenied, other.to_string())
                }
            })?;
        let mut perms = file.metadata()?.permissions();
        perms.set_readonly(true);
        file.set_permissions(perms)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

        let map_perm = |e: CoreError| -> std::io::Error {
            match e {
                CoreError::Io(io_err) => io_err,
                other => {
                    std::io::Error::new(std::io::ErrorKind::PermissionDenied, other.to_string())
                }
            }
        };

        // Align with the Unix path: validate ancestors before any open/reparse check.
        validate_ancestors_no_symlink(path, "目标文件").map_err(map_perm)?;
        let link_meta = std::fs::symlink_metadata(path)?;
        if is_symlink_or_reparse(&link_meta) || !link_meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("安全拒绝：目标不是普通非重解析点文件：{}", path.display()),
            ));
        }
        let pre_id = win_file_id::id_from_path_no_reparse(path, "目标文件").map_err(map_perm)?;
        let file = std::fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let open_meta = file.metadata()?;
        if is_symlink_or_reparse(&open_meta) || !open_meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "安全拒绝：目标打开后不是普通非重解析点文件：{}",
                    path.display()
                ),
            ));
        }
        let open_id = win_file_id::id_from_handle(&file, "目标文件").map_err(map_perm)?;
        if !pre_id.is_regular_non_reparse()
            || !open_id.is_regular_non_reparse()
            || pre_id.identity_tuple() != open_id.identity_tuple()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("安全拒绝：目标文件在设只读前发生替换：{}", path.display()),
            ));
        }
        // Post-open canonical path identity re-check (mirrors open_readonly_regular_no_follow).
        let canonical = std::fs::canonicalize(path).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("无法规范化目标文件路径 {}：{e}", path.display()),
            )
        })?;
        let canonical_meta = std::fs::symlink_metadata(&canonical)?;
        if is_symlink_or_reparse(&canonical_meta) || !canonical_meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "安全拒绝：规范化后的目标不是普通非重解析点文件：{}",
                    canonical.display()
                ),
            ));
        }
        let canonical_id =
            win_file_id::id_from_path_no_reparse(&canonical, "目标文件").map_err(map_perm)?;
        if !open_id.is_regular_non_reparse()
            || !canonical_id.is_regular_non_reparse()
            || open_id.identity_tuple() != canonical_id.identity_tuple()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "安全拒绝：目标文件规范化路径与已打开句柄身份不一致：{}",
                    path.display()
                ),
            ));
        }
        let mut perms = open_meta.permissions();
        perms.set_readonly(true);
        file.set_permissions(perms)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let meta = std::fs::symlink_metadata(path)?;
        if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("安全拒绝：目标不是普通非符号链接文件：{}", path.display()),
            ));
        }
        let mut perms = meta.permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(path, perms)
    }
}

/// Remove `path` only after verifying it is a regular non-symlink/non-reparse
/// file with the exact same file identity as `expected_handle` (taking ownership
/// so the handle is closed before unlinking on Windows).
pub fn remove_file_if_same_identity(
    path: &Path,
    expected_handle: std::fs::File,
) -> std::io::Result<()> {
    #[cfg(unix)]
    let expected_unix = {
        use std::os::unix::fs::MetadataExt as _;
        let hm = expected_handle.metadata()?;
        (hm.dev(), hm.ino())
    };
    #[cfg(windows)]
    let expected_win = win_file_id::id_from_handle(&expected_handle, "待清理文件")
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string()))?
        .identity_tuple();
    // Close the handle before removing so Windows does not fail with sharing violation.
    drop(expected_handle);

    let link_meta = std::fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&link_meta) || !link_meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "安全拒绝：待清理目标已变为非普通文件或符号链接：{}",
                path.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (link_meta.dev(), link_meta.ino()) != expected_unix {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "安全拒绝：待清理目标身份与创建句柄不一致：{}",
                    path.display()
                ),
            ));
        }
    }
    #[cfg(windows)]
    {
        let path_id = win_file_id::id_from_path_no_reparse(path, "待清理文件").map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string())
        })?;
        if !path_id.is_regular_non_reparse() || expected_win != path_id.identity_tuple() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "安全拒绝：待清理目标身份与创建句柄不一致：{}",
                    path.display()
                ),
            ));
        }
    }
    std::fs::remove_file(path)
}

/// Atomically publish `tmp_path` to `out_path` without overwriting an existing
/// destination.
///
/// Prefers `hard_link` + `remove_file` (guaranteed atomic `EEXIST` on POSIX and
/// NTFS). When `hard_link` returns `ErrorKind::Unsupported` (e.g. FAT32/exFAT),
/// Windows falls back to `MoveFileExW` without `MOVEFILE_REPLACE_EXISTING`, and
/// non-Windows platforms fail closed rather than risking a TOCTOU overwrite via
/// plain `rename`.
pub fn commit_temp_file_no_overwrite(tmp_path: &Path, out_path: &Path) -> std::io::Result<()> {
    match std::fs::hard_link(tmp_path, out_path) {
        Ok(()) => {
            let _ = std::fs::remove_file(tmp_path);
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(tmp_path);
            Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("目标文件已存在，拒绝覆盖：{}", out_path.display()),
            ))
        }
        Err(err) if err.kind() == std::io::ErrorKind::Unsupported => {
            #[cfg(windows)]
            {
                if let Err(move_err) = win_file_id::move_no_replace(tmp_path, out_path) {
                    let _ = std::fs::remove_file(tmp_path);
                    return Err(move_err);
                }
                Ok(())
            }
            #[cfg(not(windows))]
            {
                let _ = std::fs::remove_file(tmp_path);
                Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    format!(
                        "目标文件系统不支持无覆盖原子提交，安全拒绝覆盖风险：{}",
                        out_path.display()
                    ),
                ))
            }
        }
        Err(err) => {
            let _ = std::fs::remove_file(tmp_path);
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fw_fs_safe_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn validate_ancestors_and_bounded_reads_work() {
        let dir = temp_dir("read");
        let file = dir.join("sample.bin");
        let payload: Vec<u8> = (0u8..=255).collect();
        std::fs::write(&file, &payload).unwrap();

        validate_ancestors_no_symlink(&file, "测试文件").unwrap();
        validate_ancestors_real_dirs(&file, "测试文件").unwrap();
        assert_eq!(
            read_bounded_regular_file(&file, payload.len(), "测试文件").unwrap(),
            payload
        );
        assert!(read_bounded_regular_file(&file, payload.len() - 1, "测试文件").is_err());

        let (prefix, truncated) = read_bounded_regular_file_capped(&file, 64, "测试文件").unwrap();
        assert!(truncated);
        assert_eq!(prefix.as_slice(), &payload[..64]);

        let (whole, truncated) =
            read_bounded_regular_file_capped(&file, payload.len(), "测试文件").unwrap();
        assert!(!truncated);
        assert_eq!(whole, payload);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_identity_and_hard_link_count_are_consistent() {
        let dir = temp_dir("identity");
        let file = dir.join("a.bin");
        std::fs::write(&file, b"identity").unwrap();

        let f1 = open_readonly_regular_no_follow(&file, None, "测试文件").unwrap();
        let f2 = std::fs::File::open(&file).unwrap();
        let id1 = file_identity_from_file(&f1).unwrap();
        let id2 = file_identity_from_file(&f2).unwrap();
        assert_eq!(id1, id2);
        assert_eq!(hard_link_count_from_file(&f1).unwrap(), 1);

        let link = dir.join("b.bin");
        std::fs::hard_link(&file, &link).unwrap();
        let f3 = std::fs::File::open(&link).unwrap();
        assert_eq!(file_identity_from_file(&f3).unwrap(), id1);
        assert_eq!(hard_link_count_from_file(&f3).unwrap(), 2);
        drop((f1, f2, f3));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn open_rejects_symlink_leaf_and_ancestor() {
        use std::os::unix::fs::symlink;

        let dir = temp_dir("symlink");
        let real_dir = dir.join("real");
        std::fs::create_dir_all(&real_dir).unwrap();
        let real_file = real_dir.join("file.bin");
        std::fs::write(&real_file, b"data").unwrap();

        let link_file = dir.join("link.bin");
        symlink(&real_file, &link_file).unwrap();
        assert!(open_readonly_regular_no_follow(&link_file, None, "测试文件").is_err());

        let link_dir = dir.join("linkdir");
        symlink(&real_dir, &link_dir).unwrap();
        let via_link = link_dir.join("file.bin");
        assert!(validate_ancestors_no_symlink(&via_link, "测试文件").is_err());
        assert!(open_readonly_regular_no_follow(&via_link, None, "测试文件").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
