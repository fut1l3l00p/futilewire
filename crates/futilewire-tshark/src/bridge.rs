use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::discovery;
use crate::fields::{FIELD_FALLBACKS, FieldMap};
use crate::{TsharkError, TsharkInfo, TsharkStatus};

const DEFAULT_FILTER_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_DETAIL_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_DECRYPT_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum allowed size for an NSS Key Log file (16 MiB).
pub const MAX_KEYLOG_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum retained byte length for an optional `follow,tls,ascii` preview.
pub const MAX_TLS_FOLLOW_BYTES: usize = 64 * 1024;

/// One TLS handshake metadata row extracted via `tshark -T fields`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsMetadataRow {
    pub frame_number: u32,
    pub record_version: String,
    pub sni: String,
    pub alpn: String,
}

/// One decrypted HTTP/1.x or HTTP/2 transaction row extracted via `tshark -T fields`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsDecryptedHttpRow {
    pub frame_number: u32,
    pub proto: String,
    pub src: String,
    pub dst: String,
    pub stream: String,
    pub method: String,
    pub host: String,
    pub uri: String,
    pub status: String,
    pub content_type: String,
}

/// Honest structured report returned by [`TsharkBridge::decrypt_tls_summary`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsDecryptReport {
    pub tshark_available: bool,
    pub tshark_version: Option<String>,
    /// Indicates whether a validated keylog file was staged (never exposes contents).
    pub used_keylog: bool,
    pub detected_dsb: bool,
    pub pcapng_dsb_count: u64,
    pub tls_dsb_count: u64,
    pub tls_metadata: Vec<TlsMetadataRow>,
    pub decrypted_http_rows: Vec<TlsDecryptedHttpRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_preview: Option<String>,
    pub metadata_truncated: bool,
    pub http_truncated: bool,
    pub preview_truncated: bool,
    pub warnings: Vec<String>,
}

/// One NTLM metadata row (usernames/domains only; NEVER extracts hashes or NTResponse).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtlmMetaRow {
    pub frame_number: u32,
    pub src: String,
    pub dst: String,
    pub username: String,
    pub domain: String,
}

/// One Kerberos metadata row extracted via optional `tshark`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KerberosMetaRow {
    pub frame_number: u32,
    pub src: String,
    pub dst: String,
    pub cname: String,
    pub realm: String,
    pub error_code: String,
}

/// One SMB2/3 metadata row extracted via optional `tshark`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Smb2MetaRow {
    pub frame_number: u32,
    pub src: String,
    pub dst: String,
    pub cmd: String,
    pub filename: String,
    pub tree: String,
    pub nt_status: String,
}

/// One HTTP/2 or QUIC metadata row extracted via optional `tshark`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Http2QuicMetaRow {
    pub frame_number: u32,
    pub proto: String,
    pub src: String,
    pub dst: String,
    pub method_or_version: String,
    pub host_or_sni: String,
    pub path: String,
    pub status: String,
}

/// Optional `tshark` M4 enrichment report (degrades gracefully when unavailable or fields missing).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LateralEnrichReport {
    pub tshark_available: bool,
    pub tshark_version: Option<String>,
    pub ntlm_rows: Vec<NtlmMetaRow>,
    pub kerberos_rows: Vec<KerberosMetaRow>,
    pub smb2_rows: Vec<Smb2MetaRow>,
    pub http2_quic_rows: Vec<Http2QuicMetaRow>,
    pub truncated: bool,
    pub warnings: Vec<String>,
}

fn col_opt(cols: &[&str], idx: Option<usize>) -> String {
    idx.and_then(|i| cols.get(i))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn push_optional_field<'a>(
    fields: &mut Vec<&'a str>,
    warnings: &mut Vec<String>,
    field: Option<&'a str>,
    label: &str,
) -> Option<usize> {
    if let Some(f) = field {
        let idx = fields.len();
        fields.push(f);
        Some(idx)
    } else {
        warnings.push(format!("当前 tshark 缺少 {label} 字段，已省略该可选列。"));
        None
    }
}

fn build_field_args<'a>(filter: &'a str, field_list: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec![
        "-Y",
        filter,
        "-T",
        "fields",
        "-E",
        "separator=/t",
        "-E",
        "occurrence=f",
    ];
    for f in field_list {
        args.push("-e");
        args.push(f);
    }
    args
}

struct NtlmColSpec {
    expected: usize,
    domain: Option<usize>,
}

fn parse_ntlm_cols_with_spec(
    cols: &[&str],
    spec: &NtlmColSpec,
) -> Result<Option<NtlmMetaRow>, &'static str> {
    // Base 6 cols: frame, ip.src, ipv6.src, ip.dst, ipv6.dst, username [+ optional domain]
    if cols.len() != spec.expected {
        return Err("NTLM 行列数异常");
    }
    let Ok(frame_number) = cols[0].trim().parse::<u32>() else {
        return Ok(None);
    };
    let username = cols[5].trim().to_string();
    let domain = col_opt(cols, spec.domain);
    if username.is_empty() && domain.is_empty() {
        return Ok(None);
    }
    Ok(Some(NtlmMetaRow {
        frame_number,
        src: pick_non_empty(cols[1], cols[2]),
        dst: pick_non_empty(cols[3], cols[4]),
        username,
        domain,
    }))
}

#[cfg(test)]
fn parse_ntlm_row_with_spec(
    line: &str,
    spec: &NtlmColSpec,
) -> Result<Option<NtlmMetaRow>, &'static str> {
    if line.trim().is_empty() {
        return Ok(None);
    }
    let cols: Vec<&str> = line.split('\t').collect();
    parse_ntlm_cols_with_spec(&cols, spec)
}

#[cfg(test)]
fn parse_ntlm_row(line: &str) -> Result<Option<NtlmMetaRow>, &'static str> {
    parse_ntlm_row_with_spec(
        line,
        &NtlmColSpec {
            expected: 7,
            domain: Some(6),
        },
    )
}

struct KerberosColSpec {
    expected: usize,
    realm: Option<usize>,
    error_code: Option<usize>,
}

fn parse_kerberos_cols_with_spec(
    cols: &[&str],
    spec: &KerberosColSpec,
) -> Result<Option<KerberosMetaRow>, &'static str> {
    // Base 6 cols: frame, ip.src, ipv6.src, ip.dst, ipv6.dst, cname [+ optional realm, error_code]
    if cols.len() != spec.expected {
        return Err("Kerberos 行列数异常");
    }
    let Ok(frame_number) = cols[0].trim().parse::<u32>() else {
        return Ok(None);
    };
    let cname = cols[5].trim().to_string();
    let realm = col_opt(cols, spec.realm);
    let error_code = col_opt(cols, spec.error_code);
    if cname.is_empty() && realm.is_empty() && error_code.is_empty() {
        return Ok(None);
    }
    Ok(Some(KerberosMetaRow {
        frame_number,
        src: pick_non_empty(cols[1], cols[2]),
        dst: pick_non_empty(cols[3], cols[4]),
        cname,
        realm,
        error_code,
    }))
}

#[cfg(test)]
fn parse_kerberos_row_with_spec(
    line: &str,
    spec: &KerberosColSpec,
) -> Result<Option<KerberosMetaRow>, &'static str> {
    if line.trim().is_empty() {
        return Ok(None);
    }
    let cols: Vec<&str> = line.split('\t').collect();
    parse_kerberos_cols_with_spec(&cols, spec)
}

#[cfg(test)]
fn parse_kerberos_row(line: &str) -> Result<Option<KerberosMetaRow>, &'static str> {
    parse_kerberos_row_with_spec(
        line,
        &KerberosColSpec {
            expected: 8,
            realm: Some(6),
            error_code: Some(7),
        },
    )
}

struct Smb2ColSpec {
    expected: usize,
    filename: Option<usize>,
    tree: Option<usize>,
    nt_status: Option<usize>,
}

fn parse_smb2_cols_with_spec(
    cols: &[&str],
    spec: &Smb2ColSpec,
) -> Result<Option<Smb2MetaRow>, &'static str> {
    // Base 6 cols: frame, ip.src, ipv6.src, ip.dst, ipv6.dst, cmd [+ optional filename, tree, nt_status]
    if cols.len() != spec.expected {
        return Err("SMB2 行列数异常");
    }
    let Ok(frame_number) = cols[0].trim().parse::<u32>() else {
        return Ok(None);
    };
    let cmd = cols[5].trim().to_string();
    let filename = col_opt(cols, spec.filename);
    let tree = col_opt(cols, spec.tree);
    let nt_status = col_opt(cols, spec.nt_status);
    if cmd.is_empty() && filename.is_empty() && tree.is_empty() && nt_status.is_empty() {
        return Ok(None);
    }
    Ok(Some(Smb2MetaRow {
        frame_number,
        src: pick_non_empty(cols[1], cols[2]),
        dst: pick_non_empty(cols[3], cols[4]),
        cmd,
        filename,
        tree,
        nt_status,
    }))
}

#[cfg(test)]
fn parse_smb2_row_with_spec(
    line: &str,
    spec: &Smb2ColSpec,
) -> Result<Option<Smb2MetaRow>, &'static str> {
    if line.trim().is_empty() {
        return Ok(None);
    }
    let cols: Vec<&str> = line.split('\t').collect();
    parse_smb2_cols_with_spec(&cols, spec)
}

#[cfg(test)]
fn parse_smb2_row(line: &str) -> Result<Option<Smb2MetaRow>, &'static str> {
    parse_smb2_row_with_spec(
        line,
        &Smb2ColSpec {
            expected: 9,
            filename: Some(6),
            tree: Some(7),
            nt_status: Some(8),
        },
    )
}

struct Http2LateralColSpec {
    expected: usize,
    authority: Option<usize>,
    path: Option<usize>,
    status: Option<usize>,
}

fn parse_http2_lateral_cols_with_spec(
    cols: &[&str],
    spec: &Http2LateralColSpec,
) -> Result<Option<Http2QuicMetaRow>, &'static str> {
    // Base 6 cols: frame, ip.src, ipv6.src, ip.dst, ipv6.dst, method [+ optional authority, path, status]
    if cols.len() != spec.expected {
        return Err("HTTP/2 行列数异常");
    }
    let Ok(frame_number) = cols[0].trim().parse::<u32>() else {
        return Ok(None);
    };
    let method = cols[5].trim().to_string();
    let host = col_opt(cols, spec.authority);
    let path = col_opt(cols, spec.path);
    let status = col_opt(cols, spec.status);
    if method.is_empty() && host.is_empty() && path.is_empty() && status.is_empty() {
        return Ok(None);
    }
    Ok(Some(Http2QuicMetaRow {
        frame_number,
        proto: "HTTP/2".to_string(),
        src: pick_non_empty(cols[1], cols[2]),
        dst: pick_non_empty(cols[3], cols[4]),
        method_or_version: method,
        host_or_sni: host,
        path,
        status,
    }))
}

#[cfg(test)]
fn parse_http2_lateral_row_with_spec(
    line: &str,
    spec: &Http2LateralColSpec,
) -> Result<Option<Http2QuicMetaRow>, &'static str> {
    if line.trim().is_empty() {
        return Ok(None);
    }
    let cols: Vec<&str> = line.split('\t').collect();
    parse_http2_lateral_cols_with_spec(&cols, spec)
}

#[cfg(test)]
fn parse_http2_lateral_row(line: &str) -> Result<Option<Http2QuicMetaRow>, &'static str> {
    parse_http2_lateral_row_with_spec(
        line,
        &Http2LateralColSpec {
            expected: 9,
            authority: Some(6),
            path: Some(7),
            status: Some(8),
        },
    )
}

struct QuicLateralColSpec {
    expected: usize,
    sni: Option<usize>,
}

fn parse_quic_lateral_cols_with_spec(
    cols: &[&str],
    spec: &QuicLateralColSpec,
) -> Result<Option<Http2QuicMetaRow>, &'static str> {
    // Base 6 cols: frame, ip.src, ipv6.src, ip.dst, ipv6.dst, quic.version [+ optional sni]
    if cols.len() != spec.expected {
        return Err("QUIC 行列数异常");
    }
    let Ok(frame_number) = cols[0].trim().parse::<u32>() else {
        return Ok(None);
    };
    let version = cols[5].trim().to_string();
    let sni = col_opt(cols, spec.sni);
    if version.is_empty() && sni.is_empty() {
        return Ok(None);
    }
    Ok(Some(Http2QuicMetaRow {
        frame_number,
        proto: "QUIC".to_string(),
        src: pick_non_empty(cols[1], cols[2]),
        dst: pick_non_empty(cols[3], cols[4]),
        method_or_version: version,
        host_or_sni: sni,
        path: String::new(),
        status: String::new(),
    }))
}

#[cfg(test)]
fn parse_quic_lateral_row_with_spec(
    line: &str,
    spec: &QuicLateralColSpec,
) -> Result<Option<Http2QuicMetaRow>, &'static str> {
    if line.trim().is_empty() {
        return Ok(None);
    }
    let cols: Vec<&str> = line.split('\t').collect();
    parse_quic_lateral_cols_with_spec(&cols, spec)
}

#[cfg(test)]
fn parse_quic_lateral_row(line: &str) -> Result<Option<Http2QuicMetaRow>, &'static str> {
    parse_quic_lateral_row_with_spec(
        line,
        &QuicLateralColSpec {
            expected: 7,
            sni: Some(6),
        },
    )
}

#[derive(Debug)]
struct PrivateTempDir(std::path::PathBuf);

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        if let Err(err) = std::fs::remove_dir_all(&self.0)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!(
                "警告：无法清理 tshark 私有临时目录 {}：{err}",
                self.0.display()
            );
        }
    }
}

fn keylog_staging_candidates_from(
    temp_dir: std::path::PathBuf,
    private_dir: Option<std::path::PathBuf>,
    keylog_path: &Path,
    home_dir: Option<std::path::PathBuf>,
    var_tmp: Option<std::path::PathBuf>,
) -> Vec<std::path::PathBuf> {
    let mut candidates = Vec::new();
    let mut push_unique = |p: std::path::PathBuf| {
        if !p.as_os_str().is_empty() && p.is_absolute() && !candidates.contains(&p) {
            candidates.push(p);
        }
    };
    push_unique(temp_dir);
    if let Some(dir) = private_dir {
        push_unique(dir);
    }
    if let Some(parent) = keylog_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        push_unique(parent.to_path_buf());
    }
    if let Some(dir) = home_dir {
        push_unique(dir);
    }
    if let Some(dir) = var_tmp {
        push_unique(dir);
    }
    candidates
}

fn keylog_staging_candidates(keylog_path: &Path) -> Vec<std::path::PathBuf> {
    #[cfg(unix)]
    let private_dir = std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from);
    #[cfg(windows)]
    let private_dir = std::env::var_os("LOCALAPPDATA").map(std::path::PathBuf::from);
    #[cfg(not(any(unix, windows)))]
    let private_dir: Option<std::path::PathBuf> = None;

    #[cfg(unix)]
    let home_dir = std::env::var_os("HOME").map(std::path::PathBuf::from);
    #[cfg(windows)]
    let home_dir = std::env::var_os("USERPROFILE").map(std::path::PathBuf::from);
    #[cfg(not(any(unix, windows)))]
    let home_dir: Option<std::path::PathBuf> = None;

    #[cfg(unix)]
    let var_tmp = Some(std::path::PathBuf::from("/var/tmp"));
    #[cfg(not(unix))]
    let var_tmp = None;

    keylog_staging_candidates_from(
        std::env::temp_dir(),
        private_dir,
        keylog_path,
        home_dir,
        var_tmp,
    )
}

fn has_control_path_chars(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.contains('\r') || s.contains('\n') || s.contains('\0')
}

fn ensure_path_outside_captures(
    captures: &[&Path],
    target_path: &Path,
    err_msg: &str,
) -> Result<(), TsharkError> {
    let target_parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let target_dir = resolve_dir_fail_closed(target_parent)?;
    for capture in captures {
        let raw_cap_parent = capture
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let raw_cap_dir = resolve_dir_fail_closed(raw_cap_parent)?;
        let canon_cap_dir = std::fs::canonicalize(capture)
            .ok()
            .and_then(|p| p.parent().map(std::path::Path::to_path_buf));
        let inside_raw = target_dir == raw_cap_dir || target_dir.starts_with(&raw_cap_dir);
        let inside_canon = canon_cap_dir
            .as_ref()
            .is_some_and(|cd| target_dir == *cd || target_dir.starts_with(cd));
        if inside_raw || inside_canon {
            return Err(TsharkError::ExecutionFailed(err_msg.to_string()));
        }
    }
    Ok(())
}

fn create_private_temp_dir_from_candidates(
    captures: &[&Path],
    candidates: &[std::path::PathBuf],
    prefix: &str,
) -> Result<PrivateTempDir, TsharkError> {
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let ts_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir_name = format!(".{prefix}_{}_{}_{}", std::process::id(), ts_ns, seq);

    for parent in candidates {
        if !parent.is_dir() {
            continue;
        }
        let candidate = parent.join(&dir_name);
        let staged_keylog = candidate.join("keylog.txt");
        if has_control_path_chars(&staged_keylog) {
            continue;
        }
        if ensure_path_outside_captures(captures, &candidate, "keylog 暂存目录位于抓包目录树内")
            .is_err()
            || ensure_path_outside_captures(
                captures,
                &staged_keylog,
                "keylog 暂存文件位于抓包目录树内",
            )
            .is_err()
        {
            continue;
        }
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut db = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            db.mode(0o700);
        }
        if db.create(&candidate).is_ok() {
            #[cfg(windows)]
            if let Err(err) = win_security::apply_private_dacl_to_dir(&candidate) {
                let _ = std::fs::remove_dir_all(&candidate);
                return Err(err);
            }
            return Ok(PrivateTempDir(candidate));
        }
    }
    Err(TsharkError::ExecutionFailed(
        "安全拒绝：无法在原始抓包目录树之外找到安全的 keylog 临时暂存目录".to_string(),
    ))
}

#[cfg(windows)]
mod win_security {
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::io::AsRawHandle as _;
    use std::path::Path;

    use crate::TsharkError;

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    const OPEN_EXISTING: u32 = 3;
    const INVALID_HANDLE_VALUE: isize = -1;
    const WRITE_DAC: u32 = 0x0004_0000;
    const READ_CONTROL: u32 = 0x0002_0000;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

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

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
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
        fn GetCurrentProcess() -> *mut c_void;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_info_class: u32,
            token_info: *mut c_void,
            token_info_len: u32,
            return_len: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_sd: *const u16,
            revision: u32,
            sd: *mut *mut c_void,
            sd_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            sd: *mut c_void,
            dacl_present: *mut i32,
            dacl: *mut *mut c_void,
            dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
        #[cfg(test)]
        fn GetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut *mut c_void,
            psid_group: *mut *mut c_void,
            p_dacl: *mut *mut c_void,
            p_sacl: *mut *mut c_void,
            p_sd: *mut *mut c_void,
        ) -> u32;
        #[cfg(test)]
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd: *mut c_void,
            requested_sddl_revision: u32,
            security_info: u32,
            string_sd: *mut *mut u16,
            string_sd_len: *mut u32,
        ) -> i32;
    }

    struct RawHandleGuard(*mut c_void);

    impl Drop for RawHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 as isize != INVALID_HANDLE_VALUE {
                // SAFETY: Handle is exclusively owned by this guard.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalAllocGuard(*mut c_void);

    impl Drop for LocalAllocGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Pointer was allocated by Win32 LocalAlloc-family APIs.
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct WinFileId {
        pub(super) volume_serial_number: u32,
        pub(super) file_index: u64,
        pub(super) attributes: u32,
        pub(super) size: u64,
    }

    impl WinFileId {
        pub(super) fn same_object(&self, other: &Self) -> bool {
            self.volume_serial_number == other.volume_serial_number
                && self.file_index == other.file_index
        }
    }

    fn to_wide_null(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn str_to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
        let mut len = 0usize;
        while unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        String::from_utf16_lossy(slice)
    }

    pub(super) fn file_id_from_handle(file: &File) -> Result<WinFileId, TsharkError> {
        let raw = file.as_raw_handle();
        let mut info = ByHandleFileInformation::default();
        // SAFETY: `raw` is a valid open File handle and `info` is properly initialized.
        let ok = unsafe { GetFileInformationByHandle(raw, &mut info) };
        if ok == 0 {
            return Err(TsharkError::ExecutionFailed(format!(
                "无法读取 Windows 文件句柄标识（{}）",
                std::io::Error::last_os_error()
            )));
        }
        let file_index = ((info.file_index_high as u64) << 32) | (info.file_index_low as u64);
        let size = ((info.file_size_high as u64) << 32) | (info.file_size_low as u64);
        Ok(WinFileId {
            volume_serial_number: info.volume_serial_number,
            file_index,
            attributes: info.file_attributes,
            size,
        })
    }

    pub(super) fn file_id_from_path_no_reparse(path: &Path) -> Result<WinFileId, TsharkError> {
        let wide = to_wide_null(path);
        // SAFETY: `wide` is NUL-terminated UTF-16. Opens handle without following reparse points.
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
            return Err(TsharkError::ExecutionFailed(format!(
                "无法查询 keylog 文件句柄标识（{}）：{}",
                path.display(),
                std::io::Error::last_os_error()
            )));
        }
        let _guard = RawHandleGuard(h);
        let mut info = ByHandleFileInformation::default();
        // SAFETY: `h` is a valid handle owned by `_guard`.
        let ok = unsafe { GetFileInformationByHandle(h, &mut info) };
        if ok == 0 {
            return Err(TsharkError::ExecutionFailed(format!(
                "无法读取 keylog 文件标识（{}）：{}",
                path.display(),
                std::io::Error::last_os_error()
            )));
        }
        let file_index = ((info.file_index_high as u64) << 32) | (info.file_index_low as u64);
        let size = ((info.file_size_high as u64) << 32) | (info.file_size_low as u64);
        Ok(WinFileId {
            volume_serial_number: info.volume_serial_number,
            file_index,
            attributes: info.file_attributes,
            size,
        })
    }

    pub(super) fn validate_non_reparse_regular_id(id: &WinFileId) -> Result<(), TsharkError> {
        if (id.attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(TsharkError::ExecutionFailed(
                "安全拒绝：keylog 文件不得为符号链接或重解析点".to_string(),
            ));
        }
        if (id.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(TsharkError::ExecutionFailed(
                "安全拒绝：keylog 路径不得为目录".to_string(),
            ));
        }
        Ok(())
    }

    pub(super) fn current_user_sid_string() -> Result<String, TsharkError> {
        let mut token: *mut c_void = std::ptr::null_mut();
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `token` receives an owned token handle.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return Err(TsharkError::ExecutionFailed(format!(
                "无法打开当前进程令牌以设置私有 DACL：{}",
                std::io::Error::last_os_error()
            )));
        }
        let _token_guard = RawHandleGuard(token);

        let mut needed: u32 = 0;
        // SAFETY: Querying required buffer size with null pointer.
        unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                std::ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        if needed == 0 {
            return Err(TsharkError::ExecutionFailed(
                "无法获取当前用户 SID 长度以设置私有 DACL".to_string(),
            ));
        }
        // Allocate u64-aligned buffer to satisfy TokenUser pointer alignment.
        let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; words];
        // SAFETY: `buf` is at least `needed` bytes and 8-byte aligned.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(TsharkError::ExecutionFailed(format!(
                "无法读取当前用户 SID 以设置私有 DACL：{}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: Win32 filled `buf` with a valid TOKEN_USER structure.
        let token_user = unsafe { &*(buf.as_ptr().cast::<TokenUser>()) };
        let mut sid_str_ptr: *mut u16 = std::ptr::null_mut();
        // SAFETY: `token_user.user.sid` points into `buf`, which stays alive for this call.
        let ok = unsafe { ConvertSidToStringSidW(token_user.user.sid, &mut sid_str_ptr) };
        if ok == 0 || sid_str_ptr.is_null() {
            return Err(TsharkError::ExecutionFailed(format!(
                "无法格式化当前用户 SID：{}",
                std::io::Error::last_os_error()
            )));
        }
        let _sid_guard = LocalAllocGuard(sid_str_ptr.cast::<c_void>());
        // SAFETY: `ConvertSidToStringSidW` returns a NUL-terminated UTF-16 string.
        Ok(unsafe { wide_ptr_to_string(sid_str_ptr) })
    }

    fn apply_private_dacl_raw(handle: *mut c_void, is_dir: bool) -> Result<(), TsharkError> {
        let user_sid = current_user_sid_string()?;
        // Protected DACL (`D:P`): blocks inherited ACEs and grants Full Access solely to current user.
        let sddl = if is_dir {
            format!("D:P(A;OICI;FA;;;{user_sid})")
        } else {
            format!("D:P(A;;FA;;;{user_sid})")
        };
        let sddl_w = str_to_wide_null(&sddl);
        let mut sd: *mut c_void = std::ptr::null_mut();
        // SAFETY: `sddl_w` is NUL-terminated UTF-16.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(TsharkError::ExecutionFailed(format!(
                "安全拒绝：无法构造私有 DACL（{}）",
                std::io::Error::last_os_error()
            )));
        }
        let _sd_guard = LocalAllocGuard(sd);

        let mut dacl_present: i32 = 0;
        let mut p_dacl: *mut c_void = std::ptr::null_mut();
        let mut dacl_defaulted: i32 = 0;
        // SAFETY: `sd` is a valid self-relative security descriptor owned by `_sd_guard`.
        let ok = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut p_dacl, &mut dacl_defaulted)
        };
        if ok == 0 || dacl_present == 0 || p_dacl.is_null() {
            return Err(TsharkError::ExecutionFailed(
                "安全拒绝：无法提取构造的私有 DACL".to_string(),
            ));
        }

        // SAFETY: `handle` is open with WRITE_DAC and `p_dacl` stays valid until `_sd_guard` drops.
        let rc = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                p_dacl,
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            return Err(TsharkError::ExecutionFailed(format!(
                "安全拒绝：无法对 keylog 暂存路径应用私有 DACL（Win32 错误码 {rc}）"
            )));
        }
        Ok(())
    }

    pub(super) fn apply_private_dacl_to_dir(dir: &Path) -> Result<(), TsharkError> {
        let wide = to_wide_null(dir);
        // SAFETY: `wide` is NUL-terminated UTF-16; backup semantics required to open a directory handle.
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                READ_CONTROL | WRITE_DAC,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if h.is_null() || h as isize == INVALID_HANDLE_VALUE {
            return Err(TsharkError::ExecutionFailed(format!(
                "安全拒绝：无法打开 keylog 暂存目录以设置私有 DACL（{}）：{}",
                dir.display(),
                std::io::Error::last_os_error()
            )));
        }
        let _guard = RawHandleGuard(h);
        apply_private_dacl_raw(h, true)
    }

    pub(super) fn apply_private_dacl_to_file_handle(file: &File) -> Result<(), TsharkError> {
        apply_private_dacl_raw(file.as_raw_handle(), false)
    }

    #[cfg(test)]
    pub(super) fn read_dacl_sddl(path: &Path, is_dir: bool) -> Result<String, TsharkError> {
        let wide = to_wide_null(path);
        let flags = if is_dir {
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
        } else {
            FILE_FLAG_OPEN_REPARSE_POINT
        };
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                flags,
                std::ptr::null_mut(),
            )
        };
        if h.is_null() || h as isize == INVALID_HANDLE_VALUE {
            return Err(TsharkError::ExecutionFailed(format!(
                "无法读取 DACL 句柄：{}",
                std::io::Error::last_os_error()
            )));
        }
        let _guard = RawHandleGuard(h);
        let mut p_sd: *mut c_void = std::ptr::null_mut();
        let rc = unsafe {
            GetSecurityInfo(
                h,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut p_sd,
            )
        };
        if rc != 0 || p_sd.is_null() {
            return Err(TsharkError::ExecutionFailed(format!(
                "GetSecurityInfo 失败（{rc}）"
            )));
        }
        let _sd_guard = LocalAllocGuard(p_sd);
        let mut sddl_ptr: *mut u16 = std::ptr::null_mut();
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                p_sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut sddl_ptr,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sddl_ptr.is_null() {
            return Err(TsharkError::ExecutionFailed(format!(
                "ConvertSecurityDescriptorToStringSecurityDescriptorW 失败：{}",
                std::io::Error::last_os_error()
            )));
        }
        let _sddl_guard = LocalAllocGuard(sddl_ptr.cast::<c_void>());
        Ok(unsafe { wide_ptr_to_string(sddl_ptr) })
    }
}

struct ValidatedKeylogMeta {
    meta: std::fs::Metadata,
    #[cfg(windows)]
    win_id: win_security::WinFileId,
}

fn validate_keylog_file(
    captures: &[&Path],
    keylog_path: &Path,
) -> Result<ValidatedKeylogMeta, TsharkError> {
    let meta = std::fs::symlink_metadata(keylog_path).map_err(|e| {
        TsharkError::ExecutionFailed(format!(
            "无法读取 keylog 文件元数据（{}）：{e}",
            keylog_path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(TsharkError::ExecutionFailed(
            "安全拒绝：keylog 文件不得为符号链接".to_string(),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(TsharkError::ExecutionFailed(
            "安全拒绝：keylog 路径必须是常规文件".to_string(),
        ));
    }
    if meta.len() > MAX_KEYLOG_BYTES {
        return Err(TsharkError::ExecutionFailed(format!(
            "安全拒绝：keylog 文件大小超过上限 {} MiB",
            MAX_KEYLOG_BYTES / (1024 * 1024)
        )));
    }
    // Ensure keylog itself is not inside any forbidden capture directory tree.
    ensure_path_outside_captures(
        captures,
        keylog_path,
        "安全拒绝：keylog 文件不得位于原始抓包目录或其子目录内",
    )?;
    #[cfg(windows)]
    let win_id = {
        let id = win_security::file_id_from_path_no_reparse(keylog_path)?;
        win_security::validate_non_reparse_regular_id(&id)?;
        if id.size > MAX_KEYLOG_BYTES {
            return Err(TsharkError::ExecutionFailed(format!(
                "安全拒绝：keylog 文件大小超过上限 {} MiB",
                MAX_KEYLOG_BYTES / (1024 * 1024)
            )));
        }
        id
    };
    Ok(ValidatedKeylogMeta {
        meta,
        #[cfg(windows)]
        win_id,
    })
}

#[cfg(unix)]
fn keylog_safe_open_flags() -> i32 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        0o400000 | 0o4000
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        0x0100 | 0x0004
    }
}

fn open_and_stage_keylog_with_candidates(
    captures: &[&Path],
    keylog_path: &Path,
    validated: &ValidatedKeylogMeta,
    candidates: &[std::path::PathBuf],
) -> Result<(PrivateTempDir, std::path::PathBuf), TsharkError> {
    // Open via a single file handle and verify identity did not change after metadata check.
    let mut src_opts = std::fs::OpenOptions::new();
    src_opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // FILE_FLAG_OPEN_REPARSE_POINT (0x0020_0000): do not follow symlinks/junctions.
        src_opts.custom_flags(0x0020_0000);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NOFOLLOW | O_NONBLOCK: never follow a swapped symlink and never block
        // when the path is replaced with a FIFO between validation and open.
        src_opts.custom_flags(keylog_safe_open_flags());
    }
    let src_file = src_opts
        .open(keylog_path)
        .map_err(|e| TsharkError::ExecutionFailed(format!("无法打开 keylog 文件：{e}")))?;
    let open_meta = src_file.metadata()?;
    if open_meta.file_type().is_symlink()
        || !open_meta.file_type().is_file()
        || open_meta.len() > MAX_KEYLOG_BYTES
    {
        return Err(TsharkError::ExecutionFailed(
            "安全拒绝：keylog 文件在打开后不再符合常规文件或大小上限要求".to_string(),
        ));
    }
    // Verify file identity against TOCTOU swaps between validation and opening:
    // Unix compares `(dev, ino)`; Windows compares `(volume_serial_number, file_index)`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if open_meta.dev() != validated.meta.dev() || open_meta.ino() != validated.meta.ino() {
            return Err(TsharkError::ExecutionFailed(
                "安全拒绝：keylog 文件在校验后发生替换".to_string(),
            ));
        }
    }
    #[cfg(windows)]
    {
        let open_id = win_security::file_id_from_handle(&src_file)?;
        win_security::validate_non_reparse_regular_id(&open_id)?;
        if !open_id.same_object(&validated.win_id) {
            return Err(TsharkError::ExecutionFailed(
                "安全拒绝：keylog 文件在校验后发生替换".to_string(),
            ));
        }
    }
    let _ = &validated.meta;

    let priv_dir =
        create_private_temp_dir_from_candidates(captures, candidates, "futilewire_tls_keylog")?;
    let staged_path = priv_dir.0.join("keylog.txt");
    if has_control_path_chars(&staged_path) {
        return Err(TsharkError::ExecutionFailed(
            "安全拒绝：暂存 keylog 路径包含非法控制字符".to_string(),
        ));
    }
    let mut out_opts = std::fs::OpenOptions::new();
    out_opts.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // GENERIC_WRITE (0x4000_0000) | WRITE_DAC (0x0004_0000) | READ_CONTROL (0x0002_0000)
        // so SetSecurityInfo can apply an explicit owner-only protected DACL on the same handle.
        out_opts.access_mode(0x4000_0000 | 0x0004_0000 | 0x0002_0000);
        // FILE_FLAG_OPEN_REPARSE_POINT (0x0020_0000)
        out_opts.custom_flags(0x0020_0000);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        out_opts.mode(0o600);
    }
    let mut dst_file = out_opts
        .open(&staged_path)
        .map_err(|e| TsharkError::ExecutionFailed(format!("无法创建临时 keylog 副本：{e}")))?;
    #[cfg(windows)]
    win_security::apply_private_dacl_to_file_handle(&dst_file)?;
    use std::io::{Read as _, Write as _};
    let copied = std::io::copy(&mut src_file.take(MAX_KEYLOG_BYTES + 1), &mut dst_file)
        .and_then(|n| {
            dst_file.flush()?;
            Ok(n)
        })
        .map_err(|e| TsharkError::ExecutionFailed(format!("复制 keylog 文件失败：{e}")))?;
    if copied > MAX_KEYLOG_BYTES {
        return Err(TsharkError::ExecutionFailed(format!(
            "安全拒绝：keylog 文件在读取过程中超过上限 {} MiB",
            MAX_KEYLOG_BYTES / (1024 * 1024)
        )));
    }
    Ok((priv_dir, staged_path))
}

#[cfg(test)]
fn stage_keylog_file(
    capture: &Path,
    keylog_path: &Path,
) -> Result<(PrivateTempDir, std::path::PathBuf), TsharkError> {
    let captures = [capture];
    let meta = validate_keylog_file(&captures, keylog_path)?;
    let candidates = keylog_staging_candidates(keylog_path);
    open_and_stage_keylog_with_candidates(&captures, keylog_path, &meta, &candidates)
}

fn parse_tls_metadata_cols(cols: &[&str]) -> Result<Option<TlsMetadataRow>, &'static str> {
    // Exact 4 fields: frame.number, record_version, sni, alpn
    if cols.len() != 4 {
        return Err("检测到包含异常制表符或列数不匹配的 TLS 元数据行，已跳过以避免列错位");
    }
    let Ok(frame_number) = cols[0].trim().parse::<u32>() else {
        return Ok(None);
    };
    Ok(Some(TlsMetadataRow {
        frame_number,
        record_version: cols[1].trim().to_string(),
        sni: cols[2].trim().to_string(),
        alpn: cols[3].trim().to_string(),
    }))
}

#[cfg(test)]
fn parse_tls_metadata_row(line: &str) -> Result<Option<TlsMetadataRow>, &'static str> {
    if line.trim().is_empty() {
        return Ok(None);
    }
    let cols: Vec<&str> = line.split('\t').collect();
    parse_tls_metadata_cols(&cols)
}

fn parse_decrypted_http_cols(
    cols: &[&str],
    proto: &str,
) -> Result<Option<TlsDecryptedHttpRow>, &'static str> {
    // Exact 11 fields:
    // 0: frame.number, 1: ip.src, 2: ipv6.src, 3: ip.dst, 4: ipv6.dst,
    // 5: tcp.stream, 6: method, 7: host/authority, 8: uri/path, 9: status, 10: content_type
    if cols.len() != 11 {
        return Err("检测到包含异常制表符或列数不匹配的解密 HTTP 行，已跳过以避免列错位");
    }
    let Ok(frame_number) = cols[0].trim().parse::<u32>() else {
        return Ok(None);
    };
    let method = cols[6].trim().to_string();
    let host = cols[7].trim().to_string();
    let uri = cols[8].trim().to_string();
    let status = cols[9].trim().to_string();
    let content_type = cols[10].trim().to_string();
    if method.is_empty() && status.is_empty() && uri.is_empty() {
        return Ok(None);
    }
    Ok(Some(TlsDecryptedHttpRow {
        frame_number,
        proto: proto.to_string(),
        src: pick_non_empty(cols[1], cols[2]),
        dst: pick_non_empty(cols[3], cols[4]),
        stream: cols[5].trim().to_string(),
        method,
        host,
        uri,
        status,
        content_type,
    }))
}

#[cfg(test)]
fn parse_decrypted_http_row(
    line: &str,
    proto: &str,
) -> Result<Option<TlsDecryptedHttpRow>, &'static str> {
    if line.trim().is_empty() {
        return Ok(None);
    }
    let cols: Vec<&str> = line.split('\t').collect();
    parse_decrypted_http_cols(&cols, proto)
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_string(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_string(), true)
}

fn pick_non_empty<'a>(a: &'a str, b: &'a str) -> String {
    let ta = a.trim();
    if !ta.is_empty() {
        ta.to_string()
    } else {
        b.trim().to_string()
    }
}

/// One Bluetooth ATT packet row extracted via tshark for cross-enrichment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsharkBtAttRow {
    pub frame_number: u32,
    pub opcode: String,
    pub handle: String,
    pub value_hex: String,
}

/// One Bluetooth OBEX packet row extracted via tshark for cross-enrichment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsharkBtObexRow {
    pub frame_number: u32,
    pub opcode: String,
    pub name: String,
    pub mime_type: String,
    pub header_ids: String,
}

fn parse_bt_obex_cols(
    cols: &[&str],
    has_name: bool,
    has_type: bool,
    has_hdr: bool,
) -> Result<Option<TsharkBtObexRow>, &'static str> {
    let expected = 2 + usize::from(has_name) + usize::from(has_type) + usize::from(has_hdr);
    if cols.len() != expected {
        return Err("OBEX 行列数异常");
    }
    let Ok(frame_number) = cols[0].trim().parse::<u32>() else {
        return Ok(None);
    };
    let opcode = cols[1].trim().to_string();
    let mut idx = 2usize;
    let name = if has_name {
        let v = cols[idx].trim().to_string();
        idx += 1;
        v
    } else {
        String::new()
    };
    let mime_type = if has_type {
        let v = cols[idx].trim().to_string();
        idx += 1;
        v
    } else {
        String::new()
    };
    let header_ids = if has_hdr {
        cols[idx].trim().to_string()
    } else {
        String::new()
    };
    Ok(Some(TsharkBtObexRow {
        frame_number,
        opcode,
        name,
        mime_type,
        header_ids,
    }))
}

#[cfg(test)]
fn parse_bt_obex_row(
    line: &str,
    has_name: bool,
    has_type: bool,
    has_hdr: bool,
) -> Result<Option<TsharkBtObexRow>, &'static str> {
    if line.trim().is_empty() {
        return Ok(None);
    }
    let cols: Vec<&str> = line.split('\t').collect();
    parse_bt_obex_cols(&cols, has_name, has_type, has_hdr)
}

/// Escape a value for Wireshark UAT string fields (`\` and `"`) and strip CR/LF/NUL controls.
pub fn escape_uat_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' | '\0' => {}
            _ => out.push(ch),
        }
    }
    out
}

/// Remove a newly created file only when its on-disk identity still matches the
/// opened creation handle (mirrors `futilewire_core::fs_safe::remove_file_if_same_identity`).
fn remove_created_file_if_same_identity(path: &Path, file: std::fs::File) -> std::io::Result<()> {
    #[cfg(unix)]
    let expected = {
        use std::os::unix::fs::MetadataExt as _;
        let meta = file.metadata()?;
        (meta.dev(), meta.ino())
    };
    #[cfg(windows)]
    let expected = {
        let id = win_security::file_id_from_handle(&file).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string())
        })?;
        (id.volume_serial_number, id.file_index)
    };
    #[cfg(not(any(unix, windows)))]
    let expected = {
        let _ = &file;
        ()
    };
    drop(file);

    let link_meta = std::fs::symlink_metadata(path)?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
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
        if (link_meta.dev(), link_meta.ino()) != expected {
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
        let path_id = win_security::file_id_from_path_no_reparse(path).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string())
        })?;
        win_security::validate_non_reparse_regular_id(&path_id).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string())
        })?;
        if (path_id.volume_serial_number, path_id.file_index) != expected {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "安全拒绝：待清理目标身份与创建句柄不一致：{}",
                    path.display()
                ),
            ));
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = expected;
    std::fs::remove_file(path)
}

fn resolve_dir_fail_closed(path: &Path) -> Result<std::path::PathBuf, TsharkError> {
    if let Ok(c) = std::fs::canonicalize(path) {
        return Ok(c);
    }
    if path.exists() {
        return Err(TsharkError::ExecutionFailed(format!(
            "安全拒绝：无法规范化已存在路径 {}",
            path.display()
        )));
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_err(TsharkError::Io)?.join(path)
    };
    if abs
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(TsharkError::ExecutionFailed(format!(
            "安全拒绝：未解析路径中包含 `..`，无法可靠判定目录边界：{}",
            path.display()
        )));
    }
    let mut suffix = Vec::new();
    let mut cur = abs.as_path();
    while !cur.exists() {
        match cur.components().next_back() {
            Some(std::path::Component::CurDir) => {}
            Some(other) => suffix.push(other.as_os_str().to_os_string()),
            None => break,
        }
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => {
                return Err(TsharkError::ExecutionFailed(format!(
                    "安全拒绝：无法定位已存在祖先目录 {}",
                    path.display()
                )));
            }
        }
    }
    let mut base = std::fs::canonicalize(cur).map_err(|e| {
        TsharkError::ExecutionFailed(format!(
            "安全拒绝：无法规范化祖先目录 {}：{e}",
            cur.display()
        ))
    })?;
    for part in suffix.into_iter().rev() {
        base.push(part);
    }
    Ok(base)
}

fn ensure_out_outside_capture_dir(capture: &Path, out_path: &Path) -> Result<(), TsharkError> {
    let raw_cap_parent = capture
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let raw_cap_dir = resolve_dir_fail_closed(raw_cap_parent)?;
    let canon_cap = std::fs::canonicalize(capture).map_err(TsharkError::Io)?;
    let canon_cap_dir = canon_cap.parent().map(std::path::Path::to_path_buf);
    let out_parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let out_dir = resolve_dir_fail_closed(out_parent)?;
    let inside_raw = out_dir == raw_cap_dir || out_dir.starts_with(&raw_cap_dir);
    let inside_canon = canon_cap_dir
        .as_ref()
        .is_some_and(|cd| out_dir == *cd || out_dir.starts_with(cd));
    if inside_raw || inside_canon {
        return Err(TsharkError::ExecutionFailed(
            "安全拒绝：输出文件不得位于原始抓包目录或其子目录内".to_string(),
        ));
    }
    Ok(())
}

/// Validate the decrypt output target before handing it to `tshark -w` (K-04):
/// reject paths inside the capture directory tree, and refuse any pre-existing
/// entry (symlink, directory, special file, or regular file/hard link).
fn ensure_out_target_safe(capture: &Path, out_path: &Path) -> Result<(), TsharkError> {
    ensure_out_outside_capture_dir(capture, out_path)?;
    match std::fs::symlink_metadata(out_path) {
        Ok(meta) => {
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                Err(TsharkError::ExecutionFailed(
                    "安全拒绝：输出目标为符号链接".to_string(),
                ))
            } else if file_type.is_dir() {
                Err(TsharkError::ExecutionFailed(
                    "安全拒绝：输出目标为目录".to_string(),
                ))
            } else if !file_type.is_file() {
                Err(TsharkError::ExecutionFailed(
                    "安全拒绝：输出目标不是常规文件".to_string(),
                ))
            } else {
                Err(TsharkError::ExecutionFailed(
                    "安全拒绝：输出文件已存在，拒绝覆盖（可能为硬链接证据）".to_string(),
                ))
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(TsharkError::Io(err)),
    }
}

/// Exclusively create `out_pcap` and copy `src_file` into it, syncing to disk.
/// Used as fallback when the validated staged output cannot be published by an
/// atomic same-filesystem link/rename (for example across filesystems).
fn copy_file_to_new_output(
    capture: &Path,
    out_pcap: &Path,
    mut src_file: std::fs::File,
) -> Result<(), TsharkError> {
    ensure_out_target_safe(capture, out_pcap)?;
    let mut out_opts = std::fs::OpenOptions::new();
    out_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        out_opts.mode(0o600);
    }
    let mut dst_file = out_opts
        .open(out_pcap)
        .map_err(|e| TsharkError::ExecutionFailed(format!("无法排他创建输出文件：{e}")))?;
    // Post-create containment check: if a concurrent parent swap redirected creation
    // into the capture tree, remove our newly created file and fail closed.
    if let Err(err) = ensure_out_outside_capture_dir(capture, out_pcap) {
        let _ = remove_created_file_if_same_identity(out_pcap, dst_file);
        return Err(err);
    }
    let copy_res = std::io::copy(&mut src_file, &mut dst_file).and_then(|_| {
        use std::io::Write as _;
        dst_file.flush()?;
        dst_file.sync_all()
    });
    if let Err(e) = copy_res {
        let _ = remove_created_file_if_same_identity(out_pcap, dst_file);
        return Err(TsharkError::ExecutionFailed(format!(
            "写入解密输出文件失败：{e}"
        )));
    }
    Ok(())
}

fn env_timeout_secs() -> Option<u64> {
    std::env::var("FUTILEWIRE_TSHARK_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        // Disallow 0 from environment variables so untrusted env cannot disable timeouts (R2-18).
        .filter(|&s| s > 0)
        .map(|s| s.min(600))
}

fn create_wifi_decrypt_stage_dir(
    capture: &Path,
    out_pcap: &Path,
) -> Result<PrivateTempDir, TsharkError> {
    static DECRYPT_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let ts_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = DECRYPT_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let stage_name = format!(
        ".futilewire_decrypt_stage_{}_{}_{}",
        std::process::id(),
        ts_ns,
        seq
    );
    // Prefer a private sibling directory in the output file's own directory so the
    // validated output can be published with an atomic same-filesystem rename
    // instead of copying the entire decrypted capture across filesystems.
    let out_parent = out_pcap
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let candidates = vec![
        out_parent.join(&stage_name),
        std::env::temp_dir().join(&stage_name),
    ];

    let mut last_error: Option<TsharkError> = None;
    for priv_dir_path in candidates {
        if ensure_out_outside_capture_dir(capture, &priv_dir_path).is_err()
            || ensure_out_outside_capture_dir(capture, &priv_dir_path.join("decrypted.pcap"))
                .is_err()
        {
            continue;
        }
        {
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut db = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                db.mode(0o700);
            }
            if let Err(err) = db.create(&priv_dir_path) {
                last_error = Some(TsharkError::ExecutionFailed(format!(
                    "无法创建私有临时解密目录：{err}"
                )));
                continue;
            }
        }
        let priv_dir = PrivateTempDir(priv_dir_path);
        #[cfg(windows)]
        if let Err(err) = win_security::apply_private_dacl_to_dir(&priv_dir.0) {
            last_error = Some(err);
            continue;
        }
        return Ok(priv_dir);
    }
    Err(last_error.unwrap_or_else(|| {
        TsharkError::ExecutionFailed("无法在抓包目录树之外找到安全的解密暂存目录".to_string())
    }))
}

fn prepare_wifi_decrypt_config(
    priv_dir: &Path,
    uat_lines: &[String],
) -> Result<(std::path::PathBuf, std::path::PathBuf), TsharkError> {
    let cfg_root = priv_dir.join("cfg");
    let cfg_subdir = if cfg!(windows) {
        cfg_root.join("Wireshark")
    } else {
        cfg_root.join("wireshark")
    };
    {
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut db = std::fs::DirBuilder::new();
        db.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            db.mode(0o700);
        }
        db.create(&cfg_subdir).map_err(|e| {
            TsharkError::ExecutionFailed(format!("无法创建私有 tshark 配置目录：{e}"))
        })?;
    }
    #[cfg(windows)]
    win_security::apply_private_dacl_to_dir(&cfg_subdir)?;

    let keys_path = cfg_subdir.join("80211_keys");
    {
        use std::io::Write as _;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            // GENERIC_WRITE | WRITE_DAC | READ_CONTROL so owner-only DACL applies on same handle.
            opts.access_mode(0x4000_0000 | 0x0004_0000 | 0x0002_0000);
            opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut kf = opts
            .open(&keys_path)
            .map_err(|e| TsharkError::ExecutionFailed(format!("无法创建临时密钥表：{e}")))?;
        #[cfg(windows)]
        win_security::apply_private_dacl_to_file_handle(&kf)?;
        let content = uat_lines.join("\n") + "\n";
        kf.write_all(content.as_bytes())
            .and_then(|_| kf.flush())
            .map_err(|e| TsharkError::ExecutionFailed(format!("无法写入临时密钥表：{e}")))?;
    }
    Ok((cfg_root, keys_path))
}

#[derive(Clone, Debug)]
enum BtExtractOutcome<T> {
    Missing(String),
    Rows(Vec<T>, bool),
    Failed(String),
}

#[derive(Clone, Debug)]
struct BtExtractCacheEntry {
    capture: PathBuf,
    limit: usize,
    att: BtExtractOutcome<TsharkBtAttRow>,
    obex: BtExtractOutcome<TsharkBtObexRow>,
}

fn bt_outcome_to_result<T>(outcome: BtExtractOutcome<T>) -> Result<(Vec<T>, bool), TsharkError> {
    match outcome {
        BtExtractOutcome::Missing(field) => Err(TsharkError::FieldMissing(field)),
        BtExtractOutcome::Rows(rows, truncated) => Ok((rows, truncated)),
        BtExtractOutcome::Failed(message) => Err(TsharkError::ExecutionFailed(message)),
    }
}

/// High-level tshark discovery and capture interrogation bridge.
#[derive(Clone, Debug)]
pub struct TsharkBridge {
    status: TsharkStatus,
    fields: FieldMap,
    timeout_secs: Option<u64>,
    /// Single combined ATT+OBEX tshark scan cache so callers issuing the two
    /// bounded extractors back-to-back only pay for one capture pass.
    bt_cache: Arc<Mutex<Option<BtExtractCacheEntry>>>,
}

impl TsharkBridge {
    /// Construct an empty placeholder bridge before background detection finishes.
    pub fn undetected() -> Self {
        Self {
            status: TsharkStatus::NotFound,
            fields: FieldMap::default(),
            timeout_secs: env_timeout_secs(),
            bt_cache: Arc::new(Mutex::new(None)),
        }
    }

    /// Probe the system for tshark without panicking when it is missing.
    pub fn detect(custom_path: Option<&Path>) -> Self {
        Self::detect_with_timeout(custom_path, env_timeout_secs())
    }

    /// Probe the system for tshark using an explicit optional timeout in seconds
    /// (clamped to `1..=600`; `Some(0)` or `None` uses probe/command defaults).
    pub fn detect_with_timeout(custom_path: Option<&Path>, timeout_secs: Option<u64>) -> Self {
        let clamped = timeout_secs.filter(|&s| s > 0).map(|s| s.min(600));
        let probe_override = clamped.map(Duration::from_secs);
        let (status, fields) =
            discovery::detect_tshark_with_fields(custom_path, probe_override.map(Some));
        Self {
            status,
            fields,
            timeout_secs: clamped,
            bt_cache: Arc::new(Mutex::new(None)),
        }
    }

    /// Override per-command timeout in seconds (clamped to `1..=600`; `Some(0)`/`None` uses defaults).
    pub fn with_timeout_secs(mut self, secs: Option<u64>) -> Self {
        self.timeout_secs = secs.filter(|&s| s > 0).map(|s| s.min(600));
        self
    }

    fn effective_timeout(&self, default: Duration) -> Option<Duration> {
        let secs = self.timeout_secs.filter(|&s| s > 0).map(|s| s.min(600));
        match secs {
            Some(s) => Some(Duration::from_secs(s)),
            None => Some(default),
        }
    }

    pub fn status(&self) -> &TsharkStatus {
        &self.status
    }

    pub fn is_available(&self) -> bool {
        matches!(self.status, TsharkStatus::Available(_))
    }

    /// Concise Chinese summary suitable for a UI status bar.
    pub fn summary_line(&self) -> String {
        match &self.status {
            TsharkStatus::Available(info) => {
                let field_count = if info.field_count > 0 {
                    info.field_count
                } else {
                    self.fields.cached_len()
                };
                format!(
                    "tshark 可用：{} (v{}.{}.{})，字段 {} 个",
                    info.path.display(),
                    info.version.major,
                    info.version.minor,
                    info.version.patch,
                    field_count
                )
            }
            TsharkStatus::NotFound => "未检测到 tshark（可选组件）".to_string(),
            TsharkStatus::TooOld { path, version } => format!(
                "tshark 版本过旧：{} (v{}.{}.{})，需要 3.4 及以上",
                path.display(),
                version.major,
                version.minor,
                version.patch
            ),
            TsharkStatus::Error(message) => format!("tshark 检测异常：{message}"),
        }
    }

    pub fn resolve_field(&self, key: &str) -> Option<&str> {
        self.fields.resolve(key)
    }

    pub fn has_field(&self, field: &str) -> bool {
        self.fields.has_field(field)
    }

    pub fn resolved_mappings(&self) -> Vec<(&'static str, Option<String>)> {
        FIELD_FALLBACKS
            .iter()
            .map(|(key, _)| (*key, self.fields.cached_resolve(key).map(str::to_owned)))
            .collect()
    }

    fn available_info(&self) -> Result<&TsharkInfo, TsharkError> {
        match &self.status {
            TsharkStatus::Available(info) => Ok(info),
            _ => Err(TsharkError::NotAvailable(self.summary_line())),
        }
    }

    fn run_on_capture_limited(
        &self,
        capture: &Path,
        extra_args: &[&str],
        max_lines: Option<usize>,
        timeout: Option<Duration>,
    ) -> Result<(String, bool), TsharkError> {
        let info = self.available_info()?;
        let mut cmd = discovery::new_command(&info.path);
        cmd.arg("-n").arg("-r").arg(capture).args(extra_args);
        let (output, truncated) = discovery::run_command_with_line_limit(
            &mut cmd,
            timeout,
            "tshark",
            max_lines,
            discovery::MAX_STDOUT_BYTES,
            discovery::MAX_STDERR_BYTES,
        )?;

        if !truncated && !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = if stderr.trim().is_empty() {
                format!("tshark 退出状态：{}", output.status)
            } else {
                format!("tshark 退出状态：{}：{}", output.status, stderr.trim())
            };
            return Err(TsharkError::ExecutionFailed(detail));
        }

        Ok((
            String::from_utf8_lossy(&output.stdout).into_owned(),
            truncated,
        ))
    }

    fn run_on_capture_truncating_stdout(
        &self,
        capture: &Path,
        extra_args: &[&str],
        max_stdout_bytes: usize,
        timeout: Option<Duration>,
    ) -> Result<(String, bool), TsharkError> {
        let info = self.available_info()?;
        let mut cmd = discovery::new_command(&info.path);
        cmd.arg("-n").arg("-r").arg(capture).args(extra_args);
        let (output, truncated) = discovery::run_command_with_truncating_stdout(
            &mut cmd,
            timeout,
            "tshark",
            max_stdout_bytes,
        )?;

        if !truncated && !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = if stderr.trim().is_empty() {
                format!("tshark 退出状态：{}", output.status)
            } else {
                format!("tshark 退出状态：{}：{}", output.status, stderr.trim())
            };
            return Err(TsharkError::ExecutionFailed(detail));
        }

        Ok((
            String::from_utf8_lossy(&output.stdout).into_owned(),
            truncated,
        ))
    }

    fn run_on_capture(
        &self,
        capture: &Path,
        extra_args: &[&str],
        timeout: Option<Duration>,
    ) -> Result<String, TsharkError> {
        self.run_on_capture_limited(capture, extra_args, None, timeout)
            .map(|(s, _)| s)
    }

    /// Run a display filter and return the matching 1-based frame numbers.
    ///
    /// Parses stdout line-by-line instead of buffering the full output, and
    /// fails explicitly if the output exceeds the bounded byte limit.
    pub fn filter_frame_numbers(
        &self,
        capture: &Path,
        expr: &str,
    ) -> Result<Vec<u32>, TsharkError> {
        let info = self.available_info()?;
        let mut cmd = discovery::new_command(&info.path);
        cmd.arg("-n").arg("-r").arg(capture).args([
            "-Y",
            expr,
            "-T",
            "fields",
            "-e",
            "frame.number",
        ]);
        let mut frames = Vec::new();
        let output = discovery::run_command_with_streaming_stdout(
            &mut cmd,
            self.effective_timeout(DEFAULT_FILTER_TIMEOUT),
            "tshark",
            discovery::MAX_STDOUT_BYTES,
            discovery::MAX_STDERR_BYTES,
            |line| {
                let text = String::from_utf8_lossy(line);
                for token in text.split(|ch: char| ch.is_whitespace() || ch == ',') {
                    if token.is_empty() {
                        continue;
                    }
                    let frame = token.parse::<u32>().map_err(|err| {
                        TsharkError::ParseError(format!("无法解析帧号 {token:?}：{err}"))
                    })?;
                    frames.push(frame);
                }
                Ok(())
            },
        )?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = if stderr.trim().is_empty() {
                format!("tshark 退出状态：{}", output.status)
            } else {
                format!("tshark 退出状态：{}：{}", output.status, stderr.trim())
            };
            return Err(TsharkError::ExecutionFailed(detail));
        }
        Ok(frames)
    }

    /// Return the verbose protocol tree (`-V`) for a single packet.
    pub fn packet_detail_tree(
        &self,
        capture: &Path,
        frame_number: u32,
    ) -> Result<String, TsharkError> {
        let filter = format!("frame.number == {frame_number}");
        self.run_on_capture(
            capture,
            &["-Y", &filter, "-V"],
            self.effective_timeout(DEFAULT_DETAIL_TIMEOUT),
        )
    }

    /// Decrypt an IEEE 802.11 capture using one or more `wpa-pwd` entries (`pass` or `pass:ssid`)
    /// and write the decrypted capture to `out_pcap` outside the original capture directory.
    pub fn decrypt_wifi_to_pcap(
        &self,
        capture: &Path,
        out_pcap: &Path,
        wpa_pwds: &[String],
    ) -> Result<(), TsharkError> {
        let info = self.available_info()?;
        ensure_out_target_safe(capture, out_pcap)?;
        if wpa_pwds.is_empty() {
            return Err(TsharkError::ExecutionFailed(
                "未提供任何 wpa-pwd 密钥".to_string(),
            ));
        }

        let mut cmd = discovery::new_command(&info.path);
        cmd.arg("-n")
            .arg("-r")
            .arg(capture)
            .args(["-o", "wlan.enable_decryption:TRUE"]);

        let mut uat_lines = Vec::new();
        for raw in wpa_pwds {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.contains('\n') || trimmed.contains('\r') || trimmed.contains('\0') {
                return Err(TsharkError::ExecutionFailed(
                    "wpa-pwd 包含非法控制字符".to_string(),
                ));
            }
            let escaped = escape_uat_value(trimmed);
            uat_lines.push(format!("\"wpa-pwd\",\"{escaped}\""));
        }
        if uat_lines.is_empty() {
            return Err(TsharkError::ExecutionFailed(
                "未提供任何有效的非空 wpa-pwd 密钥".to_string(),
            ));
        }

        // Choose a private 0700 staging directory outside the capture tree:
        // prefer system temp_dir; if the capture sits at temp root or user home root,
        // fall back to a private sibling directory next to `out_pcap` (already validated outside).
        let priv_dir = create_wifi_decrypt_stage_dir(capture, out_pcap)?;

        // Pass `wpa-pwd` through a private 0600 `80211_keys` UAT file inside the temp config
        // directory (never on argv) so local process listings cannot read plaintext secrets.
        let (cfg_root, _keys_path) = prepare_wifi_decrypt_config(&priv_dir.0, &uat_lines)?;
        #[cfg(windows)]
        cmd.env("APPDATA", &cfg_root);
        #[cfg(not(windows))]
        cmd.env("XDG_CONFIG_HOME", &cfg_root);

        let staged_pcap = priv_dir.0.join("decrypted.pcap");

        cmd.arg("-w").arg(&staged_pcap);

        let output = discovery::run_command_with_timeout(
            &mut cmd,
            self.effective_timeout(DEFAULT_DECRYPT_TIMEOUT),
            "tshark wifi decrypt",
        )?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = if stderr.trim().is_empty() {
                format!("tshark 退出状态：{}", output.status)
            } else {
                format!("tshark 退出状态：{}：{}", output.status, stderr.trim())
            };
            return Err(TsharkError::ExecutionFailed(detail));
        }

        let staged_meta = std::fs::symlink_metadata(&staged_pcap)
            .map_err(|e| TsharkError::ExecutionFailed(format!("无法读取解密输出元数据：{e}")))?;
        if !staged_meta.file_type().is_file() || staged_meta.file_type().is_symlink() {
            return Err(TsharkError::ExecutionFailed(
                "安全拒绝：临时解密输出不是常规文件或为符号链接".to_string(),
            ));
        }
        let mut src_file = std::fs::File::open(&staged_pcap)
            .map_err(|e| TsharkError::ExecutionFailed(format!("无法打开临时解密输出：{e}")))?;
        let open_meta = src_file.metadata()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if open_meta.dev() != staged_meta.dev() || open_meta.ino() != staged_meta.ino() {
                return Err(TsharkError::ExecutionFailed(
                    "安全拒绝：临时解密输出文件在校验后发生替换".to_string(),
                ));
            }
        }
        if open_meta.len() < 24 {
            return Err(TsharkError::ExecutionFailed(
                "解密输出为空或缺少合法 PCAP/PCAPNG 文件头".to_string(),
            ));
        }
        {
            use std::io::{Read as _, Seek as _, SeekFrom};
            let mut magic = [0u8; 4];
            src_file.read_exact(&mut magic).map_err(|e| {
                TsharkError::ExecutionFailed(format!("读取解密输出文件头失败：{e}"))
            })?;
            let is_pcapng = magic == [0x0a, 0x0d, 0x0d, 0x0a];
            let is_pcap = matches!(
                magic,
                [0xd4, 0xc3, 0xb2, 0xa1]
                    | [0xa1, 0xb2, 0xc3, 0xd4]
                    | [0x4d, 0x3c, 0xb2, 0xa1]
                    | [0xa1, 0xb2, 0x3c, 0x4d]
            );
            if !is_pcap && !is_pcapng {
                return Err(TsharkError::ExecutionFailed(
                    "解密输出不是合法的 PCAP/PCAPNG 文件".to_string(),
                ));
            }
            if is_pcapng {
                if open_meta.len() < 28 {
                    return Err(TsharkError::ExecutionFailed(
                        "解密输出 PCAPNG SHB 头不完整（不足 28 字节）".to_string(),
                    ));
                }
                let mut shb = [0u8; 12];
                src_file.read_exact(&mut shb).map_err(|e| {
                    TsharkError::ExecutionFailed(format!("读取 PCAPNG SHB 头失败：{e}"))
                })?;
                let bom = [shb[4], shb[5], shb[6], shb[7]];
                if !matches!(bom, [0x1a, 0x2b, 0x3c, 0x4d] | [0x4d, 0x3c, 0x2b, 0x1a]) {
                    return Err(TsharkError::ExecutionFailed(
                        "解密输出 PCAPNG 字节序标记无效".to_string(),
                    ));
                }
            }
            src_file.seek(SeekFrom::Start(0))?;
        }

        // Re-check containment immediately before publishing `out_pcap` to narrow the
        // parent-directory symlink replacement window (R2-08 / HM2-06).
        ensure_out_target_safe(capture, out_pcap)?;

        // If the staging directory sits next to `out_pcap`, publish the validated
        // file with an atomic no-clobber hard link (same inode, zero extra disk I/O).
        // Otherwise (cross-filesystem fallback) fall back to exclusive create + copy + sync.
        let out_parent = out_pcap
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let same_fs_stage = std::fs::canonicalize(priv_dir.0.parent().unwrap_or(Path::new(".")))
            .ok()
            .zip(std::fs::canonicalize(out_parent).ok())
            .is_some_and(|(stage_parent, target_parent)| stage_parent == target_parent);

        if same_fs_stage {
            drop(src_file);
            match std::fs::hard_link(&staged_pcap, out_pcap) {
                Ok(()) => {
                    let _ = std::fs::remove_file(&staged_pcap);
                    Ok(())
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    Err(TsharkError::ExecutionFailed(
                        "安全拒绝：输出文件已存在，拒绝覆盖（可能为硬链接证据）".to_string(),
                    ))
                }
                Err(_) => {
                    // Filesystem without hard-link support: fall back to copy+sync below.
                    let reopened = std::fs::File::open(&staged_pcap).map_err(|e| {
                        TsharkError::ExecutionFailed(format!("无法重新打开临时解密输出：{e}"))
                    })?;
                    #[cfg(unix)]
                    let reopened_meta = reopened.metadata()?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt as _;
                        if reopened_meta.dev() != staged_meta.dev()
                            || reopened_meta.ino() != staged_meta.ino()
                        {
                            return Err(TsharkError::ExecutionFailed(
                                "安全拒绝：临时解密输出文件在发布前发生替换".to_string(),
                            ));
                        }
                    }
                    copy_file_to_new_output(capture, out_pcap, reopened)
                }
            }
        } else {
            copy_file_to_new_output(capture, out_pcap, src_file)
        }
    }

    /// Extract Bluetooth ATT rows via `tshark -T fields` for optional cross-enrichment.
    pub fn extract_bt_att_rows(
        &self,
        capture: &Path,
        limit: usize,
    ) -> Result<Vec<TsharkBtAttRow>, TsharkError> {
        self.extract_bt_att_rows_bounded(capture, limit)
            .map(|(rows, _)| rows)
    }

    /// Bounded variant returning `(rows, truncated)` while streaming stdout line-by-line.
    pub fn extract_bt_att_rows_bounded(
        &self,
        capture: &Path,
        limit: usize,
    ) -> Result<(Vec<TsharkBtAttRow>, bool), TsharkError> {
        if limit == 0 {
            if self.resolve_field("bt_att_handle").is_none() {
                return Err(TsharkError::FieldMissing("btatt.handle".to_string()));
            }
            return Ok((Vec::new(), false));
        }
        let (att, _) = self.extract_bt_combined(capture, limit)?;
        bt_outcome_to_result(att)
    }

    fn extract_bt_combined(
        &self,
        capture: &Path,
        limit: usize,
    ) -> Result<
        (
            BtExtractOutcome<TsharkBtAttRow>,
            BtExtractOutcome<TsharkBtObexRow>,
        ),
        TsharkError,
    > {
        let _info = self.available_info()?;
        {
            let mut guard = self.bt_cache.lock().unwrap_or_else(|err| err.into_inner());
            if let Some(entry) = guard.as_ref()
                && entry.capture == capture
                && entry.limit == limit
            {
                let outcome = (entry.att.clone(), entry.obex.clone());
                if matches!(entry.att, BtExtractOutcome::Failed(_))
                    || matches!(entry.obex, BtExtractOutcome::Failed(_))
                {
                    *guard = None;
                }
                return Ok(outcome);
            }
        }

        let att_handle = self.resolve_field("bt_att_handle");
        let att_opcode = self.resolve_field("bt_att_opcode");
        let att_value = self.resolve_field("bt_att_value");
        let obex_opcode = self.resolve_field("bt_obex_opcode");
        let obex_name = self.resolve_field("bt_obex_name");
        let obex_type = self.resolve_field("bt_obex_type");
        let obex_hdr = self.resolve_field("bt_obex_header_id");
        let att_active = att_handle.is_some();
        let obex_active = obex_opcode.is_some();

        let missing_att = || BtExtractOutcome::Missing("btatt.handle".to_string());
        let missing_obex = || BtExtractOutcome::Missing("obex.opcode / btobex.opcode".to_string());
        if !att_active && !obex_active {
            let entry = BtExtractCacheEntry {
                capture: capture.to_path_buf(),
                limit,
                att: missing_att(),
                obex: missing_obex(),
            };
            let outcome = (entry.att.clone(), entry.obex.clone());
            *self.bt_cache.lock().unwrap_or_else(|err| err.into_inner()) = Some(entry);
            return Ok(outcome);
        }

        let mut fields: Vec<&str> = vec!["frame.number"];
        let mut att_idx = [None; 3];
        for (slot, field) in [att_opcode, att_handle, att_value].into_iter().enumerate() {
            if let Some(field) = field {
                att_idx[slot] = Some(fields.len());
                fields.push(field);
            }
        }
        let mut obex_idx = [None; 4];
        for (slot, field) in [obex_opcode, obex_name, obex_type, obex_hdr]
            .into_iter()
            .enumerate()
        {
            if let Some(field) = field {
                obex_idx[slot] = Some(fields.len());
                fields.push(field);
            }
        }

        let mut filters = Vec::new();
        if att_active {
            filters.push("btatt".to_string());
        }
        if let Some(opcode_field) = obex_opcode {
            let display_filter = if opcode_field.starts_with("btobex.") {
                "btobex"
            } else {
                "obex"
            };
            filters.push(display_filter.to_string());
        }
        let union_filter = filters
            .iter()
            .map(|part| format!("({part})"))
            .collect::<Vec<_>>()
            .join(" || ");
        let max_lines = if att_active && obex_active {
            limit.saturating_mul(2)
        } else {
            limit
        };
        let args = build_field_args(&union_filter, &fields);
        let timeout = self.effective_timeout(DEFAULT_FILTER_TIMEOUT);
        let (att_outcome, obex_outcome) =
            match self.run_on_capture_limited(capture, &args, Some(max_lines), timeout) {
                Ok((stdout, truncated)) => {
                    let total_cols = fields.len();
                    let mut att_rows = Vec::new();
                    let mut att_trunc = truncated && att_active;
                    let mut obex_rows = Vec::new();
                    let mut obex_trunc = truncated && obex_active;
                    let has_name = obex_name.is_some();
                    let has_type = obex_type.is_some();
                    let has_hdr = obex_hdr.is_some();
                    for line in stdout.lines() {
                        if line.trim().is_empty() {
                            continue;
                        }
                        let cols: Vec<&str> = line.split('\t').collect();
                        if cols.len() != total_cols {
                            continue;
                        }
                        let Ok(frame_number) = cols[0].trim().parse::<u32>() else {
                            continue;
                        };
                        if att_active {
                            let opcode = att_idx[0].map(|i| cols[i].trim()).unwrap_or("");
                            let handle = att_idx[1].map(|i| cols[i].trim()).unwrap_or("");
                            let value_hex = att_idx[2].map(|i| cols[i].trim()).unwrap_or("");
                            if !opcode.is_empty() || !handle.is_empty() || !value_hex.is_empty() {
                                if att_rows.len() >= limit {
                                    att_trunc = true;
                                } else if !handle.is_empty() || !value_hex.is_empty() {
                                    att_rows.push(TsharkBtAttRow {
                                        frame_number,
                                        opcode: opcode.to_string(),
                                        handle: handle.to_string(),
                                        value_hex: value_hex.to_string(),
                                    });
                                }
                            }
                        }
                        if obex_active {
                            let opcode_col = obex_idx[0].map(|i| cols[i]).unwrap_or("");
                            let name_col = obex_idx[1].map(|i| cols[i]).unwrap_or("");
                            let type_col = obex_idx[2].map(|i| cols[i]).unwrap_or("");
                            let hdr_col = obex_idx[3].map(|i| cols[i]).unwrap_or("");
                            if !opcode_col.trim().is_empty()
                                || !name_col.trim().is_empty()
                                || !type_col.trim().is_empty()
                                || !hdr_col.trim().is_empty()
                            {
                                if obex_rows.len() >= limit {
                                    obex_trunc = true;
                                } else {
                                    let mut row_cols = Vec::with_capacity(
                                        2 + usize::from(has_name)
                                            + usize::from(has_type)
                                            + usize::from(has_hdr),
                                    );
                                    row_cols.push(cols[0]);
                                    row_cols.push(opcode_col);
                                    if has_name {
                                        row_cols.push(name_col);
                                    }
                                    if has_type {
                                        row_cols.push(type_col);
                                    }
                                    if has_hdr {
                                        row_cols.push(hdr_col);
                                    }
                                    if let Ok(Some(row)) =
                                        parse_bt_obex_cols(&row_cols, has_name, has_type, has_hdr)
                                    {
                                        obex_rows.push(row);
                                    }
                                }
                            }
                        }
                    }
                    (
                        if att_active {
                            BtExtractOutcome::Rows(att_rows, att_trunc)
                        } else {
                            missing_att()
                        },
                        if obex_active {
                            BtExtractOutcome::Rows(obex_rows, obex_trunc)
                        } else {
                            missing_obex()
                        },
                    )
                }
                Err(err) => {
                    let message = err.to_string();
                    (
                        if att_active {
                            BtExtractOutcome::Failed(message.clone())
                        } else {
                            missing_att()
                        },
                        if obex_active {
                            BtExtractOutcome::Failed(message)
                        } else {
                            missing_obex()
                        },
                    )
                }
            };

        let entry = BtExtractCacheEntry {
            capture: capture.to_path_buf(),
            limit,
            att: att_outcome.clone(),
            obex: obex_outcome.clone(),
        };
        *self.bt_cache.lock().unwrap_or_else(|err| err.into_inner()) = Some(entry);
        Ok((att_outcome, obex_outcome))
    }

    /// Extract Bluetooth OBEX rows via `tshark -T fields` using resolved `obex.*` / `btobex.*` fields.
    pub fn extract_bt_obex_rows(
        &self,
        capture: &Path,
        limit: usize,
    ) -> Result<Vec<TsharkBtObexRow>, TsharkError> {
        self.extract_bt_obex_rows_bounded(capture, limit)
            .map(|(rows, _)| rows)
    }

    /// Bounded variant returning `(rows, truncated)` while streaming stdout line-by-line.
    pub fn extract_bt_obex_rows_bounded(
        &self,
        capture: &Path,
        limit: usize,
    ) -> Result<(Vec<TsharkBtObexRow>, bool), TsharkError> {
        if limit == 0 {
            if self.resolve_field("bt_obex_opcode").is_none() {
                return Err(TsharkError::FieldMissing(
                    "obex.opcode / btobex.opcode".to_string(),
                ));
            }
            return Ok((Vec::new(), false));
        }
        let (_, obex) = self.extract_bt_combined(capture, limit)?;
        bt_outcome_to_result(obex)
    }

    fn tls_protocol_filter(&self) -> &'static str {
        let has_tls = self.has_field("tls.record.version");
        let has_ssl = self.has_field("ssl.record.version");
        match (has_tls, has_ssl) {
            (true, true) => "(tls || ssl)",
            (true, false) => "tls",
            (false, true) => "ssl",
            (false, false) => "tls",
        }
    }

    /// Decrypt TLS traffic via optional `tshark` using a validated NSS Key Log file
    /// and/or embedded PCAPNG TLS DSB blocks.
    ///
    /// - Validates `keylog_path` strictly (regular non-symlink file, `<= 16 MiB`,
    ///   outside capture directory tree) before checking `tshark` availability.
    /// - Defers copying raw keylog secrets into a private RAII temp directory until
    ///   `tshark` is confirmed available and at least one extraction step will run.
    /// - Never prints, logs, or returns raw keylog contents.
    /// - Degrades gracefully (returning `Ok(report)` with `tshark_available: false`
    ///   and explicit warnings) when `tshark` is unavailable.
    pub fn decrypt_tls_summary(
        &self,
        capture: &Path,
        keylog_path: Option<&Path>,
        pcapng_dsb_count: u64,
        tls_dsb_count: u64,
        follow_stream: Option<u32>,
        limit: usize,
    ) -> Result<TlsDecryptReport, TsharkError> {
        self.decrypt_tls_summary_with_evidence(
            capture,
            None,
            keylog_path,
            pcapng_dsb_count,
            tls_dsb_count,
            follow_stream,
            limit,
        )
    }

    /// Same as [`Self::decrypt_tls_summary`], while additionally enforcing that
    /// `keylog_path` and its staged temp directory stay outside `extra_forbidden_capture`
    /// (for example, the original encrypted 802.11 evidence file after Wi-Fi decryption).
    #[allow(clippy::too_many_arguments)]
    pub fn decrypt_tls_summary_with_evidence(
        &self,
        capture: &Path,
        extra_forbidden_capture: Option<&Path>,
        keylog_path: Option<&Path>,
        pcapng_dsb_count: u64,
        tls_dsb_count: u64,
        follow_stream: Option<u32>,
        limit: usize,
    ) -> Result<TlsDecryptReport, TsharkError> {
        let mut forbidden_captures = vec![capture];
        if let Some(extra) = extra_forbidden_capture
            && extra != capture
        {
            forbidden_captures.push(extra);
        }

        // Validate keylog first so invalid keylog paths always fail loudly even without tshark.
        let validated_keylog = if let Some(kp) = keylog_path {
            Some((kp, validate_keylog_file(&forbidden_captures, kp)?))
        } else {
            None
        };

        let mut report = TlsDecryptReport {
            used_keylog: false,
            detected_dsb: tls_dsb_count > 0,
            pcapng_dsb_count,
            tls_dsb_count,
            ..TlsDecryptReport::default()
        };

        let info = match &self.status {
            TsharkStatus::Available(info) => info,
            _ => {
                report.tshark_available = false;
                report.warnings.push(format!(
                    "未启用 tshark 解密回灌（{}）；已降级为纯 Rust JA3/JA3S 元数据模式。",
                    self.summary_line()
                ));
                return Ok(report);
            }
        };

        report.tshark_available = true;
        report.tshark_version = Some(format!(
            "{}.{}.{}",
            info.version.major, info.version.minor, info.version.patch
        ));

        if limit == 0 && follow_stream.is_none() {
            return Ok(report);
        }

        // Defer creating the private temp directory and copying secret bytes until
        // tshark is available and at least one extraction step will execute.
        let staged_keylog = if let Some((kp, ref meta)) = validated_keylog {
            let candidates = keylog_staging_candidates(kp);
            Some(open_and_stage_keylog_with_candidates(
                &forbidden_captures,
                kp,
                meta,
                &candidates,
            )?)
        } else {
            None
        };
        report.used_keylog = staged_keylog.is_some();

        let keylog_opt = if let Some((_, ref p)) = staged_keylog {
            if has_control_path_chars(p) {
                return Err(TsharkError::ExecutionFailed(
                    "安全拒绝：暂存 keylog 路径包含非法控制字符".to_string(),
                ));
            }
            Some(format!("tls.keylog_file:{}", p.display()))
        } else {
            None
        };

        if limit > 0 {
            let tls_proto = self.tls_protocol_filter();

            // Dynamically build the union query from fields that actually exist in
            // this tshark build so one missing optional HTTP/2/1.x column cannot
            // fail the whole metadata + HTTP extraction pass.
            let mut fields: Vec<&str> = vec![
                "frame.number",
                "ip.src",
                "ipv6.src",
                "ip.dst",
                "ipv6.dst",
                "tcp.stream",
            ];
            let meta_fields: [Option<&str>; 4] = [
                self.resolve_field("tls_handshake_type"),
                self.resolve_field("tls_record_version"),
                self.resolve_field("tls_sni"),
                self.resolve_field("tls_alpn"),
            ];
            let mut meta_idx = [None; 4];
            for (slot, field) in meta_fields.into_iter().enumerate() {
                if let Some(field) = field {
                    meta_idx[slot] = Some(fields.len());
                    fields.push(field);
                }
            }
            let meta_active = meta_idx.iter().any(Option::is_some);

            let http1_defs: [&'static str; 5] = [
                "http.request.method",
                "http.host",
                "http.request.uri",
                "http.response.code",
                "http.content_type",
            ];
            let mut http1_idx = [None; 5];
            for (slot, name) in http1_defs.into_iter().enumerate() {
                if self.has_field(name) {
                    http1_idx[slot] = Some(fields.len());
                    fields.push(name);
                }
            }
            let http1_active = http1_idx.iter().any(Option::is_some);

            let h2_defs: [Option<&str>; 5] = [
                self.resolve_field("http2_method"),
                self.resolve_field("http2_authority"),
                self.resolve_field("http2_path"),
                self.resolve_field("http2_status"),
                self.resolve_field("http2_content_type"),
            ];
            let mut h2_idx = [None; 5];
            for (slot, field) in h2_defs.into_iter().enumerate() {
                if let Some(field) = field {
                    h2_idx[slot] = Some(fields.len());
                    fields.push(field);
                }
            }
            let h2_active = h2_idx.iter().any(Option::is_some);

            let mut filter_parts: Vec<String> = Vec::new();
            if meta_active {
                let mut sub = Vec::new();
                if let Some(idx) = meta_idx[0] {
                    let field = fields[idx];
                    sub.push(format!("{field} == 1"));
                    sub.push(format!("{field} == 2"));
                } else {
                    for idx in meta_idx[1..].iter().flatten() {
                        sub.push(fields[*idx].to_string());
                    }
                }
                filter_parts.push(format!("({})", sub.join(" || ")));
            }
            if http1_active {
                let sub = http1_idx
                    .iter()
                    .flatten()
                    .map(|idx| fields[*idx].to_string())
                    .collect::<Vec<_>>()
                    .join(" || ");
                filter_parts.push(format!("({tls_proto} && ({sub}))"));
            }
            if h2_active {
                let sub = h2_idx
                    .iter()
                    .flatten()
                    .map(|idx| fields[*idx].to_string())
                    .collect::<Vec<_>>()
                    .join(" || ");
                filter_parts.push(format!("({tls_proto} && ({sub}))"));
            }
            if filter_parts.is_empty() {
                report.warnings.push(
                    "当前 tshark 缺少 TLS 元数据与解密 HTTP 字段，已跳过 TLS 解密联合查询。"
                        .to_string(),
                );
            } else {
                let union_filter = filter_parts.join(" || ");
                let mut args: Vec<&str> = Vec::new();
                if let Some(ref opt) = keylog_opt {
                    args.push("-o");
                    args.push(opt.as_str());
                }
                args.extend(build_field_args(&union_filter, &fields));
                let max_lines = Some(limit.saturating_mul(2));
                match self.run_on_capture_limited(
                    capture,
                    &args,
                    max_lines,
                    self.effective_timeout(DEFAULT_FILTER_TIMEOUT),
                ) {
                    Ok((stdout, trunc)) => {
                        if trunc {
                            if meta_active {
                                report.metadata_truncated = true;
                            }
                            if http1_active || h2_active {
                                report.http_truncated = true;
                            }
                        }
                        let total_cols = fields.len();
                        let mut skipped_meta = 0usize;
                        let mut skipped_http1 = 0usize;
                        let mut skipped_h2 = 0usize;
                        let mut http1_rows = Vec::new();
                        let mut h2_rows = Vec::new();
                        for line in stdout.lines() {
                            if line.trim().is_empty() {
                                continue;
                            }
                            let cols: Vec<&str> = line.split('\t').collect();
                            if cols.len() != total_cols {
                                if meta_active {
                                    skipped_meta += 1;
                                }
                                if http1_active {
                                    skipped_http1 += 1;
                                }
                                if h2_active {
                                    skipped_h2 += 1;
                                }
                                continue;
                            }
                            if meta_active {
                                let row_present = if let Some(idx) = meta_idx[0] {
                                    !cols[idx].trim().is_empty()
                                } else {
                                    meta_idx[1..]
                                        .iter()
                                        .flatten()
                                        .any(|&idx| !cols[idx].trim().is_empty())
                                };
                                if row_present {
                                    if report.tls_metadata.len() >= limit {
                                        report.metadata_truncated = true;
                                    } else {
                                        let meta_cols = [
                                            cols[0],
                                            meta_idx[1].map(|i| cols[i]).unwrap_or(""),
                                            meta_idx[2].map(|i| cols[i]).unwrap_or(""),
                                            meta_idx[3].map(|i| cols[i]).unwrap_or(""),
                                        ];
                                        match parse_tls_metadata_cols(&meta_cols) {
                                            Ok(Some(row)) => report.tls_metadata.push(row),
                                            Ok(None) => {}
                                            Err(_) => skipped_meta += 1,
                                        }
                                    }
                                }
                            }
                            if http1_active {
                                let seg_present = http1_idx
                                    .iter()
                                    .flatten()
                                    .any(|&idx| !cols[idx].trim().is_empty());
                                if seg_present {
                                    if http1_rows.len() >= limit {
                                        report.http_truncated = true;
                                    } else {
                                        let mut row_cols = [""; 11];
                                        row_cols[..6].copy_from_slice(&cols[..6]);
                                        for slot in 0..5 {
                                            if let Some(idx) = http1_idx[slot] {
                                                row_cols[6 + slot] = cols[idx];
                                            }
                                        }
                                        match parse_decrypted_http_cols(&row_cols, "http") {
                                            Ok(Some(row)) => http1_rows.push(row),
                                            Ok(None) => {}
                                            Err(_) => skipped_http1 += 1,
                                        }
                                    }
                                }
                            }
                            if h2_active {
                                let seg_present = h2_idx
                                    .iter()
                                    .flatten()
                                    .any(|&idx| !cols[idx].trim().is_empty());
                                if seg_present {
                                    if h2_rows.len() >= limit {
                                        report.http_truncated = true;
                                    } else {
                                        let mut row_cols = [""; 11];
                                        row_cols[..6].copy_from_slice(&cols[..6]);
                                        for slot in 0..5 {
                                            if let Some(idx) = h2_idx[slot] {
                                                row_cols[6 + slot] = cols[idx];
                                            }
                                        }
                                        match parse_decrypted_http_cols(&row_cols, "http2") {
                                            Ok(Some(row)) => h2_rows.push(row),
                                            Ok(None) => {}
                                            Err(_) => skipped_h2 += 1,
                                        }
                                    }
                                }
                            }
                        }
                        for row in http1_rows {
                            if report.decrypted_http_rows.len() >= limit {
                                report.http_truncated = true;
                                break;
                            }
                            report.decrypted_http_rows.push(row);
                        }
                        for row in h2_rows {
                            if report.decrypted_http_rows.len() >= limit {
                                report.http_truncated = true;
                                break;
                            }
                            report.decrypted_http_rows.push(row);
                        }
                        if skipped_meta > 0 {
                            report.warnings.push(format!(
                                "TLS 元数据输出中有 {skipped_meta} 行包含异常制表符或列数不匹配，已跳过以避免列错位。"
                            ));
                        }
                        if skipped_http1 > 0 {
                            report.warnings.push(format!(
                                "HTTP/1.x 解密输出中有 {skipped_http1} 行包含异常制表符或列数不匹配，已跳过以避免列错位。"
                            ));
                        }
                        if skipped_h2 > 0 {
                            report.warnings.push(format!(
                                "HTTP/2 解密输出中有 {skipped_h2} 行包含异常制表符或列数不匹配，已跳过以避免列错位。"
                            ));
                        }
                    }
                    Err(err) => {
                        if meta_active {
                            report
                                .warnings
                                .push(format!("tshark 提取 TLS 元数据失败：{err}"));
                        }
                        if http1_active {
                            report
                                .warnings
                                .push(format!("tshark 提取解密 HTTP/1.x 失败：{err}"));
                        }
                        if h2_active {
                            report
                                .warnings
                                .push(format!("tshark 提取解密 HTTP/2 失败：{err}"));
                        }
                    }
                }
            }
        }

        // 4) Optional bounded `follow,tls,ascii,<stream>` preview (runs even when limit == 0)
        if let Some(stream_id) = follow_stream {
            let follow_spec = format!("follow,tls,ascii,{stream_id}");
            let mut f_args: Vec<&str> = Vec::new();
            if let Some(ref opt) = keylog_opt {
                f_args.push("-o");
                f_args.push(opt.as_str());
            }
            f_args.extend(["-q", "-z", follow_spec.as_str()]);
            match self.run_on_capture_truncating_stdout(
                capture,
                &f_args,
                MAX_TLS_FOLLOW_BYTES,
                self.effective_timeout(DEFAULT_FILTER_TIMEOUT),
            ) {
                Ok((stdout, trunc)) => {
                    let (preview, byte_trunc) = truncate_utf8_bytes(&stdout, MAX_TLS_FOLLOW_BYTES);
                    report.preview_truncated = trunc || byte_trunc;
                    report.stream_preview = Some(preview);
                }
                Err(err) => {
                    report
                        .warnings
                        .push(format!("tshark follow,tls 流预览失败：{err}"));
                }
            }
        }

        if limit > 0 {
            if report.decrypted_http_rows.is_empty() && (report.used_keylog || report.detected_dsb)
            {
                report.warnings.push(
                    "未提取到解密后的 HTTP/1.x 或 HTTP/2 记录（可能密钥不匹配、流量非 HTTP、会话已复用缺少主密钥，或目标启用了 ECH）。"
                        .to_string(),
                );
            } else if report.tls_metadata.is_empty() {
                report.warnings.push(
                    "未提取到 TLS 握手元数据（若抓包启用了 ECH，SNI/ALPN 可能不可见）。"
                        .to_string(),
                );
            }
        }

        Ok(report)
    }

    /// Optional `tshark` metadata enrichment for NTLM (username/domain only — never hashes),
    /// Kerberos, SMB2/3, HTTP/2, and QUIC. Gracefully degrades when `tshark` is unavailable or
    /// specific fields are absent across tshark 3.4..5.0.
    pub fn enrich_lateral_metadata(
        &self,
        capture: &Path,
        limit: usize,
        timeout_secs: Option<u64>,
    ) -> Result<LateralEnrichReport, String> {
        let mut report = LateralEnrichReport::default();
        if !self.is_available() {
            report.warnings.push(
                "未检测到可用 tshark，已跳过 NTLM/Kerberos/SMB2-3/HTTP2-QUIC 元数据增强。"
                    .to_string(),
            );
            return Ok(report);
        }
        let info = match &self.status {
            TsharkStatus::Available(i) => i,
            _ => return Ok(report),
        };
        report.tshark_available = true;
        report.tshark_version = Some(format!(
            "{}.{}.{}",
            info.version.major, info.version.minor, info.version.patch
        ));
        if limit == 0 {
            return Ok(report);
        }
        let timeout = timeout_secs
            .filter(|&s| s > 0)
            .map(|s| Duration::from_secs(s.min(600)))
            .or_else(|| self.effective_timeout(DEFAULT_FILTER_TIMEOUT));

        const BASE_COLS: usize = 5;
        #[derive(Clone, Copy)]
        enum Kind {
            Ntlm,
            Kerberos,
            Smb2,
            Http2,
            Quic,
        }
        enum Spec {
            Ntlm(NtlmColSpec),
            Kerberos(KerberosColSpec),
            Smb2(Smb2ColSpec),
            Http2(Http2LateralColSpec),
            Quic(QuicLateralColSpec),
        }
        struct Proto {
            kind: Kind,
            filter: String,
            seg_start: usize,
            seg_len: usize,
            spec: Spec,
        }

        let mut protocols: Vec<Proto> = Vec::new();
        let mut fields: Vec<&str> =
            vec!["frame.number", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst"];

        // 1) NTLM (NEVER request hashes / NTResponse!)
        if let Some(ntlm_user) = self.resolve_field("ntlm_username") {
            let mut seg = vec![ntlm_user];
            let domain_local = push_optional_field(
                &mut seg,
                &mut report.warnings,
                self.resolve_field("ntlm_domain"),
                "ntlmssp.auth.domain",
            );
            let spec = Spec::Ntlm(NtlmColSpec {
                expected: BASE_COLS + seg.len(),
                domain: domain_local.map(|i| BASE_COLS + i),
            });
            protocols.push(Proto {
                kind: Kind::Ntlm,
                filter: ntlm_user.to_string(),
                seg_start: fields.len(),
                seg_len: seg.len(),
                spec,
            });
            fields.extend(seg);
        } else {
            report
                .warnings
                .push("当前 tshark 缺少 ntlmssp.auth.username 字段，跳过 NTLM 增强。".to_string());
        }

        // 2) Kerberos
        if let Some(krb_cname) = self.resolve_field("krb_cname") {
            let krb_err = self.resolve_field("krb_error_code");
            let mut seg = vec![krb_cname];
            let realm_local = push_optional_field(
                &mut seg,
                &mut report.warnings,
                self.resolve_field("krb_realm"),
                "kerberos.realm",
            );
            let error_local = push_optional_field(
                &mut seg,
                &mut report.warnings,
                krb_err,
                "kerberos.error_code",
            );
            let spec = Spec::Kerberos(KerberosColSpec {
                expected: BASE_COLS + seg.len(),
                realm: realm_local.map(|i| BASE_COLS + i),
                error_code: error_local.map(|i| BASE_COLS + i),
            });
            let filter = match krb_err {
                Some(err) => format!("{krb_cname} || {err}"),
                None => krb_cname.to_string(),
            };
            protocols.push(Proto {
                kind: Kind::Kerberos,
                filter,
                seg_start: fields.len(),
                seg_len: seg.len(),
                spec,
            });
            fields.extend(seg);
        } else {
            report.warnings.push(
                "当前 tshark 缺少 kerberos.CNameString 字段，跳过 Kerberos 增强。".to_string(),
            );
        }

        // 3) SMB2/3
        if let Some(smb2_cmd) = self.resolve_field("smb2_cmd") {
            let mut seg = vec![smb2_cmd];
            let filename_local = push_optional_field(
                &mut seg,
                &mut report.warnings,
                self.resolve_field("smb2_filename"),
                "smb2.filename",
            );
            let tree_local = push_optional_field(
                &mut seg,
                &mut report.warnings,
                self.resolve_field("smb2_tree"),
                "smb2.tree",
            );
            let nt_status_local = push_optional_field(
                &mut seg,
                &mut report.warnings,
                self.resolve_field("smb2_nt_status"),
                "smb2.nt_status",
            );
            let spec = Spec::Smb2(Smb2ColSpec {
                expected: BASE_COLS + seg.len(),
                filename: filename_local.map(|i| BASE_COLS + i),
                tree: tree_local.map(|i| BASE_COLS + i),
                nt_status: nt_status_local.map(|i| BASE_COLS + i),
            });
            protocols.push(Proto {
                kind: Kind::Smb2,
                filter: smb2_cmd.to_string(),
                seg_start: fields.len(),
                seg_len: seg.len(),
                spec,
            });
            fields.extend(seg);
        } else {
            report
                .warnings
                .push("当前 tshark 缺少 smb2.cmd 字段，跳过 SMB2/3 增强。".to_string());
        }

        // 4) HTTP/2
        if let Some(h2_method) = self.resolve_field("http2_method") {
            let h2_status = self.resolve_field("http2_status");
            let mut seg = vec![h2_method];
            let authority_local = push_optional_field(
                &mut seg,
                &mut report.warnings,
                self.resolve_field("http2_authority"),
                "http2.headers.authority",
            );
            let path_local = push_optional_field(
                &mut seg,
                &mut report.warnings,
                self.resolve_field("http2_path"),
                "http2.headers.path",
            );
            let status_local = push_optional_field(
                &mut seg,
                &mut report.warnings,
                h2_status,
                "http2.headers.status",
            );
            let spec = Spec::Http2(Http2LateralColSpec {
                expected: BASE_COLS + seg.len(),
                authority: authority_local.map(|i| BASE_COLS + i),
                path: path_local.map(|i| BASE_COLS + i),
                status: status_local.map(|i| BASE_COLS + i),
            });
            let filter = match h2_status {
                Some(st) => format!("{h2_method} || {st}"),
                None => h2_method.to_string(),
            };
            protocols.push(Proto {
                kind: Kind::Http2,
                filter,
                seg_start: fields.len(),
                seg_len: seg.len(),
                spec,
            });
            fields.extend(seg);
        } else {
            report
                .warnings
                .push("当前 tshark 缺少 http2.headers.method 字段，跳过 HTTP/2 增强。".to_string());
        }

        // 5) QUIC
        if let Some(quic_ver) = self.resolve_field("quic_version") {
            let mut seg = vec![quic_ver];
            let sni_local = push_optional_field(
                &mut seg,
                &mut report.warnings,
                self.resolve_field("quic_sni"),
                "tls.handshake.extensions_server_name",
            );
            let spec = Spec::Quic(QuicLateralColSpec {
                expected: BASE_COLS + seg.len(),
                sni: sni_local.map(|i| BASE_COLS + i),
            });
            protocols.push(Proto {
                kind: Kind::Quic,
                filter: quic_ver.to_string(),
                seg_start: fields.len(),
                seg_len: seg.len(),
                spec,
            });
            fields.extend(seg);
        } else {
            report
                .warnings
                .push("当前 tshark 缺少 quic.version 字段，跳过 QUIC 增强。".to_string());
        }

        if protocols.is_empty() {
            return Ok(report);
        }

        let union_filter = protocols
            .iter()
            .map(|p| format!("({})", p.filter))
            .collect::<Vec<_>>()
            .join(" || ");
        let max_lines = limit.saturating_mul(protocols.len());
        let args = build_field_args(&union_filter, &fields);
        let total_cols = fields.len();
        let http2_active = protocols.iter().any(|p| matches!(p.kind, Kind::Http2));
        let quic_active = protocols.iter().any(|p| matches!(p.kind, Kind::Quic));

        match self.run_on_capture_limited(capture, &args, Some(max_lines), timeout) {
            Ok((stdout, trunc)) => {
                report.truncated |= trunc;
                let mut malformed = vec![0usize; protocols.len()];
                let mut h2_rows_count = 0usize;
                let mut quic_skipped_due_limit = false;
                let mut quic_skip_warned = false;
                for line in stdout.lines() {
                    if line.trim().is_empty() {
                        continue;
                    }
                    let cols_all: Vec<&str> = line.split('\t').collect();
                    if cols_all.len() != total_cols {
                        for count in &mut malformed {
                            *count += 1;
                        }
                        continue;
                    }
                    let base = &cols_all[..BASE_COLS];
                    for (pi, proto) in protocols.iter().enumerate() {
                        let seg = &cols_all[proto.seg_start..proto.seg_start + proto.seg_len];
                        if seg.iter().all(|col| col.trim().is_empty()) {
                            continue;
                        }
                        let mut cols: Vec<&str> = Vec::with_capacity(BASE_COLS + proto.seg_len);
                        cols.extend_from_slice(base);
                        cols.extend_from_slice(seg);
                        match &proto.spec {
                            Spec::Ntlm(spec) => {
                                if report.ntlm_rows.len() >= limit {
                                    report.truncated = true;
                                } else {
                                    match parse_ntlm_cols_with_spec(&cols, spec) {
                                        Ok(Some(row)) => report.ntlm_rows.push(row),
                                        Ok(None) => {}
                                        Err(_) => malformed[pi] += 1,
                                    }
                                }
                            }
                            Spec::Kerberos(spec) => {
                                if report.kerberos_rows.len() >= limit {
                                    report.truncated = true;
                                } else {
                                    match parse_kerberos_cols_with_spec(&cols, spec) {
                                        Ok(Some(row)) => report.kerberos_rows.push(row),
                                        Ok(None) => {}
                                        Err(_) => malformed[pi] += 1,
                                    }
                                }
                            }
                            Spec::Smb2(spec) => {
                                if report.smb2_rows.len() >= limit {
                                    report.truncated = true;
                                } else {
                                    match parse_smb2_cols_with_spec(&cols, spec) {
                                        Ok(Some(row)) => report.smb2_rows.push(row),
                                        Ok(None) => {}
                                        Err(_) => malformed[pi] += 1,
                                    }
                                }
                            }
                            Spec::Http2(spec) => {
                                if report.http2_quic_rows.len() >= limit {
                                    report.truncated = true;
                                } else {
                                    match parse_http2_lateral_cols_with_spec(&cols, spec) {
                                        Ok(Some(row)) => {
                                            report.http2_quic_rows.push(row);
                                            h2_rows_count += 1;
                                        }
                                        Ok(None) => {}
                                        Err(_) => malformed[pi] += 1,
                                    }
                                }
                            }
                            Spec::Quic(spec) => {
                                if report.http2_quic_rows.len() >= limit {
                                    report.truncated = true;
                                    quic_skipped_due_limit = true;
                                } else {
                                    match parse_quic_lateral_cols_with_spec(&cols, spec) {
                                        Ok(Some(row)) => report.http2_quic_rows.push(row),
                                        Ok(None) => {}
                                        Err(_) => malformed[pi] += 1,
                                    }
                                }
                            }
                        }
                    }
                }
                if quic_skipped_due_limit && !quic_skip_warned {
                    report.truncated = true;
                    let message = if http2_active {
                        if h2_rows_count >= limit {
                            format!("HTTP/2 记录已达上限（{limit}），跳过后续 QUIC 增强。")
                        } else {
                            format!("HTTP/2/QUIC 合并记录已达上限（{limit}），跳过后续 QUIC 增强。")
                        }
                    } else {
                        format!("QUIC 记录已达上限（{limit}），后续 QUIC 记录已跳过。")
                    };
                    report.warnings.push(message);
                    quic_skip_warned = true;
                }
                if http2_active && quic_active && h2_rows_count >= limit && !quic_skip_warned {
                    report.truncated = true;
                    report
                        .warnings
                        .push(format!("HTTP/2 记录已达上限（{limit}），跳过 QUIC 增强。"));
                }
                for (pi, proto) in protocols.iter().enumerate() {
                    let skipped = malformed[pi];
                    if skipped == 0 {
                        continue;
                    }
                    let message = match proto.kind {
                        Kind::Ntlm => {
                            format!("NTLM 输出中有 {skipped} 行列数异常（可能含制表符），已跳过。")
                        }
                        Kind::Kerberos => format!(
                            "Kerberos 输出中有 {skipped} 行列数异常（可能含制表符），已跳过。"
                        ),
                        Kind::Smb2 => {
                            format!("SMB2 输出中有 {skipped} 行列数异常（可能含制表符），已跳过。")
                        }
                        Kind::Http2 => format!(
                            "HTTP/2 输出中有 {skipped} 行列数异常（可能含制表符），已跳过。"
                        ),
                        Kind::Quic => {
                            format!("QUIC 输出中有 {skipped} 行列数异常（可能含制表符），已跳过。")
                        }
                    };
                    report.warnings.push(message);
                }
            }
            Err(e) => {
                for proto in &protocols {
                    let message = match proto.kind {
                        Kind::Ntlm => format!("NTLM 元数据提取失败：{e}"),
                        Kind::Kerberos => format!("Kerberos 元数据提取失败：{e}"),
                        Kind::Smb2 => format!("SMB2 元数据提取失败：{e}"),
                        Kind::Http2 => format!("HTTP/2 元数据提取失败：{e}"),
                        Kind::Quic => format!("QUIC 元数据提取失败：{e}"),
                    };
                    report.warnings.push(message);
                }
            }
        }

        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TsharkVersion;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn dummy_bridge() -> TsharkBridge {
        TsharkBridge {
            status: TsharkStatus::Available(TsharkInfo {
                path: PathBuf::from("nonexistent-tshark-for-target-check"),
                version: TsharkVersion {
                    major: 4,
                    minor: 0,
                    patch: 0,
                    raw: "TShark (Wireshark) 4.0.0".to_string(),
                },
                field_count: 0,
            }),
            fields: FieldMap::default(),
            timeout_secs: None,
            bt_cache: Arc::new(Mutex::new(None)),
        }
    }

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "futilewire_tshark_{tag}_{}_{}",
                std::process::id(),
                n
            ));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn setup_capture() -> (TempDir, PathBuf, PathBuf) {
        let root = TempDir::new("bridge_root");
        let cap_dir = root.path.join("capture");
        let out_dir = root.path.join("output");
        std::fs::create_dir_all(&cap_dir).expect("create capture dir");
        std::fs::create_dir_all(&out_dir).expect("create out dir");
        let capture = cap_dir.join("sample.pcap");
        std::fs::write(&capture, b"original-capture-bytes").expect("write capture");
        (root, capture, out_dir)
    }

    #[test]
    fn decrypt_rejects_existing_regular_target() {
        let (_root, capture, out_dir) = setup_capture();
        let target = out_dir.join("existing.pcap");
        std::fs::write(&target, b"existing").expect("write existing target");
        let err = dummy_bridge()
            .decrypt_wifi_to_pcap(&capture, &target, &[])
            .expect_err("existing target must be rejected");
        assert!(err.to_string().contains("拒绝覆盖"), "err={err}");
        assert_eq!(
            std::fs::read(&target).expect("target stays intact"),
            b"existing"
        );
    }

    #[test]
    fn decrypt_rejects_hard_link_target() {
        let (_root, capture, out_dir) = setup_capture();
        let target = out_dir.join("hardlink.pcap");
        std::fs::hard_link(&capture, &target).expect("create hard link");
        let err = dummy_bridge()
            .decrypt_wifi_to_pcap(&capture, &target, &[])
            .expect_err("hard link target must be rejected");
        assert!(err.to_string().contains("拒绝"), "err={err}");
        assert_eq!(
            std::fs::read(&capture).expect("capture stays intact"),
            b"original-capture-bytes"
        );
    }

    #[test]
    fn decrypt_rejects_symlink_and_directory_target() {
        let (_root, capture, out_dir) = setup_capture();
        let dir_target = out_dir.join("existing_dir");
        std::fs::create_dir_all(&dir_target).expect("create target dir");
        let err = dummy_bridge()
            .decrypt_wifi_to_pcap(&capture, &dir_target, &[])
            .expect_err("directory target must be rejected");
        assert!(err.to_string().contains("目录"), "err={err}");

        let link_target = out_dir.join("symlink.pcap");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&capture, &link_target).expect("create symlink");
            let err = dummy_bridge()
                .decrypt_wifi_to_pcap(&capture, &link_target, &[])
                .expect_err("symlink target must be rejected");
            assert!(err.to_string().contains("符号链接"), "err={err}");
        }
        #[cfg(windows)]
        {
            if std::os::windows::fs::symlink_file(&capture, &link_target).is_ok() {
                let err = dummy_bridge()
                    .decrypt_wifi_to_pcap(&capture, &link_target, &[])
                    .expect_err("symlink target must be rejected");
                assert!(err.to_string().contains("符号链接"), "err={err}");
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = link_target;
        }
    }

    #[test]
    fn decrypt_rejects_target_inside_capture_directory_tree() {
        let (_root, capture, out_dir) = setup_capture();
        let cap_dir = capture.parent().expect("capture parent");
        let nested = cap_dir.join("nested");
        std::fs::create_dir_all(&nested).expect("create nested dir");
        for target in [
            capture.clone(),
            cap_dir.join("new.pcap"),
            nested.join("deep.pcap"),
        ] {
            let err = dummy_bridge()
                .decrypt_wifi_to_pcap(&capture, &target, &[])
                .expect_err("target inside capture tree must be rejected");
            assert!(err.to_string().contains("安全拒绝"), "err={err}");
        }
        let outside = out_dir.join("ok.pcap");
        let res = dummy_bridge().decrypt_wifi_to_pcap(&capture, &outside, &[]);
        // Target validation passes; empty wpa list is the next rejection.
        let err = res.expect_err("empty wpa list rejected after target check");
        assert!(err.to_string().contains("wpa-pwd"), "err={err}");
    }

    #[test]
    fn keylog_validation_rejects_bad_paths_and_stages_safely() {
        let (_root, capture, out_dir) = setup_capture();

        // Missing file
        let missing = out_dir.join("missing.keylog");
        let err = stage_keylog_file(&capture, &missing).expect_err("missing keylog must fail");
        assert!(err.to_string().contains("keylog"), "err={err}");

        // Directory
        let dir = out_dir.join("keylog_dir");
        std::fs::create_dir_all(&dir).expect("create keylog dir");
        let err = stage_keylog_file(&capture, &dir).expect_err("dir keylog must fail");
        assert!(err.to_string().contains("常规文件"), "err={err}");

        // Inside capture directory tree
        let inside = capture.parent().expect("cap parent").join("sslkeylog.txt");
        std::fs::write(&inside, b"CLIENT_RANDOM 00 11\n").expect("write inside keylog");
        let err =
            stage_keylog_file(&capture, &inside).expect_err("keylog inside capture dir must fail");
        assert!(err.to_string().contains("安全拒绝"), "err={err}");

        // Oversize (> 16 MiB)
        let big = out_dir.join("oversize.keylog");
        let f = std::fs::File::create(&big).expect("create big keylog");
        f.set_len(MAX_KEYLOG_BYTES + 1).expect("set len");
        drop(f);
        let err = stage_keylog_file(&capture, &big).expect_err("oversize keylog must fail");
        assert!(err.to_string().contains("上限"), "err={err}");

        // Symlink (Unix always; Windows best effort)
        let valid = out_dir.join("valid.keylog");
        std::fs::write(&valid, b"CLIENT_RANDOM aabb ccdd\n").expect("write valid keylog");
        let link = out_dir.join("link.keylog");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&valid, &link).expect("create symlink");
            let err = stage_keylog_file(&capture, &link).expect_err("symlink keylog must fail");
            assert!(err.to_string().contains("符号链接"), "err={err}");
        }
        #[cfg(windows)]
        {
            if std::os::windows::fs::symlink_file(&valid, &link).is_ok() {
                let err = stage_keylog_file(&capture, &link).expect_err("symlink keylog must fail");
                assert!(err.to_string().contains("符号链接"), "err={err}");
            }
        }

        // Valid keylog stages inside private dir and cleans up on drop
        let (guard, staged_path) =
            stage_keylog_file(&capture, &valid).expect("valid keylog should stage");
        assert!(staged_path.is_file());
        assert_eq!(
            std::fs::read(&staged_path).expect("read staged"),
            b"CLIENT_RANDOM aabb ccdd\n"
        );
        let parent_dir = guard.0.clone();
        drop(guard);
        assert!(
            !parent_dir.exists(),
            "RAII guard must remove staged temp dir on drop"
        );
    }

    #[test]
    fn decrypt_tls_summary_degrades_gracefully_without_tshark() {
        let (_root, capture, out_dir) = setup_capture();
        let valid = out_dir.join("valid.keylog");
        std::fs::write(&valid, b"CLIENT_RANDOM 01 02\n").expect("write keylog");

        let bridge = TsharkBridge::undetected();
        let report = bridge
            .decrypt_tls_summary(&capture, Some(&valid), 2, 1, None, 10)
            .expect("missing tshark should degrade gracefully");
        assert!(!report.tshark_available);
        // Keylog is validated, not staged, when tshark is unavailable (H-04).
        assert!(!report.used_keylog);
        assert!(report.detected_dsb);
        assert_eq!(report.pcapng_dsb_count, 2);
        assert_eq!(report.tls_dsb_count, 1);
        assert!(!report.warnings.is_empty());
        assert!(
            report.warnings.iter().all(|w| !w.contains("CLIENT_RANDOM")),
            "warnings must never leak keylog contents"
        );

        // Invalid keylog inside capture tree still errors even when tshark is unavailable (H-04).
        let bad_keylog = capture.parent().expect("cap parent").join("inside.keylog");
        std::fs::write(&bad_keylog, b"CLIENT_RANDOM aa bb\n").expect("write bad keylog");
        let err = bridge
            .decrypt_tls_summary(&capture, Some(&bad_keylog), 0, 0, None, 10)
            .expect_err("invalid keylog must fail even without tshark");
        assert!(err.to_string().contains("安全拒绝"), "err={err}");
    }

    #[test]
    fn keylog_staging_falls_back_when_first_candidate_is_inside_capture_tree() {
        let (root, capture, out_dir) = setup_capture();
        let cap_dir = capture.parent().expect("capture parent").to_path_buf();
        let fallback_dir = root.path.join("safe_fallback");
        std::fs::create_dir_all(&fallback_dir).expect("create fallback dir");
        let valid = out_dir.join("valid.keylog");
        std::fs::write(&valid, b"CLIENT_RANDOM 11 22\n").expect("write keylog");

        // Simulate capture residing directly in primary temp dir (H-01).
        let meta = validate_keylog_file(&[&capture], &valid).expect("valid keylog");
        let (guard, staged) = open_and_stage_keylog_with_candidates(
            &[&capture],
            &valid,
            &meta,
            &[cap_dir.clone(), fallback_dir.clone()],
        )
        .expect("should fall back outside capture tree");
        assert!(staged.starts_with(&fallback_dir), "staged={staged:?}");
        assert_eq!(
            std::fs::read(&staged).expect("read staged"),
            b"CLIENT_RANDOM 11 22\n"
        );
        let dir_to_clean = guard.0.clone();
        drop(guard);
        assert!(!dir_to_clean.exists());

        // When no candidate lies outside the forbidden capture tree(s), return an accurate error.
        let err = open_and_stage_keylog_with_candidates(&[&capture], &valid, &meta, &[cap_dir])
            .expect_err("must reject when no safe staging dir exists");
        assert!(err.to_string().contains("keylog 临时暂存目录"), "err={err}");

        // Dual capture containment (N-05): reject keylog inside extra forbidden evidence dir.
        let evidence_root = TempDir::new("evidence_root");
        let evidence_cap = evidence_root.path.join("orig_wifi.pcap");
        std::fs::write(&evidence_cap, b"wifi").expect("write evidence");
        let kl_in_evidence = evidence_root.path.join("keylog.txt");
        std::fs::write(&kl_in_evidence, b"CLIENT_RANDOM 33 44\n").expect("write kl");
        let err = dummy_bridge()
            .decrypt_tls_summary_with_evidence(
                &capture,
                Some(&evidence_cap),
                Some(&kl_in_evidence),
                0,
                0,
                None,
                10,
            )
            .expect_err("keylog inside extra evidence dir must be rejected");
        assert!(err.to_string().contains("安全拒绝"), "err={err}");
    }

    #[test]
    fn decrypt_tls_limit_zero_skips_staging_without_follow_and_runs_follow_when_requested() {
        let (_root, capture, out_dir) = setup_capture();
        let valid = out_dir.join("valid.keylog");
        std::fs::write(&valid, b"CLIENT_RANDOM 55 66\n").expect("write keylog");

        // limit == 0 && follow_stream == None -> no staging, no tshark execution.
        let report_skip = dummy_bridge()
            .decrypt_tls_summary(&capture, Some(&valid), 0, 0, None, 0)
            .expect("limit=0 without follow should succeed");
        assert!(report_skip.tshark_available);
        assert!(!report_skip.used_keylog);
        assert!(report_skip.warnings.is_empty());

        // limit == 0 && follow_stream == Some(0) -> still stages & runs follow,tls (N-04(2)).
        let report_follow = dummy_bridge()
            .decrypt_tls_summary(&capture, Some(&valid), 0, 0, Some(0), 0)
            .expect("limit=0 with follow should run step 4");
        assert!(report_follow.used_keylog);
        assert!(
            report_follow
                .warnings
                .iter()
                .any(|w| w.contains("follow,tls")),
            "warnings={:?}",
            report_follow.warnings
        );
        assert!(
            report_follow
                .warnings
                .iter()
                .all(|w| !w.contains("未提取到解密后的 HTTP")),
            "warnings={:?}",
            report_follow.warnings
        );
    }

    #[test]
    fn keylog_staging_candidates_order_prefers_private_dir_before_keylog_parent() {
        let base = std::env::temp_dir();
        let tmp = base.join("tmp-cand");
        let priv_dir = base.join("run-user-cand");
        let kl_parent = base.join("shared-cand");
        let keylog = kl_parent.join("sslkeylog.txt");
        let home = base.join("home-cand");
        let var_tmp = base.join("var-tmp-cand");

        let candidates = keylog_staging_candidates_from(
            tmp.clone(),
            Some(priv_dir.clone()),
            &keylog,
            Some(home.clone()),
            Some(var_tmp.clone()),
        );
        assert_eq!(
            candidates,
            vec![tmp, priv_dir.clone(), kl_parent.clone(), home, var_tmp]
        );

        // Deduplicate identical slots and skip empty / relative candidates (R3H-01, R3H-02).
        let dedup_and_filter = keylog_staging_candidates_from(
            PathBuf::new(),
            Some(priv_dir.clone()),
            Path::new("relative/dir/sslkeylog.txt"),
            Some(PathBuf::from("relative/dir")),
            Some(priv_dir.clone()),
        );
        assert_eq!(dedup_and_filter, vec![priv_dir]);

        // Also verify real environment wrapper obeys ordering when vars are present.
        let real_candidates = keylog_staging_candidates(&keylog);
        let parent_pos = real_candidates
            .iter()
            .position(|p| p == &kl_parent)
            .expect("keylog parent should be present");
        #[cfg(unix)]
        {
            if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
                let priv_pos = real_candidates
                    .iter()
                    .position(|p| p == &PathBuf::from(&dir))
                    .expect("XDG_RUNTIME_DIR should be present");
                assert!(priv_pos < parent_pos, "candidates={real_candidates:?}");
            }
            if let Some(dir) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
                let home_pos = real_candidates
                    .iter()
                    .position(|p| p == &PathBuf::from(&dir))
                    .expect("HOME should be present");
                assert!(parent_pos < home_pos, "candidates={real_candidates:?}");
            }
            let var_tmp_pos = real_candidates
                .iter()
                .position(|p| p == Path::new("/var/tmp"))
                .expect("/var/tmp should be present");
            assert!(parent_pos < var_tmp_pos, "candidates={real_candidates:?}");
        }
        #[cfg(windows)]
        {
            if let Some(dir) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
                let priv_pos = real_candidates
                    .iter()
                    .position(|p| p == &PathBuf::from(&dir))
                    .expect("LOCALAPPDATA should be present");
                assert!(priv_pos < parent_pos, "candidates={real_candidates:?}");
            }
            if let Some(dir) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
                let home_pos = real_candidates
                    .iter()
                    .position(|p| p == &PathBuf::from(&dir))
                    .expect("USERPROFILE should be present");
                assert!(parent_pos < home_pos, "candidates={real_candidates:?}");
            }
        }
    }

    #[test]
    fn parse_tls_metadata_row_rejects_embedded_tabs_without_shifting() {
        let ok_line = "7\t0x0303\texample.test\th2";
        let row = parse_tls_metadata_row(ok_line)
            .expect("valid 4-col row")
            .expect("non-empty row");
        assert_eq!(row.frame_number, 7);
        assert_eq!(row.record_version, "0x0303");
        assert_eq!(row.sni, "example.test");
        assert_eq!(row.alpn, "h2");

        // Embedded tab inside SNI creates 5 columns -> must return Err instead of shifting ALPN.
        let shifted = "7\t0x0303\texample.test\tinjected\th2";
        assert!(
            parse_tls_metadata_row(shifted).is_err(),
            "embedded tab metadata row must not silently shift columns"
        );
    }

    #[test]
    fn parse_decrypted_http_row_rejects_embedded_tabs_without_shifting() {
        let ok_line = "12\t10.0.0.1\t\t10.0.0.2\t\t3\tGET\texample.test\t/a\t200\ttext/plain";
        let row = parse_decrypted_http_row(ok_line, "http")
            .expect("valid 11-col row")
            .expect("non-empty row");
        assert_eq!(row.frame_number, 12);
        assert_eq!(row.src, "10.0.0.1");
        assert_eq!(row.dst, "10.0.0.2");
        assert_eq!(row.stream, "3");
        assert_eq!(row.method, "GET");
        assert_eq!(row.host, "example.test");
        assert_eq!(row.uri, "/a");
        assert_eq!(row.status, "200");
        assert_eq!(row.content_type, "text/plain");

        // Embedded tab inside URI creates 12 columns -> must return Err instead of shifting status.
        let shifted =
            "12\t10.0.0.1\t\t10.0.0.2\t\t3\tGET\texample.test\t/a\tinjected\t200\ttext/plain";
        assert!(
            parse_decrypted_http_row(shifted, "http").is_err(),
            "embedded tab row must not silently shift columns"
        );
    }

    #[test]
    fn tls_protocol_filter_matches_available_fields() {
        let make_bridge = |fields_out: &str| TsharkBridge {
            status: TsharkStatus::NotFound,
            fields: FieldMap::parse(fields_out),
            timeout_secs: None,
            bt_cache: Arc::new(Mutex::new(None)),
        };
        let v34 = make_bridge(
            "F\tVersion\ttls.record.version\tFT_UINT16\ttls\nF\tVersion\tssl.record.version\tFT_UINT16\tssl\n",
        );
        assert_eq!(v34.tls_protocol_filter(), "(tls || ssl)");
        let v50 = make_bridge("F\tVersion\ttls.record.version\tFT_UINT16\ttls\n");
        assert_eq!(v50.tls_protocol_filter(), "tls");
        let legacy = make_bridge("F\tVersion\tssl.record.version\tFT_UINT16\tssl\n");
        assert_eq!(legacy.tls_protocol_filter(), "ssl");
    }

    #[test]
    fn enrich_lateral_metadata_parses_exact_columns_and_degrades_gracefully() {
        let ntlm = parse_ntlm_row("10\t10.0.0.1\t\t10.0.0.2\t\talice\tCORP")
            .unwrap()
            .unwrap();
        assert_eq!(ntlm.username, "alice");
        assert_eq!(ntlm.domain, "CORP");
        assert!(parse_ntlm_row("10\t10.0.0.1\t\t10.0.0.2\t\talice\tCORP\textra").is_err());

        let krb = parse_kerberos_row("11\t10.0.0.1\t\t10.0.0.5\t\tbob\tCORP.TEST\t24")
            .unwrap()
            .unwrap();
        assert_eq!(krb.cname, "bob");
        assert_eq!(krb.error_code, "24");
        assert!(parse_kerberos_row("11\tshort").is_err());

        let smb =
            parse_smb2_row("12\t10.0.0.1\t\t10.0.0.2\t\t5\ttest.txt\t\\\\srv\\C$\t0x00000000")
                .unwrap()
                .unwrap();
        assert_eq!(smb.cmd, "5");
        assert_eq!(smb.filename, "test.txt");
        assert_eq!(smb.tree, "\\\\srv\\C$");
        assert!(parse_smb2_row("12\t1\t2\t3").is_err());

        let h2 =
            parse_http2_lateral_row("13\t10.0.0.1\t\t10.0.0.2\t\tGET\texample.test\t/api\t200")
                .unwrap()
                .unwrap();
        assert_eq!(h2.proto, "HTTP/2");
        assert_eq!(h2.method_or_version, "GET");
        assert!(
            parse_http2_lateral_row("13\t10.0.0.1\t\t10.0.0.2\t\tGET\tex\t/a\t200\textra").is_err()
        );

        let quic = parse_quic_lateral_row("14\t10.0.0.1\t\t10.0.0.2\t\t0x00000001\texample.test")
            .unwrap()
            .unwrap();
        assert_eq!(quic.proto, "QUIC");
        assert_eq!(quic.host_or_sni, "example.test");
        assert!(parse_quic_lateral_row("14\tbad").is_err());

        let bridge = TsharkBridge::undetected();
        let rep = bridge
            .enrich_lateral_metadata(Path::new("nonexistent.pcap"), 50, Some(5))
            .expect("missing tshark degrades gracefully");
        assert!(!rep.tshark_available);
        assert!(!rep.warnings.is_empty());
    }

    #[test]
    fn enrich_lateral_metadata_omits_missing_optional_fields_dynamically() {
        let fm = FieldMap::parse(
            "F\tUser\tntlmssp.auth.username\tFT_STRING\tntlmssp\n\
             F\tCName\tkerberos.CNameString\tFT_STRING\tkerberos\n\
             F\tErr\tkerberos.error_code\tFT_UINT32\tkerberos\n\
             F\tCmd\tsmb2.cmd\tFT_UINT16\tsmb2\n\
             F\tTree\tsmb2.tree\tFT_STRING\tsmb2\n\
             F\tMethod\thttp2.headers.method\tFT_STRING\thttp2\n\
             F\tPath\thttp2.headers.path\tFT_STRING\thttp2\n\
             F\tQuicVer\tquic.version\tFT_UINT32\tquic\n",
        );
        let mut warnings = Vec::new();

        // NTLM without ntlmssp.auth.domain -> 6 cols
        let mut ntlm_fields = vec![
            "frame.number",
            "ip.src",
            "ipv6.src",
            "ip.dst",
            "ipv6.dst",
            "ntlmssp.auth.username",
        ];
        let domain = push_optional_field(
            &mut ntlm_fields,
            &mut warnings,
            fm.resolve("ntlm_domain"),
            "ntlmssp.auth.domain",
        );
        assert!(domain.is_none());
        let ntlm_spec = NtlmColSpec {
            expected: ntlm_fields.len(),
            domain,
        };
        assert_eq!(ntlm_spec.expected, 6);
        let ntlm_row = parse_ntlm_row_with_spec("10\t10.0.0.1\t\t10.0.0.2\t\talice", &ntlm_spec)
            .unwrap()
            .unwrap();
        assert_eq!(ntlm_row.username, "alice");
        assert_eq!(ntlm_row.domain, "");
        assert!(
            parse_ntlm_row_with_spec("10\t10.0.0.1\t\t10.0.0.2\t\talice\tEXTRA", &ntlm_spec)
                .is_err()
        );

        // Kerberos without realm, with error_code -> 7 cols
        let mut krb_fields = vec![
            "frame.number",
            "ip.src",
            "ipv6.src",
            "ip.dst",
            "ipv6.dst",
            "kerberos.CNameString",
        ];
        let realm = push_optional_field(
            &mut krb_fields,
            &mut warnings,
            fm.resolve("krb_realm"),
            "kerberos.realm",
        );
        let error_code = push_optional_field(
            &mut krb_fields,
            &mut warnings,
            fm.resolve("krb_error_code"),
            "kerberos.error_code",
        );
        let krb_spec = KerberosColSpec {
            expected: krb_fields.len(),
            realm,
            error_code,
        };
        assert_eq!(krb_spec.expected, 7);
        let krb_row =
            parse_kerberos_row_with_spec("11\t10.0.0.1\t\t10.0.0.5\t\tbob\t24", &krb_spec)
                .unwrap()
                .unwrap();
        assert_eq!(krb_row.cname, "bob");
        assert_eq!(krb_row.realm, "");
        assert_eq!(krb_row.error_code, "24");

        // SMB2 with only tree optional field -> 7 cols
        let mut smb_fields = vec![
            "frame.number",
            "ip.src",
            "ipv6.src",
            "ip.dst",
            "ipv6.dst",
            "smb2.cmd",
        ];
        let filename = push_optional_field(
            &mut smb_fields,
            &mut warnings,
            fm.resolve("smb2_filename"),
            "smb2.filename",
        );
        let tree = push_optional_field(
            &mut smb_fields,
            &mut warnings,
            fm.resolve("smb2_tree"),
            "smb2.tree",
        );
        let nt_status = push_optional_field(
            &mut smb_fields,
            &mut warnings,
            fm.resolve("smb2_nt_status"),
            "smb2.nt_status",
        );
        let smb_spec = Smb2ColSpec {
            expected: smb_fields.len(),
            filename,
            tree,
            nt_status,
        };
        assert_eq!(smb_spec.expected, 7);
        let smb_row =
            parse_smb2_row_with_spec("12\t10.0.0.1\t\t10.0.0.2\t\t5\t\\\\srv\\C$", &smb_spec)
                .unwrap()
                .unwrap();
        assert_eq!(smb_row.cmd, "5");
        assert_eq!(smb_row.filename, "");
        assert_eq!(smb_row.tree, "\\\\srv\\C$");
        assert_eq!(smb_row.nt_status, "");

        // HTTP/2 with only path optional field -> 7 cols
        let mut h2_fields = vec![
            "frame.number",
            "ip.src",
            "ipv6.src",
            "ip.dst",
            "ipv6.dst",
            "http2.headers.method",
        ];
        let authority = push_optional_field(
            &mut h2_fields,
            &mut warnings,
            fm.resolve("http2_authority"),
            "http2.headers.authority",
        );
        let path = push_optional_field(
            &mut h2_fields,
            &mut warnings,
            fm.resolve("http2_path"),
            "http2.headers.path",
        );
        let status = push_optional_field(
            &mut h2_fields,
            &mut warnings,
            fm.resolve("http2_status"),
            "http2.headers.status",
        );
        let h2_spec = Http2LateralColSpec {
            expected: h2_fields.len(),
            authority,
            path,
            status,
        };
        assert_eq!(h2_spec.expected, 7);
        let h2_row =
            parse_http2_lateral_row_with_spec("13\t10.0.0.1\t\t10.0.0.2\t\tGET\t/api", &h2_spec)
                .unwrap()
                .unwrap();
        assert_eq!(h2_row.method_or_version, "GET");
        assert_eq!(h2_row.host_or_sni, "");
        assert_eq!(h2_row.path, "/api");
        assert_eq!(h2_row.status, "");

        // QUIC without sni -> 6 cols
        let mut q_fields = vec![
            "frame.number",
            "ip.src",
            "ipv6.src",
            "ip.dst",
            "ipv6.dst",
            "quic.version",
        ];
        let sni = push_optional_field(
            &mut q_fields,
            &mut warnings,
            fm.resolve("quic_sni"),
            "tls.handshake.extensions_server_name",
        );
        let q_spec = QuicLateralColSpec {
            expected: q_fields.len(),
            sni,
        };
        assert_eq!(q_spec.expected, 6);
        let q_row =
            parse_quic_lateral_row_with_spec("14\t10.0.0.1\t\t10.0.0.2\t\t0x00000001", &q_spec)
                .unwrap()
                .unwrap();
        assert_eq!(q_row.method_or_version, "0x00000001");
        assert_eq!(q_row.host_or_sni, "");

        // All 7 omitted optional fields should have produced warnings.
        assert_eq!(warnings.len(), 7);
    }

    #[test]
    fn enrich_lateral_warns_when_http2_and_quic_primary_fields_missing() {
        let (_root, capture, _out_dir) = setup_capture();
        let report = dummy_bridge()
            .enrich_lateral_metadata(&capture, 10, None)
            .expect("missing fields should degrade cleanly");
        assert!(!report.truncated);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("http2.headers.method") && w.contains("跳过 HTTP/2 增强")),
            "warnings={:?}",
            report.warnings
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("quic.version") && w.contains("跳过 QUIC 增强")),
            "warnings={:?}",
            report.warnings
        );
        assert_eq!(report.warnings.len(), 5);
    }

    #[cfg(windows)]
    #[test]
    fn windows_wifi_decrypt_staging_applies_private_dacl_to_dir_cfg_and_keys() {
        let (_root, capture, out_dir) = setup_capture();
        let out_pcap = out_dir.join("decrypted_out.pcap");
        let priv_dir =
            create_wifi_decrypt_stage_dir(&capture, &out_pcap).expect("create staging dir");
        let (cfg_root, keys_path) = prepare_wifi_decrypt_config(
            &priv_dir.0,
            &["\"wpa-pwd\",\"secret-pass:test-ssid\"".to_string()],
        )
        .expect("prepare decrypt config");
        let cfg_subdir = cfg_root.join("Wireshark");
        assert!(cfg_subdir.is_dir());
        assert!(keys_path.is_file());
        assert_eq!(
            std::fs::read_to_string(&keys_path).expect("read keys"),
            "\"wpa-pwd\",\"secret-pass:test-ssid\"\n"
        );
        let user_sid = win_security::current_user_sid_string().expect("current user sid");
        for (label, path, is_dir) in [
            ("priv_dir", priv_dir.0.as_path(), true),
            ("cfg_subdir", cfg_subdir.as_path(), true),
            ("keys", keys_path.as_path(), false),
        ] {
            let sddl = win_security::read_dacl_sddl(path, is_dir).expect("read dacl");
            assert!(
                sddl.starts_with("D:P"),
                "{label} DACL must be protected: {sddl}"
            );
            assert!(
                !sddl.contains("(D;"),
                "{label} DACL must not have deny ACE: {sddl}"
            );
            assert!(
                !sddl.contains(";;;WD)") && !sddl.contains(";;;AU)") && !sddl.contains(";;;BU)"),
                "{label} DACL must not grant broad groups: {sddl}"
            );
            let expected_ace = if is_dir {
                format!("(A;OICI;FA;;;{user_sid})")
            } else {
                format!("(A;;FA;;;{user_sid})")
            };
            let la_ace = if is_dir {
                "(A;OICI;FA;;;LA)".to_string()
            } else {
                "(A;;FA;;;LA)".to_string()
            };
            assert!(
                sddl.contains(&expected_ace)
                    || (user_sid.ends_with("-500") && sddl.contains(&la_ace)),
                "{label} DACL must grant current user only: {sddl}"
            );
        }
        let cleaned = priv_dir.0.clone();
        drop(priv_dir);
        assert!(
            !cleaned.exists(),
            "RAII guard must clean decrypt staging dir"
        );
    }

    #[test]
    fn parse_bt_obex_row_validates_exact_enabled_columns() {
        let row = parse_bt_obex_row("5\t0x02\tphoto.jpg\timage/jpeg\t0x05", true, true, true)
            .expect("valid 5-col row")
            .expect("non-empty row");
        assert_eq!(row.frame_number, 5);
        assert_eq!(row.opcode, "0x02");
        assert_eq!(row.name, "photo.jpg");
        assert_eq!(row.mime_type, "image/jpeg");
        assert_eq!(row.header_ids, "0x05");

        let base = parse_bt_obex_row("6\t0x02", false, false, false)
            .expect("valid 2-col row")
            .expect("non-empty row");
        assert_eq!(base.name, "");
        assert_eq!(base.mime_type, "");
        assert_eq!(base.header_ids, "");

        // Embedded tab inside a field creates extra columns and must be rejected.
        assert!(
            parse_bt_obex_row("5\t0x02\tbad\tname\timage/jpeg\t0x05", true, true, true).is_err()
        );
        // Missing enabled column must be rejected instead of shifting fields.
        assert!(parse_bt_obex_row("5\t0x02\tphoto.jpg", true, true, true).is_err());
        assert!(
            parse_bt_obex_row(
                "5\t0x02\tphoto.jpg\timage/jpeg\t0x05\textra",
                true,
                true,
                true
            )
            .is_err()
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_keylog_staging_verifies_file_id_and_applies_private_dacl() {
        let (_root, capture, out_dir) = setup_capture();
        let kl = out_dir.join("win_secret.log");
        let other = out_dir.join("win_other.log");
        std::fs::write(&kl, b"CLIENT_RANDOM 0011 2233\n").unwrap();
        std::fs::write(&other, b"CLIENT_RANDOM 4455 6677\n").unwrap();

        let id1 = win_security::file_id_from_path_no_reparse(&kl).expect("id1");
        let id2 = win_security::file_id_from_path_no_reparse(&other).expect("id2");
        assert!(id1.same_object(&id1));
        assert!(!id1.same_object(&id2));

        let (priv_dir, staged) = stage_keylog_file(&capture, &kl).expect("stage on windows");
        assert!(staged.is_file());

        let user_sid = win_security::current_user_sid_string().expect("current user sid");
        let dir_sddl = win_security::read_dacl_sddl(&priv_dir.0, true).expect("dir sddl");
        let file_sddl = win_security::read_dacl_sddl(&staged, false).expect("file sddl");
        for (label, sddl) in [("dir", &dir_sddl), ("file", &file_sddl)] {
            assert!(
                sddl.starts_with("D:P"),
                "{label} DACL must be protected (D:P): {sddl}"
            );
            assert!(
                !sddl.contains("(D;"),
                "{label} DACL must not contain deny ACEs: {sddl}"
            );
            assert!(
                !sddl.contains(";;;WD)") && !sddl.contains(";;;AU)") && !sddl.contains(";;;BU)"),
                "{label} DACL must not grant broad groups: {sddl}"
            );
        }

        let dir_ace = format!("(A;OICI;FA;;;{user_sid})");
        let dir_la_ace = "(A;OICI;FA;;;LA)";
        assert!(
            dir_sddl.contains(&dir_ace)
                || (user_sid.ends_with("-500") && dir_sddl.contains(dir_la_ace)),
            "dir DACL must grant full access via {dir_ace} or {dir_la_ace}: {dir_sddl}"
        );

        let file_ace = format!("(A;;FA;;;{user_sid})");
        let file_la_ace = "(A;;FA;;;LA)";
        assert!(
            file_sddl.contains(&file_ace)
                || (user_sid.ends_with("-500") && file_sddl.contains(file_la_ace)),
            "file DACL must grant full access via {file_ace} or {file_la_ace}: {file_sddl}"
        );
    }
}
