//! Optional tshark discovery, dynamic `-G fields` caching, and fallback filter bridge.
//!
//! This crate intentionally stays independent from `futilewire-core` internals so
//! that tshark support can be built and tested in isolation.

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

mod bridge;
mod discovery;
mod fields;

pub use bridge::{
    Http2QuicMetaRow, KerberosMetaRow, LateralEnrichReport, MAX_KEYLOG_BYTES, MAX_TLS_FOLLOW_BYTES,
    NtlmMetaRow, Smb2MetaRow, TlsDecryptReport, TlsDecryptedHttpRow, TlsMetadataRow, TsharkBridge,
    TsharkBtAttRow, TsharkBtObexRow, escape_uat_value,
};
pub use discovery::discover_tshark;
pub use fields::{FIELD_FALLBACKS, FieldMap};

/// Errors produced by tshark discovery and execution.
#[derive(Debug)]
pub enum TsharkError {
    /// tshark is not available or cannot be executed.
    NotAvailable(String),
    /// A requested field is not present in the detected tshark field map.
    FieldMissing(String),
    /// tshark ran but exited with a non-zero status or otherwise failed.
    ExecutionFailed(String),
    /// Output from tshark could not be parsed.
    ParseError(String),
    /// An operating-system level I/O error occurred.
    Io(std::io::Error),
}

impl fmt::Display for TsharkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAvailable(msg) => write!(f, "tshark 不可用：{msg}"),
            Self::FieldMissing(field) => write!(f, "缺少 tshark 字段：{field}"),
            Self::ExecutionFailed(msg) => write!(f, "tshark 执行失败：{msg}"),
            Self::ParseError(msg) => write!(f, "tshark 输出解析失败：{msg}"),
            Self::Io(err) => write!(f, "I/O 错误：{err}"),
        }
    }
}

impl std::error::Error for TsharkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for TsharkError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Parsed `tshark --version` information.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsharkVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub raw: String,
}

fn parse_version_component(component: &str) -> Option<u32> {
    let digits: String = component.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

impl TsharkVersion {
    /// Parse the version from typical `tshark --version` output such as:
    /// `TShark (Wireshark) 5.0.0 (v5.0.0-0-gf4f95f36ce2f).`
    /// or `TShark (Wireshark) 4.6.4.`
    pub fn parse(output: &str) -> Option<Self> {
        let line = output
            .lines()
            .map(str::trim)
            .find(|line| line.contains("TShark") || line.contains("tshark"))?;

        let after_name = if let Some(idx) = line.find("TShark") {
            &line[idx + "TShark".len()..]
        } else if let Some(idx) = line.find("tshark") {
            &line[idx + "tshark".len()..]
        } else {
            line
        };

        let token = after_name
            .split_whitespace()
            .find(|token| token.chars().next().is_some_and(|ch| ch.is_ascii_digit()))?;
        let token = token
            .trim_end_matches(|ch: char| !ch.is_ascii_digit() && ch != '.')
            .trim_end_matches('.');

        let mut parts = token.split('.');
        let major = parse_version_component(parts.next()?)?;
        let minor = parse_version_component(parts.next()?)?;
        let patch = parts.next().and_then(parse_version_component).unwrap_or(0);

        Some(Self {
            major,
            minor,
            patch,
            raw: output.trim().to_string(),
        })
    }

    /// tshark 3.4 and newer are supported.
    pub fn is_supported(&self) -> bool {
        (self.major, self.minor) >= (3, 4)
    }
}

/// Information about an available, supported tshark installation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsharkInfo {
    pub path: PathBuf,
    pub version: TsharkVersion,
    pub field_count: usize,
}

/// Result of probing the system for tshark.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TsharkStatus {
    Available(TsharkInfo),
    NotFound,
    TooOld {
        path: PathBuf,
        version: TsharkVersion,
    },
    Error(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tshark_5_0_0() {
        let version = TsharkVersion::parse("TShark (Wireshark) 5.0.0 (v5.0.0-0-gf4f95f36ce2f).")
            .expect("应能解析 5.0.0");
        assert_eq!(version.major, 5);
        assert_eq!(version.minor, 0);
        assert_eq!(version.patch, 0);
        assert!(version.is_supported());
        assert!(version.raw.contains("5.0.0"));
    }

    #[test]
    fn parses_tshark_4_6_4() {
        let version = TsharkVersion::parse("TShark (Wireshark) 4.6.4.\nCopyright 1998-2026")
            .expect("应能解析 4.6.4");
        assert_eq!((version.major, version.minor, version.patch), (4, 6, 4));
        assert!(version.is_supported());
    }

    #[test]
    fn parses_tshark_3_2_1_as_unsupported() {
        let version = TsharkVersion::parse("TShark (Wireshark) 3.2.1 (Git commit abcdef)")
            .expect("应能解析 3.2.1");
        assert_eq!((version.major, version.minor, version.patch), (3, 2, 1));
        assert!(!version.is_supported());
        assert!(TsharkVersion::parse("not a version").is_none());
    }

    fn g_fields_line(field: &str) -> String {
        format!("F\tDescription\t{field}\tFT_STRING\t{field}\t0x0\tSome description\n")
    }

    fn g_fields_output(fields: &[&str]) -> String {
        let mut output = String::from("# TShark fields\n");
        output.push_str("P\t协议\t0\n");
        for field in fields {
            output.push_str(&g_fields_line(field));
        }
        output
    }

    #[test]
    fn resolves_new_5_0_field_names() {
        let output = g_fields_output(&[
            "tls.handshake.extensions_server_name",
            "wlan.ssid",
            "wlan_rsna_eapol.keydes.key_info",
            "wlan_rsna_eapol.keydes.msgnr",
            "obex.opcode",
            "obex.header.id",
            "usbhid.data",
            "quic.tls.handshake.extensions_server_name",
            "wlan.enable_decryption",
            "btatt.handle",
            "btatt.value",
            "smb2.filename",
        ]);
        let map = FieldMap::parse(&output);
        assert_eq!(map.len(), 12);
        assert!(map.has_field("obex.opcode"));
        assert_eq!(
            map.resolve("tls_sni"),
            Some("tls.handshake.extensions_server_name")
        );
        assert_eq!(map.resolve("wifi_ssid"), Some("wlan.ssid"));
        assert_eq!(
            map.resolve("eapol_key_info"),
            Some("wlan_rsna_eapol.keydes.key_info")
        );
        assert_eq!(
            map.resolve("eapol_msgnr"),
            Some("wlan_rsna_eapol.keydes.msgnr")
        );
        assert_eq!(map.resolve("bt_obex_opcode"), Some("obex.opcode"));
        assert_eq!(map.resolve("bt_obex_header_id"), Some("obex.header.id"));
        assert_eq!(map.resolve("usb_hid_data"), Some("usbhid.data"));
        assert_eq!(
            map.resolve("quic_sni"),
            Some("tls.handshake.extensions_server_name")
        );
        assert_eq!(map.resolve("bt_att_handle"), Some("btatt.handle"));
        assert_eq!(map.resolve("bt_att_value"), Some("btatt.value"));
        assert_eq!(map.resolve("smb_filename"), Some("smb2.filename"));
        assert_eq!(map.resolve("unknown_key"), None);
    }

    #[test]
    fn resolves_legacy_3_6_field_names() {
        let output = g_fields_output(&[
            "ssl.handshake.extensions_server_name",
            "wlan_mgt.ssid",
            "eapol.keydes.key_info",
            "btobex.opcode",
            "btobex.header.id",
            "usb.capdata",
            "wlan.enable_decryption",
            "btatt.handle",
            "btatt.value",
            "smb.file",
        ]);
        let map = FieldMap::parse(&output);
        assert_eq!(map.len(), 10);
        assert!(!map.has_field("obex.opcode"));
        assert_eq!(
            map.resolve("tls_sni"),
            Some("ssl.handshake.extensions_server_name")
        );
        assert_eq!(map.resolve("wifi_ssid"), Some("wlan_mgt.ssid"));
        assert_eq!(map.resolve("eapol_key_info"), Some("eapol.keydes.key_info"));
        assert_eq!(map.resolve("eapol_msgnr"), None);
        assert_eq!(map.resolve("bt_obex_opcode"), Some("btobex.opcode"));
        assert_eq!(map.resolve("bt_obex_header_id"), Some("btobex.header.id"));
        assert_eq!(map.resolve("usb_hid_data"), Some("usb.capdata"));
        assert_eq!(map.resolve("quic_sni"), None);
        assert_eq!(map.resolve("smb_filename"), Some("smb.file"));
    }

    #[test]
    fn detects_tshark_without_panicking_and_prints_summary() {
        let bridge = TsharkBridge::detect(None);
        let summary = bridge.summary_line();
        println!("本机 tshark 检测结果：{summary}");
        println!("状态：{:?}", bridge.status());
        assert!(!summary.is_empty());
        assert_eq!(
            bridge.is_available(),
            matches!(bridge.status(), TsharkStatus::Available(_))
        );
    }

    #[test]
    fn invalid_custom_path_returns_error_not_fallback() {
        let missing = std::path::Path::new("definitely_nonexistent_tshark_bin_xyz.exe");
        let bridge = TsharkBridge::detect(Some(missing));
        assert!(!bridge.is_available());
        assert!(matches!(bridge.status(), TsharkStatus::Error(_)));
    }

    #[test]
    fn probe_command_timeout_kills_hanging_process() {
        use std::time::{Duration, Instant};
        #[cfg(windows)]
        let mut cmd = {
            let mut c = discovery::new_command(std::path::Path::new("powershell.exe"));
            c.args(["-NoProfile", "-Command", "Start-Sleep -Seconds 5"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = discovery::new_command(std::path::Path::new("sh"));
            c.args(["-c", "sleep 5"]);
            c
        };
        let start = Instant::now();
        let res = discovery::run_command_with_timeout(
            &mut cmd,
            Some(Duration::from_millis(200)),
            "probe-test",
        );
        let err = match res {
            Ok(_) => panic!("hanging process should time out"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("超时"), "err={err}");
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "elapsed={:?}",
            start.elapsed()
        );
    }

    #[test]
    fn bounded_command_reader_kills_output_flooding_process() {
        use std::time::{Duration, Instant};
        #[cfg(windows)]
        let mut cmd = {
            let mut c = discovery::new_command(std::path::Path::new("powershell.exe"));
            c.args([
                "-NoProfile",
                "-Command",
                "while ($true) { [Console]::Out.WriteLine('x' * 4096) }",
            ]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = discovery::new_command(std::path::Path::new("sh"));
            c.args([
                "-c",
                "yes 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'",
            ]);
            c
        };
        let start = Instant::now();
        let res = discovery::run_command_with_limits(
            &mut cmd,
            Some(Duration::from_secs(10)),
            "flood-test",
            64 * 1024,
            64 * 1024,
        );
        let err = match res {
            Ok(_) => panic!("flooding process should exceed output limit"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("输出超过上限"), "err={err}");
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "elapsed={:?}",
            start.elapsed()
        );
    }

    #[test]
    fn escapes_uat_backslashes_and_quotes() {
        assert_eq!(
            escape_uat_value(r#"abc"de\fg:MySSID"#),
            r#"abc\"de\\fg:MySSID"#
        );
    }

    #[test]
    fn line_limited_command_stops_before_byte_limit() {
        #[cfg(windows)]
        let mut cmd = {
            let mut c = discovery::new_command(std::path::Path::new("cmd"));
            c.args(["/C", "for /L %i in (1,1,500) do @echo line-%i-payload-xyz"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = discovery::new_command(std::path::Path::new("sh"));
            c.args([
                "-c",
                "i=1; while [ $i -le 500 ]; do echo line-$i-payload-xyz; i=$((i+1)); done",
            ]);
            c
        };
        let (out, trunc) = discovery::run_command_with_line_limit(
            &mut cmd,
            Some(std::time::Duration::from_secs(5)),
            "line_limit_test",
            Some(5),
            discovery::MAX_STDOUT_BYTES,
            discovery::MAX_STDERR_BYTES,
        )
        .expect("line limit should succeed");
        assert!(trunc);
        let text = String::from_utf8_lossy(&out.stdout);
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(lines.len(), 5, "stdout={text:?}");
    }
}
