//! Pure-Rust TLS Handshake metadata, JA3/JA3S fingerprinting, and bounded summary.
//!
//! MD5 is used solely for JA3/JA3S specification compatibility, not for
//! cryptographic security.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};

use md5::{Digest as _, Md5};
use serde::{Deserialize, Serialize};

use crate::model::{CaptureIndex, proto, sanitize_terminal_inline};

/// Maximum distinct JA3 hashes tracked in [`analyze_tls_summary`].
pub const MAX_JA3_ENTRIES: usize = 16_384;
/// Maximum distinct JA3S hashes tracked in [`analyze_tls_summary`].
pub const MAX_JA3S_ENTRIES: usize = 16_384;
/// Maximum distinct SNI values tracked in [`analyze_tls_summary`].
pub const MAX_TLS_SNI_ENTRIES: usize = 16_384;
/// Maximum distinct ALPN values tracked in [`analyze_tls_summary`].
pub const MAX_TLS_ALPN_ENTRIES: usize = 1_024;
/// Maximum distinct TLS version labels tracked in [`analyze_tls_summary`].
pub const MAX_TLS_VERSION_ENTRIES: usize = 64;
/// Maximum stored length for a raw JA3/JA3S specification string (after hashing).
pub const MAX_JA3_RAW_LEN: usize = 1024;
/// Maximum bounded per-stream TLS handshake reassembly entries.
const MAX_TLS_REASM_STREAMS: usize = 4_096;
/// Maximum retained bytes per direction while reassembling a TLS ClientHello/ServerHello.
const MAX_TLS_REASM_BYTES_PER_DIR: usize = 16_384;
/// Maximum leading packets collected per stream direction during TLS handshake reassembly.
const MAX_TLS_HANDSHAKE_PACKETS_PER_STREAM: usize = 8;
/// Maximum TLS records inspected per packet payload.
const MAX_TLS_RECORDS_PER_PACKET: usize = 4;
/// Maximum handshake messages inspected per TLS record.
const MAX_TLS_HANDSHAKES_PER_RECORD: usize = 8;
/// Maximum extensions inspected per ClientHello / ServerHello.
const MAX_TLS_EXTENSIONS: usize = 256;
/// Maximum length of a captured SNI or ALPN string stored in metadata.
const MAX_TLS_STR_LEN: usize = 256;
/// PCAPNG DSB `secrets_type` value for TLS Key Log (`"TLSK"`).
pub const PCAPNG_DSB_TYPE_TLSK: u32 = 0x544c_534b;
/// RFC 8446 §4.1.3 SHA-256("HelloRetryRequest") sentinel `ServerHello.random`.
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Check whether a 16-bit TLS identifier is an RFC 8701 GREASE value.
pub fn is_grease_value(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0x00ff)
}

/// Format a TLS wire version number into a concise human-readable label.
pub fn format_tls_version(ver: u16) -> String {
    match ver {
        0x0300 => "SSL 3.0".to_string(),
        0x0301 => "TLS 1.0".to_string(),
        0x0302 => "TLS 1.1".to_string(),
        0x0303 => "TLS 1.2".to_string(),
        0x0304 => "TLS 1.3".to_string(),
        other => format!("0x{other:04x}"),
    }
}

/// Computed JA3 or JA3S fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ja3Fingerprint {
    /// Lowercase hex MD5 digest per the JA3/JA3S specification (not for security).
    pub hash: String,
    /// Raw comma-delimited JA3/JA3S string (bounded to [`MAX_JA3_RAW_LEN`] bytes).
    pub raw: String,
    /// Handshake body `legacy_version` (NOT the TLS record header version).
    pub legacy_version: u16,
}

/// Parsed fields from a complete TLS ClientHello handshake message.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsClientHelloInfo {
    pub sni: Option<String>,
    pub alpn: Option<String>,
    pub ja3: Option<Ja3Fingerprint>,
    pub supported_versions: Vec<u16>,
}

/// Parsed fields from a complete TLS ServerHello handshake message.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsServerHelloInfo {
    pub alpn: Option<String>,
    pub ja3s: Option<Ja3Fingerprint>,
    pub selected_cipher: u16,
    pub selected_version: Option<u16>,
}

/// Maximum sample stream IDs / IPs / SNIs retained per [`TlsCountEntry`].
pub const MAX_TLS_ENTRY_SAMPLES: usize = 64;

/// One aggregated row in [`TlsSummary`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsCountEntry {
    pub value: String,
    pub count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_raw: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_sni: Option<String>,
    pub first_frame: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_stream_ids: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_snis: Vec<String>,
}

/// Bounded TLS summary aggregated across a [`CaptureIndex`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsSummary {
    pub tls_packets: u64,
    pub client_hello_count: u64,
    pub server_hello_count: u64,
    pub ja3_top: Vec<TlsCountEntry>,
    pub ja3s_top: Vec<TlsCountEntry>,
    pub sni_top: Vec<TlsCountEntry>,
    pub alpn_top: Vec<TlsCountEntry>,
    pub version_top: Vec<TlsCountEntry>,
    pub pcapng_dsb_count: u64,
    pub tls_dsb_count: u64,
    pub truncated: bool,
    pub notes: Vec<String>,
}

fn be16(bytes: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let b = bytes.get(off..end)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

fn push_u16_list(out: &mut String, vals: &[u16]) {
    for (i, v) in vals.iter().enumerate() {
        if i > 0 {
            out.push('-');
        }
        let _ = write!(out, "{v}");
    }
}

fn push_u8_list(out: &mut String, vals: &[u8]) {
    for (i, v) in vals.iter().enumerate() {
        if i > 0 {
            out.push('-');
        }
        let _ = write!(out, "{v}");
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn compute_ja3_digest(raw: &str, legacy_version: u16) -> Ja3Fingerprint {
    // MD5 is used solely for JA3/JA3S specification compatibility, not cryptographic security.
    let digest = Md5::digest(raw.as_bytes());
    let hash = hex::encode(digest);
    let stored_raw = truncate_utf8_bytes(raw, MAX_JA3_RAW_LEN);
    Ja3Fingerprint {
        hash,
        raw: stored_raw,
        legacy_version,
    }
}

fn parse_sni_extension(data: &[u8]) -> Option<String> {
    let list_len = be16(data, 0)? as usize;
    let list_end = 2usize.checked_add(list_len)?;
    let list = data.get(2..list_end)?;
    let mut pos = 0usize;
    let mut guard = 0usize;
    while pos + 3 <= list.len() && guard < 16 {
        guard += 1;
        let name_type = list[pos];
        let name_len = be16(list, pos + 1)? as usize;
        let start = pos + 3;
        let end = start.checked_add(name_len)?;
        if end > list.len() {
            break;
        }
        if name_type == 0 && name_len > 0 {
            let raw = &list[start..end];
            let s = String::from_utf8_lossy(raw);
            let sanitized = truncate_utf8_bytes(&sanitize_terminal_inline(&s), MAX_TLS_STR_LEN);
            if !sanitized.is_empty() {
                return Some(sanitized);
            }
        }
        pos = end;
    }
    None
}

fn parse_alpn_extension(data: &[u8]) -> Option<String> {
    let list_len = be16(data, 0)? as usize;
    let list_end = 2usize.checked_add(list_len)?;
    let list = data.get(2..list_end)?;
    let mut pos = 0usize;
    let mut protos = Vec::new();
    let mut guard = 0usize;
    while pos < list.len() && guard < 32 {
        guard += 1;
        let plen = list[pos] as usize;
        if plen == 0 {
            break;
        }
        let start = pos + 1;
        let end = start.checked_add(plen)?;
        if end > list.len() {
            break;
        }
        let s = String::from_utf8_lossy(&list[start..end]);
        let clean = sanitize_terminal_inline(&s);
        if !clean.is_empty() {
            protos.push(clean);
        }
        pos = end;
    }
    if protos.is_empty() {
        None
    } else {
        Some(truncate_utf8_bytes(&protos.join(","), MAX_TLS_STR_LEN))
    }
}

fn parse_supported_groups(data: &[u8]) -> Option<Vec<u16>> {
    let list_len = be16(data, 0)? as usize;
    if !list_len.is_multiple_of(2) {
        return None;
    }
    let list_end = 2usize.checked_add(list_len)?;
    let list = data.get(2..list_end)?;
    let mut out = Vec::with_capacity(list.len() / 2);
    let mut pos = 0usize;
    while pos + 2 <= list.len() {
        let g = u16::from_be_bytes([list[pos], list[pos + 1]]);
        if !is_grease_value(g) {
            out.push(g);
        }
        pos += 2;
    }
    Some(out)
}

fn parse_ec_point_formats(data: &[u8]) -> Option<Vec<u8>> {
    let list_len = *data.first()? as usize;
    let list_end = 1usize.checked_add(list_len)?;
    let list = data.get(1..list_end)?;
    // Keep ec_point_formats as-is per the JA3 specification.
    Some(list.to_vec())
}

fn parse_client_supported_versions(data: &[u8]) -> Option<Vec<u16>> {
    let list_len = *data.first()? as usize;
    if !list_len.is_multiple_of(2) {
        return None;
    }
    let list_end = 1usize.checked_add(list_len)?;
    let list = data.get(1..list_end)?;
    let mut out = Vec::with_capacity(list.len() / 2);
    let mut pos = 0usize;
    while pos + 2 <= list.len() {
        let v = u16::from_be_bytes([list[pos], list[pos + 1]]);
        if !is_grease_value(v) {
            out.push(v);
        }
        pos += 2;
    }
    Some(out)
}

fn parse_client_hello_body(body: &[u8]) -> Option<TlsClientHelloInfo> {
    // legacy_version (2) + random (32) + session_id_len (1)
    if body.len() < 35 {
        return None;
    }
    let legacy_version = be16(body, 0)?;
    let mut pos = 34usize;

    let session_id_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(session_id_len)?;
    if pos > body.len() {
        return None;
    }

    let cipher_len = be16(body, pos)? as usize;
    pos = pos.checked_add(2)?;
    if !cipher_len.is_multiple_of(2) {
        return None;
    }
    let cipher_end = pos.checked_add(cipher_len)?;
    let cipher_bytes = body.get(pos..cipher_end)?;
    let mut ciphers = Vec::with_capacity(cipher_bytes.len() / 2);
    let mut ci = 0usize;
    while ci + 2 <= cipher_bytes.len() {
        let cs = u16::from_be_bytes([cipher_bytes[ci], cipher_bytes[ci + 1]]);
        if !is_grease_value(cs) {
            ciphers.push(cs);
        }
        ci += 2;
    }
    pos = cipher_end;

    let comp_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(comp_len)?;
    if pos > body.len() {
        return None;
    }

    let mut exts = Vec::new();
    let mut groups = Vec::new();
    let mut ec_formats = Vec::new();
    let mut supported_versions = Vec::new();
    let mut sni = None;
    let mut alpn = None;

    if pos < body.len() {
        let exts_len = be16(body, pos)? as usize;
        pos = pos.checked_add(2)?;
        let exts_end = pos.checked_add(exts_len)?;
        if exts_end != body.len() {
            return None;
        }
        let exts_bytes = body.get(pos..exts_end)?;
        let mut epos = 0usize;
        let mut guard = 0usize;
        let mut seen_groups = false;
        let mut seen_ec_formats = false;
        let mut seen_supported_versions = false;
        while epos < exts_bytes.len() {
            guard += 1;
            if guard > MAX_TLS_EXTENSIONS {
                return None;
            }
            let ext_type = be16(exts_bytes, epos)?;
            let ext_len = be16(exts_bytes, epos + 2)? as usize;
            let data_start = epos.checked_add(4)?;
            let data_end = data_start.checked_add(ext_len)?;
            let ext_data = exts_bytes.get(data_start..data_end)?;
            if !is_grease_value(ext_type) {
                exts.push(ext_type);
            }
            match ext_type {
                0x0000 if sni.is_none() => sni = parse_sni_extension(ext_data),
                0x0010 if alpn.is_none() => alpn = parse_alpn_extension(ext_data),
                0x000a if !seen_groups => {
                    seen_groups = true;
                    if let Some(g) = parse_supported_groups(ext_data) {
                        groups = g;
                    }
                }
                0x000b if !seen_ec_formats => {
                    seen_ec_formats = true;
                    if let Some(f) = parse_ec_point_formats(ext_data) {
                        ec_formats = f;
                    }
                }
                0x002b if !seen_supported_versions => {
                    seen_supported_versions = true;
                    if let Some(sv) = parse_client_supported_versions(ext_data) {
                        supported_versions = sv;
                    }
                }
                _ => {}
            }
            epos = data_end;
        }
    }

    let mut raw = String::with_capacity(
        32 + ciphers.len() * 6 + exts.len() * 7 + groups.len() * 6 + ec_formats.len() * 4,
    );
    let _ = write!(raw, "{legacy_version},");
    push_u16_list(&mut raw, &ciphers);
    raw.push(',');
    push_u16_list(&mut raw, &exts);
    raw.push(',');
    push_u16_list(&mut raw, &groups);
    raw.push(',');
    push_u8_list(&mut raw, &ec_formats);
    let ja3 = compute_ja3_digest(&raw, legacy_version);

    Some(TlsClientHelloInfo {
        sni,
        alpn,
        ja3: Some(ja3),
        supported_versions,
    })
}

fn parse_server_hello_body(body: &[u8]) -> Option<TlsServerHelloInfo> {
    // legacy_version (2) + random (32) + session_id_len (1)
    if body.len() < 35 {
        return None;
    }
    // RFC 8446 §4.1.3: HelloRetryRequest reuses handshake type 0x02 with a fixed sentinel
    // random; exclude it from ServerHello counts and JA3S fingerprinting.
    if body.get(2..34) == Some(&HELLO_RETRY_REQUEST_RANDOM[..]) {
        return None;
    }
    let legacy_version = be16(body, 0)?;
    let mut pos = 34usize;

    let session_id_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(session_id_len)?;
    if pos > body.len() {
        return None;
    }

    let selected_cipher = be16(body, pos)?;
    pos = pos.checked_add(2)?;
    // compression_method (1)
    body.get(pos)?;
    pos = pos.checked_add(1)?;

    let mut exts = Vec::new();
    let mut alpn = None;
    let mut selected_version = None;

    if pos < body.len() {
        let exts_len = be16(body, pos)? as usize;
        pos = pos.checked_add(2)?;
        let exts_end = pos.checked_add(exts_len)?;
        if exts_end != body.len() {
            return None;
        }
        let exts_bytes = body.get(pos..exts_end)?;
        let mut epos = 0usize;
        let mut guard = 0usize;
        while epos < exts_bytes.len() {
            guard += 1;
            if guard > MAX_TLS_EXTENSIONS {
                return None;
            }
            let ext_type = be16(exts_bytes, epos)?;
            let ext_len = be16(exts_bytes, epos + 2)? as usize;
            let data_start = epos.checked_add(4)?;
            let data_end = data_start.checked_add(ext_len)?;
            let ext_data = exts_bytes.get(data_start..data_end)?;
            if !is_grease_value(ext_type) {
                exts.push(ext_type);
            }
            match ext_type {
                0x0010 if alpn.is_none() => alpn = parse_alpn_extension(ext_data),
                0x002b if selected_version.is_none() && ext_data.len() == 2 => {
                    selected_version = be16(ext_data, 0);
                }
                _ => {}
            }
            epos = data_end;
        }
    }

    let mut raw = String::with_capacity(32 + exts.len() * 7);
    let _ = write!(raw, "{legacy_version},{selected_cipher},");
    push_u16_list(&mut raw, &exts);
    let ja3s = compute_ja3_digest(&raw, legacy_version);

    Some(TlsServerHelloInfo {
        alpn,
        ja3s: Some(ja3s),
        selected_cipher,
        selected_version,
    })
}

/// Safely parse TLS Handshake records (`0x16`) from one packet's L4 payload,
/// returning any complete ClientHello (`0x01`) and ServerHello (`0x02`) found.
///
/// Guards strictly against truncated records (record length > captured bytes),
/// truncated handshake bodies, and excessive record/extension counts.
pub fn parse_tls_handshake_info(
    payload: &[u8],
) -> (Option<TlsClientHelloInfo>, Option<TlsServerHelloInfo>) {
    let mut client_hello = None;
    let mut server_hello = None;
    let mut rest = payload;
    let mut records = 0usize;

    while rest.len() >= 5 && records < MAX_TLS_RECORDS_PER_PACKET {
        records += 1;
        let content_type = rest[0];
        let version_major = rest[1];
        if content_type != 0x16 || version_major != 0x03 {
            break;
        }
        let record_len = u16::from_be_bytes([rest[3], rest[4]]) as usize;
        if record_len == 0 {
            break;
        }
        let Some(record_end) = 5usize.checked_add(record_len) else {
            break;
        };
        if record_end > rest.len() {
            // Do not compute partial/incorrect JA3/JA3S from a truncated TLS record.
            break;
        }
        let mut hs = &rest[5..record_end];
        let mut hs_count = 0usize;
        while hs.len() >= 4 && hs_count < MAX_TLS_HANDSHAKES_PER_RECORD {
            hs_count += 1;
            let hs_type = hs[0];
            let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
            let Some(hs_end) = 4usize.checked_add(hs_len) else {
                break;
            };
            if hs_end > hs.len() {
                break;
            }
            let body = &hs[4..hs_end];
            match hs_type {
                0x01 if client_hello.is_none() => {
                    client_hello = parse_client_hello_body(body);
                }
                0x02 if server_hello.is_none() => {
                    server_hello = parse_server_hello_body(body);
                }
                _ => {}
            }
            hs = &hs[hs_end..];
        }
        if client_hello.is_some() && server_hello.is_some() {
            break;
        }
        rest = &rest[record_end..];
    }

    (client_hello, server_hello)
}

const MAX_TLS_SAMPLE_ITEMS_GLOBAL: usize = 65_536;
const MAX_TLS_SAMPLE_BYTES_GLOBAL: usize = 8 * 1024 * 1024;
const MAX_TLS_DEDUP_ENTRIES: usize = 131_072;

#[derive(Default)]
struct SampleBudget {
    items_left: usize,
    bytes_left: usize,
    truncated: bool,
}

impl SampleBudget {
    fn new() -> Self {
        Self {
            items_left: MAX_TLS_SAMPLE_ITEMS_GLOBAL,
            bytes_left: MAX_TLS_SAMPLE_BYTES_GLOBAL,
            truncated: false,
        }
    }

    fn charge(&mut self, bytes: usize) -> bool {
        if self.items_left == 0 || self.bytes_left < bytes {
            self.truncated = true;
            return false;
        }
        self.items_left -= 1;
        self.bytes_left -= bytes;
        true
    }
}

struct BoundedCounter {
    map: HashMap<String, TlsCountEntry>,
    cap: usize,
    truncated: bool,
}

impl BoundedCounter {
    fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            cap,
            truncated: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_with_context(
        &mut self,
        key: String,
        frame_number: u32,
        sample_raw: Option<&str>,
        sample_sni: Option<&str>,
        stream_id: Option<u32>,
        ips: &[String],
        sample_budget: &mut SampleBudget,
    ) {
        if let Some(entry) = self.map.get_mut(&key) {
            entry.count = entry.count.saturating_add(1);
            if let Some(s) = sample_sni {
                if entry.sample_sni.is_none() && sample_budget.charge(s.len()) {
                    entry.sample_sni = Some(s.to_string());
                }
                if entry.sample_snis.len() < MAX_TLS_ENTRY_SAMPLES
                    && !entry.sample_snis.iter().any(|x| x == s)
                    && sample_budget.charge(s.len())
                {
                    entry.sample_snis.push(s.to_string());
                }
            }
            if let Some(sid) = stream_id
                && entry.sample_stream_ids.len() < MAX_TLS_ENTRY_SAMPLES
                && !entry.sample_stream_ids.contains(&sid)
                && sample_budget.charge(4)
            {
                entry.sample_stream_ids.push(sid);
            }
            for ip in ips {
                if entry.sample_ips.len() < MAX_TLS_ENTRY_SAMPLES
                    && !entry.sample_ips.iter().any(|x| x == ip)
                    && sample_budget.charge(ip.len())
                {
                    entry.sample_ips.push(ip.clone());
                }
            }
            return;
        }
        if self.map.len() >= self.cap {
            self.truncated = true;
            return;
        }
        let mut sample_stream_ids = Vec::new();
        if let Some(sid) = stream_id
            && sample_budget.charge(4)
        {
            sample_stream_ids.push(sid);
        }
        let mut sample_ips = Vec::new();
        for ip in ips {
            if sample_ips.len() < MAX_TLS_ENTRY_SAMPLES
                && !sample_ips.iter().any(|x| x == ip)
                && sample_budget.charge(ip.len())
            {
                sample_ips.push(ip.clone());
            }
        }
        let mut sample_snis = Vec::new();
        if let Some(s) = sample_sni
            && sample_budget.charge(s.len())
        {
            sample_snis.push(s.to_string());
        }
        let sample_sni = sample_snis.first().cloned();
        let sample_raw =
            sample_raw.and_then(|raw| sample_budget.charge(raw.len()).then(|| raw.to_string()));
        self.map.insert(
            key.clone(),
            TlsCountEntry {
                value: key,
                count: 1,
                sample_raw,
                sample_sni,
                first_frame: frame_number,
                sample_stream_ids,
                sample_ips,
                sample_snis,
            },
        );
    }

    #[cfg(test)]
    fn record(
        &mut self,
        key: String,
        frame_number: u32,
        sample_raw: Option<&str>,
        sample_sni: Option<&str>,
    ) {
        let mut budget = SampleBudget::new();
        self.record_with_context(
            key,
            frame_number,
            sample_raw,
            sample_sni,
            None,
            &[],
            &mut budget,
        );
    }

    fn into_sorted_vec(self) -> Vec<TlsCountEntry> {
        let mut out: Vec<TlsCountEntry> = self.map.into_values().collect();
        out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.value.cmp(&b.value)));
        out
    }
}

/// Stream through only TLS-flagged packets in `index` and build a bounded JA3/JA3S summary.
pub fn analyze_tls_summary(index: &CaptureIndex) -> TlsSummary {
    analyze_tls_summary_cancellable(index, None)
}

/// Cancellable variant of [`analyze_tls_summary`].
pub fn analyze_tls_summary_cancellable(
    index: &CaptureIndex,
    cancel: Option<&AtomicBool>,
) -> TlsSummary {
    let mut summary = TlsSummary {
        pcapng_dsb_count: index.stats.pcapng_dsb_count,
        tls_dsb_count: index.stats.tls_dsb_count,
        ..TlsSummary::default()
    };

    let mut ja3_counter = BoundedCounter::new(MAX_JA3_ENTRIES);
    let mut ja3s_counter = BoundedCounter::new(MAX_JA3S_ENTRIES);
    let mut sni_counter = BoundedCounter::new(MAX_TLS_SNI_ENTRIES);
    let mut alpn_counter = BoundedCounter::new(MAX_TLS_ALPN_ENTRIES);
    let mut ver_counter = BoundedCounter::new(MAX_TLS_VERSION_ENTRIES);
    let mut sample_budget = SampleBudget::new();
    let mut seen_tls_packets: HashSet<(u32, bool, u32, u32)> = HashSet::new();

    let mut open_error: Option<String> = None;
    let mut file = match index.open_verified_capture_file() {
        Ok(f) => Some(f),
        Err(e) => {
            open_error = Some(e.to_string());
            None
        }
    };
    let mut read_errors: u64 = 0;
    let mut cancelled = false;
    let mut reasm_tables_truncated = false;
    // Bounded per-(stream_id, is_b2a) TCP-sequence-aware handshake reassembly buffer
    // for split/retransmitted/out-of-order ClientHello & ServerHello records.
    // Each stream direction only collects its leading handshake packets (bounded count and
    // bytes) and reassembles incrementally from the contiguous sequence prefix.
    struct TlsReasmState {
        asm: crate::reassembly::TcpStreamAssembler,
        packets: usize,
    }
    let mut stream_reasm: HashMap<(u32, bool), TlsReasmState> = HashMap::new();
    let mut stream_done: HashSet<(u32, bool)> = HashSet::new();
    let mut raw_scratch: Vec<u8> = Vec::new();
    let mark_done =
        |stream_done: &mut HashSet<(u32, bool)>, key: (u32, bool), truncated: &mut bool| {
            if stream_done.len() < MAX_TLS_REASM_STREAMS {
                stream_done.insert(key);
            } else {
                *truncated = true;
            }
        };

    for (i, rec) in index.packets.iter().enumerate() {
        if (i & 255) == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            cancelled = true;
            summary.truncated = true;
            summary
                .notes
                .push("TLS 汇总已按请求中断，结果可能不完整".to_string());
            break;
        }
        let stream_key = (rec.stream_id != crate::model::NO_STREAM)
            .then_some((rec.stream_id, index.packet_is_b2a_fast(i)));
        // Once ClientHello/ServerHello has been extracted for a direction, skip all later
        // application-data packets on that direction without disk re-read or parsing.
        if stream_key.is_some_and(|k| stream_done.contains(&k)) {
            if rec.proto_flags & proto::TLS != 0 {
                summary.tls_packets = summary.tls_packets.saturating_add(1);
            }
            continue;
        }
        let has_pending_reasm = stream_key.is_some_and(|k| stream_reasm.contains_key(&k));
        if (rec.proto_flags & proto::TLS == 0) && !has_pending_reasm {
            continue;
        }
        let frame_number = i as u32 + 1;

        if file.is_none() {
            if rec.proto_flags & proto::TLS != 0 {
                summary.tls_packets = summary.tls_packets.saturating_add(1);
            }
            continue;
        }
        raw_scratch.clear();
        let read_ok = match file.as_mut() {
            Some(f) => index.read_packet_bytes_into(f, i, &mut raw_scratch).is_ok(),
            None => false,
        };
        if !read_ok {
            read_errors = read_errors.saturating_add(1);
            continue;
        }
        let raw = raw_scratch.as_slice();
        let norm = index.normalize_btsnoop_bytes(i, rec, raw);
        let parsed = crate::protocols::parse_packet(norm.as_ref(), rec.link_type);
        let payload = parsed.l4_payload(norm.as_ref());
        if let Some(key) = stream_key
            && let Some(tcp_seq) = parsed.tcp_seq
        {
            let dedup_key = (
                key.0,
                key.1,
                tcp_seq,
                u32::try_from(payload.len()).unwrap_or(u32::MAX),
            );
            let is_duplicate = if seen_tls_packets.len() < MAX_TLS_DEDUP_ENTRIES {
                !seen_tls_packets.insert(dedup_key)
            } else {
                false
            };
            if is_duplicate {
                continue;
            }
        }
        if rec.proto_flags & proto::TLS != 0 {
            summary.tls_packets = summary.tls_packets.saturating_add(1);
        }
        let (mut ch_opt, mut sh_opt) = parse_tls_handshake_info(payload);
        if ch_opt.is_none()
            && sh_opt.is_none()
            && !payload.is_empty()
            && let Some(key) = stream_key
            && !stream_done.contains(&key)
        {
            let mut finished = false;
            if let Some(state) = stream_reasm.get_mut(&key) {
                state.packets = state.packets.saturating_add(1);
                let before = state.asm.stored_bytes();
                let seq = parsed.tcp_seq.unwrap_or(before as u32);
                state.asm.push(false, seq, payload);
                if state.asm.stored_bytes() > before {
                    // Parse only the first contiguous sequence chunk (truncate at the first
                    // TCP gap) so bytes across a missing segment can never be stitched into a
                    // forged ClientHello/SNI/JA3.
                    let chunk = state
                        .asm
                        .assemble()
                        .into_iter()
                        .find(|seg| !seg.is_b2a)
                        .map(|seg| seg.data);
                    if let Some(chunk) = chunk {
                        let (ch2, sh2) = parse_tls_handshake_info(&chunk);
                        ch_opt = ch2;
                        sh_opt = sh2;
                    }
                }
                if ch_opt.is_some()
                    || sh_opt.is_some()
                    || state.packets >= MAX_TLS_HANDSHAKE_PACKETS_PER_STREAM
                    || state.asm.stored_bytes() >= MAX_TLS_REASM_BYTES_PER_DIR
                    || state.asm.is_truncated()
                {
                    finished = true;
                }
            } else if stream_reasm.len() < MAX_TLS_REASM_STREAMS {
                // Collect only the leading handshake packets for incremental reassembly.
                let mut asm =
                    crate::reassembly::TcpStreamAssembler::new(MAX_TLS_REASM_BYTES_PER_DIR);
                let seq = parsed.tcp_seq.unwrap_or(0);
                asm.push(false, seq, payload);
                if asm.is_truncated() || asm.stored_bytes() >= MAX_TLS_REASM_BYTES_PER_DIR {
                    finished = true;
                } else {
                    stream_reasm.insert(key, TlsReasmState { asm, packets: 1 });
                }
            } else {
                reasm_tables_truncated = true;
                mark_done(&mut stream_done, key, &mut reasm_tables_truncated);
            }
            if finished {
                stream_reasm.remove(&key);
                mark_done(&mut stream_done, key, &mut reasm_tables_truncated);
            }
        } else if (ch_opt.is_some() || sh_opt.is_some())
            && let Some(key) = stream_key
        {
            stream_reasm.remove(&key);
            mark_done(&mut stream_done, key, &mut reasm_tables_truncated);
        }

        let stream_id = (rec.stream_id != crate::model::NO_STREAM).then_some(rec.stream_id);
        let mut pkt_ips = Vec::with_capacity(2);
        if let Some(ip) = parsed.src_ip {
            pkt_ips.push(ip.to_canonical().to_string());
        }
        if let Some(ip) = parsed.dst_ip {
            pkt_ips.push(ip.to_canonical().to_string());
        }

        if let Some(ch) = ch_opt {
            summary.client_hello_count = summary.client_hello_count.saturating_add(1);
            if let Some(ref sni) = ch.sni {
                sni_counter.record_with_context(
                    sanitize_terminal_inline(sni),
                    frame_number,
                    None,
                    None,
                    stream_id,
                    &pkt_ips,
                    &mut sample_budget,
                );
            }
            if let Some(ref alpn) = ch.alpn {
                alpn_counter.record_with_context(
                    sanitize_terminal_inline(alpn),
                    frame_number,
                    None,
                    None,
                    stream_id,
                    &pkt_ips,
                    &mut sample_budget,
                );
            }
            if let Some(ref ja3) = ch.ja3 {
                let sni_clean = ch.sni.as_deref().map(sanitize_terminal_inline);
                ja3_counter.record_with_context(
                    ja3.hash.clone(),
                    frame_number,
                    Some(&ja3.raw),
                    sni_clean.as_deref(),
                    stream_id,
                    &pkt_ips,
                    &mut sample_budget,
                );
                let version_label = ch
                    .supported_versions
                    .iter()
                    .copied()
                    .max()
                    .map(format_tls_version)
                    .unwrap_or_else(|| format_tls_version(ja3.legacy_version));
                ver_counter.record_with_context(
                    version_label,
                    frame_number,
                    None,
                    None,
                    None,
                    &[],
                    &mut sample_budget,
                );
            }
        } else if let Some(ref sni) = parsed.tls_sni {
            // Preserve SNI visibility from partial ClientHello records when metadata existed.
            // Apply the same length bound and control-character sanitization as the primary parser.
            let sni_clean = truncate_utf8_bytes(&sanitize_terminal_inline(sni), MAX_TLS_STR_LEN);
            if !sni_clean.is_empty() {
                sni_counter.record_with_context(
                    sni_clean,
                    frame_number,
                    None,
                    None,
                    stream_id,
                    &pkt_ips,
                    &mut sample_budget,
                );
            }
            if let Some(ref alpn) = parsed.tls_alpn {
                let alpn_clean =
                    truncate_utf8_bytes(&sanitize_terminal_inline(alpn), MAX_TLS_STR_LEN);
                if !alpn_clean.is_empty() {
                    alpn_counter.record_with_context(
                        alpn_clean,
                        frame_number,
                        None,
                        None,
                        stream_id,
                        &pkt_ips,
                        &mut sample_budget,
                    );
                }
            }
        }

        if let Some(sh) = sh_opt {
            summary.server_hello_count = summary.server_hello_count.saturating_add(1);
            if let Some(ref alpn) = sh.alpn {
                alpn_counter.record_with_context(
                    sanitize_terminal_inline(alpn),
                    frame_number,
                    None,
                    None,
                    stream_id,
                    &pkt_ips,
                    &mut sample_budget,
                );
            }
            if let Some(ref ja3s) = sh.ja3s {
                ja3s_counter.record_with_context(
                    ja3s.hash.clone(),
                    frame_number,
                    Some(&ja3s.raw),
                    None,
                    stream_id,
                    &pkt_ips,
                    &mut sample_budget,
                );
                let ver = sh.selected_version.unwrap_or(ja3s.legacy_version);
                ver_counter.record_with_context(
                    format_tls_version(ver),
                    frame_number,
                    None,
                    None,
                    None,
                    &[],
                    &mut sample_budget,
                );
            }
        }
    }

    let cap_truncated = ja3_counter.truncated
        || ja3s_counter.truncated
        || sni_counter.truncated
        || alpn_counter.truncated
        || ver_counter.truncated;
    summary.truncated |= cap_truncated
        || sample_budget.truncated
        || read_errors > 0
        || cancelled
        || reasm_tables_truncated;
    if sample_budget.truncated {
        summary
            .notes
            .push("TLS 汇总样本条目/字节预算已达上限，部分样本字段已省略。".to_string());
    }
    if reasm_tables_truncated {
        summary.notes.push(format!(
            "TLS 握手重组表/完成表已达上限（{MAX_TLS_REASM_STREAMS} 条流），部分流的握手重组已截断。"
        ));
    }
    summary.ja3_top = ja3_counter.into_sorted_vec();
    summary.ja3s_top = ja3s_counter.into_sorted_vec();
    summary.sni_top = sni_counter.into_sorted_vec();
    summary.alpn_top = alpn_counter.into_sorted_vec();
    summary.version_top = ver_counter.into_sorted_vec();

    if summary.tls_dsb_count > 0 {
        summary.notes.push(format!(
            "检测到 {} 个 PCAPNG TLS DSB 解密密钥块（TLSK）；若本机已安装 tshark，可直接解密回灌查看 HTTP/1.x 与 HTTP/2 明文。",
            summary.tls_dsb_count
        ));
    } else if summary.pcapng_dsb_count > 0 {
        summary.notes.push(format!(
            "检测到 {} 个 PCAPNG DSB 块，但均非 TLSK 类型。",
            summary.pcapng_dsb_count
        ));
    }
    if let Some(ref err) = open_error {
        summary.notes.push(format!(
            "无法打开原始抓包文件（{}），TLS 握手与 JA3/JA3S 统计不可用：{err}",
            index.path.display()
        ));
    } else if read_errors > 0 {
        summary.notes.push(format!(
            "TLS 扫描期间发生 {read_errors} 次数据包读取失败，统计结果可能不完整。"
        ));
    } else if summary.tls_packets > 0 && summary.sni_top.is_empty() && !cancelled {
        summary.notes.push(
            "未提取到明文 SNI（可能仅包含后续应用数据、抓包截断，或目标启用了 ECH）。".to_string(),
        );
    }
    if cap_truncated {
        summary.notes.push(format!(
            "TLS 汇总达到哈希表上限（JA3/JA3S/SNI={MAX_JA3_ENTRIES}，ALPN={MAX_TLS_ALPN_ENTRIES}，版本={MAX_TLS_VERSION_ENTRIES}），部分条目已截断。"
        ));
    }

    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_client_hello_record(
        record_version: u16,
        legacy_version: u16,
        ciphers: &[u16],
        exts: &[(u16, Vec<u8>)],
    ) -> Vec<u8> {
        let mut ext_buf = Vec::new();
        for (t, d) in exts {
            ext_buf.extend_from_slice(&t.to_be_bytes());
            ext_buf.extend_from_slice(&(d.len() as u16).to_be_bytes());
            ext_buf.extend_from_slice(d);
        }
        let mut body = Vec::new();
        body.extend_from_slice(&legacy_version.to_be_bytes());
        body.extend_from_slice(&[0x42; 32]); // random
        body.push(0); // session_id_len
        body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
        for c in ciphers {
            body.extend_from_slice(&c.to_be_bytes());
        }
        body.push(1); // compression len
        body.push(0); // null
        body.extend_from_slice(&(ext_buf.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext_buf);

        let mut hs = Vec::new();
        hs.push(0x01);
        let l = body.len();
        hs.push(((l >> 16) & 0xff) as u8);
        hs.push(((l >> 8) & 0xff) as u8);
        hs.push((l & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.push(0x16);
        rec.extend_from_slice(&record_version.to_be_bytes());
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn build_server_hello_record(
        record_version: u16,
        legacy_version: u16,
        cipher: u16,
        exts: &[(u16, Vec<u8>)],
    ) -> Vec<u8> {
        let mut ext_buf = Vec::new();
        for (t, d) in exts {
            ext_buf.extend_from_slice(&t.to_be_bytes());
            ext_buf.extend_from_slice(&(d.len() as u16).to_be_bytes());
            ext_buf.extend_from_slice(d);
        }
        let mut body = Vec::new();
        body.extend_from_slice(&legacy_version.to_be_bytes());
        body.extend_from_slice(&[0x24; 32]); // random
        body.push(0); // session_id_len
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(0); // compression method
        body.extend_from_slice(&(ext_buf.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext_buf);

        let mut hs = Vec::new();
        hs.push(0x02);
        let l = body.len();
        hs.push(((l >> 16) & 0xff) as u8);
        hs.push(((l >> 8) & 0xff) as u8);
        hs.push((l & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.push(0x16);
        rec.extend_from_slice(&record_version.to_be_bytes());
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn sni_ext(host: &str) -> (u16, Vec<u8>) {
        let mut list = Vec::new();
        list.push(0u8);
        list.extend_from_slice(&(host.len() as u16).to_be_bytes());
        list.extend_from_slice(host.as_bytes());
        let mut data = Vec::new();
        data.extend_from_slice(&(list.len() as u16).to_be_bytes());
        data.extend_from_slice(&list);
        (0x0000, data)
    }

    fn alpn_ext(protos: &[&str]) -> (u16, Vec<u8>) {
        let mut list = Vec::new();
        for p in protos {
            list.push(p.len() as u8);
            list.extend_from_slice(p.as_bytes());
        }
        let mut data = Vec::new();
        data.extend_from_slice(&(list.len() as u16).to_be_bytes());
        data.extend_from_slice(&list);
        (0x0010, data)
    }

    fn groups_ext(groups: &[u16]) -> (u16, Vec<u8>) {
        let mut data = Vec::new();
        data.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
        for g in groups {
            data.extend_from_slice(&g.to_be_bytes());
        }
        (0x000a, data)
    }

    fn ec_formats_ext(fmts: &[u8]) -> (u16, Vec<u8>) {
        let mut data = Vec::new();
        data.push(fmts.len() as u8);
        data.extend_from_slice(fmts);
        (0x000b, data)
    }

    #[test]
    fn grease_detection_matches_rfc_8701() {
        for nibble in 0u16..=0xf {
            let v = (nibble << 12) | 0x0a00 | (nibble << 4) | 0x0a;
            assert!(is_grease_value(v), "expected GREASE for 0x{v:04x}");
        }
        assert!(!is_grease_value(0x0a1a));
        assert!(!is_grease_value(0x1301));
        assert!(!is_grease_value(0x0000));
        assert!(!is_grease_value(0x0017));
    }

    #[test]
    fn client_hello_ja3_strips_grease_and_uses_legacy_version() {
        // Record header version is 0x0301 (TLS 1.0), legacy_version in body is 0x0303 (771).
        let rec = build_client_hello_record(
            0x0301,
            0x0303,
            &[0x0a0a, 0x1301, 0x1302, 0xcaca],
            &[
                (0x2a2a, vec![]),
                sni_ext("example.test"),
                alpn_ext(&["h2", "http/1.1"]),
                groups_ext(&[0x1a1a, 0x001d, 0x0017]),
                ec_formats_ext(&[0]),
                (0x002b, vec![4, 0x3a, 0x3a, 0x03, 0x04]),
                (0xfafa, vec![0]),
            ],
        );
        let (ch, sh) = parse_tls_handshake_info(&rec);
        assert!(sh.is_none());
        let ch = ch.expect("should parse ClientHello");
        assert_eq!(ch.sni.as_deref(), Some("example.test"));
        assert_eq!(ch.alpn.as_deref(), Some("h2,http/1.1"));
        assert_eq!(ch.supported_versions, vec![0x0304]);
        let ja3 = ch.ja3.expect("should compute JA3");
        let expected_raw = "771,4865-4866,0-16-10-11-43,29-23,0";
        let expected_hash = hex::encode(Md5::digest(expected_raw.as_bytes()));
        assert_eq!(ja3.legacy_version, 0x0303);
        assert_eq!(ja3.raw, expected_raw);
        assert_eq!(ja3.hash, expected_hash);
    }

    #[test]
    fn server_hello_ja3s_strips_grease_and_reads_supported_version() {
        let rec = build_server_hello_record(
            0x0303,
            0x0303,
            0x1302,
            &[
                (0x4a4a, vec![]),
                (0x002b, 0x0304u16.to_be_bytes().to_vec()),
                alpn_ext(&["h2"]),
                (0x0033, vec![0, 0]),
            ],
        );
        let (ch, sh) = parse_tls_handshake_info(&rec);
        assert!(ch.is_none());
        let sh = sh.expect("should parse ServerHello");
        assert_eq!(sh.alpn.as_deref(), Some("h2"));
        assert_eq!(sh.selected_cipher, 0x1302);
        assert_eq!(sh.selected_version, Some(0x0304));
        let ja3s = sh.ja3s.expect("should compute JA3S");
        let expected_raw = "771,4866,43-16-51";
        let expected_hash = hex::encode(Md5::digest(expected_raw.as_bytes()));
        assert_eq!(ja3s.raw, expected_raw);
        assert_eq!(ja3s.hash, expected_hash);
    }

    #[test]
    fn malformed_and_truncated_tls_inputs_never_panic() {
        let valid = build_client_hello_record(
            0x0301,
            0x0303,
            &[0x1301],
            &[sni_ext("safe.example"), groups_ext(&[0x001d])],
        );
        for len in 0..valid.len() {
            let (ch, sh) = parse_tls_handshake_info(&valid[..len]);
            assert!(ch.is_none(), "truncated len={len} must not yield JA3");
            assert!(sh.is_none());
        }
        // Record header declares length larger than captured bytes.
        let mut oversized_hdr = valid.clone();
        oversized_hdr[3] = 0x7f;
        oversized_hdr[4] = 0xff;
        assert_eq!(parse_tls_handshake_info(&oversized_hdr), (None, None));

        // Odd cipher list length.
        let mut bad_cipher = vec![
            0x16, 0x03, 0x01, 0x00, 0x29, 0x01, 0x00, 0x00, 0x25, 0x03, 0x03,
        ];
        bad_cipher.extend_from_slice(&[0u8; 32]);
        bad_cipher.push(0); // session_id_len
        bad_cipher.extend_from_slice(&[0x00, 0x01, 0x13]); // odd cipher len = 1
        assert_eq!(parse_tls_handshake_info(&bad_cipher), (None, None));

        // Non-TLS bytes and empty payload.
        assert_eq!(parse_tls_handshake_info(&[]), (None, None));
        assert_eq!(
            parse_tls_handshake_info(b"GET / HTTP/1.1\r\n"),
            (None, None)
        );
    }

    #[test]
    fn bounded_counter_sets_truncated_flag_on_cap() {
        let mut counter = BoundedCounter::new(2);
        counter.record("a".to_string(), 1, Some("raw-a"), None);
        counter.record("b".to_string(), 2, Some("raw-b"), None);
        assert!(!counter.truncated);
        counter.record("a".to_string(), 3, Some("raw-a"), Some("sni-a"));
        assert!(!counter.truncated);
        counter.record("c".to_string(), 4, Some("raw-c"), None);
        assert!(counter.truncated);
        let rows = counter.into_sorted_vec();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].value, "a");
        assert_eq!(rows[0].count, 2);
        assert_eq!(rows[0].sample_sni.as_deref(), Some("sni-a"));
    }

    #[test]
    fn hello_retry_request_is_excluded_from_server_hello_and_ja3s() {
        let mut hrr = build_server_hello_record(
            0x0303,
            0x0303,
            0x1302,
            &[(0x002b, 0x0304u16.to_be_bytes().to_vec())],
        );
        // Offset: 5 (record hdr) + 4 (handshake hdr) + 2 (legacy_version) = 11..43
        hrr[11..43].copy_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
        let (ch, sh) = parse_tls_handshake_info(&hrr);
        assert!(ch.is_none());
        assert!(
            sh.is_none(),
            "HelloRetryRequest must not be counted as ServerHello/JA3S"
        );
    }

    #[test]
    fn empty_extensions_trailing_bytes_and_duplicate_extensions() {
        // ClientHello and ServerHello with empty extensions succeed.
        let ch_empty = build_client_hello_record(0x0303, 0x0303, &[0x1301], &[]);
        let (ch, _) = parse_tls_handshake_info(&ch_empty);
        assert!(ch.is_some());
        let sh_empty = build_server_hello_record(0x0303, 0x0303, 0x1301, &[]);
        let (_, sh) = parse_tls_handshake_info(&sh_empty);
        assert!(sh.is_some());

        // Trailing garbage byte after ClientHello extensions is rejected.
        let mut ch_trailing = ch_empty.clone();
        ch_trailing.push(0x99);
        let new_hs_len = ch_trailing.len() - 9;
        let new_rec_len = ch_trailing.len() - 5;
        ch_trailing[3..5].copy_from_slice(&(new_rec_len as u16).to_be_bytes());
        ch_trailing[6] = ((new_hs_len >> 16) & 0xff) as u8;
        ch_trailing[7] = ((new_hs_len >> 8) & 0xff) as u8;
        ch_trailing[8] = (new_hs_len & 0xff) as u8;
        assert!(parse_tls_handshake_info(&ch_trailing).0.is_none());

        // Trailing garbage byte after ServerHello extensions is rejected.
        let mut sh_trailing = sh_empty.clone();
        sh_trailing.push(0x99);
        let sh_hs_len = sh_trailing.len() - 9;
        let sh_rec_len = sh_trailing.len() - 5;
        sh_trailing[3..5].copy_from_slice(&(sh_rec_len as u16).to_be_bytes());
        sh_trailing[6] = ((sh_hs_len >> 16) & 0xff) as u8;
        sh_trailing[7] = ((sh_hs_len >> 8) & 0xff) as u8;
        sh_trailing[8] = (sh_hs_len & 0xff) as u8;
        assert!(parse_tls_handshake_info(&sh_trailing).1.is_none());

        // Duplicate 0x000a / 0x000b / 0x002b keep first value.
        let ch_dup = build_client_hello_record(
            0x0303,
            0x0303,
            &[0x1301],
            &[
                groups_ext(&[0x001d]),
                groups_ext(&[0x0017]),
                ec_formats_ext(&[0]),
                ec_formats_ext(&[1]),
                (0x002b, vec![2, 0x03, 0x04]),
                (0x002b, vec![2, 0x03, 0x03]),
            ],
        );
        let ch = parse_tls_handshake_info(&ch_dup)
            .0
            .expect("duplicate extensions handled keep-first");
        assert_eq!(ch.supported_versions, vec![0x0304]);
        let ja3_raw = ch.ja3.expect("ja3").raw;
        assert!(ja3_raw.ends_with(",29,0"), "raw={ja3_raw}");

        let sh_dup = build_server_hello_record(
            0x0303,
            0x0303,
            0x1301,
            &[
                (0x002b, 0x0304u16.to_be_bytes().to_vec()),
                (0x002b, 0x0303u16.to_be_bytes().to_vec()),
            ],
        );
        let sh = parse_tls_handshake_info(&sh_dup)
            .1
            .expect("duplicate ServerHello ext handled keep-first");
        assert_eq!(sh.selected_version, Some(0x0304));
    }

    #[test]
    fn parses_multiple_handshake_messages_in_single_tls_record() {
        let ch_rec = build_client_hello_record(0x0303, 0x0303, &[0x1301], &[sni_ext("multi.test")]);
        let sh_rec = build_server_hello_record(
            0x0303,
            0x0303,
            0x1301,
            &[(0x002b, 0x0304u16.to_be_bytes().to_vec())],
        );
        let mut combined_hs = Vec::new();
        combined_hs.extend_from_slice(&ch_rec[5..]);
        combined_hs.extend_from_slice(&sh_rec[5..]);
        let mut single_rec = vec![0x16, 0x03, 0x03];
        single_rec.extend_from_slice(&(combined_hs.len() as u16).to_be_bytes());
        single_rec.extend_from_slice(&combined_hs);

        let (ch, sh) = parse_tls_handshake_info(&single_rec);
        assert_eq!(ch.and_then(|c| c.sni).as_deref(), Some("multi.test"));
        assert_eq!(sh.and_then(|s| s.selected_version), Some(0x0304));
    }

    #[test]
    fn analyze_tls_summary_records_read_error_for_missing_capture() {
        let mut idx = CaptureIndex {
            path: std::path::PathBuf::from("nonexistent_futilewire_missing_capture_404.pcap"),
            format: crate::model::CaptureFormat::Pcap,
            base_ts_us: 0,
            packets: vec![crate::model::PacketRecord {
                file_offset: 0,
                ts_rel_us: 0,
                caplen: 10,
                origlen: 10,
                stream_id: 0,
                proto_flags: proto::IPV4 | proto::TCP | proto::TLS,
                link_type: 1,
            }],
            dir_b2a: vec![0u8],
            streams: Vec::new(),
            meta: HashMap::new(),
            secrets: Vec::new(),
            stats: crate::model::CaptureStats::default(),
            stream_packets: Vec::new(),
            ts_missing: vec![0u8],
            reassembled_frags: HashMap::new(),
            non_stream_endpoints: HashMap::new(),
            tcp_flags_per_pkt: vec![0u8],
            btsnoop_datalink: 0,
            btsnoop_flags: Vec::new(),
            max_global_bytes: 0,
            capture_identity: None,
        };
        idx.stats.packet_count = 1;
        let summary = analyze_tls_summary(&idx);
        assert_eq!(summary.tls_packets, 1);
        assert!(
            summary
                .notes
                .iter()
                .any(|n| n.contains("无法打开原始抓包文件")),
            "notes={:?}",
            summary.notes
        );
        assert!(
            summary.notes.iter().all(|n| !n.contains("ECH")),
            "must suppress misleading SNI/ECH note when capture open fails: {:?}",
            summary.notes
        );
    }
}
