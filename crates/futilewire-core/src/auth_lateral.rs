//! Pure-Rust authentication event extraction, brute-force aggregation, and lateral movement hints.
//!
//! Security invariant: raw passwords, raw Bearer tokens, raw JWT strings/signatures,
//! raw cookies, and raw Base64 `Authorization: Basic` blobs are NEVER stored in any
//! struct, serialized output, or diagnostic message. Secrets are discarded immediately
//! during extraction.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::http::HttpTransaction;
use crate::model::{CaptureIndex, NO_STREAM, TransportProto, sanitize_terminal_inline};
use crate::protocols;
use crate::reassembly::seq_before;

pub const MAX_AUTH_EVENTS: usize = 16_384;
pub const MAX_AUTH_GROUPS: usize = 4_096;
pub const MAX_LATERAL_SOURCES: usize = 4_096;
pub const MAX_LATERAL_TARGETS: usize = 4_096;
pub const MAX_LATERAL_TARGETS_PER_SOURCE: usize = 256;
pub const MAX_USERNAME_LEN: usize = 128;
pub const MAX_CLAIM_STR_LEN: usize = 128;
pub const MAX_JWT_PART_BYTES: usize = 8 * 1024;
pub const MAX_AUTH_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_STREAM_SCAN_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_OOO_STREAM_SEGMENTS: usize = 4_096;
pub const MAX_LATERAL_PORTS_PER_HINT: usize = 32;
const MAX_LINE_BYTES: usize = 8 * 1024;

pub const LATERAL_PORTS: &[u16] = &[
    22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5985, 5986, 6379,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuthOutcome {
    Attempt,
    Success,
    Failure,
}

impl AuthOutcome {
    pub fn label(self) -> &'static str {
        match self {
            Self::Attempt => "尝试",
            Self::Success => "成功",
            Self::Failure => "失败",
        }
    }
}

/// Safe non-secret subset of decoded JWT header/payload claims.
/// Raw tokens and signatures are discarded at extraction time.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtSafeClaims {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
}

/// One extracted authentication event with all secrets strictly redacted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthEvent {
    pub protocol: String,
    pub auth_scheme: String,
    pub username: String,
    pub outcome: AuthOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt_claims: Option<JwtSafeClaims>,
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_port: u16,
    /// 1-based packet frame number.
    pub frame_number: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_id: Option<u32>,
    pub timestamp_us: i64,
}

/// Aggregated brute-force / credential-stuffing view per `(src, dst, port, protocol, username)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthGroup {
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub protocol: String,
    pub username: String,
    pub attempts: u64,
    pub successes: u64,
    pub failures: u64,
    pub is_bruteforce: bool,
    pub compromised_suspected: bool,
    pub first_frame: u32,
    pub last_frame: u32,
}

/// Internal lateral-movement hint for a source touching >= 3 private hosts on admin/DB/SMB ports.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LateralMovementHint {
    pub src_ip: String,
    pub distinct_target_count: usize,
    pub targets: Vec<String>,
    pub ports: Vec<u16>,
    pub first_frame: u32,
    pub last_frame: u32,
    pub targets_truncated: bool,
}

/// Complete bounded result of [`analyze_auth_lateral`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthLateralReport {
    pub events: Vec<AuthEvent>,
    pub groups: Vec<AuthGroup>,
    pub lateral_hints: Vec<LateralMovementHint>,
    pub total_events: usize,
    pub total_groups: usize,
    pub events_truncated: bool,
    pub groups_truncated: bool,
    pub lateral_truncated: bool,
    pub read_errors: u64,
    pub notes: Vec<String>,
}

fn sanitize_capped(raw: &str, max_chars: usize) -> String {
    let cleaned = sanitize_terminal_inline(raw.trim());
    let mut out = String::new();
    for (i, ch) in cleaned.chars().enumerate() {
        if i >= max_chars {
            break;
        }
        out.push(ch);
    }
    out
}

fn decode_b64_flexible(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_AUTH_HEADER_BYTES {
        return None;
    }
    STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .ok()
}

fn decode_b64url_bounded(part: &str) -> Option<Vec<u8>> {
    if part.is_empty() || part.len() > MAX_JWT_PART_BYTES {
        return None;
    }
    URL_SAFE_NO_PAD
        .decode(part)
        .or_else(|_| URL_SAFE.decode(part))
        .or_else(|_| STANDARD_NO_PAD.decode(part))
        .or_else(|_| STANDARD.decode(part))
        .ok()
}

/// Decode `Authorization: Basic <blob>` and return ONLY the sanitized username before `:`.
/// Password bytes are dropped immediately before returning.
fn extract_basic_username(b64_blob: &str) -> String {
    let Some(decoded) = decode_b64_flexible(b64_blob) else {
        return String::new();
    };
    let Some(idx) = decoded.iter().position(|&b| b == b':') else {
        return String::new();
    };
    let user_bytes = &decoded[..idx];
    let user_str = String::from_utf8_lossy(user_bytes);
    sanitize_capped(&user_str, MAX_USERNAME_LEN)
}

/// Safely decode JWT header+payload JSON and keep ONLY `{alg, sub, iss, exp}`.
/// The signature segment is never decoded, copied, or retained.
fn extract_jwt_safe_claims(token: &str) -> Option<JwtSafeClaims> {
    let trimmed = token.trim();
    let mut parts = trimmed.split('.');
    let header_b64 = parts.next()?;
    let payload_b64 = parts.next()?;
    let _sig_discarded = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let header_bytes = decode_b64url_bounded(header_b64)?;
    let payload_bytes = decode_b64url_bounded(payload_b64)?;
    let header_val: Value = serde_json::from_slice(&header_bytes).ok()?;
    let payload_val: Value = serde_json::from_slice(&payload_bytes).ok()?;
    if !header_val.is_object() || !payload_val.is_object() {
        return None;
    }
    let alg = header_val
        .get("alg")
        .and_then(Value::as_str)
        .map(|s| sanitize_capped(s, 32))
        .filter(|s| !s.is_empty());
    let sub = payload_val
        .get("sub")
        .and_then(|v| match v {
            Value::String(s) => Some(sanitize_capped(s, MAX_CLAIM_STR_LEN)),
            Value::Number(n) => Some(sanitize_capped(&n.to_string(), MAX_CLAIM_STR_LEN)),
            _ => None,
        })
        .filter(|s| !s.is_empty());
    let iss = payload_val
        .get("iss")
        .and_then(Value::as_str)
        .map(|s| sanitize_capped(s, MAX_CLAIM_STR_LEN))
        .filter(|s| !s.is_empty());
    let exp = payload_val.get("exp").and_then(|v| match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        _ => None,
    });
    Some(JwtSafeClaims { alg, sub, iss, exp })
}

fn is_private_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 10
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 169 && o[1] == 254)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_internal_ip(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            // fc00::/7 (ULA) or fe80::/10 (link-local)
            (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

fn ts_for_frame_1b(index: &CaptureIndex, frame_1b: u32) -> i64 {
    let idx = frame_1b.saturating_sub(1) as usize;
    index
        .packets
        .get(idx)
        .map(|r| index.base_ts_us.saturating_add(r.ts_rel_us))
        .unwrap_or(index.base_ts_us)
}

struct EventCollector {
    events: Vec<AuthEvent>,
    total_events: usize,
    truncated: bool,
    stream_scan_truncated: bool,
    cancelled: bool,
}

impl EventCollector {
    fn new() -> Self {
        Self {
            events: Vec::new(),
            total_events: 0,
            truncated: false,
            stream_scan_truncated: false,
            cancelled: false,
        }
    }

    fn at_cap(&self) -> bool {
        self.events.len() >= MAX_AUTH_EVENTS
    }

    fn push(&mut self, ev: AuthEvent) {
        if self.at_cap() {
            self.truncated = true;
            return;
        }
        self.total_events = self.total_events.saturating_add(1);
        self.events.push(ev);
    }
}

fn scan_http_auth(
    index: &CaptureIndex,
    http_txns: &[HttpTransaction],
    out: &mut EventCollector,
    cancel: Option<&AtomicBool>,
) {
    for txn in http_txns {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            out.cancelled = true;
            break;
        }
        if out.at_cap() {
            out.truncated = true;
            break;
        }
        let Some(stream) = index.streams.get(txn.stream_id as usize) else {
            continue;
        };
        if !txn.req_headers.iter().any(|(name, _)| {
            name.eq_ignore_ascii_case("authorization")
                || name.eq_ignore_ascii_case("proxy-authorization")
        }) {
            continue;
        }
        let frame_1b = txn
            .request_frame
            .map(|f| f.saturating_add(1))
            .unwrap_or_else(|| stream.first_pkt.saturating_add(1));
        let ts_us = ts_for_frame_1b(index, frame_1b);
        let outcome = match txn.status {
            Some(401) | Some(403) => AuthOutcome::Failure,
            Some(code) if (200..=399).contains(&code) => AuthOutcome::Success,
            _ => AuthOutcome::Attempt,
        };
        let src_ip = stream.src_ip.to_string();
        let dst_ip = stream.dst_ip.to_string();
        let dst_port = stream.dst_port;

        for (name, value) in &txn.req_headers {
            if !name.eq_ignore_ascii_case("authorization")
                && !name.eq_ignore_ascii_case("proxy-authorization")
            {
                continue;
            }
            let val = value.trim();
            if val.is_empty() {
                continue;
            }
            let bounded = if val.len() > MAX_AUTH_HEADER_BYTES {
                &val[..val.floor_char_boundary(MAX_AUTH_HEADER_BYTES)]
            } else {
                val
            };
            let Some((scheme, rest)) = bounded
                .split_once(char::is_whitespace)
                .map(|(a, b)| (a.trim(), b.trim()))
            else {
                continue;
            };
            if scheme.eq_ignore_ascii_case("basic") {
                let username = extract_basic_username(rest);
                out.push(AuthEvent {
                    protocol: "HTTP".to_string(),
                    auth_scheme: "Basic".to_string(),
                    username,
                    outcome,
                    jwt_claims: None,
                    src_ip: src_ip.clone(),
                    dst_ip: dst_ip.clone(),
                    dst_port,
                    frame_number: frame_1b,
                    stream_id: Some(txn.stream_id),
                    timestamp_us: ts_us,
                });
            } else if scheme.eq_ignore_ascii_case("bearer") {
                let claims = extract_jwt_safe_claims(rest);
                let (auth_scheme, username) = if let Some(ref c) = claims {
                    ("Bearer/JWT".to_string(), c.sub.clone().unwrap_or_default())
                } else {
                    ("Bearer".to_string(), String::new())
                };
                out.push(AuthEvent {
                    protocol: "HTTP".to_string(),
                    auth_scheme,
                    username,
                    outcome,
                    jwt_claims: claims,
                    src_ip: src_ip.clone(),
                    dst_ip: dst_ip.clone(),
                    dst_port,
                    frame_number: frame_1b,
                    stream_id: Some(txn.stream_id),
                    timestamp_us: ts_us,
                });
            } else {
                let clean_scheme = sanitize_capped(scheme, 32);
                out.push(AuthEvent {
                    protocol: "HTTP".to_string(),
                    auth_scheme: clean_scheme,
                    username: String::new(),
                    outcome,
                    jwt_claims: None,
                    src_ip: src_ip.clone(),
                    dst_ip: dst_ip.clone(),
                    dst_port,
                    frame_number: frame_1b,
                    stream_id: Some(txn.stream_id),
                    timestamp_us: ts_us,
                });
            }
            if out.at_cap() {
                out.truncated = true;
                return;
            }
        }
    }
}

fn is_auth_tcp_port(port: u16) -> bool {
    matches!(port, 21 | 23 | 25 | 110 | 143 | 465 | 587 | 3306 | 6379)
}

fn strip_telnet_iac(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == 0xff {
            if i + 1 >= raw.len() {
                break;
            }
            let cmd = raw[i + 1];
            match cmd {
                0xff => {
                    out.push(0xff);
                    i += 2;
                }
                251..=254 => {
                    i = i.saturating_add(3);
                }
                250 => {
                    // Subnegotiation IAC SB ... IAC SE
                    let mut j = i + 2;
                    while j + 1 < raw.len() {
                        if raw[j] == 0xff && raw[j + 1] == 0xf0 {
                            j += 2;
                            break;
                        }
                        j += 1;
                    }
                    i = j.min(raw.len());
                }
                _ => {
                    i = i.saturating_add(2);
                }
            }
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

fn strip_prefix_ascii_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let n = prefix.len();
    let head = s.get(..n)?;
    if head.eq_ignore_ascii_case(prefix) {
        s.get(n..)
    } else {
        None
    }
}

/// Feed complete lines from `chunk` (bounded to `MAX_LINE_BYTES`) into `visit`
/// without allocating a `Vec<String>` or a `String` per valid UTF-8 line.
/// `visit` returns `false` to stop extracting early.
fn for_each_line_bounded<F>(buf: &mut Vec<u8>, chunk: &[u8], mut visit: F)
where
    F: FnMut(&str) -> bool,
{
    for &b in chunk {
        if b == b'\n' {
            let keep_going = if let Ok(s) = std::str::from_utf8(buf) {
                let s = s.strip_suffix('\r').unwrap_or(s);
                visit(s)
            } else {
                let mut s = String::from_utf8_lossy(buf).into_owned();
                if s.ends_with('\r') {
                    s.pop();
                }
                visit(&s)
            };
            buf.clear();
            if !keep_going {
                return;
            }
        } else if buf.len() < MAX_LINE_BYTES {
            buf.push(b);
        }
    }
}

fn parse_imap_login_username(rest: &str) -> String {
    let trimmed = rest.trim_start();
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        let mut user = String::new();
        let mut escaped = false;
        let mut closed = false;
        let mut chars = after_quote.chars();
        for ch in chars.by_ref() {
            if escaped {
                user.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                closed = true;
                break;
            } else {
                user.push(ch);
            }
            if user.chars().count() >= MAX_USERNAME_LEN {
                // Keep scanning for closing quote without appending so unclosed quotes
                // cannot leak the trailing password into `username`.
                for rem in chars.by_ref() {
                    if escaped {
                        escaped = false;
                    } else if rem == '\\' {
                        escaped = true;
                    } else if rem == '"' {
                        closed = true;
                        break;
                    }
                }
                break;
            }
        }
        // Require a properly closed quote followed by whitespace or end-of-line;
        // otherwise discard to prevent leaking the password into `username`.
        if !closed {
            return String::new();
        }
        if let Some(next_ch) = chars.next()
            && !next_ch.is_whitespace()
        {
            return String::new();
        }
        sanitize_capped(&user, MAX_USERNAME_LEN)
    } else {
        let tok = trimmed.split_whitespace().next().unwrap_or("");
        sanitize_capped(tok, MAX_USERNAME_LEN)
    }
}

fn split_inline_args_quotes(s: &str, max_args: usize) -> Vec<String> {
    let mut args = Vec::new();
    let mut chars = s.chars().peekable();
    while args.len() < max_args {
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        let Some(&first) = chars.peek() else {
            break;
        };
        let mut arg = String::new();
        if first == '"' || first == '\'' {
            let Some(quote) = chars.next() else {
                break;
            };
            let mut escaped = false;
            for ch in chars.by_ref() {
                if escaped {
                    arg.push(ch);
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == quote {
                    break;
                } else {
                    arg.push(ch);
                }
            }
        } else {
            while let Some(&ch) = chars.peek() {
                if ch.is_whitespace() {
                    break;
                }
                arg.push(ch);
                chars.next();
            }
        }
        args.push(arg);
    }
    args
}

fn parse_redis_resp_auth_username(payload: &[u8]) -> Option<(bool, String)> {
    // Inline: AUTH ...
    let text = String::from_utf8_lossy(&payload[..payload.len().min(MAX_LINE_BYTES)]);
    if let Some(first_line) = text.lines().next() {
        let trimmed = first_line.trim();
        let parts = split_inline_args_quotes(trimmed, 3);
        if let Some(cmd) = parts.first()
            && cmd.eq_ignore_ascii_case("auth")
        {
            if parts.len() >= 3 {
                // Redis 6 ACL: AUTH <username> <password> (discard password!)
                return Some((true, sanitize_capped(&parts[1], MAX_USERNAME_LEN)));
            }
            // Legacy: AUTH <password> (never retain password!)
            return Some((true, String::new()));
        }
    }

    // RESP Array: *<N>\r\n$<len>\r\nAUTH\r\n...
    if !payload.starts_with(b"*") {
        return None;
    }
    let mut lines = payload.split(|&b| b == b'\n').map(|l| {
        if let Some(stripped) = l.strip_suffix(b"\r") {
            stripped
        } else {
            l
        }
    });
    let head = lines.next()?;
    let count: usize = std::str::from_utf8(&head[1..]).ok()?.trim().parse().ok()?;
    if count < 2 {
        return None;
    }
    let _cmd_len = lines.next()?;
    let cmd = lines.next()?;
    if !cmd.eq_ignore_ascii_case(b"AUTH") {
        return None;
    }
    if count >= 3 {
        let _u_len = lines.next()?;
        let u_bytes = lines.next()?;
        let user = sanitize_capped(&String::from_utf8_lossy(u_bytes), MAX_USERNAME_LEN);
        Some((true, user))
    } else {
        Some((true, String::new()))
    }
}

/// Parse and consume one complete Redis command (RESP array or inline line) from
/// the front of `buf`. Returns `Some((consumed_bytes, Some(username)))` for AUTH,
/// `Some((consumed_bytes, None))` for any complete non-AUTH command, or `None` if
/// the leading command is still incomplete.
fn consume_redis_command(buf: &[u8]) -> Option<(usize, Option<String>)> {
    if buf.is_empty() {
        return None;
    }
    if buf[0] == b'*' {
        let first_nl = buf.iter().position(|&b| b == b'\n')?;
        let head = buf[..first_nl]
            .strip_suffix(b"\r")
            .unwrap_or(&buf[..first_nl]);
        let count: usize = match std::str::from_utf8(&head[1..])
            .ok()
            .and_then(|s| s.trim().parse().ok())
        {
            Some(c) if c <= 64 => c,
            _ => return Some((first_nl + 1, None)),
        };
        let mut pos = first_nl + 1;
        let mut args: Vec<&[u8]> = Vec::with_capacity(count.min(4));
        for idx in 0..count {
            if pos >= buf.len() {
                return None;
            }
            if buf[pos] != b'$' {
                // Malformed RESP array element: discard up to next newline.
                let nl = buf[pos..].iter().position(|&b| b == b'\n')?;
                return Some((pos + nl + 1, None));
            }
            let len_nl = buf[pos..].iter().position(|&b| b == b'\n')?;
            let len_line = buf[pos + 1..pos + len_nl]
                .strip_suffix(b"\r")
                .unwrap_or(&buf[pos + 1..pos + len_nl]);
            let blen: isize = std::str::from_utf8(len_line).ok()?.trim().parse().ok()?;
            pos += len_nl + 1;
            if blen < 0 {
                if idx < 2 {
                    args.push(&[]);
                }
                continue;
            }
            let ulen = blen as usize;
            if ulen > MAX_LINE_BYTES {
                return Some((buf.len(), None));
            }
            // Require `<ulen>` bytes plus `\r\n` or `\n`.
            let after_data = pos.checked_add(ulen)?;
            if after_data >= buf.len() {
                return None;
            }
            let term_len = if buf.get(after_data..after_data + 2) == Some(b"\r\n") {
                2
            } else if buf.get(after_data) == Some(&b'\n') {
                1
            } else {
                return None;
            };
            if idx < 2 {
                args.push(&buf[pos..after_data]);
            }
            pos = after_data + term_len;
        }
        let auth_user = if count >= 2
            && args
                .first()
                .is_some_and(|cmd| cmd.eq_ignore_ascii_case(b"AUTH"))
        {
            if count >= 3 {
                let u = args.get(1).copied().unwrap_or(&[]);
                Some(sanitize_capped(
                    &String::from_utf8_lossy(u),
                    MAX_USERNAME_LEN,
                ))
            } else {
                Some(String::new())
            }
        } else {
            None
        };
        Some((pos, auth_user))
    } else {
        let nl = buf.iter().position(|&b| b == b'\n')?;
        let line = buf[..nl].strip_suffix(b"\r").unwrap_or(&buf[..nl]);
        let auth_user = parse_redis_resp_auth_username(line).map(|(_, u)| u);
        Some((nl + 1, auth_user))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TelnetState {
    Idle,
    ExpectUser,
    ExpectPass,
    AwaitResult,
}

struct RawAuthSeg {
    arrival_idx: usize,
    seq: Option<u32>,
    frame_1b: u32,
    ts_us: i64,
    payload: Vec<u8>,
}

struct OrderedAuthSeg {
    run_order: usize,
    seq_order: usize,
    is_c2s: bool,
    frame_1b: u32,
    ts_us: i64,
    payload: Vec<u8>,
}

/// Reorder one direction's TCP segments in wrapping sequence order while trimming
/// duplicate/overlapping retransmissions and preserving bounded memory.
fn reorder_direction_segments(mut segs: Vec<RawAuthSeg>, is_c2s: bool) -> Vec<OrderedAuthSeg> {
    if segs.is_empty() {
        return Vec::new();
    }
    let all_have_seq = segs.iter().all(|s| s.seq.is_some());
    if !all_have_seq {
        return segs
            .into_iter()
            .enumerate()
            .map(|(seq_order, s)| OrderedAuthSeg {
                run_order: s.arrival_idx,
                seq_order,
                is_c2s,
                frame_1b: s.frame_1b,
                ts_us: s.ts_us,
                payload: s.payload,
            })
            .collect();
    }

    let base = segs[0].seq.unwrap_or(0);
    segs.sort_by(|a, b| {
        let da = a.seq.unwrap_or(0).wrapping_sub(base) as i32;
        let db = b.seq.unwrap_or(0).wrapping_sub(base) as i32;
        da.cmp(&db)
            .then_with(|| b.payload.len().cmp(&a.payload.len()))
            .then_with(|| a.arrival_idx.cmp(&b.arrival_idx))
    });

    let mut trimmed: Vec<(usize, u32, u32, u32, i64, Vec<u8>)> = Vec::with_capacity(segs.len());
    let mut next_expected: Option<u32> = None;
    for seg in segs {
        let seq = seg.seq.unwrap_or(0);
        if let Some(exp) = next_expected {
            let end = seq.wrapping_add(seg.payload.len() as u32);
            if !seq_before(exp, end) {
                // Entire segment is a duplicate or already covered retransmission.
                continue;
            }
            if seq_before(seq, exp) {
                let skip = exp.wrapping_sub(seq) as usize;
                if skip >= seg.payload.len() {
                    continue;
                }
                let sliced = seg.payload[skip..].to_vec();
                next_expected = Some(exp.wrapping_add(sliced.len() as u32));
                trimmed.push((seg.arrival_idx, exp, seg.frame_1b, 0, seg.ts_us, sliced));
                continue;
            }
        }
        next_expected = Some(seq.wrapping_add(seg.payload.len() as u32));
        trimmed.push((
            seg.arrival_idx,
            seq,
            seg.frame_1b,
            0,
            seg.ts_us,
            seg.payload,
        ));
    }

    // Propagate minimum arrival_idx backwards across contiguous byte runs so an
    // out-of-order prefix segment (`USER `) stays ordered before a later reply (`530`).
    if !trimmed.is_empty() {
        let last_idx = trimmed.len() - 1;
        let mut run_min = trimmed[last_idx].0;
        let mut next_run_seq = trimmed[last_idx].1;
        trimmed[last_idx].3 = run_min as u32;
        for idx in (0..last_idx).rev() {
            let end = trimmed[idx].1.wrapping_add(trimmed[idx].5.len() as u32);
            if end == next_run_seq {
                run_min = run_min.min(trimmed[idx].0);
            } else {
                run_min = trimmed[idx].0;
            }
            trimmed[idx].3 = run_min as u32;
            next_run_seq = trimmed[idx].1;
        }
    }

    trimmed
        .into_iter()
        .enumerate()
        .map(
            |(seq_order, (_, _, frame_1b, run_ord, ts_us, payload))| OrderedAuthSeg {
                run_order: run_ord as usize,
                seq_order,
                is_c2s,
                frame_1b,
                ts_us,
                payload,
            },
        )
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn scan_auth_tcp_stream(
    index: &CaptureIndex,
    file: &mut File,
    scratch: &mut Vec<u8>,
    sid: u32,
    service_port: u16,
    client_is_a: bool,
    out: &mut EventCollector,
    read_errors: &mut u64,
    cancel: Option<&AtomicBool>,
) {
    if out.at_cap() {
        out.truncated = true;
        return;
    }
    let Some(stream) = index.streams.get(sid as usize) else {
        return;
    };
    let (src_ip, dst_ip) = if client_is_a {
        (stream.src_ip.to_string(), stream.dst_ip.to_string())
    } else {
        (stream.dst_ip.to_string(), stream.src_ip.to_string())
    };
    let protocol = match service_port {
        21 => "FTP",
        23 => "Telnet",
        25 | 465 | 587 => "SMTP",
        110 => "POP3",
        143 => "IMAP",
        3306 => "MySQL",
        6379 => "Redis",
        _ => return,
    };

    let mut c2s_raw: Vec<RawAuthSeg> = Vec::new();
    let mut s2c_raw: Vec<RawAuthSeg> = Vec::new();
    let mut total_bytes: usize = 0;

    let pkt_list = index.packets_for_stream(sid);
    for (i, &pkt_idx_u32) in pkt_list.iter().enumerate() {
        if (i & 0x3f) == 0 && cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            out.cancelled = true;
            return;
        }
        if c2s_raw.len().saturating_add(s2c_raw.len()) >= MAX_OOO_STREAM_SEGMENTS {
            out.stream_scan_truncated = true;
            break;
        }
        let pkt_idx = pkt_idx_u32 as usize;
        let Some(rec) = index.packets.get(pkt_idx) else {
            continue;
        };
        if index
            .read_packet_bytes_into(file, pkt_idx, scratch)
            .is_err()
        {
            *read_errors = read_errors.saturating_add(1);
            continue;
        }
        let normalized = index.normalize_btsnoop_bytes(pkt_idx, rec, scratch.as_slice());
        let mut parsed = protocols::parse_packet(normalized.as_ref(), rec.link_type);
        if let Some((proto_num, full)) = index.reassembled_frags.get(&pkt_idx_u32) {
            protocols::reparse_reassembled(&mut parsed, *proto_num, full);
        }
        if parsed.transport != Some(TransportProto::Tcp) {
            continue;
        }
        let payload: &[u8] = if let Some((_, full)) = index.reassembled_frags.get(&pkt_idx_u32) {
            let start = parsed.l4_payload_offset.min(full.len());
            let end = start.saturating_add(parsed.l4_payload_len).min(full.len());
            &full[start..end]
        } else {
            parsed.l4_payload(normalized.as_ref())
        };
        if payload.is_empty() {
            continue;
        }
        total_bytes = total_bytes.saturating_add(payload.len());
        if total_bytes > MAX_STREAM_SCAN_BYTES {
            out.stream_scan_truncated = true;
            break;
        }

        let is_b2a = index.packet_is_b2a_fast(pkt_idx);
        let is_c2s = if client_is_a { !is_b2a } else { is_b2a };
        let frame_1b = pkt_idx_u32.saturating_add(1);
        let ts_us = index.base_ts_us.saturating_add(rec.ts_rel_us);

        let seg = RawAuthSeg {
            arrival_idx: i,
            seq: parsed.tcp_seq,
            frame_1b,
            ts_us,
            payload: payload.to_vec(),
        };
        if is_c2s {
            c2s_raw.push(seg);
        } else {
            s2c_raw.push(seg);
        }
    }

    if out.cancelled || out.at_cap() {
        if out.at_cap() {
            out.truncated = true;
        }
        return;
    }

    let c2s_ord = reorder_direction_segments(c2s_raw, true);
    let s2c_ord = reorder_direction_segments(s2c_raw, false);
    let mut merged: Vec<OrderedAuthSeg> = Vec::with_capacity(c2s_ord.len() + s2c_ord.len());
    merged.extend(c2s_ord);
    merged.extend(s2c_ord);
    merged.sort_by(|a, b| {
        a.run_order
            .cmp(&b.run_order)
            .then_with(|| b.is_c2s.cmp(&a.is_c2s))
            .then_with(|| a.seq_order.cmp(&b.seq_order))
    });

    let mut c2s_buf: Vec<u8> = Vec::new();
    let mut s2c_buf: Vec<u8> = Vec::new();

    let mut pending_user: Option<(String, String, u32, i64)> = None;
    let mut imap_pending: BTreeMap<String, (String, u32, i64)> = BTreeMap::new();
    let mut telnet_state = TelnetState::Idle;
    let mut telnet_user = String::new();
    let mut telnet_frame = stream.first_pkt.saturating_add(1);
    let mut telnet_ts = ts_for_frame_1b(index, telnet_frame);
    let mut pop3_saw_pass = false;
    let mut smtp_scheme: Option<(String, u32, i64)> = None;
    let mut redis_pending: Option<(String, u32, i64)> = None;
    let mut mysql_user: Option<(String, u32, i64)> = None;
    let mut mysql_emitted = false;

    for seg in merged {
        if out.at_cap() {
            out.truncated = true;
            return;
        }
        if out.cancelled {
            return;
        }
        let is_c2s = seg.is_c2s;
        let frame_1b = seg.frame_1b;
        let ts_us = seg.ts_us;
        let payload = seg.payload.as_slice();

        match service_port {
            21 => {
                if is_c2s {
                    for_each_line_bounded(&mut c2s_buf, payload, |line| {
                        if out.at_cap() {
                            return false;
                        }
                        let t = line.trim();
                        if let Some(after_user) = strip_prefix_ascii_ci(t, "USER ") {
                            if let Some((u, sch, f, ts)) = pending_user.take() {
                                out.push(AuthEvent {
                                    protocol: protocol.to_string(),
                                    auth_scheme: sch,
                                    username: u,
                                    outcome: AuthOutcome::Attempt,
                                    jwt_claims: None,
                                    src_ip: src_ip.clone(),
                                    dst_ip: dst_ip.clone(),
                                    dst_port: service_port,
                                    frame_number: f,
                                    stream_id: Some(sid),
                                    timestamp_us: ts,
                                });
                            }
                            pending_user = Some((
                                sanitize_capped(after_user, MAX_USERNAME_LEN),
                                "USER/PASS".to_string(),
                                frame_1b,
                                ts_us,
                            ));
                        }
                        // PASS line is intentionally discarded without storing!
                        true
                    });
                } else {
                    for_each_line_bounded(&mut s2c_buf, payload, |line| {
                        if out.at_cap() {
                            return false;
                        }
                        let t = line.trim();
                        if t.starts_with("230 ") || t == "230" {
                            let (u, f, ts) = pending_user
                                .take()
                                .map(|(u, _, f, ts)| (u, f, ts))
                                .unwrap_or((String::new(), frame_1b, ts_us));
                            out.push(AuthEvent {
                                protocol: protocol.to_string(),
                                auth_scheme: "USER/PASS".to_string(),
                                username: u,
                                outcome: AuthOutcome::Success,
                                jwt_claims: None,
                                src_ip: src_ip.clone(),
                                dst_ip: dst_ip.clone(),
                                dst_port: service_port,
                                frame_number: f,
                                stream_id: Some(sid),
                                timestamp_us: ts,
                            });
                        } else if t.starts_with("530 ") || t == "530" {
                            let (u, f, ts) = pending_user
                                .take()
                                .map(|(u, _, f, ts)| (u, f, ts))
                                .unwrap_or((String::new(), frame_1b, ts_us));
                            out.push(AuthEvent {
                                protocol: protocol.to_string(),
                                auth_scheme: "USER/PASS".to_string(),
                                username: u,
                                outcome: AuthOutcome::Failure,
                                jwt_claims: None,
                                src_ip: src_ip.clone(),
                                dst_ip: dst_ip.clone(),
                                dst_port: service_port,
                                frame_number: f,
                                stream_id: Some(sid),
                                timestamp_us: ts,
                            });
                        }
                        true
                    });
                }
            }
            25 | 465 | 587 => {
                if is_c2s {
                    for_each_line_bounded(&mut c2s_buf, payload, |line| {
                        if out.at_cap() {
                            return false;
                        }
                        let t = line.trim();
                        if let Some(after_auth) = strip_prefix_ascii_ci(t, "AUTH ") {
                            let mech = after_auth.split_whitespace().next().unwrap_or("AUTH");
                            let clean = sanitize_capped(&mech.to_ascii_uppercase(), 32);
                            let scheme = format!("AUTH {clean}");
                            if let Some((prev_sch, f, ts)) =
                                smtp_scheme.replace((scheme, frame_1b, ts_us))
                            {
                                out.push(AuthEvent {
                                    protocol: protocol.to_string(),
                                    auth_scheme: prev_sch,
                                    username: String::new(),
                                    outcome: AuthOutcome::Attempt,
                                    jwt_claims: None,
                                    src_ip: src_ip.clone(),
                                    dst_ip: dst_ip.clone(),
                                    dst_port: service_port,
                                    frame_number: f,
                                    stream_id: Some(sid),
                                    timestamp_us: ts,
                                });
                            }
                        }
                        // Never decode or retain SMTP AUTH PLAIN/LOGIN base64 payloads!
                        true
                    });
                } else {
                    for_each_line_bounded(&mut s2c_buf, payload, |line| {
                        if out.at_cap() {
                            return false;
                        }
                        let t = line.trim();
                        if t.starts_with("235 ") || t == "235" {
                            let (sch, f, ts) = smtp_scheme
                                .take()
                                .unwrap_or_else(|| ("AUTH".to_string(), frame_1b, ts_us));
                            out.push(AuthEvent {
                                protocol: protocol.to_string(),
                                auth_scheme: sch,
                                username: String::new(),
                                outcome: AuthOutcome::Success,
                                jwt_claims: None,
                                src_ip: src_ip.clone(),
                                dst_ip: dst_ip.clone(),
                                dst_port: service_port,
                                frame_number: f,
                                stream_id: Some(sid),
                                timestamp_us: ts,
                            });
                        } else if t.starts_with("535 ") || t == "535" {
                            let (sch, f, ts) = smtp_scheme
                                .take()
                                .unwrap_or_else(|| ("AUTH".to_string(), frame_1b, ts_us));
                            out.push(AuthEvent {
                                protocol: protocol.to_string(),
                                auth_scheme: sch,
                                username: String::new(),
                                outcome: AuthOutcome::Failure,
                                jwt_claims: None,
                                src_ip: src_ip.clone(),
                                dst_ip: dst_ip.clone(),
                                dst_port: service_port,
                                frame_number: f,
                                stream_id: Some(sid),
                                timestamp_us: ts,
                            });
                        }
                        true
                    });
                }
            }
            110 => {
                if is_c2s {
                    for_each_line_bounded(&mut c2s_buf, payload, |line| {
                        if out.at_cap() {
                            return false;
                        }
                        let t = line.trim();
                        if let Some(after_user) = strip_prefix_ascii_ci(t, "USER ") {
                            pending_user = Some((
                                sanitize_capped(after_user, MAX_USERNAME_LEN),
                                "USER/PASS".to_string(),
                                frame_1b,
                                ts_us,
                            ));
                            pop3_saw_pass = false;
                        } else if t.eq_ignore_ascii_case("PASS")
                            || strip_prefix_ascii_ci(t, "PASS ").is_some()
                        {
                            // Discard password immediately; only record that PASS was attempted.
                            pop3_saw_pass = true;
                        }
                        true
                    });
                } else {
                    for_each_line_bounded(&mut s2c_buf, payload, |line| {
                        if out.at_cap() {
                            return false;
                        }
                        let t = line.trim();
                        if pop3_saw_pass && t.starts_with("+OK") {
                            pop3_saw_pass = false;
                            let (u, f, ts) = pending_user
                                .take()
                                .map(|(u, _, f, ts)| (u, f, ts))
                                .unwrap_or((String::new(), frame_1b, ts_us));
                            out.push(AuthEvent {
                                protocol: protocol.to_string(),
                                auth_scheme: "USER/PASS".to_string(),
                                username: u,
                                outcome: AuthOutcome::Success,
                                jwt_claims: None,
                                src_ip: src_ip.clone(),
                                dst_ip: dst_ip.clone(),
                                dst_port: service_port,
                                frame_number: f,
                                stream_id: Some(sid),
                                timestamp_us: ts,
                            });
                        } else if (pop3_saw_pass || pending_user.is_some()) && t.starts_with("-ERR")
                        {
                            pop3_saw_pass = false;
                            let (u, f, ts) = pending_user
                                .take()
                                .map(|(u, _, f, ts)| (u, f, ts))
                                .unwrap_or((String::new(), frame_1b, ts_us));
                            out.push(AuthEvent {
                                protocol: protocol.to_string(),
                                auth_scheme: "USER/PASS".to_string(),
                                username: u,
                                outcome: AuthOutcome::Failure,
                                jwt_claims: None,
                                src_ip: src_ip.clone(),
                                dst_ip: dst_ip.clone(),
                                dst_port: service_port,
                                frame_number: f,
                                stream_id: Some(sid),
                                timestamp_us: ts,
                            });
                        }
                        true
                    });
                }
            }
            143 => {
                if is_c2s {
                    for_each_line_bounded(&mut c2s_buf, payload, |line| {
                        if out.at_cap() {
                            return false;
                        }
                        let t = line.trim();
                        let Some((tag, rest)) = t.split_once(char::is_whitespace) else {
                            return true;
                        };
                        let rest = rest.trim_start();
                        if let Some(after_login) = strip_prefix_ascii_ci(rest, "LOGIN ") {
                            let user = parse_imap_login_username(after_login);
                            let clean_tag = sanitize_capped(tag, 32);
                            if imap_pending.len() < 64 {
                                imap_pending.insert(clean_tag, (user, frame_1b, ts_us));
                            }
                            // Remainder (password) is dropped immediately!
                        }
                        true
                    });
                } else {
                    for_each_line_bounded(&mut s2c_buf, payload, |line| {
                        if out.at_cap() {
                            return false;
                        }
                        let t = line.trim();
                        let Some((tag, rest)) = t.split_once(char::is_whitespace) else {
                            return true;
                        };
                        let clean_tag = sanitize_capped(tag, 32);
                        let Some((user, f, ts)) = imap_pending.remove(&clean_tag) else {
                            return true;
                        };
                        let status = rest.split_whitespace().next().unwrap_or("");
                        let outcome = if status.eq_ignore_ascii_case("OK") {
                            AuthOutcome::Success
                        } else if status.eq_ignore_ascii_case("NO")
                            || status.eq_ignore_ascii_case("BAD")
                        {
                            AuthOutcome::Failure
                        } else {
                            AuthOutcome::Attempt
                        };
                        out.push(AuthEvent {
                            protocol: protocol.to_string(),
                            auth_scheme: "LOGIN".to_string(),
                            username: user,
                            outcome,
                            jwt_claims: None,
                            src_ip: src_ip.clone(),
                            dst_ip: dst_ip.clone(),
                            dst_port: service_port,
                            frame_number: f,
                            stream_id: Some(sid),
                            timestamp_us: ts,
                        });
                        true
                    });
                }
            }
            23 => {
                let stripped = strip_telnet_iac(payload);
                if stripped.is_empty() {
                    continue;
                }
                if !is_c2s {
                    let s = String::from_utf8_lossy(&stripped);
                    let lower = s.to_ascii_lowercase();
                    let mut matched_result = false;
                    if telnet_state == TelnetState::AwaitResult {
                        if lower.contains("login incorrect")
                            || lower.contains("authentication failed")
                            || lower.contains("access denied")
                            || lower.contains("invalid")
                            || lower.contains("failed")
                        {
                            out.push(AuthEvent {
                                protocol: protocol.to_string(),
                                auth_scheme: "Prompt".to_string(),
                                username: std::mem::take(&mut telnet_user),
                                outcome: AuthOutcome::Failure,
                                jwt_claims: None,
                                src_ip: src_ip.clone(),
                                dst_ip: dst_ip.clone(),
                                dst_port: service_port,
                                frame_number: telnet_frame,
                                stream_id: Some(sid),
                                timestamp_us: telnet_ts,
                            });
                            telnet_state = TelnetState::Idle;
                            matched_result = true;
                        } else if lower.contains("welcome")
                            || lower.contains("last login")
                            || s.trim_end().ends_with('$')
                            || s.trim_end().ends_with('#')
                            || s.trim_end().ends_with('>')
                        {
                            out.push(AuthEvent {
                                protocol: protocol.to_string(),
                                auth_scheme: "Prompt".to_string(),
                                username: std::mem::take(&mut telnet_user),
                                outcome: AuthOutcome::Success,
                                jwt_claims: None,
                                src_ip: src_ip.clone(),
                                dst_ip: dst_ip.clone(),
                                dst_port: service_port,
                                frame_number: telnet_frame,
                                stream_id: Some(sid),
                                timestamp_us: telnet_ts,
                            });
                            telnet_state = TelnetState::Idle;
                            matched_result = true;
                        }
                    }
                    if !matched_result
                        && ((lower.contains("login:") && !lower.contains("last login:"))
                            || lower.contains("username:"))
                    {
                        telnet_state = TelnetState::ExpectUser;
                        c2s_buf.clear();
                    } else if !matched_result && lower.contains("password:") {
                        telnet_state = TelnetState::ExpectPass;
                        c2s_buf.clear();
                    }
                } else {
                    for_each_line_bounded(&mut c2s_buf, &stripped, |line| {
                        if out.at_cap() {
                            return false;
                        }
                        match telnet_state {
                            TelnetState::ExpectUser => {
                                let u = sanitize_capped(line, MAX_USERNAME_LEN);
                                if !u.is_empty() {
                                    telnet_user = u;
                                    telnet_frame = frame_1b;
                                    telnet_ts = ts_us;
                                    telnet_state = TelnetState::Idle;
                                }
                            }
                            TelnetState::ExpectPass => {
                                // Strictly discard Telnet password input!
                                telnet_state = TelnetState::AwaitResult;
                            }
                            _ => {}
                        }
                        true
                    });
                }
            }
            3306 => {
                // Accumulate MySQL packets across TCP segments in bounded buffers (<= 8 KiB).
                const MAX_BIN_AUTH_BUF: usize = 8192;
                let buf = if is_c2s { &mut c2s_buf } else { &mut s2c_buf };
                if buf.len() < MAX_BIN_AUTH_BUF {
                    let take = payload.len().min(MAX_BIN_AUTH_BUF - buf.len());
                    buf.extend_from_slice(&payload[..take]);
                }
                while buf.len() >= 4 {
                    let pkt_len =
                        (buf[0] as usize) | ((buf[1] as usize) << 8) | ((buf[2] as usize) << 16);
                    let seq_id = buf[3];
                    let total = 4usize.saturating_add(pkt_len);
                    if total > MAX_BIN_AUTH_BUF {
                        // Even when a HandshakeResponse41 carries large connection attributes
                        // exceeding 8 KiB, still extract the username from the accumulated prefix.
                        let prefix_body = &buf[4..];
                        if is_c2s
                            && !mysql_emitted
                            && mysql_user.is_none()
                            && seq_id == 1
                            && prefix_body.len() >= 33
                            && pkt_len >= 33
                            && prefix_body[9..32].iter().all(|&b| b == 0)
                            && let Some(end) = prefix_body[32..].iter().position(|&b| b == 0)
                        {
                            let user = sanitize_capped(
                                &String::from_utf8_lossy(&prefix_body[32..32 + end]),
                                MAX_USERNAME_LEN,
                            );
                            mysql_user = Some((user, frame_1b, ts_us));
                        }
                        buf.clear();
                        break;
                    }
                    if buf.len() < total {
                        break;
                    }
                    let body = &buf[4..total];
                    if is_c2s
                        && !mysql_emitted
                        && mysql_user.is_none()
                        && seq_id == 1
                        && body.len() >= 33
                        && pkt_len >= 33
                        && body[9..32].iter().all(|&b| b == 0)
                    {
                        // Handshake Response v4.1: skip cap(4) + max_pkt(4) + charset(1) + reserved(23) = 32
                        let rest = &body[32..];
                        if let Some(end) = rest.iter().position(|&b| b == 0) {
                            let user = sanitize_capped(
                                &String::from_utf8_lossy(&rest[..end]),
                                MAX_USERNAME_LEN,
                            );
                            mysql_user = Some((user, frame_1b, ts_us));
                            // All auth-response bytes after NUL are discarded!
                        }
                    } else if !is_c2s
                        && seq_id == 2
                        && !body.is_empty()
                        && !mysql_emitted
                        && let Some((u, f, ts)) = mysql_user.take()
                    {
                        let outcome = match body[0] {
                            0x00 => AuthOutcome::Success,
                            0xff => AuthOutcome::Failure,
                            _ => AuthOutcome::Attempt,
                        };
                        out.push(AuthEvent {
                            protocol: protocol.to_string(),
                            auth_scheme: "Handshake-v4.1".to_string(),
                            username: u,
                            outcome,
                            jwt_claims: None,
                            src_ip: src_ip.clone(),
                            dst_ip: dst_ip.clone(),
                            dst_port: service_port,
                            frame_number: f,
                            stream_id: Some(sid),
                            timestamp_us: ts,
                        });
                        mysql_emitted = true;
                    }
                    buf.drain(..total);
                }
            }
            6379 => {
                const MAX_REDIS_AUTH_BUF: usize = 8192;
                if is_c2s {
                    if c2s_buf.len() < MAX_REDIS_AUTH_BUF {
                        let take = payload.len().min(MAX_REDIS_AUTH_BUF - c2s_buf.len());
                        c2s_buf.extend_from_slice(&payload[..take]);
                    }
                    while let Some((consumed, auth_user)) = consume_redis_command(&c2s_buf) {
                        if consumed == 0 {
                            break;
                        }
                        c2s_buf.drain(..consumed.min(c2s_buf.len()));
                        if let Some(user) = auth_user
                            && let Some((prev_u, f, ts)) =
                                redis_pending.replace((user, frame_1b, ts_us))
                        {
                            out.push(AuthEvent {
                                protocol: protocol.to_string(),
                                auth_scheme: "AUTH".to_string(),
                                username: prev_u,
                                outcome: AuthOutcome::Attempt,
                                jwt_claims: None,
                                src_ip: src_ip.clone(),
                                dst_ip: dst_ip.clone(),
                                dst_port: service_port,
                                frame_number: f,
                                stream_id: Some(sid),
                                timestamp_us: ts,
                            });
                        }
                    }
                    if c2s_buf.len() >= MAX_REDIS_AUTH_BUF {
                        c2s_buf.clear();
                    }
                } else {
                    for_each_line_bounded(&mut s2c_buf, payload, |line| {
                        if out.at_cap() || redis_pending.is_none() {
                            return false;
                        }
                        let t = line.trim();
                        if t == "+OK" {
                            if let Some((u, f, ts)) = redis_pending.take() {
                                out.push(AuthEvent {
                                    protocol: protocol.to_string(),
                                    auth_scheme: "AUTH".to_string(),
                                    username: u,
                                    outcome: AuthOutcome::Success,
                                    jwt_claims: None,
                                    src_ip: src_ip.clone(),
                                    dst_ip: dst_ip.clone(),
                                    dst_port: service_port,
                                    frame_number: f,
                                    stream_id: Some(sid),
                                    timestamp_us: ts,
                                });
                            }
                        } else if (t.starts_with("-ERR")
                            || t.starts_with("-WRONGPASS")
                            || t.starts_with("-NOPASS"))
                            && let Some((u, f, ts)) = redis_pending.take()
                        {
                            out.push(AuthEvent {
                                protocol: protocol.to_string(),
                                auth_scheme: "AUTH".to_string(),
                                username: u,
                                outcome: AuthOutcome::Failure,
                                jwt_claims: None,
                                src_ip: src_ip.clone(),
                                dst_ip: dst_ip.clone(),
                                dst_port: service_port,
                                frame_number: f,
                                stream_id: Some(sid),
                                timestamp_us: ts,
                            });
                        }
                        true
                    });
                }
            }
            _ => {}
        }
    }

    if out.at_cap() {
        out.truncated = true;
        return;
    }
    // Flush unresolved attempts cleanly so brute-force without replies still aggregates.
    if let Some((u, sch, f, ts)) = pending_user.take() {
        out.push(AuthEvent {
            protocol: protocol.to_string(),
            auth_scheme: sch,
            username: u,
            outcome: AuthOutcome::Attempt,
            jwt_claims: None,
            src_ip: src_ip.clone(),
            dst_ip: dst_ip.clone(),
            dst_port: service_port,
            frame_number: f,
            stream_id: Some(sid),
            timestamp_us: ts,
        });
    }
    for (_, (u, f, ts)) in imap_pending {
        out.push(AuthEvent {
            protocol: protocol.to_string(),
            auth_scheme: "LOGIN".to_string(),
            username: u,
            outcome: AuthOutcome::Attempt,
            jwt_claims: None,
            src_ip: src_ip.clone(),
            dst_ip: dst_ip.clone(),
            dst_port: service_port,
            frame_number: f,
            stream_id: Some(sid),
            timestamp_us: ts,
        });
    }
    if telnet_state == TelnetState::AwaitResult {
        out.push(AuthEvent {
            protocol: protocol.to_string(),
            auth_scheme: "Prompt".to_string(),
            username: telnet_user,
            outcome: AuthOutcome::Attempt,
            jwt_claims: None,
            src_ip: src_ip.clone(),
            dst_ip: dst_ip.clone(),
            dst_port: service_port,
            frame_number: telnet_frame,
            stream_id: Some(sid),
            timestamp_us: telnet_ts,
        });
    }
    if let Some((sch, f, ts)) = smtp_scheme.take() {
        out.push(AuthEvent {
            protocol: protocol.to_string(),
            auth_scheme: sch,
            username: String::new(),
            outcome: AuthOutcome::Attempt,
            jwt_claims: None,
            src_ip: src_ip.clone(),
            dst_ip: dst_ip.clone(),
            dst_port: service_port,
            frame_number: f,
            stream_id: Some(sid),
            timestamp_us: ts,
        });
    }
    if let Some((u, f, ts)) = redis_pending.take() {
        out.push(AuthEvent {
            protocol: protocol.to_string(),
            auth_scheme: "AUTH".to_string(),
            username: u,
            outcome: AuthOutcome::Attempt,
            jwt_claims: None,
            src_ip: src_ip.clone(),
            dst_ip: dst_ip.clone(),
            dst_port: service_port,
            frame_number: f,
            stream_id: Some(sid),
            timestamp_us: ts,
        });
    }
    if let Some((u, f, ts)) = mysql_user.take() {
        out.push(AuthEvent {
            protocol: protocol.to_string(),
            auth_scheme: "Handshake-v4.1".to_string(),
            username: u,
            outcome: AuthOutcome::Attempt,
            jwt_claims: None,
            src_ip,
            dst_ip,
            dst_port: service_port,
            frame_number: f,
            stream_id: Some(sid),
            timestamp_us: ts,
        });
    }
}

fn aggregate_auth_groups(events: &[AuthEvent]) -> (Vec<AuthGroup>, usize, bool) {
    type GroupKey = (String, String, u16, String, String);
    let mut map: HashMap<GroupKey, AuthGroup> = HashMap::new();
    let mut total_groups = 0usize;
    let mut truncated = false;

    for ev in events {
        let key = (
            ev.src_ip.clone(),
            ev.dst_ip.clone(),
            ev.dst_port,
            ev.protocol.clone(),
            ev.username.clone(),
        );
        if let Some(g) = map.get_mut(&key) {
            g.attempts = g.attempts.saturating_add(1);
            match ev.outcome {
                AuthOutcome::Success => g.successes = g.successes.saturating_add(1),
                AuthOutcome::Failure => g.failures = g.failures.saturating_add(1),
                AuthOutcome::Attempt => {}
            }
            if ev.frame_number < g.first_frame || g.first_frame == 0 {
                g.first_frame = ev.frame_number;
            }
            if ev.frame_number > g.last_frame {
                g.last_frame = ev.frame_number;
            }
            g.is_bruteforce = g.failures >= 5 || g.attempts >= 10;
            g.compromised_suspected = g.failures >= 5 && g.successes >= 1;
        } else {
            total_groups = total_groups.saturating_add(1);
            if map.len() >= MAX_AUTH_GROUPS {
                truncated = true;
                continue;
            }
            let (successes, failures) = match ev.outcome {
                AuthOutcome::Success => (1, 0),
                AuthOutcome::Failure => (0, 1),
                AuthOutcome::Attempt => (0, 0),
            };
            map.insert(
                key,
                AuthGroup {
                    src_ip: ev.src_ip.clone(),
                    dst_ip: ev.dst_ip.clone(),
                    dst_port: ev.dst_port,
                    protocol: ev.protocol.clone(),
                    username: ev.username.clone(),
                    attempts: 1,
                    successes,
                    failures,
                    is_bruteforce: failures >= 5,
                    compromised_suspected: false,
                    first_frame: ev.frame_number,
                    last_frame: ev.frame_number,
                },
            );
        }
    }

    let mut groups: Vec<AuthGroup> = map.into_values().collect();
    groups.sort_by(|a, b| {
        b.compromised_suspected
            .cmp(&a.compromised_suspected)
            .then_with(|| b.is_bruteforce.cmp(&a.is_bruteforce))
            .then_with(|| b.failures.cmp(&a.failures))
            .then_with(|| b.attempts.cmp(&a.attempts))
            .then_with(|| a.first_frame.cmp(&b.first_frame))
    });
    (groups, total_groups, truncated)
}

fn detect_lateral_movement(index: &CaptureIndex) -> (Vec<LateralMovementHint>, bool) {
    struct SrcAccum {
        targets: BTreeSet<IpAddr>,
        ports: BTreeSet<u16>,
        first_frame: u32,
        last_frame: u32,
        targets_truncated: bool,
    }
    let mut map: HashMap<IpAddr, SrcAccum> = HashMap::new();
    let mut total_target_pairs = 0usize;
    let mut truncated = false;

    for s in &index.streams {
        if s.src_ip == s.dst_ip {
            continue;
        }
        if !is_private_internal_ip(s.src_ip) || !is_private_internal_ip(s.dst_ip) {
            continue;
        }
        let (client_ip, target_ip, svc_port) = if LATERAL_PORTS.contains(&s.dst_port) {
            (s.src_ip, s.dst_ip, s.dst_port)
        } else if LATERAL_PORTS.contains(&s.src_port) {
            (s.dst_ip, s.src_ip, s.src_port)
        } else {
            continue;
        };
        let f_start = s.first_pkt.saturating_add(1);
        let f_end = s.last_pkt.saturating_add(1);
        if !map.contains_key(&client_ip) && map.len() >= MAX_LATERAL_SOURCES {
            truncated = true;
            continue;
        }
        let entry = map.entry(client_ip).or_insert_with(|| SrcAccum {
            targets: BTreeSet::new(),
            ports: BTreeSet::new(),
            first_frame: f_start,
            last_frame: f_end,
            targets_truncated: false,
        });
        if f_start < entry.first_frame {
            entry.first_frame = f_start;
        }
        if f_end > entry.last_frame {
            entry.last_frame = f_end;
        }
        if !entry.targets.contains(&target_ip) {
            if entry.targets.len() >= MAX_LATERAL_TARGETS_PER_SOURCE
                || total_target_pairs >= MAX_LATERAL_TARGETS
            {
                // Per-source or global cap reached: mark truncation without
                // letting a single source monopolize the global target budget.
                entry.targets_truncated = true;
                truncated = true;
            } else {
                entry.targets.insert(target_ip);
                total_target_pairs += 1;
            }
        }
        if entry.ports.len() < MAX_LATERAL_PORTS_PER_HINT {
            entry.ports.insert(svc_port);
        }
    }

    let mut hints: Vec<LateralMovementHint> = map
        .into_iter()
        .filter(|(_, acc)| acc.targets.len() >= 3)
        .map(|(src, acc)| {
            let distinct_target_count = acc.targets.len();
            let targets_truncated = acc.targets_truncated || distinct_target_count > 64;
            LateralMovementHint {
                src_ip: src.to_string(),
                distinct_target_count,
                targets: acc
                    .targets
                    .into_iter()
                    .take(64)
                    .map(|ip| ip.to_string())
                    .collect(),
                ports: acc.ports.into_iter().collect(),
                first_frame: acc.first_frame,
                last_frame: acc.last_frame,
                targets_truncated,
            }
        })
        .collect();
    hints.sort_by(|a, b| {
        b.distinct_target_count
            .cmp(&a.distinct_target_count)
            .then_with(|| a.src_ip.cmp(&b.src_ip))
    });
    (hints, truncated)
}

/// Analyze authentication events, brute-force / suspected-compromise groups,
/// and internal lateral movement hints using strictly bounded streaming reads.
pub fn analyze_auth_lateral(
    index: &CaptureIndex,
    http_txns: &[HttpTransaction],
    cancel: Option<&AtomicBool>,
) -> AuthLateralReport {
    let mut collector = EventCollector::new();
    let mut read_errors = 0u64;
    let mut notes = Vec::new();

    // 1. HTTP Basic / Bearer / JWT auth headers
    scan_http_auth(index, http_txns, &mut collector, cancel);

    // 2. Non-HTTP plaintext/binary TCP auth streams via a single read-only file handle
    // and a reusable packet scratch buffer.
    let has_auth_stream = index.streams.iter().any(|s| {
        s.proto == TransportProto::Tcp
            && (is_auth_tcp_port(s.dst_port) || is_auth_tcp_port(s.src_port))
    });
    if has_auth_stream && !collector.at_cap() && !collector.cancelled {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            collector.cancelled = true;
        } else {
            match index.open_verified_capture_file() {
                Ok(mut file) => {
                    let mut scratch = Vec::new();
                    for s in &index.streams {
                        if collector.at_cap() {
                            collector.truncated = true;
                            break;
                        }
                        if collector.cancelled {
                            break;
                        }
                        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                            collector.cancelled = true;
                            break;
                        }
                        if s.proto != TransportProto::Tcp {
                            continue;
                        }
                        let (svc_port, client_is_a) = if is_auth_tcp_port(s.dst_port) {
                            (s.dst_port, true)
                        } else if is_auth_tcp_port(s.src_port) {
                            (s.src_port, false)
                        } else {
                            continue;
                        };
                        scan_auth_tcp_stream(
                            index,
                            &mut file,
                            &mut scratch,
                            s.id,
                            svc_port,
                            client_is_a,
                            &mut collector,
                            &mut read_errors,
                            cancel,
                        );
                        if collector.cancelled {
                            break;
                        }
                    }
                }
                Err(_) => {
                    read_errors = read_errors.saturating_add(1);
                    notes.push("无法只读打开抓包文件以扫描 TCP 认证流。".to_string());
                }
            }
        }
    }

    // Ignore trailing NO_STREAM checks (defensive note only)
    let _ = NO_STREAM;

    let (groups, total_groups, groups_truncated) = aggregate_auth_groups(&collector.events);
    let (lateral_hints, lateral_truncated) = detect_lateral_movement(index);

    if collector.cancelled && !notes.iter().any(|n| n.contains("分析已取消")) {
        notes.push("分析已取消，返回部分结果。".to_string());
    }
    if collector.truncated {
        notes.push(format!(
            "认证事件达到上限 {MAX_AUTH_EVENTS}，部分后续事件未保留明细。"
        ));
    }
    if collector.stream_scan_truncated {
        notes.push(format!(
            "部分 TCP 认证流达到扫描段数/字节上限（{MAX_OOO_STREAM_SEGMENTS} 段 / {MAX_STREAM_SCAN_BYTES} B），已截断。"
        ));
    }
    let any_events_truncated =
        collector.truncated || collector.stream_scan_truncated || collector.cancelled;
    if groups_truncated {
        notes.push(format!(
            "认证聚合组达到上限 {MAX_AUTH_GROUPS}，部分新组已截断。"
        ));
    }
    if lateral_truncated {
        notes.push(format!(
            "横向移动源达到上限 {MAX_LATERAL_SOURCES} 或目标对达到上限 {MAX_LATERAL_TARGETS}（每源上限 {MAX_LATERAL_TARGETS_PER_SOURCE}），部分源或目标未计入。"
        ));
    }
    if read_errors > 0 {
        notes.push(format!(
            "流式读取过程中发生 {read_errors} 次 I/O 读取错误。"
        ));
    }

    AuthLateralReport {
        events: collector.events,
        groups,
        lateral_hints,
        total_events: collector.total_events,
        total_groups,
        events_truncated: any_events_truncated,
        groups_truncated,
        lateral_truncated,
        read_errors,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ReassemblyConfig;
    use crate::model::{CaptureFormat, CaptureStats, PacketRecord, StreamSummary, proto};
    use crate::reader::index_capture;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempPcap(PathBuf);

    impl TempPcap {
        fn write_frames(tag: &str, frames: &[Vec<u8>]) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "futilewire_auth_test_{tag}_{}_{}",
                std::process::id(),
                TMP_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).expect("mkdir");
            let path = dir.join("sample.pcap");
            let mut buf = Vec::new();
            buf.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
            buf.extend_from_slice(&2u16.to_le_bytes());
            buf.extend_from_slice(&4u16.to_le_bytes());
            buf.extend_from_slice(&0i32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&65535u32.to_le_bytes());
            buf.extend_from_slice(&1u32.to_le_bytes());
            for (i, f) in frames.iter().enumerate() {
                buf.extend_from_slice(&(1_700_000_000u32 + i as u32).to_le_bytes());
                buf.extend_from_slice(&0u32.to_le_bytes());
                buf.extend_from_slice(&(f.len() as u32).to_le_bytes());
                buf.extend_from_slice(&(f.len() as u32).to_le_bytes());
                buf.extend_from_slice(f);
            }
            std::fs::write(&path, buf).expect("write pcap");
            Self(path)
        }
    }

    impl Drop for TempPcap {
        fn drop(&mut self) {
            if let Some(p) = self.0.parent() {
                let _ = std::fs::remove_dir_all(p);
            }
        }
    }

    fn eth_ip_tcp(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        let total_len = (40 + payload.len()) as u16;
        f.extend_from_slice(&[0x45, 0x00]);
        f.extend_from_slice(&total_len.to_be_bytes());
        f.extend_from_slice(&[0, 1, 0x40, 0, 64, 6, 0, 0]);
        f.extend_from_slice(&src);
        f.extend_from_slice(&dst);
        f.extend_from_slice(&sport.to_be_bytes());
        f.extend_from_slice(&dport.to_be_bytes());
        f.extend_from_slice(&seq.to_be_bytes());
        f.extend_from_slice(&0u32.to_be_bytes());
        f.extend_from_slice(&[0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
        f.extend_from_slice(payload);
        f
    }

    fn mk_dummy_index(streams: Vec<StreamSummary>) -> CaptureIndex {
        let pkt_count = streams.len();
        let packets: Vec<PacketRecord> = streams
            .iter()
            .enumerate()
            .map(|(i, s)| PacketRecord {
                file_offset: 0,
                ts_rel_us: i as i64 * 1000,
                caplen: 100,
                origlen: 100,
                stream_id: s.id,
                proto_flags: proto::IPV4 | proto::TCP | proto::HTTP,
                link_type: 1,
            })
            .collect();
        CaptureIndex {
            path: PathBuf::from("nonexistent_dummy.pcap"),
            format: CaptureFormat::Pcap,
            base_ts_us: 0,
            dir_b2a: vec![0u8; pkt_count.div_ceil(8)],
            stream_packets: (0..pkt_count).map(|i| vec![i as u32]).collect(),
            ts_missing: vec![0u8; pkt_count.div_ceil(8)],
            reassembled_frags: HashMap::new(),
            non_stream_endpoints: HashMap::new(),
            tcp_flags_per_pkt: vec![0u8; pkt_count],
            btsnoop_datalink: 0,
            btsnoop_flags: Vec::new(),
            max_global_bytes: 16 * 1024 * 1024,
            capture_identity: None,
            packets,
            meta: HashMap::new(),
            streams,
            secrets: Vec::new(),
            stats: CaptureStats::default(),
        }
    }

    #[test]
    fn http_basic_and_jwt_redact_secrets_strictly() {
        let secret_pass = "SuperSecretPass_9988";
        let basic_b64 = STANDARD.encode(format!("alice:{secret_pass}"));
        let jwt_header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let jwt_payload =
            URL_SAFE_NO_PAD.encode(r#"{"sub":"bob","iss":"idp.example.test","exp":1800000000}"#);
        let jwt_sig = "UltraSecretSignatureSegmentXYZ";
        let jwt_token = format!("{jwt_header}.{jwt_payload}.{jwt_sig}");

        let s = StreamSummary {
            id: 0,
            proto_stream_ord: 0,
            proto: TransportProto::Tcp,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)),
            src_port: 50000,
            dst_port: 80,
            packet_count: 2,
            bytes_a2b: 100,
            bytes_b2a: 100,
            first_pkt: 0,
            last_pkt: 0,
            truncated: false,
            app_proto: Some("HTTP".to_string()),
        };
        let index = mk_dummy_index(vec![s]);
        let txns = vec![
            HttpTransaction {
                stream_id: 0,
                status: Some(401),
                req_headers: vec![("Authorization".to_string(), format!("Basic {basic_b64}"))],
                request_frame: Some(0),
                ..Default::default()
            },
            HttpTransaction {
                stream_id: 0,
                status: Some(200),
                req_headers: vec![("Authorization".to_string(), format!("Bearer {jwt_token}"))],
                request_frame: Some(0),
                ..Default::default()
            },
        ];

        let report = analyze_auth_lateral(&index, &txns, None);
        assert_eq!(report.events.len(), 2);
        assert_eq!(report.events[0].username, "alice");
        assert_eq!(report.events[0].auth_scheme, "Basic");
        assert_eq!(report.events[0].outcome, AuthOutcome::Failure);

        assert_eq!(report.events[1].username, "bob");
        assert_eq!(report.events[1].auth_scheme, "Bearer/JWT");
        assert_eq!(report.events[1].outcome, AuthOutcome::Success);
        let claims = report.events[1].jwt_claims.as_ref().expect("jwt claims");
        assert_eq!(claims.alg.as_deref(), Some("HS256"));
        assert_eq!(claims.sub.as_deref(), Some("bob"));
        assert_eq!(claims.iss.as_deref(), Some("idp.example.test"));
        assert_eq!(claims.exp, Some(1800000000));

        let json = serde_json::to_string(&report).expect("serialize");
        assert!(!json.contains(secret_pass), "raw password leaked!");
        assert!(!json.contains(&basic_b64), "raw Basic blob leaked!");
        assert!(!json.contains(jwt_sig), "JWT signature leaked!");
        assert!(!json.contains(&jwt_token), "raw JWT leaked!");
    }

    #[test]
    fn ftp_smtp_pop3_imap_telnet_mysql_redis_extract_and_aggregate() {
        let client = [10, 1, 1, 2];
        let server = [10, 1, 1, 50];
        let mut frames = Vec::new();

        // FTP: 5 failures + 1 success => bruteforce & compromised_suspected
        let mut cseq = 1u32;
        let mut sseq = 1u32;
        for _ in 0..5 {
            let u = b"USER admin\r\n";
            frames.push(eth_ip_tcp(client, server, 41000, 21, cseq, u));
            cseq += u.len() as u32;
            let p = b"PASS FtpSecretPass123\r\n";
            frames.push(eth_ip_tcp(client, server, 41000, 21, cseq, p));
            cseq += p.len() as u32;
            let r = b"530 Login incorrect\r\n";
            frames.push(eth_ip_tcp(server, client, 21, 41000, sseq, r));
            sseq += r.len() as u32;
        }
        let u = b"USER admin\r\n";
        frames.push(eth_ip_tcp(client, server, 41000, 21, cseq, u));
        cseq += u.len() as u32;
        let p = b"PASS FtpGoodPass456\r\n";
        frames.push(eth_ip_tcp(client, server, 41000, 21, cseq, p));
        let r = b"230 Login successful\r\n";
        frames.push(eth_ip_tcp(server, client, 21, 41000, sseq, r));

        // SMTP
        let s1 = b"AUTH LOGIN\r\n";
        frames.push(eth_ip_tcp(client, server, 41001, 587, 1, s1));
        frames.push(eth_ip_tcp(
            client,
            server,
            41001,
            587,
            13,
            b"U210cFNlY3JldA==\r\n",
        ));
        frames.push(eth_ip_tcp(
            server,
            client,
            587,
            41001,
            1,
            b"535 Auth failed\r\n",
        ));

        // POP3
        frames.push(eth_ip_tcp(
            client,
            server,
            41002,
            110,
            1,
            b"USER popuser\r\n",
        ));
        frames.push(eth_ip_tcp(
            client,
            server,
            41002,
            110,
            15,
            b"PASS PopSecret9\r\n",
        ));
        frames.push(eth_ip_tcp(
            server,
            client,
            110,
            41002,
            1,
            b"+OK Welcome\r\n",
        ));
        // POP3 non-PASS prefixes must not set pop3_saw_pass
        frames.push(eth_ip_tcp(
            client,
            server,
            41009,
            110,
            1,
            b"PASSWORD nope\r\nPASSWD\r\n",
        ));
        frames.push(eth_ip_tcp(
            server,
            client,
            110,
            41009,
            1,
            b"+OK Welcome\r\n",
        ));

        // IMAP
        frames.push(eth_ip_tcp(
            client,
            server,
            41003,
            143,
            1,
            b"a001 LOGIN \"imapuser\" \"ImapSecret8\"\r\n",
        ));
        frames.push(eth_ip_tcp(
            server,
            client,
            143,
            41003,
            1,
            b"a001 NO Failed\r\n",
        ));

        // Telnet
        frames.push(eth_ip_tcp(server, client, 23, 41004, 1, b"login: "));
        frames.push(eth_ip_tcp(client, server, 41004, 23, 1, b"root\r\n"));
        frames.push(eth_ip_tcp(server, client, 23, 41004, 8, b"Password: "));
        frames.push(eth_ip_tcp(
            client,
            server,
            41004,
            23,
            7,
            b"TelnetSecret7\r\n",
        ));
        frames.push(eth_ip_tcp(
            server,
            client,
            23,
            41004,
            18,
            b"Login incorrect\r\n",
        ));

        // MySQL v4.1 Handshake Response (seq=1) + ERR (seq=2)
        let mut mysql_body = vec![0u8; 32];
        mysql_body.extend_from_slice(b"dbadmin\0");
        mysql_body.extend_from_slice(b"MySqlSecretHash6");
        let mut mysql_pkt = Vec::new();
        let mlen = mysql_body.len() as u32;
        mysql_pkt.extend_from_slice(&[
            (mlen & 0xff) as u8,
            ((mlen >> 8) & 0xff) as u8,
            ((mlen >> 16) & 0xff) as u8,
            1u8,
        ]);
        mysql_pkt.extend_from_slice(&mysql_body);
        frames.push(eth_ip_tcp(client, server, 41005, 3306, 1, &mysql_pkt));
        let mysql_err = [3u8, 0, 0, 2, 0xff, 0x15, 0x04];
        frames.push(eth_ip_tcp(server, client, 3306, 41005, 1, &mysql_err));

        // Redis RESP3 ACL AUTH + -WRONGPASS
        let redis_auth = b"*3\r\n$4\r\nAUTH\r\n$5\r\nopsid\r\n$11\r\nRedisPass55\r\n";
        frames.push(eth_ip_tcp(client, server, 41006, 6379, 1, redis_auth));
        frames.push(eth_ip_tcp(
            server,
            client,
            6379,
            41006,
            1,
            b"-WRONGPASS invalid\r\n",
        ));

        let pcap = TempPcap::write_frames("all_protos", &frames);
        let index = index_capture(&pcap.0, &ReassemblyConfig::default(), |_| {}).expect("index");
        let report = analyze_auth_lateral(&index, &[], None);

        let ftp_group = report
            .groups
            .iter()
            .find(|g| g.protocol == "FTP" && g.username == "admin")
            .expect("ftp group");
        assert_eq!(ftp_group.failures, 5);
        assert_eq!(ftp_group.successes, 1);
        assert!(ftp_group.is_bruteforce);
        assert!(ftp_group.compromised_suspected);

        assert!(
            report
                .events
                .iter()
                .any(|e| e.protocol == "SMTP" && e.outcome == AuthOutcome::Failure)
        );
        assert!(report.events.iter().any(|e| e.protocol == "POP3"
            && e.username == "popuser"
            && e.outcome == AuthOutcome::Success));
        assert_eq!(
            report
                .events
                .iter()
                .filter(|e| e.protocol == "POP3")
                .count(),
            1
        );
        assert!(report.events.iter().any(|e| e.protocol == "IMAP"
            && e.username == "imapuser"
            && e.outcome == AuthOutcome::Failure));
        assert!(report.events.iter().any(|e| e.protocol == "Telnet"
            && e.username == "root"
            && e.outcome == AuthOutcome::Failure));
        assert!(report.events.iter().any(|e| e.protocol == "MySQL"
            && e.username == "dbadmin"
            && e.outcome == AuthOutcome::Failure));
        assert!(report.events.iter().any(|e| e.protocol == "Redis"
            && e.username == "opsid"
            && e.outcome == AuthOutcome::Failure));

        let json = serde_json::to_string(&report).expect("json");
        for secret in [
            "FtpSecretPass123",
            "FtpGoodPass456",
            "U210cFNlY3JldA==",
            "PopSecret9",
            "ImapSecret8",
            "TelnetSecret7",
            "MySqlSecretHash6",
            "RedisPass55",
        ] {
            assert!(!json.contains(secret), "secret leaked: {secret}");
        }
    }

    #[test]
    fn lateral_movement_detects_three_private_hosts() {
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99));
        let mk_stream = |id: u32, last_octet: u8, dport: u16| StreamSummary {
            id,
            proto_stream_ord: id,
            proto: TransportProto::Tcp,
            src_ip: src,
            dst_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, last_octet)),
            src_port: 50000 + id as u16,
            dst_port: dport,
            packet_count: 2,
            bytes_a2b: 100,
            bytes_b2a: 100,
            first_pkt: id,
            last_pkt: id,
            truncated: false,
            app_proto: None,
        };
        let index = mk_dummy_index(vec![
            mk_stream(0, 10, 445),
            mk_stream(1, 11, 22),
            mk_stream(2, 12, 3389),
            // Public IP must not be counted
            StreamSummary {
                id: 3,
                dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                ..mk_stream(3, 13, 22)
            },
        ]);
        let report = analyze_auth_lateral(&index, &[], None);
        assert_eq!(report.lateral_hints.len(), 1);
        assert_eq!(report.lateral_hints[0].src_ip, "10.0.0.99");
        assert_eq!(report.lateral_hints[0].distinct_target_count, 3);
        assert_eq!(report.lateral_hints[0].ports, vec![22, 445, 3389]);
    }

    #[test]
    fn malformed_jwt_and_basic_never_panic() {
        assert!(extract_jwt_safe_claims("not-a-jwt").is_none());
        assert!(extract_jwt_safe_claims("a.b.c.d").is_none());
        assert!(extract_jwt_safe_claims("!!!.???.sig").is_none());
        assert_eq!(extract_basic_username("!!!invalid!!!"), "");
        assert_eq!(extract_basic_username(&STANDARD.encode("justsecret")), "");
        assert_eq!(
            extract_basic_username(&STANDARD.encode("alice:secret")),
            "alice"
        );
    }

    #[test]
    fn redis_inline_auth_quote_aware_no_secret_leak() {
        assert_eq!(
            parse_redis_resp_auth_username(b"AUTH \"my secret pass\"\r\n"),
            Some((true, String::new()))
        );
        assert_eq!(
            parse_redis_resp_auth_username(b"AUTH 'my secret pass'\r\n"),
            Some((true, String::new()))
        );
        assert_eq!(
            parse_redis_resp_auth_username(b"AUTH \"my \\\"quoted\\\" pass\"\r\n"),
            Some((true, String::new()))
        );
        assert_eq!(
            parse_redis_resp_auth_username(b"AUTH \"ops\" \"my secret\"\r\n"),
            Some((true, "ops".to_string()))
        );
        assert_eq!(
            parse_redis_resp_auth_username(b"AUTH 'ops' 'my secret'\r\n"),
            Some((true, "ops".to_string()))
        );
    }

    #[test]
    fn telnet_last_login_banner_does_not_capture_next_command() {
        let client = [10, 0, 0, 10];
        let server = [10, 0, 0, 20];
        let frames = vec![
            eth_ip_tcp(server, client, 23, 42000, 1, b"login: "),
            eth_ip_tcp(client, server, 42000, 23, 1, b"opsuser\r\n"),
            eth_ip_tcp(server, client, 23, 42000, 8, b"Password: "),
            eth_ip_tcp(client, server, 42000, 23, 10, b"SecretPw!\r\n"),
            eth_ip_tcp(
                server,
                client,
                23,
                42000,
                18,
                b"Last login: Mon Jan  1 00:00:00\r\n$ ",
            ),
            eth_ip_tcp(client, server, 42000, 23, 21, b"whoami\r\n"),
            eth_ip_tcp(
                server,
                client,
                23,
                42000,
                55,
                b"Last login: Tue Jan  2\r\n$ ",
            ),
            eth_ip_tcp(client, server, 42000, 23, 29, b"id\r\n"),
            eth_ip_tcp(server, client, 23, 42000, 82, b"opsuser\r\n$ "),
        ];
        let pcap = TempPcap::write_frames("telnet_last_login", &frames);
        let index = index_capture(&pcap.0, &ReassemblyConfig::default(), |_| {}).expect("index");
        let report = analyze_auth_lateral(&index, &[], None);
        assert_eq!(report.events.len(), 1);
        assert_eq!(report.events[0].username, "opsuser");
        assert_eq!(report.events[0].outcome, AuthOutcome::Success);
    }

    #[test]
    fn mysql_rejects_bad_reserved_missing_nul_and_post_emitted_seq1() {
        let client = [10, 0, 0, 10];
        let server = [10, 0, 0, 20];
        let mk_mysql = |seq_id: u8, body: &[u8]| -> Vec<u8> {
            let mlen = body.len() as u32;
            let mut pkt = vec![
                (mlen & 0xff) as u8,
                ((mlen >> 8) & 0xff) as u8,
                ((mlen >> 16) & 0xff) as u8,
                seq_id,
            ];
            pkt.extend_from_slice(body);
            pkt
        };

        // 1) Non-zero reserved byte must be rejected
        let mut bad_reserved = vec![0u8; 32];
        bad_reserved[15] = 0x42;
        bad_reserved.extend_from_slice(b"badres\0pw");

        // 2) Missing NUL terminator must be rejected
        let mut no_nul = vec![0u8; 32];
        no_nul.extend_from_slice(b"unterminateduser");

        // 3) Valid handshake response + OK
        let mut good = vec![0u8; 32];
        good.extend_from_slice(b"validuser\0hash");

        // 4) Post-emitted seq_id == 1 on same stream must be ignored
        let mut late_seq1 = vec![0u8; 32];
        late_seq1.extend_from_slice(b"lateuser\0hash");

        let frames = vec![
            eth_ip_tcp(client, server, 43000, 3306, 1, &mk_mysql(1, &bad_reserved)),
            eth_ip_tcp(client, server, 43000, 3306, 100, &mk_mysql(1, &no_nul)),
            eth_ip_tcp(client, server, 43000, 3306, 200, &mk_mysql(1, &good)),
            eth_ip_tcp(server, client, 3306, 43000, 1, &mk_mysql(2, &[0x00, 0, 0])),
            eth_ip_tcp(client, server, 43000, 3306, 300, &mk_mysql(1, &late_seq1)),
        ];
        let pcap = TempPcap::write_frames("mysql_validation", &frames);
        let index = index_capture(&pcap.0, &ReassemblyConfig::default(), |_| {}).expect("index");
        let report = analyze_auth_lateral(&index, &[], None);
        assert_eq!(report.events.len(), 1);
        assert_eq!(report.events[0].username, "validuser");
        assert_eq!(report.events[0].outcome, AuthOutcome::Success);
    }

    #[test]
    fn lateral_movement_handles_ipv4_mapped_v6_excludes_external_and_marks_truncated() {
        // IPv4-mapped IPv6 internal source -> 3 private IPv4-mapped targets
        let mapped_src: IpAddr = "::ffff:10.1.2.3".parse().unwrap();
        let mapped_dst = |o: u8| -> IpAddr { format!("::ffff:192.168.5.{o}").parse().unwrap() };
        let ext_src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));

        let mk_stream = |id: u32, src: IpAddr, dst: IpAddr, dport: u16| StreamSummary {
            id,
            proto_stream_ord: id,
            proto: TransportProto::Tcp,
            src_ip: src,
            dst_ip: dst,
            src_port: 50000 + (id % 1000) as u16,
            dst_port: dport,
            packet_count: 2,
            bytes_a2b: 100,
            bytes_b2a: 100,
            first_pkt: id,
            last_pkt: id,
            truncated: false,
            app_proto: None,
        };

        let mut streams = vec![
            mk_stream(0, mapped_src, mapped_dst(1), 22),
            mk_stream(1, mapped_src, mapped_dst(2), 445),
            mk_stream(2, mapped_src, mapped_dst(3), 3389),
            // External scanner must NOT be reported as internal lateral movement
            mk_stream(3, ext_src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 22),
            mk_stream(4, ext_src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 22),
            mk_stream(5, ext_src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)), 22),
        ];

        // Source touching 65 distinct private targets -> targets_truncated == true
        let wide_src = IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40));
        for i in 0u8..65 {
            streams.push(mk_stream(
                6 + i as u32,
                wide_src,
                IpAddr::V4(Ipv4Addr::new(10, 99, 0, i + 1)),
                445,
            ));
        }

        let index = mk_dummy_index(streams);
        let report = analyze_auth_lateral(&index, &[], None);
        assert_eq!(report.lateral_hints.len(), 2);
        assert!(
            report
                .lateral_hints
                .iter()
                .all(|h| h.src_ip != "198.51.100.42")
        );
        let mapped_hint = report
            .lateral_hints
            .iter()
            .find(|h| h.src_ip == "::ffff:10.1.2.3")
            .expect("mapped v6 hint");
        assert_eq!(mapped_hint.distinct_target_count, 3);
        assert!(!mapped_hint.targets_truncated);

        let wide_hint = report
            .lateral_hints
            .iter()
            .find(|h| h.src_ip == "10.20.30.40")
            .expect("wide hint");
        assert_eq!(wide_hint.distinct_target_count, 65);
        assert_eq!(wide_hint.targets.len(), 64);
        assert!(wide_hint.targets_truncated);
    }

    #[test]
    fn auth_events_and_groups_enforce_bounds() {
        let s = StreamSummary {
            id: 0,
            proto_stream_ord: 0,
            proto: TransportProto::Tcp,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 50000,
            dst_port: 80,
            packet_count: 1,
            bytes_a2b: 100,
            bytes_b2a: 100,
            first_pkt: 0,
            last_pkt: 0,
            truncated: false,
            app_proto: Some("HTTP".to_string()),
        };
        let index = mk_dummy_index(vec![s]);
        let txns: Vec<HttpTransaction> = (0..(MAX_AUTH_EVENTS + 50))
            .map(|i| HttpTransaction {
                stream_id: 0,
                status: Some(401),
                req_headers: vec![(
                    "Authorization".to_string(),
                    format!("Basic {}", STANDARD.encode(format!("u{i}:p"))),
                )],
                request_frame: Some(0),
                ..Default::default()
            })
            .collect();
        let report = analyze_auth_lateral(&index, &txns, None);
        assert_eq!(report.events.len(), MAX_AUTH_EVENTS);
        assert!(report.events_truncated);
        assert_eq!(report.groups.len(), MAX_AUTH_GROUPS);
        assert!(report.groups_truncated);
        assert_eq!(report.total_events, MAX_AUTH_EVENTS);
        assert!(report.total_groups > MAX_AUTH_GROUPS);
    }

    #[test]
    fn non_ascii_and_binary_payloads_on_auth_ports_never_panic() {
        let client = [10, 2, 0, 1];
        let server = [10, 2, 0, 2];
        let ports: &[u16] = &[21, 25, 465, 110, 143, 23, 6379];
        let payloads: &[&[u8]] = &[
            b"\xff\xff\r\n",
            b"\xff\xfe\r\n",
            b"a\xff\xff\r\n",
            "中文\r\n".as_bytes(),
            "a中文\r\n".as_bytes(),
            "ab中文\r\n".as_bytes(),
        ];

        let mut frames = Vec::new();
        let mut sport = 44000u16;
        for &port in ports {
            for &payload in payloads {
                frames.push(eth_ip_tcp(client, server, sport, port, 1, payload));
                sport = sport.wrapping_add(1);
                if port == 143 {
                    let mut tagged = b"t1 ".to_vec();
                    tagged.extend_from_slice(payload);
                    frames.push(eth_ip_tcp(client, server, sport, port, 1, &tagged));
                    sport = sport.wrapping_add(1);
                }
            }
        }

        let pcap = TempPcap::write_frames("non_ascii_utf8_boundary", &frames);
        let index = index_capture(&pcap.0, &ReassemblyConfig::default(), |_| {}).expect("index");
        let report = analyze_auth_lateral(&index, &[], None);
        assert_eq!(report.read_errors, 0);
        assert_eq!(report.events.len(), 0);
        assert!(strip_prefix_ascii_ci("中文", "USER ").is_none());
        assert!(strip_prefix_ascii_ci("a中文", "PASS").is_none());
        assert!(strip_prefix_ascii_ci("ab中文", "LOGIN ").is_none());
        assert_eq!(strip_prefix_ascii_ci("user alice", "USER "), Some("alice"));
    }

    #[test]
    fn reassembles_out_of_order_tcp_auth_without_leaking_secrets() {
        let client = [10, 8, 0, 1];
        let server = [10, 8, 0, 2];
        let secret = "SuperSecretPass_DoNotStore";
        // Out-of-order split FTP USER command: second half arrives BEFORE first half,
        // plus duplicate retransmission and interleaved 530 failure before the missing prefix.
        let frames = vec![
            eth_ip_tcp(client, server, 51000, 21, 1005, b"alice\r\n"),
            eth_ip_tcp(server, client, 21, 51000, 2000, b"530 Login incorrect\r\n"),
            eth_ip_tcp(client, server, 51000, 21, 1000, b"USER "),
            // Duplicate retransmission of USER prefix
            eth_ip_tcp(client, server, 51000, 21, 1000, b"USER "),
            // PASS line arrives out-of-order before reply — secret must NEVER appear in output
            eth_ip_tcp(
                client,
                server,
                51000,
                21,
                1012,
                format!("PASS {secret}\r\n").as_bytes(),
            ),
            // Second attempt succeeding out-of-order
            eth_ip_tcp(client, server, 51000, 21, 1055, b"alice\r\n"),
            eth_ip_tcp(client, server, 51000, 21, 1050, b"USER "),
            eth_ip_tcp(server, client, 21, 51000, 2021, b"230 Login successful\r\n"),
        ];

        let pcap = TempPcap::write_frames("ooo_ftp_auth", &frames);
        let index = index_capture(&pcap.0, &ReassemblyConfig::default(), |_| {}).expect("index");
        let report = analyze_auth_lateral(&index, &[], None);
        assert_eq!(report.read_errors, 0);
        assert_eq!(report.events.len(), 2);
        assert_eq!(report.events[0].protocol, "FTP");
        assert_eq!(report.events[0].username, "alice");
        assert_eq!(report.events[0].outcome, AuthOutcome::Failure);
        assert_eq!(report.events[1].username, "alice");
        assert_eq!(report.events[1].outcome, AuthOutcome::Success);

        let json = serde_json::to_string(&report).expect("serialize");
        assert!(!json.contains(secret), "secret leaked in report: {json}");
    }

    #[test]
    fn reorder_direction_segments_never_panics_on_wide_seq_span() {
        let segs = vec![
            RawAuthSeg {
                arrival_idx: 0,
                seq: Some(0),
                frame_1b: 1,
                ts_us: 0,
                payload: b"a".to_vec(),
            },
            RawAuthSeg {
                arrival_idx: 1,
                seq: Some(0x6000_0000),
                frame_1b: 2,
                ts_us: 1,
                payload: b"b".to_vec(),
            },
            RawAuthSeg {
                arrival_idx: 2,
                seq: Some(0xC000_0000),
                frame_1b: 3,
                ts_us: 2,
                payload: b"c".to_vec(),
            },
        ];
        let ordered = reorder_direction_segments(segs, true);
        assert_eq!(ordered.len(), 3);
    }

    #[test]
    fn imap_unclosed_quote_never_leaks_password() {
        assert_eq!(parse_imap_login_username("\"alice\" SecretPass"), "alice");
        assert_eq!(parse_imap_login_username("\"alice SecretPass"), "");
        assert_eq!(parse_imap_login_username("\"alice\"extra SecretPass"), "");
    }
}
