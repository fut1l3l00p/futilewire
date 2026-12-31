//! Pure-Rust RFC 6455 WebSocket upgrade detection, frame parsing, and fragmented
//! message reassembly with strict memory and count bounds.

use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::http::find_subslice;
use crate::model::{
    CaptureIndex, StreamSummary, TransportProto, proto, sanitize_terminal_inline,
    sanitize_terminal_text,
};

/// Maximum WebSocket sessions retained in one report.
pub const MAX_WS_SESSIONS: usize = 256;
/// Maximum messages retained per WebSocket session.
pub const MAX_WS_MESSAGES_PER_SESSION: usize = 512;
/// Maximum total messages retained across all sessions.
pub const MAX_WS_TOTAL_MESSAGES: usize = 2048;
/// Maximum decoded payload bytes retained for one WebSocket message (1 MiB).
pub const MAX_WS_MESSAGE_BYTES: usize = 1024 * 1024;
/// Maximum total decoded payload bytes retained across all sessions (16 MiB).
pub const MAX_WS_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Maximum UTF-8 bytes kept in `text_preview`.
pub const MAX_WS_PREVIEW_BYTES: usize = 2048;
/// Maximum raw bytes kept in `hex_preview`.
pub const MAX_WS_HEX_PREVIEW_BYTES: usize = 256;
/// Minimum payload prefix that must be unmasked for text/hex previews.
const WS_PREVIEW_UNMASK_BYTES: usize = if MAX_WS_PREVIEW_BYTES > MAX_WS_HEX_PREVIEW_BYTES {
    MAX_WS_PREVIEW_BYTES
} else {
    MAX_WS_HEX_PREVIEW_BYTES
};
/// Maximum bytes scanned from the start of a direction for an HTTP 101 handshake.
const MAX_WS_HANDSHAKE_SCAN_BYTES: usize = 16 * 1024;
/// Per-stream reassembly cap when inspecting candidate WebSocket streams.
const MAX_WS_STREAM_BYTES: usize = 4 * 1024 * 1024;
/// Maximum close reason UTF-8 bytes stored.
const MAX_WS_CLOSE_REASON_BYTES: usize = 256;
/// Maximum buffered bytes waiting for a single direction's partial frame header/payload.
const MAX_WS_DIR_BUFFER_BYTES: usize = MAX_WS_MESSAGE_BYTES + 16;

/// RFC 6455 frame opcode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WsOpcode {
    Continuation,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
    Reserved(u8),
}

impl WsOpcode {
    pub fn from_byte(b: u8) -> Self {
        match b & 0x0f {
            0x0 => Self::Continuation,
            0x1 => Self::Text,
            0x2 => Self::Binary,
            0x8 => Self::Close,
            0x9 => Self::Ping,
            0xA => Self::Pong,
            other => Self::Reserved(other),
        }
    }

    pub fn is_control(self) -> bool {
        matches!(self, Self::Close | Self::Ping | Self::Pong)
            || matches!(self, Self::Reserved(v) if v & 0x08 != 0)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Continuation => "Continuation",
            Self::Text => "Text",
            Self::Binary => "Binary",
            Self::Close => "Close",
            Self::Ping => "Ping",
            Self::Pong => "Pong",
            Self::Reserved(_) => "Reserved",
        }
    }
}

/// Direction of a reassembled WebSocket message relative to the HTTP upgrade.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WsDirection {
    ClientToServer,
    ServerToClient,
}

impl WsDirection {
    pub fn label(self) -> &'static str {
        match self {
            Self::ClientToServer => "C→S",
            Self::ServerToClient => "S→C",
        }
    }
}

/// One reassembled RFC 6455 message (or control frame).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsMessage {
    /// 0-based message index within the session.
    pub index: usize,
    pub direction: WsDirection,
    pub opcode: WsOpcode,
    /// Raw RSV1-3 bits (0..=7).
    pub rsv: u8,
    pub masked: bool,
    pub fragment_count: usize,
    pub payload_len: usize,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_preview: Option<String>,
    pub hex_preview: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_code: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<String>,
}

/// Reassembled WebSocket session anchored to one upgraded TCP stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsSession {
    pub stream_id: u32,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub uri: String,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subprotocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<String>,
    /// 1-based first packet frame number of this TCP stream.
    pub first_frame: u32,
    /// 1-based last packet frame number of this TCP stream.
    pub last_frame: u32,
    pub message_count: usize,
    pub messages: Vec<WsMessage>,
    pub malformed_frames: usize,
    pub truncated: bool,
    pub notes: Vec<String>,
}

/// Complete bounded WebSocket analysis report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsReport {
    pub sessions: Vec<WsSession>,
    pub total_messages: usize,
    pub total_bytes: usize,
    pub malformed_frames: usize,
    pub truncated: bool,
    pub notes: Vec<String>,
}

#[derive(Default)]
struct HandshakeInfo {
    uri: String,
    host: String,
    subprotocol: Option<String>,
    extensions: Option<String>,
    is_upgrade_101: bool,
    is_upgrade_req: bool,
    header_end: usize,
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

fn bytes_to_hex_preview(data: &[u8], max_bytes: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let take = data.len().min(max_bytes);
    let mut out = String::with_capacity(take.saturating_mul(3));
    for (i, &b) in data[..take].iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    if data.len() > take {
        out.push_str("...");
    }
    out
}

fn find_subslice_ascii_ci(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

fn header_has_token_ci(val: &str, token: &str) -> bool {
    val.split(',')
        .map(|s| s.trim())
        .any(|part| part.eq_ignore_ascii_case(token))
}

fn is_header_boundary(data: &[u8], abs: usize) -> bool {
    abs == 0
        || (abs >= 4 && &data[abs - 4..abs] == b"\r\n\r\n")
        || (abs >= 2 && &data[abs - 2..abs] == b"\n\n")
}

fn parse_http_headers_slice(raw: &[u8]) -> Option<HandshakeInfo> {
    let scan = &raw[..raw.len().min(MAX_WS_HANDSHAKE_SCAN_BYTES)];
    let crlf = find_subslice(scan, b"\r\n\r\n").map(|p| (p, 4));
    let lf = find_subslice(scan, b"\n\n").map(|p| (p, 2));
    let (hdr_end, sep_len) = match (crlf, lf) {
        (Some(a), Some(b)) => {
            if a.0 <= b.0 {
                a
            } else {
                b
            }
        }
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return None,
    };
    let head = String::from_utf8_lossy(&scan[..hdr_end]);
    let mut lines = head.split('\n').map(|l| l.trim_end_matches('\r'));
    let start_line = lines.next()?.trim();

    let mut info = HandshakeInfo {
        header_end: hdr_end + sep_len,
        ..HandshakeInfo::default()
    };

    let mut has_upgrade_ws = false;
    let mut has_connection_upgrade = false;
    if start_line.starts_with("HTTP/") {
        let mut parts = start_line.split_whitespace();
        let _ver = parts.next();
        let code = parts.next().unwrap_or("");
        if code == "101" {
            for line in lines {
                let Some((k, v)) = line.split_once(':') else {
                    continue;
                };
                let kl = k.trim().to_ascii_lowercase();
                let vt = v.trim();
                match kl.as_str() {
                    "upgrade" => {
                        if header_has_token_ci(vt, "websocket") {
                            has_upgrade_ws = true;
                        }
                    }
                    "connection" => {
                        if header_has_token_ci(vt, "upgrade") {
                            has_connection_upgrade = true;
                        }
                    }
                    "sec-websocket-protocol" if !vt.is_empty() => {
                        info.subprotocol =
                            Some(sanitize_terminal_inline(&truncate_utf8_bytes(vt, 128)));
                    }
                    "sec-websocket-extensions" if !vt.is_empty() => {
                        info.extensions =
                            Some(sanitize_terminal_inline(&truncate_utf8_bytes(vt, 256)));
                    }
                    _ => {}
                }
            }
            info.is_upgrade_101 = has_upgrade_ws && has_connection_upgrade;
        }
        return Some(info);
    }

    // Client upgrade request.
    let mut parts = start_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");
    let ver = parts.next().unwrap_or("");
    if ver.starts_with("HTTP/") && method.eq_ignore_ascii_case("GET") && !uri.is_empty() {
        for line in lines {
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim();
            match kl.as_str() {
                "upgrade" => {
                    if header_has_token_ci(vt, "websocket") {
                        has_upgrade_ws = true;
                    }
                }
                "connection" => {
                    if header_has_token_ci(vt, "upgrade") {
                        has_connection_upgrade = true;
                    }
                }
                "host" if !vt.is_empty() => {
                    info.host = sanitize_terminal_inline(&truncate_utf8_bytes(vt, 256));
                }
                "sec-websocket-protocol" if info.subprotocol.is_none() && !vt.is_empty() => {
                    info.subprotocol =
                        Some(sanitize_terminal_inline(&truncate_utf8_bytes(vt, 128)));
                }
                _ => {}
            }
        }
        if has_upgrade_ws && has_connection_upgrade {
            info.uri = sanitize_terminal_inline(&truncate_utf8_bytes(uri, 512));
            info.is_upgrade_req = true;
        }
    }
    Some(info)
}

/// Find the HTTP 101 WebSocket upgrade response offset in a single-direction byte stream.
/// Handles keep-alive streams where an earlier non-101 HTTP response may precede the 101.
fn find_ws_101_response(data: &[u8]) -> Option<HandshakeInfo> {
    let limit = data.len().min(MAX_WS_HANDSHAKE_SCAN_BYTES);
    let mut off = 0usize;
    while off < limit {
        let Some(pos) = find_subslice(&data[off..limit], b"HTTP/") else {
            break;
        };
        let abs = off + pos;
        if !is_header_boundary(data, abs) {
            off = abs + 5;
            continue;
        }
        if let Some(mut info) = parse_http_headers_slice(&data[abs..]) {
            if info.is_upgrade_101 {
                info.header_end += abs;
                return Some(info);
            }
            off = abs + info.header_end.max(5);
        } else {
            break;
        }
    }
    None
}

/// Find the end of a leading HTTP request header block even when it is not a valid
/// WebSocket Upgrade request, so client handshake bytes are not parsed as frames.
fn find_request_header_end(data: &[u8]) -> Option<usize> {
    let limit = data.len().min(MAX_WS_HANDSHAKE_SCAN_BYTES);
    let scan = &data[..limit];
    let mut off = 0usize;
    while off < limit {
        while off < limit && matches!(scan[off], b'\r' | b'\n' | b' ' | b'\t') {
            off += 1;
        }
        if off >= limit {
            break;
        }
        let rest = &scan[off..];
        let line_end = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        let line = rest[..line_end]
            .strip_suffix(b"\r")
            .unwrap_or(&rest[..line_end]);
        let line_str = String::from_utf8_lossy(line);
        let mut parts = line_str.split_whitespace();
        let method = parts.next().unwrap_or("");
        let _target = parts.next();
        let ver = parts.next();
        if let Some(ver) = ver
            && !method.is_empty()
            && !method.starts_with("HTTP/")
            && ver.starts_with("HTTP/")
            && let Some(info) = parse_http_headers_slice(rest)
        {
            return Some(off + info.header_end);
        }
        if line_end >= rest.len() {
            break;
        }
        off += line_end + 1;
    }
    None
}

/// Find a WebSocket client HTTP Upgrade request in a single-direction byte stream.
fn find_ws_upgrade_request(data: &[u8]) -> Option<HandshakeInfo> {
    let limit = data.len().min(MAX_WS_HANDSHAKE_SCAN_BYTES);
    let mut off = 0usize;
    while off < limit {
        let Some(pos) = find_subslice_ascii_ci(&data[off..limit], b"GET ") else {
            break;
        };
        let abs = off + pos;
        if !is_header_boundary(data, abs) {
            off = abs + 4;
            continue;
        }
        if let Some(mut info) = parse_http_headers_slice(&data[abs..]) {
            if info.is_upgrade_req {
                info.header_end += abs;
                return Some(info);
            }
            off = abs + info.header_end.max(4);
        } else {
            break;
        }
    }
    None
}

struct InFlightMessage {
    opcode: WsOpcode,
    rsv: u8,
    masked: bool,
    fragment_count: usize,
    payload: Vec<u8>,
    total_len: usize,
    truncated: bool,
}

struct DirParser {
    direction: WsDirection,
    handshake_skipped: bool,
    handshake_skip_target: usize,
    handshake_consumed: usize,
    buf: Vec<u8>,
    in_flight: Option<InFlightMessage>,
    halted: bool,
}

impl DirParser {
    fn new(direction: WsDirection, skip_bytes: usize) -> Self {
        Self {
            direction,
            handshake_skipped: skip_bytes == 0,
            handshake_skip_target: skip_bytes,
            handshake_consumed: 0,
            buf: Vec::new(),
            in_flight: None,
            halted: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        chunk: &[u8],
        session: &mut WsSession,
        total_messages: &mut usize,
        total_bytes: &mut usize,
        global_truncated: &mut bool,
    ) {
        if self.halted || chunk.is_empty() {
            return;
        }
        let mut slice = chunk;
        if !self.handshake_skipped {
            let need = self
                .handshake_skip_target
                .saturating_sub(self.handshake_consumed);
            if slice.len() < need {
                self.handshake_consumed += slice.len();
                return;
            }
            self.handshake_consumed += need;
            slice = &slice[need..];
            self.handshake_skipped = true;
        }
        if slice.is_empty() {
            return;
        }
        while !slice.is_empty() && !self.halted {
            let room = MAX_WS_DIR_BUFFER_BYTES.saturating_sub(self.buf.len());
            if room == 0 {
                session.truncated = true;
                *global_truncated = true;
                self.halted = true;
                break;
            }
            let take = slice.len().min(room);
            self.buf.extend_from_slice(&slice[..take]);
            slice = &slice[take..];
            self.drain(session, total_messages, total_bytes, global_truncated);
            if !slice.is_empty() && self.buf.len() >= MAX_WS_DIR_BUFFER_BYTES {
                session.truncated = true;
                *global_truncated = true;
                self.halted = true;
                break;
            }
        }
    }

    fn drain(
        &mut self,
        session: &mut WsSession,
        total_messages: &mut usize,
        total_bytes: &mut usize,
        global_truncated: &mut bool,
    ) {
        let mut cursor = 0usize;
        while !self.halted {
            let avail = &self.buf[cursor..];
            if avail.len() < 2 {
                break;
            }
            let b0 = avail[0];
            let b1 = avail[1];
            let fin = (b0 & 0x80) != 0;
            let rsv = (b0 >> 4) & 0x07;
            let opcode = WsOpcode::from_byte(b0);
            let masked = (b1 & 0x80) != 0;
            let len7 = (b1 & 0x7f) as u64;

            let mut off = 2usize;
            let payload_len: u64 = match len7 {
                0..=125 => len7,
                126 => {
                    if avail.len() < off + 2 {
                        break;
                    }
                    let v = u16::from_be_bytes([avail[off], avail[off + 1]]) as u64;
                    off += 2;
                    v
                }
                127 => {
                    if avail.len() < off + 8 {
                        break;
                    }
                    let raw = u64::from_be_bytes([
                        avail[off],
                        avail[off + 1],
                        avail[off + 2],
                        avail[off + 3],
                        avail[off + 4],
                        avail[off + 5],
                        avail[off + 6],
                        avail[off + 7],
                    ]);
                    off += 8;
                    if raw & 0x8000_0000_0000_0000 != 0 {
                        session.malformed_frames += 1;
                        session.truncated = true;
                        *global_truncated = true;
                        push_note_once(
                            &mut session.notes,
                            "检测到 RFC 6455 64 位帧长 MSB=1 的畸形帧，已中止该方向解析",
                        );
                        self.halted = true;
                        break;
                    }
                    raw
                }
                _ => break,
            };

            let mask_key = if masked {
                if avail.len() < off + 4 {
                    break;
                }
                let k = [avail[off], avail[off + 1], avail[off + 2], avail[off + 3]];
                off += 4;
                Some(k)
            } else {
                None
            };

            // RFC 6455 §5.5: control frames must have FIN=1 and payload_len <= 125.
            // Check this before MAX_WS_MESSAGE_BYTES so oversized control frames register
            // as malformed rather than truncating.
            if opcode.is_control() && (!fin || payload_len > 125) {
                session.malformed_frames += 1;
                push_note_once(
                    &mut session.notes,
                    "检测到不符合 RFC 6455 的控制帧（未设置 FIN 或载荷 > 125B）",
                );
                if payload_len > MAX_WS_MESSAGE_BYTES as u64 {
                    session.truncated = true;
                    *global_truncated = true;
                    self.halted = true;
                    break;
                }
                let plen = payload_len as usize;
                let Some(frame_end) = off.checked_add(plen) else {
                    session.truncated = true;
                    *global_truncated = true;
                    self.halted = true;
                    break;
                };
                if avail.len() < frame_end {
                    break;
                }
                cursor += frame_end;
                continue;
            }

            // Reject oversized single frame header cleanly without waiting to buffer gigabytes.
            if payload_len > MAX_WS_MESSAGE_BYTES as u64 {
                session.truncated = true;
                *global_truncated = true;
                push_note_once(
                    &mut session.notes,
                    "存在超过单消息上限 (1 MiB) 的 WebSocket 帧，已标记截断并中止该方向",
                );
                self.halted = true;
                break;
            }
            let plen = payload_len as usize;
            let Some(frame_end) = off.checked_add(plen) else {
                session.malformed_frames += 1;
                session.truncated = true;
                *global_truncated = true;
                self.halted = true;
                break;
            };
            if avail.len() < frame_end {
                break;
            }

            // Copy and unmask only the payload needed for previews unless this frame
            // must be buffered in full for fragmented-message reassembly.
            let need_full_payload = !fin || matches!(opcode, WsOpcode::Continuation);
            let copy_len = if need_full_payload {
                plen
            } else {
                plen.min(WS_PREVIEW_UNMASK_BYTES)
            };
            let mut data = avail[off..off + copy_len].to_vec();
            if let Some(key) = mask_key {
                for (i, b) in data.iter_mut().enumerate() {
                    *b ^= key[i & 3];
                }
            }
            cursor += frame_end;

            // RFC 6455 §5.2: RSV1-3 must be 0 unless an extension was negotiated.
            if rsv != 0 && session.extensions.is_none() {
                session.malformed_frames += 1;
                push_note_once(
                    &mut session.notes,
                    "检测到未协商扩展但设置了 RSV 位的 WebSocket 帧",
                );
            }

            // Reject reserved opcodes (including reserved control opcodes 0xB..=0xF) BEFORE control handling.
            if matches!(opcode, WsOpcode::Reserved(_)) {
                session.malformed_frames += 1;
                push_note_once(&mut session.notes, "检测到未定义的保留操作码帧");
                continue;
            }

            // RFC 6455 §5.5: interleaved control frame does NOT disturb `self.in_flight`.
            if opcode.is_control() {
                emit_message(
                    self.direction,
                    opcode,
                    rsv,
                    masked,
                    1,
                    &data,
                    data.len(),
                    data.len(),
                    false,
                    session,
                    total_messages,
                    total_bytes,
                    global_truncated,
                );
                continue;
            }

            match opcode {
                WsOpcode::Text | WsOpcode::Binary => {
                    if self.in_flight.is_some() {
                        session.malformed_frames += 1;
                        push_note_once(
                            &mut session.notes,
                            "分片消息尚未结束即收到新的数据帧起始，已计数畸形帧",
                        );
                        self.in_flight = None;
                    }
                    if fin {
                        emit_message(
                            self.direction,
                            opcode,
                            rsv,
                            masked,
                            1,
                            &data,
                            plen,
                            data.len(),
                            false,
                            session,
                            total_messages,
                            total_bytes,
                            global_truncated,
                        );
                    } else {
                        let keep = data.len().min(MAX_WS_MESSAGE_BYTES);
                        let trunc = data.len() > keep;
                        if trunc {
                            session.truncated = true;
                            *global_truncated = true;
                        }
                        self.in_flight = Some(InFlightMessage {
                            opcode,
                            rsv,
                            masked,
                            fragment_count: 1,
                            payload: data[..keep].to_vec(),
                            total_len: data.len(),
                            truncated: trunc,
                        });
                    }
                }
                WsOpcode::Continuation => {
                    let Some(frag) = self.in_flight.as_mut() else {
                        session.malformed_frames += 1;
                        push_note_once(
                            &mut session.notes,
                            "收到无起始帧对应的 Continuation 分片帧，已忽略",
                        );
                        continue;
                    };
                    frag.fragment_count = frag.fragment_count.saturating_add(1);
                    frag.total_len = frag.total_len.saturating_add(data.len());
                    let room = MAX_WS_MESSAGE_BYTES.saturating_sub(frag.payload.len());
                    if data.len() > room {
                        frag.payload.extend_from_slice(&data[..room]);
                        frag.truncated = true;
                        session.truncated = true;
                        *global_truncated = true;
                    } else {
                        frag.payload.extend_from_slice(&data);
                    }
                    if fin && let Some(done) = self.in_flight.take() {
                        emit_message(
                            self.direction,
                            done.opcode,
                            done.rsv,
                            done.masked,
                            done.fragment_count,
                            &done.payload,
                            done.total_len,
                            done.payload.len(),
                            done.truncated,
                            session,
                            total_messages,
                            total_bytes,
                            global_truncated,
                        );
                    }
                }
                WsOpcode::Reserved(_) | WsOpcode::Close | WsOpcode::Ping | WsOpcode::Pong => {}
            }
        }
        if cursor > 0 {
            self.buf.drain(..cursor);
        }
    }

    fn finish_incomplete(
        &mut self,
        session: &mut WsSession,
        total_messages: &mut usize,
        total_bytes: &mut usize,
        global_truncated: &mut bool,
    ) {
        if let Some(frag) = self.in_flight.take() {
            session.truncated = true;
            *global_truncated = true;
            push_note_once(
                &mut session.notes,
                "流结束时仍有未完成的分片 WebSocket 消息（缺少 FIN=1 续传帧）",
            );
            if !frag.payload.is_empty() {
                emit_message(
                    self.direction,
                    frag.opcode,
                    frag.rsv,
                    frag.masked,
                    frag.fragment_count,
                    &frag.payload,
                    frag.total_len,
                    frag.payload.len(),
                    true,
                    session,
                    total_messages,
                    total_bytes,
                    global_truncated,
                );
            }
        }
        if !self.buf.is_empty() && !self.halted {
            session.truncated = true;
            *global_truncated = true;
            push_note_once(&mut session.notes, "流末尾存在未完整接收的 WebSocket 帧");
        }
    }
}

fn push_note_once(notes: &mut Vec<String>, msg: &str) {
    if notes.len() < 8 && !notes.iter().any(|n| n == msg) {
        notes.push(msg.to_string());
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_message(
    direction: WsDirection,
    opcode: WsOpcode,
    rsv: u8,
    masked: bool,
    fragment_count: usize,
    payload: &[u8],
    payload_len: usize,
    retained_len: usize,
    mut msg_truncated: bool,
    session: &mut WsSession,
    total_messages: &mut usize,
    total_bytes: &mut usize,
    global_truncated: &mut bool,
) {
    session.message_count = session.message_count.saturating_add(1);
    if session.messages.len() >= MAX_WS_MESSAGES_PER_SESSION
        || *total_messages >= MAX_WS_TOTAL_MESSAGES
    {
        session.truncated = true;
        *global_truncated = true;
        push_note_once(
            &mut session.notes,
            "WebSocket 消息数量已达硬上限，后续消息已截断",
        );
        return;
    }
    let byte_room = MAX_WS_TOTAL_BYTES.saturating_sub(*total_bytes);
    let budget_truncated = retained_len > byte_room;
    if budget_truncated {
        msg_truncated = true;
        session.truncated = true;
        *global_truncated = true;
        push_note_once(
            &mut session.notes,
            "WebSocket 总字节池已达 16 MiB 上限，已截断",
        );
    }
    let kept_budget = if budget_truncated {
        byte_room
    } else {
        retained_len
    };
    let kept = &payload[..payload.len().min(kept_budget)];
    *total_bytes = total_bytes.saturating_add(kept_budget);

    let (close_code, close_reason) = if opcode == WsOpcode::Close {
        if payload_len == 1 {
            session.malformed_frames += 1;
            push_note_once(&mut session.notes, "检测到长度为 1 字节的畸形 Close 帧");
            (None, None)
        } else if kept.len() >= 2 {
            let code = u16::from_be_bytes([kept[0], kept[1]]);
            if code < 1000 || matches!(code, 1004 | 1005 | 1006 | 1015) || code >= 5000 {
                session.malformed_frames += 1;
                push_note_once(&mut session.notes, "检测到包含保留或非法状态码的 Close 帧");
            }
            let reason = if kept.len() == 2 {
                None
            } else {
                match std::str::from_utf8(&kept[2..]) {
                    Ok(valid) if !valid.is_empty() => Some(sanitize_terminal_inline(
                        &truncate_utf8_bytes(valid, MAX_WS_CLOSE_REASON_BYTES),
                    )),
                    Ok(_) => None,
                    Err(_) => {
                        if !budget_truncated {
                            session.malformed_frames += 1;
                            push_note_once(
                                &mut session.notes,
                                "检测到 Close 帧原因文本包含无效 UTF-8",
                            );
                        }
                        let lossy = String::from_utf8_lossy(&kept[2..]);
                        Some(sanitize_terminal_inline(&truncate_utf8_bytes(
                            &lossy,
                            MAX_WS_CLOSE_REASON_BYTES,
                        )))
                    }
                }
            };
            (Some(code), reason)
        } else {
            (None, None)
        }
    } else {
        (None, None)
    };

    let text_preview = match opcode {
        WsOpcode::Text | WsOpcode::Ping | WsOpcode::Pong => {
            let s = String::from_utf8_lossy(kept);
            let cut = truncate_utf8_bytes(&s, MAX_WS_PREVIEW_BYTES);
            Some(sanitize_terminal_text(&cut, true))
        }
        WsOpcode::Close => close_reason.clone(),
        _ => None,
    };

    let hex_preview = bytes_to_hex_preview(kept, MAX_WS_HEX_PREVIEW_BYTES);

    let msg = WsMessage {
        index: session.messages.len(),
        direction,
        opcode,
        rsv,
        masked,
        fragment_count,
        payload_len,
        truncated: msg_truncated,
        text_preview,
        hex_preview,
        close_code,
        close_reason,
    };
    session.messages.push(msg);
    *total_messages = total_messages.saturating_add(1);
}

fn stream_may_be_websocket(index: &CaptureIndex, stream: &StreamSummary) -> bool {
    const COMMON_WS_PORTS: &[u16] = &[
        80, 443, 8000, 8001, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090,
    ];
    if COMMON_WS_PORTS.contains(&stream.src_port) || COMMON_WS_PORTS.contains(&stream.dst_port) {
        return true;
    }
    if let Some(rec) = index.packets.get(stream.first_pkt as usize)
        && (rec.proto_flags & proto::HTTP != 0 || rec.proto_flags & proto::TLS != 0)
    {
        return true;
    }
    for &pkt_idx in index.packets_for_stream(stream.id).iter().take(16) {
        if let Some(meta) = index.meta.get(&pkt_idx) {
            let summary_low = meta.summary.to_ascii_lowercase();
            if meta.http_method.is_some()
                || meta.http_uri.is_some()
                || meta.http_status == Some(101)
                || summary_low.contains("upgrade")
                || summary_low.contains("websocket")
            {
                return true;
            }
        }
    }
    false
}

/// Analyze WebSocket (RFC 6455) sessions over bounded TCP stream reassembly.
pub fn analyze_websocket(index: &CaptureIndex) -> WsReport {
    analyze_websocket_cancellable(index, None)
}

/// Cancellable variant of [`analyze_websocket`].
pub fn analyze_websocket_cancellable(
    index: &CaptureIndex,
    cancel: Option<&AtomicBool>,
) -> WsReport {
    let mut report = WsReport::default();
    let Ok(mut capture_file) = index.open_verified_capture_file() else {
        push_note_once(
            &mut report.notes,
            "无法只读打开抓包文件以执行 WebSocket 会话解析",
        );
        return report;
    };
    let mut scratch = Vec::new();

    for stream in &index.streams {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            break;
        }
        if stream.proto != TransportProto::Tcp {
            continue;
        }
        if report.sessions.len() >= MAX_WS_SESSIONS {
            report.truncated = true;
            push_note_once(
                &mut report.notes,
                "WebSocket 会话数已达上限 (256)，后续流已跳过",
            );
            break;
        }
        // Quick skip for empty streams.
        if stream.bytes_a2b == 0 && stream.bytes_b2a == 0 {
            continue;
        }
        if !stream_may_be_websocket(index, stream) {
            continue;
        }
        // Probe only a small prefix first to avoid 4 MiB reassembly on non-WebSocket streams.
        let Ok(probe) = index.follow_stream_from(
            &mut capture_file,
            &mut scratch,
            stream.id,
            MAX_WS_HANDSHAKE_SCAN_BYTES * 2,
        ) else {
            continue;
        };
        if probe.segments.is_empty() {
            continue;
        }

        // Gather bounded prefix per direction to detect HTTP 101 Upgrade: websocket.
        let mut a2b_head = Vec::new();
        let mut b2a_head = Vec::new();
        for seg in &probe.segments {
            let dst = if seg.is_b2a {
                &mut b2a_head
            } else {
                &mut a2b_head
            };
            if dst.len() < MAX_WS_HANDSHAKE_SCAN_BYTES {
                let need = MAX_WS_HANDSHAKE_SCAN_BYTES - dst.len();
                let take = seg.data.len().min(need);
                dst.extend_from_slice(&seg.data[..take]);
            }
            if a2b_head.len() >= MAX_WS_HANDSHAKE_SCAN_BYTES
                && b2a_head.len() >= MAX_WS_HANDSHAKE_SCAN_BYTES
            {
                break;
            }
        }

        let (server_is_b2a, resp_info, req_info) =
            if let Some(resp) = find_ws_101_response(&b2a_head) {
                (true, resp, find_ws_upgrade_request(&a2b_head))
            } else if let Some(resp) = find_ws_101_response(&a2b_head) {
                (false, resp, find_ws_upgrade_request(&b2a_head))
            } else {
                continue;
            };

        // Only expand to full 4 MiB reassembly on confirmed WebSocket streams,
        // reusing the already-open capture handle and scratch buffer.
        let payload = if probe.truncated {
            let Ok(full) = index.follow_stream_from(
                &mut capture_file,
                &mut scratch,
                stream.id,
                MAX_WS_STREAM_BYTES,
            ) else {
                continue;
            };
            full
        } else {
            probe
        };

        let (cli_ip, cli_port, srv_ip, srv_port) = if server_is_b2a {
            (
                stream.src_ip.to_string(),
                stream.src_port,
                stream.dst_ip.to_string(),
                stream.dst_port,
            )
        } else {
            (
                stream.dst_ip.to_string(),
                stream.dst_port,
                stream.src_ip.to_string(),
                stream.src_port,
            )
        };

        let client_head: &[u8] = if server_is_b2a { &a2b_head } else { &b2a_head };
        let (uri, host, req_skip, req_subproto) = match req_info {
            Some(r) => (r.uri, r.host, r.header_end, r.subprotocol),
            None => (
                String::new(),
                String::new(),
                find_request_header_end(client_head).unwrap_or(0),
                None,
            ),
        };

        let mut session = WsSession {
            stream_id: stream.id,
            src_ip: cli_ip,
            src_port: cli_port,
            dst_ip: srv_ip,
            dst_port: srv_port,
            uri,
            host,
            subprotocol: resp_info.subprotocol.or(req_subproto),
            extensions: resp_info.extensions,
            first_frame: stream.first_pkt.saturating_add(1),
            last_frame: stream.last_pkt.saturating_add(1),
            message_count: 0,
            messages: Vec::new(),
            malformed_frames: 0,
            truncated: payload.truncated,
            notes: Vec::new(),
        };
        if payload.truncated {
            report.truncated = true;
            push_note_once(
                &mut session.notes,
                "底层 TCP 流重组已截断，WebSocket 消息可能不完整",
            );
        }

        let mut c2s = DirParser::new(WsDirection::ClientToServer, req_skip);
        let mut s2c = DirParser::new(WsDirection::ServerToClient, resp_info.header_end);

        for seg in &payload.segments {
            let is_server_seg = seg.is_b2a == server_is_b2a;
            if is_server_seg {
                s2c.push(
                    &seg.data,
                    &mut session,
                    &mut report.total_messages,
                    &mut report.total_bytes,
                    &mut report.truncated,
                );
            } else {
                c2s.push(
                    &seg.data,
                    &mut session,
                    &mut report.total_messages,
                    &mut report.total_bytes,
                    &mut report.truncated,
                );
            }
        }
        c2s.finish_incomplete(
            &mut session,
            &mut report.total_messages,
            &mut report.total_bytes,
            &mut report.truncated,
        );
        s2c.finish_incomplete(
            &mut session,
            &mut report.total_messages,
            &mut report.total_bytes,
            &mut report.truncated,
        );
        if session.truncated {
            report.truncated = true;
        }
        report.malformed_frames = report
            .malformed_frames
            .saturating_add(session.malformed_frames);
        report.sessions.push(session);
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_ws_frame(fin: bool, opcode: u8, mask: Option<[u8; 4]>, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(if fin { 0x80 | opcode } else { opcode });
        let mbit = if mask.is_some() { 0x80 } else { 0x00 };
        if payload.len() <= 125 {
            out.push(mbit | payload.len() as u8);
        } else if payload.len() <= 65535 {
            out.push(mbit | 126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            out.push(mbit | 127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        if let Some(k) = mask {
            out.extend_from_slice(&k);
            for (i, &b) in payload.iter().enumerate() {
                out.push(b ^ k[i & 3]);
            }
        } else {
            out.extend_from_slice(payload);
        }
        out
    }

    fn make_session() -> WsSession {
        WsSession {
            stream_id: 0,
            src_ip: "10.0.0.1".into(),
            src_port: 50000,
            dst_ip: "10.0.0.2".into(),
            dst_port: 80,
            uri: "/ws".into(),
            host: "example.test".into(),
            subprotocol: None,
            extensions: None,
            first_frame: 1,
            last_frame: 10,
            message_count: 0,
            messages: Vec::new(),
            malformed_frames: 0,
            truncated: false,
            notes: Vec::new(),
        }
    }

    #[test]
    fn parses_masked_text_binary_and_close_frames() {
        let mut session = make_session();
        let mut total_msgs = 0;
        let mut total_bytes = 0;
        let mut trunc = false;

        let req = b"GET /chat HTTP/1.1\r\nHost: ws.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        let Some(info) = parse_http_headers_slice(req) else {
            panic!("req");
        };
        assert!(info.is_upgrade_req);
        assert_eq!(info.uri, "/chat");

        let mut c2s = DirParser::new(WsDirection::ClientToServer, info.header_end);
        let mut stream = req.to_vec();
        stream.extend(encode_ws_frame(true, 0x1, Some([1, 2, 3, 4]), b"hello ws"));
        stream.extend(encode_ws_frame(
            true,
            0x2,
            Some([9, 8, 7, 6]),
            &[0xde, 0xad, 0xbe, 0xef],
        ));
        let mut close_payload = 1000u16.to_be_bytes().to_vec();
        close_payload.extend_from_slice(b"normal");
        stream.extend(encode_ws_frame(
            true,
            0x8,
            Some([4, 3, 2, 1]),
            &close_payload,
        ));

        c2s.push(
            &stream,
            &mut session,
            &mut total_msgs,
            &mut total_bytes,
            &mut trunc,
        );
        assert_eq!(session.messages.len(), 3);
        assert_eq!(
            session.messages[0].text_preview.as_deref(),
            Some("hello ws")
        );
        assert_eq!(session.messages[1].opcode, WsOpcode::Binary);
        assert_eq!(session.messages[1].hex_preview, "de ad be ef");
        assert_eq!(session.messages[2].close_code, Some(1000));
        assert_eq!(session.messages[2].close_reason.as_deref(), Some("normal"));
        assert_eq!(session.malformed_frames, 0);
        assert!(!trunc);
    }

    #[test]
    fn reassembles_fragmented_message_with_interleaved_ping() {
        let mut session = make_session();
        let mut total_msgs = 0;
        let mut total_bytes = 0;
        let mut trunc = false;
        let mut s2c = DirParser::new(WsDirection::ServerToClient, 0);

        let mut wire = Vec::new();
        wire.extend(encode_ws_frame(false, 0x1, None, b"part1-"));
        wire.extend(encode_ws_frame(true, 0x9, None, b"ping!"));
        wire.extend(encode_ws_frame(false, 0x0, None, b"part2-"));
        wire.extend(encode_ws_frame(true, 0xA, None, b"pong!"));
        wire.extend(encode_ws_frame(true, 0x0, None, b"part3"));

        s2c.push(
            &wire,
            &mut session,
            &mut total_msgs,
            &mut total_bytes,
            &mut trunc,
        );
        assert_eq!(session.messages.len(), 3);
        assert_eq!(session.messages[0].opcode, WsOpcode::Ping);
        assert_eq!(session.messages[0].text_preview.as_deref(), Some("ping!"));
        assert_eq!(session.messages[1].opcode, WsOpcode::Pong);
        assert_eq!(session.messages[2].opcode, WsOpcode::Text);
        assert_eq!(session.messages[2].fragment_count, 3);
        assert_eq!(
            session.messages[2].text_preview.as_deref(),
            Some("part1-part2-part3")
        );
        assert_eq!(session.malformed_frames, 0);
    }

    #[test]
    fn rejects_64bit_length_msb_set_without_panic() {
        let mut session = make_session();
        let mut total_msgs = 0;
        let mut total_bytes = 0;
        let mut trunc = false;
        let mut s2c = DirParser::new(WsDirection::ServerToClient, 0);

        let mut bad = vec![0x82u8, 127u8];
        bad.extend_from_slice(&0x8000_0000_0000_0010u64.to_be_bytes());
        s2c.push(
            &bad,
            &mut session,
            &mut total_msgs,
            &mut total_bytes,
            &mut trunc,
        );
        assert_eq!(session.malformed_frames, 1);
        assert!(session.messages.is_empty());
    }

    #[test]
    fn handles_16bit_length_and_split_tcp_segments() {
        let mut session = make_session();
        let mut total_msgs = 0;
        let mut total_bytes = 0;
        let mut trunc = false;
        let mut s2c = DirParser::new(WsDirection::ServerToClient, 0);
        let payload = vec![b'A'; 300];
        let wire = encode_ws_frame(true, 0x1, None, &payload);
        // Split across arbitrary 17-byte chunks
        for chunk in wire.chunks(17) {
            s2c.push(
                chunk,
                &mut session,
                &mut total_msgs,
                &mut total_bytes,
                &mut trunc,
            );
        }
        assert_eq!(session.messages.len(), 1);
        assert_eq!(session.messages[0].payload_len, 300);
        assert_eq!(session.malformed_frames, 0);
    }

    #[test]
    fn parses_coalesced_stream_larger_than_1mib_without_truncation() {
        let mut session = make_session();
        let mut total_msgs = 0;
        let mut total_bytes = 0;
        let mut trunc = false;
        let mut s2c = DirParser::new(WsDirection::ServerToClient, 0);

        let payload = [b'x'; 100];
        let frame = encode_ws_frame(true, 0x2, None, &payload);
        let frame_count = 13_000usize; // ~1.32 MiB > MAX_WS_DIR_BUFFER_BYTES
        let mut big = Vec::with_capacity(frame.len() * frame_count);
        for _ in 0..frame_count {
            big.extend_from_slice(&frame);
        }
        s2c.push(
            &big,
            &mut session,
            &mut total_msgs,
            &mut total_bytes,
            &mut trunc,
        );
        assert!(!s2c.halted);
        assert_eq!(session.message_count, frame_count);
    }

    #[test]
    fn rejects_reserved_control_opcode_and_bad_control_and_close_frames() {
        let mut session = make_session();
        let mut total_msgs = 0;
        let mut total_bytes = 0;
        let mut trunc = false;
        let mut s2c = DirParser::new(WsDirection::ServerToClient, 0);

        let mut wire = Vec::new();
        // Reserved control opcode 0xB
        wire.extend(encode_ws_frame(true, 0xB, None, b"bad"));
        // Fragmented Ping (FIN=0)
        wire.extend(encode_ws_frame(false, 0x9, None, b"p"));
        // 1-byte Close frame
        wire.extend(encode_ws_frame(true, 0x8, None, &[0x03]));
        // Reserved Close code 1005 + invalid UTF-8 reason
        wire.extend(encode_ws_frame(true, 0x8, None, &[0x03, 0xed, 0xff, 0xfe]));
        // RSV1 set with no negotiated extensions
        let mut rsv_frame = encode_ws_frame(true, 0x1, None, b"r");
        rsv_frame[0] |= 0x40;
        wire.extend(rsv_frame);

        s2c.push(
            &wire,
            &mut session,
            &mut total_msgs,
            &mut total_bytes,
            &mut trunc,
        );
        // Reserved 0xB must NOT be emitted as a message.
        assert!(
            !session
                .messages
                .iter()
                .any(|m| matches!(m.opcode, WsOpcode::Reserved(_)))
        );
        // Expected malformed counts: 0xB(1) + frag ping(1) + 1B close(1) + reserved code(1) + bad utf8(1) + rsv(1) = 6
        assert_eq!(session.malformed_frames, 6);
        assert!(!trunc);
    }

    #[test]
    fn oversized_control_frame_marks_malformed_not_truncated() {
        let mut session = make_session();
        let mut total_msgs = 0;
        let mut total_bytes = 0;
        let mut trunc = false;
        let mut s2c = DirParser::new(WsDirection::ServerToClient, 0);

        // Ping with 126-byte extended payload (> 125B limit).
        let payload = vec![b'p'; 200];
        let wire = encode_ws_frame(true, 0x9, None, &payload);
        s2c.push(
            &wire,
            &mut session,
            &mut total_msgs,
            &mut total_bytes,
            &mut trunc,
        );
        assert_eq!(session.malformed_frames, 1);
        assert!(!session.truncated);
        assert!(!trunc);
    }

    #[test]
    fn finish_incomplete_emits_partial_fragment_and_propagates_truncation() {
        let mut session = make_session();
        let mut total_msgs = 0;
        let mut total_bytes = 0;
        let mut trunc = false;
        let mut s2c = DirParser::new(WsDirection::ServerToClient, 0);

        let wire = encode_ws_frame(false, 0x1, None, b"partial-data");
        s2c.push(
            &wire,
            &mut session,
            &mut total_msgs,
            &mut total_bytes,
            &mut trunc,
        );
        s2c.finish_incomplete(&mut session, &mut total_msgs, &mut total_bytes, &mut trunc);
        assert!(session.truncated);
        assert!(trunc);
        assert_eq!(session.messages.len(), 1);
        assert!(session.messages[0].truncated);
        assert_eq!(
            session.messages[0].text_preview.as_deref(),
            Some("partial-data")
        );
    }

    #[test]
    fn handshake_requires_header_boundary_and_connection_upgrade() {
        // Missing Connection: Upgrade must fail.
        let bad = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";
        assert!(find_ws_101_response(bad).is_none());

        // Mid-body fake HTTP/1.1 101 without header boundary must fail.
        let fake_body = b"dataHTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        assert!(find_ws_101_response(fake_body).is_none());

        // Proper header after previous HTTP response succeeds.
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n\r\n";
        assert!(find_ws_101_response(ok).is_some());
    }
}
