//! Pure-Rust SMTP / POP3 / IMAP email extraction, RFC 5322/2047 & MIME parsing,
//! and phishing risk heuristics.
//!
//! Security invariant:
//! - Zero credential retention: SMTP `AUTH`, POP3 `PASS`, and IMAP `LOGIN`
//!   passwords/tokens are NEVER stored in any struct, error, CLI, or GUI output.
//! - Zero disk writes: attachment SHA-256 digests are computed strictly in memory.
//! - Hard bounds on message count, MIME depth, MIME part count, preview length,
//!   and total decoded bytes prevent decompression/recursion DoS.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use encoding_rs::Encoding;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::http::find_subslice;
use crate::model::{
    CaptureIndex, StreamSegment, TransportProto, sanitize_terminal_inline, sanitize_terminal_text,
};

/// Maximum emails extracted per capture.
pub const MAX_MAIL_MESSAGES: usize = 256;
/// Maximum total raw + decoded email bytes kept/processed per capture (16 MiB).
pub const MAX_MAIL_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Maximum UTF-8 bytes kept in each body preview (`text/plain` or stripped `text/html`).
pub const MAX_MAIL_BODY_PREVIEW_BYTES: usize = 16 * 1024;
/// Maximum MIME multipart nesting depth.
pub const MAX_MAIL_MIME_DEPTH: usize = 6;
/// Maximum MIME parts inspected per email.
pub const MAX_MAIL_MIME_PARTS: usize = 32;
/// Maximum raw header section size per email (128 KiB).
const MAX_MAIL_HEADER_BYTES: usize = 128 * 1024;
/// Maximum raw single email message size (4 MiB).
const MAX_MAIL_SINGLE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum bytes reassembled per TCP stream when sniffing mail protocols.
const MAX_MAIL_STREAM_BYTES: usize = 4 * 1024 * 1024;
/// Maximum `Received` hops retained per email.
pub const MAX_MAIL_RECEIVED_HOPS: usize = 32;
/// Maximum URLs extracted per email.
pub const MAX_MAIL_URLS: usize = 64;
/// Maximum attachments summarized per email.
pub const MAX_MAIL_ATTACHMENTS: usize = 32;

const RISKY_EXTS: &[&str] = &[
    "exe", "scr", "js", "vbs", "hta", "ps1", "bat", "cmd", "lnk", "iso", "html", "htm",
];

/// Summary of an email attachment (in-memory hash only; never written to disk).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailAttachment {
    pub filename: String,
    pub content_type: String,
    pub decoded_size: usize,
    pub sha256: String,
    pub risky: bool,
    pub double_extension: bool,
}

/// Parsed verdicts from `Authentication-Results` headers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailAuthVerdicts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dkim: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dmarc: Option<String>,
}

/// Parsed email message with headers, previews, URLs, attachments, and phishing risk.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailMessage {
    pub protocol: String,
    pub stream_id: u32,
    pub src_ip: String,
    pub dst_ip: String,
    /// 1-based first packet frame number of the parent TCP stream.
    pub first_frame: u32,
    /// 1-based last packet frame number of the parent TCP stream.
    pub last_frame: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_display: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_path_addr: Option<String>,
    pub to_addrs: Vec<String>,
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    pub received_hops: Vec<String>,
    pub auth: MailAuthVerdicts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub html_preview: Option<String>,
    pub urls: Vec<String>,
    pub attachments: Vec<MailAttachment>,
    pub risk_score: u8,
    pub risk_level: String,
    pub risk_reasons: Vec<String>,
    pub truncated: bool,
}

/// Complete bounded email forensics & phishing analysis report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailReport {
    pub messages: Vec<MailMessage>,
    pub total_bytes_processed: usize,
    pub truncated: bool,
    pub notes: Vec<String>,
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

fn push_note_once(notes: &mut Vec<String>, msg: &str) {
    if notes.len() < 8 && !notes.iter().any(|n| n == msg) {
        notes.push(msg.to_string());
    }
}

/// Charge `bytes` against the 16 MiB per-capture mail budget.
/// Returns `false` when the charge would exceed the budget (budget is clamped to the cap).
fn charge_mail_budget(budget: &mut usize, bytes: usize) -> bool {
    let remaining = MAX_MAIL_TOTAL_BYTES.saturating_sub(*budget);
    if bytes > remaining {
        *budget = MAX_MAIL_TOTAL_BYTES;
        false
    } else {
        *budget = billing_add(*budget, bytes);
        true
    }
}

fn billing_add(a: usize, b: usize) -> usize {
    a.saturating_add(b).min(MAX_MAIL_TOTAL_BYTES)
}

/// RFC 5321/POP3 dot-unstuffing: leading `..` on a line becomes a single `.`.
fn dot_unstuff(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut at_line_start = true;
    let mut i = 0usize;
    while i < raw.len() {
        let b = raw[i];
        if at_line_start && b == b'.' && raw.get(i + 1) == Some(&b'.') {
            out.push(b'.');
            i += 2;
            at_line_start = false;
            continue;
        }
        out.push(b);
        at_line_start = b == b'\n';
        i += 1;
    }
    out
}

/// Collect all `\r\n.\r\n`, `\n.\n`, and `\r\n.\n` terminator offsets in one
/// linear pass, returning absolute `(body_end_abs, after_abs)` pairs.
fn collect_dot_terminators(buf: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < buf.len() {
        if buf[i] == b'\r' && i + 4 < buf.len() && &buf[i..i + 5] == b"\r\n.\r\n" {
            out.push((i, i + 5));
        } else if buf[i] == b'\r' && i + 3 < buf.len() && &buf[i..i + 4] == b"\r\n.\n" {
            out.push((i, i + 4));
        } else if buf[i] == b'\n'
            && (i == 0 || buf[i - 1] != b'\r')
            && i + 2 < buf.len()
            && &buf[i..i + 3] == b"\n.\n"
        {
            out.push((i, i + 3));
        }
        i += 1;
    }
    out
}

/// ASCII case-insensitive subslice search.
fn find_subslice_ascii_ci(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

fn is_rfc5322_field_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= 78
        && name.iter().all(|&b| (33..=126).contains(&b) && b != b':')
}

fn is_protocol_control_line(line: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"auth ",
        b"auth\t",
        b"auth=",
        b"pass ",
        b"login ",
        b"user ",
        b"ehlo ",
        b"helo ",
        b"mail from:",
        b"rcpt to:",
        b"rset",
        b"quit",
        b"starttls",
        b"+ok",
        b"-err",
        b"334 ",
        b"235 ",
        b"250 ",
        b"503 ",
        b"554 ",
        b"535 ",
    ];
    if PREFIXES
        .iter()
        .any(|p| line.len() >= p.len() && line[..p.len()].eq_ignore_ascii_case(p))
    {
        return true;
    }
    // Reject IMAP tagged LOGIN lines such as `a1 LOGIN user pass`.
    if let Some(sp) = line.iter().position(|&b| b == b' ' || b == b'\t') {
        let rest = line[sp..].trim_ascii_start();
        if rest.len() >= 6 && rest[..6].eq_ignore_ascii_case(b"login ") {
            return true;
        }
    }
    false
}

/// Reject candidates that contain raw SMTP/POP3/IMAP command, status, or SASL lines
/// (or non-header lines) before the RFC 5322 blank header terminator.
fn has_raw_auth_or_proto_before_headers(bytes: &[u8]) -> bool {
    let scan = &bytes[..bytes.len().min(MAX_MAIL_HEADER_BYTES)];
    let mut line_idx = 0usize;
    let mut saw_header = false;
    for raw_line in scan.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            break;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            if line_idx == 0 {
                return true;
            }
            line_idx += 1;
            continue;
        }
        if is_protocol_control_line(line) {
            return true;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return true;
        };
        if !is_rfc5322_field_name(&line[..colon]) {
            return true;
        }
        saw_header = true;
        line_idx += 1;
    }
    !saw_header
}

fn is_valid_mail_candidate(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && !has_raw_auth_or_proto_before_headers(bytes)
        && looks_like_rfc5322_message(bytes)
}

fn count_smtp_354_replies(s2c: &[u8]) -> usize {
    let mut count = 0usize;
    for raw_line in s2c.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.starts_with(b"354") && (line.len() == 3 || matches!(line[3], b' ' | b'\t')) {
            count += 1;
        }
    }
    count
}

fn count_pop3_retr_top_cmds(c2s: &[u8]) -> usize {
    let mut count = 0usize;
    for raw_line in c2s.split(|&b| b == b'\n') {
        let line = raw_line
            .strip_suffix(b"\r")
            .unwrap_or(raw_line)
            .trim_ascii_start();
        if (line.len() >= 5 && line[..5].eq_ignore_ascii_case(b"retr "))
            || (line.len() >= 4 && line[..4].eq_ignore_ascii_case(b"top "))
        {
            count += 1;
        }
    }
    count
}

fn looks_smtp_protocol(c2s: &[u8], s2c: &[u8]) -> bool {
    let has_cmd = find_subslice_ascii_ci(c2s, b"EHLO").is_some()
        || find_subslice_ascii_ci(c2s, b"HELO").is_some()
        || find_subslice_ascii_ci(c2s, b"MAIL FROM:").is_some();
    let has_banner = s2c.starts_with(b"220 ") || count_smtp_354_replies(s2c) > 0;
    has_banner && has_cmd
}

fn looks_pop3_protocol(c2s: &[u8], s2c: &[u8]) -> bool {
    let has_banner = s2c.len() >= 3 && s2c[..3].eq_ignore_ascii_case(b"+OK");
    let has_cmd = count_pop3_retr_top_cmds(c2s) > 0;
    has_banner && has_cmd
}

fn looks_imap_protocol(s2c: &[u8]) -> bool {
    let has_banner = s2c.len() >= 4 && s2c[..4].eq_ignore_ascii_case(b"* OK");
    let has_fetch = find_subslice_ascii_ci(s2c, b"FETCH").is_some();
    has_banner && has_fetch
}

fn is_smtp_354_line(line: &[u8]) -> bool {
    line.starts_with(b"354") && (line.len() == 3 || matches!(line[3], b' ' | b'\t'))
}

fn is_smtp_final_reply_line(line: &[u8]) -> bool {
    line.len() >= 3
        && line[..3].iter().all(|b| b.is_ascii_digit())
        && (line.len() == 3 || matches!(line[3], b' ' | b'\t'))
}

fn is_smtp_error_reply_line(line: &[u8]) -> bool {
    is_smtp_final_reply_line(line) && matches!(line[0], b'4' | b'5')
}

/// Chronologically synchronize SMTP `DATA` commands with server `354` replies
/// using ordered client/server segments.
///
/// Only enters DATA-capture mode after a client `DATA` command whose
/// corresponding final server reply is `354`. Rejects/skips any `DATA`
/// answered by non-`354` error replies (e.g. `503`/`554`). Always keeps
/// `is_valid_mail_candidate` as defense-in-depth and sets `truncated = true`
/// if an active `DATA` transfer is unterminated at EOF or exceeds size caps.
fn extract_smtp_messages_from_segments(
    segments: &[StreamSegment],
    client_is_b2a: bool,
) -> (Vec<Vec<u8>>, bool) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum SmtpState {
        Command,
        AwaitingDataReply,
        InData,
    }

    let mut state = SmtpState::Command;
    let mut out = Vec::new();
    let mut truncated = false;
    let mut client_line_buf = Vec::new();
    let mut server_line_buf = Vec::new();
    let mut cur_msg = Vec::new();
    let mut cur_msg_overflow = false;
    let mut cur_msg_empty = true;
    let mut saw_banner = false;
    let mut saw_smtp_cmd = false;
    let mut saw_data_cmd = false;
    let mut pending_pre_data_cmds: usize = 0;

    for seg in segments {
        if out.len() >= MAX_MAIL_MESSAGES {
            truncated = true;
            break;
        }
        let is_client = seg.is_b2a == client_is_b2a;
        let line_buf = if is_client {
            &mut client_line_buf
        } else {
            &mut server_line_buf
        };
        for &b in &seg.data {
            if b != b'\n' {
                if line_buf.len() < MAX_MAIL_STREAM_BYTES {
                    line_buf.push(b);
                } else if is_client && state == SmtpState::InData {
                    cur_msg_overflow = true;
                    truncated = true;
                }
                continue;
            }
            let raw_line = line_buf.strip_suffix(b"\r").unwrap_or(line_buf.as_slice());
            if is_client {
                match state {
                    SmtpState::Command => {
                        let trimmed = raw_line.trim_ascii();
                        if trimmed.eq_ignore_ascii_case(b"DATA") {
                            saw_data_cmd = true;
                            state = SmtpState::AwaitingDataReply;
                        } else if !trimmed.is_empty() {
                            if (trimmed.len() >= 4
                                && (trimmed[..4].eq_ignore_ascii_case(b"EHLO")
                                    || trimmed[..4].eq_ignore_ascii_case(b"HELO")))
                                || (trimmed.len() >= 10
                                    && trimmed[..10].eq_ignore_ascii_case(b"MAIL FROM:"))
                            {
                                saw_smtp_cmd = true;
                            }
                            pending_pre_data_cmds = pending_pre_data_cmds.saturating_add(1);
                        }
                    }
                    SmtpState::AwaitingDataReply => {
                        // Discard any premature/rejected client lines until server returns `354`.
                        let trimmed = raw_line.trim_ascii();
                        if trimmed.eq_ignore_ascii_case(b"DATA") {
                            saw_data_cmd = true;
                        }
                    }
                    SmtpState::InData => {
                        if raw_line == b"." {
                            let candidate = cur_msg.as_slice();
                            if !cur_msg_empty && is_valid_mail_candidate(candidate) {
                                if cur_msg_overflow {
                                    truncated = true;
                                }
                                out.push(dot_unstuff(candidate));
                            }
                            cur_msg.clear();
                            cur_msg_overflow = false;
                            cur_msg_empty = true;
                            state = SmtpState::Command;
                            pending_pre_data_cmds = 1;
                        } else if !cur_msg_overflow {
                            // Append line + CRLF (matching byte length of original line ending).
                            let line_with_eol_len = line_buf.len() + 1;
                            if cur_msg.len().saturating_add(line_with_eol_len)
                                <= MAX_MAIL_SINGLE_BYTES
                            {
                                cur_msg.extend_from_slice(line_buf);
                                cur_msg.push(b'\n');
                                cur_msg_empty = false;
                            } else {
                                let take = MAX_MAIL_SINGLE_BYTES.saturating_sub(cur_msg.len());
                                if take > 0 {
                                    cur_msg
                                        .extend_from_slice(&line_buf[..take.min(line_buf.len())]);
                                    cur_msg_empty = false;
                                }
                                cur_msg_overflow = true;
                                truncated = true;
                            }
                        }
                    }
                }
            } else if is_smtp_final_reply_line(raw_line) {
                if raw_line.starts_with(b"220 ") {
                    saw_banner = true;
                }
                match state {
                    SmtpState::Command => {
                        if pending_pre_data_cmds > 0 {
                            pending_pre_data_cmds = pending_pre_data_cmds.saturating_sub(1);
                        }
                    }
                    SmtpState::AwaitingDataReply => {
                        if is_smtp_354_line(raw_line) {
                            pending_pre_data_cmds = 0;
                            cur_msg.clear();
                            cur_msg_overflow = false;
                            cur_msg_empty = true;
                            state = SmtpState::InData;
                        } else if pending_pre_data_cmds > 0 {
                            pending_pre_data_cmds = pending_pre_data_cmds.saturating_sub(1);
                        } else if is_smtp_error_reply_line(raw_line) {
                            // DATA rejected (e.g. 503/554/4xx/5xx); ignore subsequent non-DATA lines.
                            state = SmtpState::Command;
                        }
                        // Ignore intermediate 2xx replies (e.g. pipelined MAIL/RCPT 250 OK)
                        // without entering DATA-capture mode.
                    }
                    SmtpState::InData => {}
                }
            }
            line_buf.clear();
        }
    }

    // Handle trailing partial line without newline.
    if state == SmtpState::InData && !client_line_buf.is_empty() {
        let raw_line = client_line_buf
            .strip_suffix(b"\r")
            .unwrap_or(client_line_buf.as_slice());
        if raw_line == b"." {
            if !cur_msg_empty && is_valid_mail_candidate(&cur_msg) {
                if cur_msg_overflow {
                    truncated = true;
                }
                out.push(dot_unstuff(&cur_msg));
            }
            cur_msg.clear();
            state = SmtpState::Command;
        } else if !cur_msg_overflow {
            let take = MAX_MAIL_SINGLE_BYTES.saturating_sub(cur_msg.len());
            if take > 0 {
                cur_msg.extend_from_slice(&client_line_buf[..take.min(client_line_buf.len())]);
                cur_msg_empty = false;
            }
            if client_line_buf.len() > take {
                truncated = true;
            }
        }
    }

    // Unterminated in-progress SMTP DATA at EOF must mark truncation.
    if state == SmtpState::InData {
        truncated = true;
        if !cur_msg_empty && out.len() < MAX_MAIL_MESSAGES && is_valid_mail_candidate(&cur_msg) {
            out.push(dot_unstuff(&cur_msg));
        }
    }

    if !saw_data_cmd || !(saw_banner || saw_smtp_cmd) {
        return (Vec::new(), false);
    }
    (out, truncated)
}

/// Extract raw SMTP message bodies (`DATA` ... `\r\n.\r\n`).
/// Strictly ignores/discards `AUTH` / credential lines and verifies server `354`
/// acceptance whenever `s2c` is present.
fn extract_smtp_messages(c2s: &[u8], s2c: &[u8]) -> (Vec<Vec<u8>>, bool) {
    let has_data_cmd = find_subslice_ascii_ci(c2s, b"DATA").is_some();
    if !has_data_cmd {
        return (Vec::new(), false);
    }
    let looks_smtp = s2c.starts_with(b"220 ")
        || find_subslice_ascii_ci(c2s, b"EHLO").is_some()
        || find_subslice_ascii_ci(c2s, b"HELO").is_some()
        || find_subslice_ascii_ci(c2s, b"MAIL FROM:").is_some();
    if !looks_smtp {
        return (Vec::new(), false);
    }
    let accepted_354_budget = if s2c.is_empty() {
        usize::MAX
    } else {
        let c = count_smtp_354_replies(s2c);
        if c == 0 {
            return (Vec::new(), false);
        }
        c
    };

    let mut out = Vec::new();
    let mut truncated = false;
    let mut accepted_used = 0usize;
    let mut pos = 0usize;
    let dot_terms = collect_dot_terminators(c2s);
    let mut dot_idx = 0usize;
    while pos < c2s.len() && out.len() < MAX_MAIL_MESSAGES && accepted_used < accepted_354_budget {
        let line_end = c2s[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|rel| pos + rel)
            .unwrap_or(c2s.len());
        let raw_line = &c2s[pos..line_end];
        let trimmed = raw_line
            .strip_suffix(b"\r")
            .unwrap_or(raw_line)
            .trim_ascii();
        pos = (line_end + 1).min(c2s.len());

        // Never retain or inspect AUTH lines or following base64 credentials.
        if trimmed.eq_ignore_ascii_case(b"DATA") && pos < c2s.len() {
            while dot_idx < dot_terms.len() && dot_terms[dot_idx].0 < pos {
                dot_idx += 1;
            }
            let rest = &c2s[pos..];
            if let Some(&(body_end_abs, after_abs)) = dot_terms.get(dot_idx) {
                let body_len = body_end_abs.saturating_sub(pos);
                let hit_cap = body_len > MAX_MAIL_SINGLE_BYTES;
                let take = body_len.min(MAX_MAIL_SINGLE_BYTES);
                let candidate = &rest[..take];
                if is_valid_mail_candidate(candidate) {
                    if hit_cap {
                        truncated = true;
                    }
                    out.push(dot_unstuff(candidate));
                    accepted_used += 1;
                    pos = after_abs.min(c2s.len());
                } else if hit_cap {
                    truncated = true;
                }
                // A rejected candidate (e.g. a rejected DATA body) must not skip past
                // after_abs, so keep scanning from the next line. The monotonic dot_idx
                // cursor keeps the whole pass strictly O(N).
            } else {
                let take = rest.len().min(MAX_MAIL_SINGLE_BYTES);
                let candidate = &rest[..take];
                if is_valid_mail_candidate(candidate) {
                    truncated = true;
                    out.push(dot_unstuff(candidate));
                } else if rest.len() > take {
                    truncated = true;
                }
                break;
            }
        }
    }
    (out, truncated)
}

/// Extract raw POP3 message bodies (`+OK ...` multiline responses to `RETR`/`TOP`).
/// Strictly ignores/discards `PASS` lines and greeting/status lines.
fn extract_pop3_messages(c2s: &[u8], s2c: &[u8]) -> (Vec<Vec<u8>>, bool) {
    let retr_top_budget = count_pop3_retr_top_cmds(c2s);
    if retr_top_budget == 0 {
        return (Vec::new(), false);
    }
    let mut out = Vec::new();
    let mut truncated = false;
    let mut pos = 0usize;
    let dot_terms = collect_dot_terminators(s2c);
    let mut dot_idx = 0usize;
    while pos < s2c.len() && out.len() < MAX_MAIL_MESSAGES.min(retr_top_budget) {
        let line_end = s2c[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|rel| pos + rel)
            .unwrap_or(s2c.len());
        let raw_line = &s2c[pos..line_end];
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        pos = (line_end + 1).min(s2c.len());

        if line.len() < 3 || !line[..3].eq_ignore_ascii_case(b"+OK") {
            continue;
        }
        while dot_idx < dot_terms.len() && dot_terms[dot_idx].0 < pos {
            dot_idx += 1;
        }
        let rest = &s2c[pos..];
        let Some(&(body_end_abs, after_abs)) = dot_terms.get(dot_idx) else {
            let candidate = &rest[..rest.len().min(MAX_MAIL_SINGLE_BYTES)];
            if is_valid_mail_candidate(candidate) {
                truncated = true;
                out.push(dot_unstuff(candidate));
            } else if rest.len() > MAX_MAIL_SINGLE_BYTES {
                truncated = true;
            }
            break;
        };
        let body_len = body_end_abs.saturating_sub(pos);
        let hit_cap = body_len > MAX_MAIL_SINGLE_BYTES;
        let candidate = &rest[..body_len.min(MAX_MAIL_SINGLE_BYTES)];
        if is_valid_mail_candidate(candidate) {
            if hit_cap {
                truncated = true;
            }
            out.push(dot_unstuff(candidate));
            pos = after_abs.min(s2c.len());
        } else if hit_cap {
            truncated = true;
        }
        // A rejected multiline response (e.g. a POP3 greeting) must not skip past
        // after_abs, so keep scanning from the next line with the monotonic O(1) cursor.
    }
    (out, truncated)
}

fn ctx_is_imap_msg_literal(ctx_upper: &str) -> bool {
    if ctx_upper.contains("BODY[]") || ctx_upper.contains("BODY.PEEK[]") {
        return true;
    }
    let bytes = ctx_upper.as_bytes();
    let mut off = 0usize;
    while let Some(rel) = find_subslice(&bytes[off..], b"RFC822") {
        let pos = off + rel;
        let after_pos = pos + 6;
        let rest = &ctx_upper[after_pos..];
        let before_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
        if before_ok {
            if let Some(after_dot) = rest.strip_prefix('.') {
                if after_dot.starts_with("TEXT")
                    && after_dot
                        .as_bytes()
                        .get(4)
                        .is_none_or(|b| b.is_ascii_whitespace())
                {
                    return true;
                }
                // Reject RFC822.SIZE, RFC822.HEADER, etc.
            } else if rest.is_empty()
                || rest
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_whitespace() || *b == b'{')
            {
                return true;
            }
        }
        off = after_pos;
    }
    false
}

/// Extract raw IMAP message literals (`FETCH ... BODY[]` / `RFC822` `{N}\r\n`).
/// Strictly ignores/discards `LOGIN` credential commands.
fn extract_imap_messages(s2c: &[u8]) -> (Vec<Vec<u8>>, bool) {
    let has_hint = find_subslice_ascii_ci(s2c, b"BODY[").is_some()
        || find_subslice_ascii_ci(s2c, b"BODY.PEEK[").is_some()
        || find_subslice_ascii_ci(s2c, b"RFC822").is_some();
    if !has_hint {
        return (Vec::new(), false);
    }
    let mut out = Vec::new();
    let mut truncated = false;
    let mut pos = 0usize;
    while pos < s2c.len() && out.len() < MAX_MAIL_MESSAGES {
        let Some(rel_open) = s2c[pos..].iter().position(|&b| b == b'{') else {
            break;
        };
        let open = pos + rel_open;
        let Some(rel_close) = s2c[open + 1..].iter().take(16).position(|&b| b == b'}') else {
            pos = open + 1;
            continue;
        };
        let close = open + 1 + rel_close;
        let num_bytes = &s2c[open + 1..close];
        let Ok(num_str) = std::str::from_utf8(num_bytes) else {
            pos = close + 1;
            continue;
        };
        let num_core = num_str.strip_suffix('+').unwrap_or(num_str);
        if num_core.is_empty() || !num_core.bytes().all(|b| b.is_ascii_digit()) {
            pos = close + 1;
            continue;
        }
        let Ok(lit_len) = num_core.parse::<usize>() else {
            pos = close + 1;
            continue;
        };
        // Check header context right before `{N}` mentions BODY[] or RFC822 (not .SIZE/.HEADER).
        let ctx_start = open.saturating_sub(96);
        let ctx = String::from_utf8_lossy(&s2c[ctx_start..open]).to_ascii_uppercase();
        if !ctx_is_imap_msg_literal(&ctx) || lit_len == 0 {
            pos = close + 1;
            continue;
        }
        if lit_len > MAX_MAIL_SINGLE_BYTES {
            truncated = true;
            pos = close + 1;
            continue;
        }
        let body_start = if s2c[close + 1..].starts_with(b"\r\n") {
            close + 3
        } else if s2c[close + 1..].starts_with(b"\n") {
            close + 2
        } else {
            pos = close + 1;
            continue;
        };
        let Some(body_end) = body_start.checked_add(lit_len) else {
            truncated = true;
            break;
        };
        if body_end > s2c.len() {
            let partial = &s2c[body_start..];
            if is_valid_mail_candidate(partial) {
                truncated = true;
                out.push(partial.to_vec());
            }
            break;
        }
        let msg = &s2c[body_start..body_end];
        if is_valid_mail_candidate(msg) {
            out.push(msg.to_vec());
        }
        pos = body_end;
    }
    (out, truncated)
}

fn looks_like_rfc5322_message(bytes: &[u8]) -> bool {
    let scan_end = bytes.len().min(MAX_MAIL_HEADER_BYTES);
    let scan = &bytes[..scan_end];
    for raw_line in scan.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            // Blank line terminates the RFC 5322 header block.
            break;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            // Folded continuation line carries no field name.
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = &line[..colon];
        if !is_rfc5322_field_name(name) {
            continue;
        }
        if name.eq_ignore_ascii_case(b"from")
            || name.eq_ignore_ascii_case(b"subject")
            || name.eq_ignore_ascii_case(b"received")
            || name.eq_ignore_ascii_case(b"mime-version")
        {
            return true;
        }
    }
    false
}

fn split_headers_and_body(raw: &[u8]) -> (&[u8], &[u8]) {
    let scan_end = raw.len().min(MAX_MAIL_HEADER_BYTES);
    let scan = &raw[..scan_end];
    let crlf = find_subslice(scan, b"\r\n\r\n").map(|p| (p, 4));
    let lf = find_subslice(scan, b"\n\n").map(|p| (p, 2));
    let (p, sep) = match (crlf, lf) {
        (Some(a), Some(b)) => {
            if a.0 <= b.0 {
                a
            } else {
                b
            }
        }
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return (scan, &[]),
    };
    (&raw[..p], &raw[(p + sep).min(raw.len())..])
}

fn parse_rfc5322_headers(hdr_bytes: &[u8]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let text = String::from_utf8_lossy(hdr_bytes);
    for raw_line in text.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if (line.starts_with(' ') || line.starts_with('\t')) && !out.is_empty() {
            if let Some(last) = out.last_mut()
                && last.1.len() < 8192
            {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let name = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if out.len() < 256 {
                out.push((name, val));
            }
        }
    }
    out
}

fn decode_q_word(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'_' => {
                out.push(b' ');
                i += 1;
            }
            b'=' if i + 2 < bytes.len() => {
                let h = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
                if let Some(val) = h.and_then(|s| u8::from_str_radix(s, 16).ok()) {
                    out.push(val);
                    i += 3;
                } else {
                    out.push(b'=');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

fn decode_with_charset(bytes: &[u8], charset: &str) -> String {
    let label = charset.trim().trim_matches('"');
    if let Some(enc) = Encoding::for_label(label.as_bytes()) {
        let (decoded, _, _) = enc.decode(bytes);
        decoded.into_owned()
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

/// Decode RFC 2047 encoded-words (`=?charset?B|Q?...?=`) safely with bounded output.
///
/// Returns `(decoded, truncated)`. If the 64-iteration cap is reached, any remaining
/// undecoded input is appended verbatim and `truncated` is set instead of silently dropping it.
fn decode_rfc2047_checked(input: &str) -> (String, bool) {
    const MAX_RFC2047_ITERATIONS: usize = 64;
    const MAX_RFC2047_OUTPUT_BYTES: usize = 4096;
    let mut out = String::new();
    let mut rest = input;
    let mut iterations = 0usize;
    let mut truncated = false;
    while iterations < MAX_RFC2047_ITERATIONS {
        iterations += 1;
        let Some(start) = rest.find("=?") else {
            out.push_str(rest);
            rest = "";
            break;
        };
        out.push_str(&rest[..start]);
        let after_start = &rest[start + 2..];
        let Some(q1) = after_start.find('?') else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        };
        let charset = &after_start[..q1];
        let after_q1 = &after_start[q1 + 1..];
        let Some(q2) = after_q1.find('?') else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        };
        let encoding = &after_q1[..q2];
        let after_q2 = &after_q1[q2 + 1..];
        let Some(end) = after_q2.find("?=") else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        };
        let payload = &after_q2[..end];
        let decoded_bytes = if encoding.eq_ignore_ascii_case("B") {
            B64_STANDARD.decode(payload.trim().as_bytes()).ok()
        } else if encoding.eq_ignore_ascii_case("Q") {
            Some(decode_q_word(payload))
        } else {
            None
        };
        if let Some(bytes) = decoded_bytes {
            out.push_str(&decode_with_charset(&bytes, charset));
        } else {
            out.push_str(&rest[start..start + 2 + q1 + 1 + q2 + 1 + end + 2]);
        }
        rest = &after_q2[end + 2..];
        // Collapse linear whitespace between adjacent encoded-words per RFC 2047 §6.2.
        if rest.trim_start().starts_with("=?") {
            let trimmed = rest.trim_start();
            if trimmed.len() != rest.len() {
                rest = trimmed;
            }
        }
        if out.len() >= MAX_RFC2047_OUTPUT_BYTES {
            truncated = true;
            rest = "";
            break;
        }
    }
    if !rest.is_empty() {
        // Iteration cap reached: preserve the remaining original text verbatim and mark truncation.
        truncated = true;
        out.push_str(rest);
    }
    (
        truncate_utf8_bytes(&out, MAX_RFC2047_OUTPUT_BYTES),
        truncated,
    )
}

/// Decode RFC 2047 encoded-words (`=?charset?B|Q?...?=`) safely with bounded output.
pub fn decode_rfc2047(input: &str) -> String {
    decode_rfc2047_checked(input).0
}

fn decode_quoted_printable(input: &[u8], max_bytes: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(input.len().min(max_bytes));
    let mut i = 0usize;
    let mut truncated = false;
    while i < input.len() {
        if out.len() >= max_bytes {
            truncated = true;
            break;
        }
        if input[i] == b'=' {
            if i + 2 < input.len() && input[i + 1] == b'\r' && input[i + 2] == b'\n' {
                i += 3;
                continue;
            }
            if i + 1 < input.len() && input[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if i + 2 < input.len()
                && let Ok(hs) = std::str::from_utf8(&input[i + 1..i + 3])
                && let Ok(val) = u8::from_str_radix(hs, 16)
            {
                out.push(val);
                i += 3;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    (out, truncated)
}

fn decode_transfer(body: &[u8], cte: &str, max_bytes: usize) -> (Vec<u8>, bool) {
    let enc = cte.trim().to_ascii_lowercase();
    if enc == "base64" {
        let cap = max_bytes.saturating_mul(2);
        let mut cleaned = Vec::with_capacity(body.len().min(cap));
        let mut truncated_in = false;
        for &b in body {
            if !b.is_ascii_whitespace() {
                if cleaned.len() >= cap {
                    truncated_in = true;
                    break;
                }
                cleaned.push(b);
            }
        }
        // Trim to multiple of 4 for lenient decoding.
        let rem = cleaned.len() % 4;
        if rem != 0 {
            cleaned.truncate(cleaned.len() - rem);
        }
        let mut decoded = match B64_STANDARD.decode(&cleaned) {
            Ok(bytes) => bytes,
            Err(_) => return (Vec::new(), true),
        };
        let mut trunc = truncated_in;
        if decoded.len() > max_bytes {
            decoded.truncate(max_bytes);
            trunc = true;
        }
        (decoded, trunc)
    } else if enc == "quoted-printable" {
        decode_quoted_printable(body, max_bytes)
    } else if body.len() > max_bytes {
        (body[..max_bytes].to_vec(), true)
    } else {
        (body.to_vec(), false)
    }
}

/// Split a header value on `;` outside double-quoted strings (RFC 2045/5322,
/// respecting backslash escapes inside `"`). Single quotes (`'`) are literal.
fn split_header_semicolons(header_val: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quote = false;
    let mut escaped = false;
    for (idx, ch) in header_val.char_indices() {
        if in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quote = false;
            }
        } else if ch == '"' {
            in_quote = true;
        } else if ch == ';' {
            parts.push(&header_val[start..idx]);
            start = idx + 1;
        }
    }
    parts.push(&header_val[start..]);
    parts
}

fn unquote_header_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut escaped = false;
        for ch in inner.chars() {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        trimmed.to_string()
    }
}

fn percent_decode_bytes(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (
                bytes.get(i + 1).and_then(|&b| (b as char).to_digit(16)),
                bytes.get(i + 2).and_then(|&b| (b as char).to_digit(16)),
            )
        {
            out.push(((h << 4) | l) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn decode_rfc2231_value(raw: &str, encoded: bool) -> String {
    let trimmed = raw.trim();
    let unquoted = if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    if !encoded {
        return unquoted.to_string();
    }
    let (charset, payload) = match unquoted.split_once('\'') {
        Some((cs, rest)) => match rest.split_once('\'') {
            Some((_lang, tail)) => (cs, tail),
            None => ("utf-8", unquoted),
        },
        None => ("utf-8", unquoted),
    };
    let bytes = percent_decode_bytes(payload);
    if charset.is_empty() {
        String::from_utf8_lossy(&bytes).into_owned()
    } else {
        decode_with_charset(&bytes, charset)
    }
}

fn header_param_parts(parts: &[&str], key: &str) -> Option<String> {
    let key_lower = key.to_ascii_lowercase();
    let mut plain: Option<String> = None;
    let mut extended: Option<String> = None;
    let mut continuations: Vec<(usize, bool, String)> = Vec::new();
    for part in parts.iter().skip(1) {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let kl = k.trim().to_ascii_lowercase();
        if kl == key_lower {
            if plain.is_none() {
                let unquoted = unquote_header_value(v);
                if !unquoted.is_empty() {
                    plain = Some(unquoted);
                }
            }
            continue;
        }
        if kl.len() > key_lower.len()
            && kl.starts_with(&key_lower)
            && kl.as_bytes()[key_lower.len()] == b'*'
        {
            let rest = &kl[key_lower.len() + 1..];
            if rest.is_empty() {
                if extended.is_none() {
                    let decoded = decode_rfc2231_value(v, true);
                    if !decoded.is_empty() {
                        extended = Some(decoded);
                    }
                }
            } else {
                let (num_part, encoded) = match rest.strip_suffix('*') {
                    Some(n) => (n, true),
                    None => (rest, false),
                };
                if let Ok(idx) = num_part.parse::<usize>() {
                    continuations.push((idx, encoded, v.trim().to_string()));
                }
            }
        }
    }
    if let Some(ext) = extended {
        return Some(ext);
    }
    if !continuations.is_empty() {
        continuations.sort_by_key(|(idx, _, _)| *idx);
        let mut combined_bytes: Vec<u8> = Vec::new();
        let mut charset = String::from("utf-8");
        for (pos, (_, encoded, raw)) in continuations.into_iter().enumerate() {
            let trimmed = raw.trim();
            let unquoted =
                if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
                    &trimmed[1..trimmed.len() - 1]
                } else {
                    trimmed
                };
            let payload = if encoded {
                let mut piece = unquoted;
                if pos == 0
                    && let Some((cs, rest)) = piece.split_once('\'')
                    && rest.contains('\'')
                {
                    if !cs.is_empty() {
                        charset = cs.to_string();
                    }
                    piece = rest.split_once('\'').map(|(_, tail)| tail).unwrap_or(rest);
                }
                let decoded = percent_decode_bytes(piece);
                combined_bytes.extend_from_slice(&decoded);
                continue;
            } else {
                unquoted
            };
            combined_bytes.extend_from_slice(payload.as_bytes());
        }
        let decoded = if charset.is_empty() {
            String::from_utf8_lossy(&combined_bytes).into_owned()
        } else {
            decode_with_charset(&combined_bytes, &charset)
        };
        if !decoded.is_empty() {
            return Some(decoded);
        }
    }
    plain
}

#[cfg(test)]
fn header_param(header_val: &str, key: &str) -> Option<String> {
    let parts = split_header_semicolons(header_val);
    header_param_parts(&parts, key)
}

fn parse_mailbox(raw: &str) -> (Option<String>, Option<String>, bool) {
    let (decoded, truncated) = decode_rfc2047_checked(raw);
    let trimmed = decoded.trim();
    if let Some(lt) = trimmed.rfind('<')
        && let Some(gt_rel) = trimmed[lt + 1..].find('>')
    {
        let addr = trimmed[lt + 1..lt + 1 + gt_rel].trim().to_ascii_lowercase();
        let display = trimmed[..lt].trim().trim_matches('"').trim();
        let disp_opt = (!display.is_empty()).then(|| sanitize_terminal_inline(display));
        let addr_opt = (!addr.is_empty() && addr.contains('@'))
            .then(|| sanitize_terminal_inline(&truncate_utf8_bytes(&addr, 256)));
        return (disp_opt, addr_opt, truncated);
    }
    let clean = trimmed.trim_matches('"').trim();
    if clean.contains('@') && !clean.contains(' ') {
        let addr = clean.to_ascii_lowercase();
        (
            None,
            Some(sanitize_terminal_inline(&truncate_utf8_bytes(&addr, 256))),
            truncated,
        )
    } else if !clean.is_empty() {
        (Some(sanitize_terminal_inline(clean)), None, truncated)
    } else {
        (None, None, truncated)
    }
}

fn email_domain(addr: &str) -> Option<String> {
    let (_, d) = addr.rsplit_once('@')?;
    let clean = d.trim().trim_end_matches('.').to_ascii_lowercase();
    (!clean.is_empty()).then_some(clean)
}

fn parse_auth_results(headers: &[(String, String)]) -> MailAuthVerdicts {
    let mut verdicts = MailAuthVerdicts::default();
    for (k, v) in headers {
        if k != "authentication-results" {
            continue;
        }
        let lower = v.to_ascii_lowercase();
        for seg in lower.split(';') {
            let s = seg.trim();
            for (field, slot) in [
                ("spf=", &mut verdicts.spf),
                ("dkim=", &mut verdicts.dkim),
                ("dmarc=", &mut verdicts.dmarc),
            ] {
                if slot.is_none()
                    && let Some(rest) = s.strip_prefix(field)
                    && let Some(verdict) = rest.split_whitespace().next()
                {
                    let clean = verdict.trim_matches(|c: char| !c.is_ascii_alphanumeric());
                    if !clean.is_empty() {
                        *slot = Some(clean.to_string());
                    }
                }
            }
        }
    }
    verdicts
}

fn is_tag_boundary(bytes: &[u8], tag_len: usize) -> bool {
    match bytes.get(tag_len) {
        None => true,
        Some(&b) => b.is_ascii_whitespace() || b == b'>' || b == b'/',
    }
}

fn decode_html_entities(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'&' {
            let ch = input[i..].chars().next().unwrap_or('&');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        // Entities are bounded to at most 12 bytes before `;`; scan only that fixed window
        // so a long run of `&` without `;` stays strictly O(N) instead of O(N^2).
        let search_end = bytes.len().min(i + 14);
        let mut semi = None;
        let mut j = i + 1;
        while j < search_end {
            if bytes[j] == b';' {
                if j - (i + 1) <= 12 {
                    semi = Some(j);
                }
                break;
            }
            j += 1;
        }
        if let Some(semi) = semi {
            let entity = &input[i + 1..semi];
            let decoded = match entity {
                "amp" => Some("&".to_string()),
                "lt" => Some("<".to_string()),
                "gt" => Some(">".to_string()),
                "quot" => Some("\"".to_string()),
                "nbsp" => Some(" ".to_string()),
                "apos" | "#39" => Some("'".to_string()),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                        .map(|c| c.to_string())
                }
                _ if entity.starts_with('#') => entity[1..]
                    .parse::<u32>()
                    .ok()
                    .and_then(char::from_u32)
                    .map(|c| c.to_string()),
                _ => None,
            };
            if let Some(d) = decoded {
                out.push_str(&d);
                i = semi + 1;
                continue;
            }
        }
        out.push('&');
        i += 1;
    }
    out
}

fn match_closing_tag_len(rem: &[u8], tag_prefix: &[u8]) -> Option<usize> {
    if rem.len() <= tag_prefix.len() || !rem[..tag_prefix.len()].eq_ignore_ascii_case(tag_prefix) {
        return None;
    }
    let mut off = tag_prefix.len();
    while off < rem.len() && rem[off].is_ascii_whitespace() {
        off += 1;
    }
    if off < rem.len() && rem[off] == b'>' {
        Some(off + 1)
    } else {
        None
    }
}

/// Strip HTML tags and `<script>`/`<style>` blocks cleanly without regex backtracking.
fn strip_html_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len().min(MAX_MAIL_BODY_PREVIEW_BYTES));
    let bytes = html.as_bytes();
    let mut i = 0usize;
    let mut in_tag = false;
    let mut skip_until: Option<&'static [u8]> = None;

    while i < bytes.len() && out.len() < MAX_MAIL_BODY_PREVIEW_BYTES {
        if let Some(close_prefix) = skip_until {
            let rem = &html[i..];
            if let Some(consumed) = match_closing_tag_len(rem.as_bytes(), close_prefix) {
                i += consumed;
                skip_until = None;
            } else {
                // Advance safely by char boundary.
                let ch_len = rem.chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                i += ch_len;
            }
            continue;
        }
        if in_tag {
            if bytes[i] == b'>' {
                in_tag = false;
                if !out.ends_with(' ') && !out.ends_with('\n') && !out.is_empty() {
                    out.push(' ');
                }
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'<' {
            let rem = &html[i..];
            let rb = rem.as_bytes();
            if rb.len() >= 7 && rb[..7].eq_ignore_ascii_case(b"<script") && is_tag_boundary(rb, 7) {
                skip_until = Some(b"</script");
                i += 7;
                continue;
            }
            if rb.len() >= 6 && rb[..6].eq_ignore_ascii_case(b"<style") && is_tag_boundary(rb, 6) {
                skip_until = Some(b"</style");
                i += 6;
                continue;
            }
            if rb.len() >= 3 && rb[..3].eq_ignore_ascii_case(b"<br") && is_tag_boundary(rb, 3) {
                out.push('\n');
            }
            in_tag = true;
            i += 1;
            continue;
        }
        let ch = html[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    let decoded_entities = decode_html_entities(&out);
    sanitize_terminal_text(
        &truncate_utf8_bytes(decoded_entities.trim(), MAX_MAIL_BODY_PREVIEW_BYTES),
        true,
    )
}

fn extract_urls(text: &str, urls: &mut Vec<String>, seen: &mut HashSet<String>) {
    let bytes = text.as_bytes();
    for scheme in [b"https://".as_slice(), b"http://".as_slice()] {
        let mut off = 0usize;
        while off < bytes.len() && urls.len() < MAX_MAIL_URLS {
            let Some(rel) = find_subslice_ascii_ci(&bytes[off..], scheme) else {
                break;
            };
            let start = off + rel;
            let rest = &text[start..];
            let end = rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']')
                })
                .unwrap_or(rest.len());
            let raw_url = rest[..end].trim_end_matches([',', '.', ';']);
            let safe_url = sanitize_terminal_inline(&truncate_utf8_bytes(raw_url, 512));
            if !safe_url.is_empty() && seen.insert(safe_url.to_ascii_lowercase()) {
                urls.push(safe_url);
            }
            off = start + end.max(scheme.len());
        }
    }
}

fn analyze_attachment_name(name: &str) -> (bool, bool) {
    let lower = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('.').collect();
    if parts.len() < 2 {
        return (false, false);
    }
    let last = *parts.last().unwrap_or(&"");
    let risky = RISKY_EXTS.contains(&last);
    let double_extension = parts.len() >= 3
        && risky
        && matches!(
            parts[parts.len() - 2],
            "pdf"
                | "doc"
                | "docx"
                | "xls"
                | "xlsx"
                | "ppt"
                | "pptx"
                | "txt"
                | "jpg"
                | "png"
                | "zip"
        );
    (risky, double_extension)
}

/// Find an RFC 2046 §5.1.1 multipart boundary delimiter at a line boundary.
/// Returns `(delim_start, after_delim_line, is_closing)`.
fn find_multipart_delim(
    body: &[u8],
    delim_bytes: &[u8],
    from: usize,
) -> Option<(usize, usize, bool)> {
    let mut pos = from;
    while pos < body.len() {
        let rel = find_subslice(&body[pos..], delim_bytes)?;
        let start = pos + rel;
        let at_line_start = start == 0 || body[start - 1] == b'\n';
        let after = start + delim_bytes.len();
        if at_line_start {
            let is_closing = body[after..].starts_with(b"--");
            let mut end = if is_closing { after + 2 } else { after };
            while end < body.len() && matches!(body[end], b' ' | b'\t') {
                end += 1;
            }
            if end == body.len() {
                return Some((start, end, is_closing));
            }
            if body[end..].starts_with(b"\r\n") {
                return Some((start, end + 2, is_closing));
            }
            if body[end] == b'\n' {
                return Some((start, end + 1, is_closing));
            }
        }
        pos = start + 1;
    }
    None
}

fn split_multipart_body<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();
    let mut parts = Vec::new();
    let mut pos = 0usize;
    while parts.len() < MAX_MAIL_MIME_PARTS {
        let Some((_, part_start, is_closing)) = find_multipart_delim(body, delim_bytes, pos) else {
            break;
        };
        if is_closing {
            break;
        }
        let next = find_multipart_delim(body, delim_bytes, part_start);
        let part_end = match next {
            Some((next_start, _, _)) => {
                let mut e = next_start;
                if e >= 2 && &body[e - 2..e] == b"\r\n" {
                    e -= 2;
                } else if e >= 1 && body[e - 1] == b'\n' {
                    e -= 1;
                }
                e
            }
            None => body.len(),
        };
        if part_end > part_start {
            parts.push(&body[part_start..part_end]);
        }
        match next {
            Some((next_start, _, closing)) => {
                if closing {
                    break;
                }
                pos = next_start;
            }
            None => break,
        }
    }
    parts
}

struct MimeCollectCtx<'a> {
    msg: &'a mut MailMessage,
    url_seen: &'a mut HashSet<String>,
    part_count: usize,
    total_budget: &'a mut usize,
}

fn collect_mime_entity(
    headers: &[(String, String)],
    body: &[u8],
    depth: usize,
    ctx: &mut MimeCollectCtx<'_>,
) {
    if depth > MAX_MAIL_MIME_DEPTH || ctx.part_count >= MAX_MAIL_MIME_PARTS {
        ctx.msg.truncated = true;
        return;
    }
    ctx.part_count += 1;

    let ct_raw = headers
        .iter()
        .find(|(k, _)| k == "content-type")
        .map(|(_, v)| v.as_str())
        .unwrap_or("text/plain");
    let ct_parts = split_header_semicolons(ct_raw);
    let ct_main = ct_parts
        .first()
        .copied()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let charset = header_param_parts(&ct_parts, "charset").unwrap_or_else(|| "utf-8".to_string());
    let boundary = header_param_parts(&ct_parts, "boundary");

    if ct_main.starts_with("multipart/")
        && let Some(b) = boundary
    {
        for part in split_multipart_body(body, &b) {
            let (ph, pb) = split_headers_and_body(part);
            let parsed_ph = parse_rfc5322_headers(ph);
            collect_mime_entity(&parsed_ph, pb, depth + 1, ctx);
        }
        return;
    }

    let cd_raw = headers
        .iter()
        .find(|(k, _)| k == "content-disposition")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let cd_parts = split_header_semicolons(cd_raw);
    let cd_main = cd_parts
        .first()
        .copied()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let filename = header_param_parts(&cd_parts, "filename")
        .or_else(|| header_param_parts(&ct_parts, "name"))
        .map(|n| {
            let (decoded_name, tr) = decode_rfc2047_checked(&n);
            if tr {
                ctx.msg.truncated = true;
            }
            let clean = sanitize_terminal_inline(&truncate_utf8_bytes(&decoded_name, 1024));
            if !charge_mail_budget(ctx.total_budget, clean.len()) {
                ctx.msg.truncated = true;
            }
            clean
        });

    let cte = headers
        .iter()
        .find(|(k, _)| k == "content-transfer-encoding")
        .map(|(_, v)| v.as_str())
        .unwrap_or("7bit");

    let room = MAX_MAIL_TOTAL_BYTES.saturating_sub(*ctx.total_budget);
    let part_cap = room.min(MAX_MAIL_SINGLE_BYTES);
    let (decoded, trunc) = decode_transfer(body, cte, part_cap);
    if trunc {
        ctx.msg.truncated = true;
    }
    if !charge_mail_budget(ctx.total_budget, decoded.len()) {
        ctx.msg.truncated = true;
    }

    let is_attachment =
        cd_main == "attachment" || (filename.is_some() && !ct_main.starts_with("multipart/"));
    if is_attachment {
        if ctx.msg.attachments.len() < MAX_MAIL_ATTACHMENTS {
            let fname = filename.unwrap_or_else(|| "unnamed".to_string());
            let mut hasher = Sha256::new();
            hasher.update(&decoded);
            let digest = hex::encode(hasher.finalize());
            let (risky, double_extension) = analyze_attachment_name(&fname);
            ctx.msg.attachments.push(MailAttachment {
                filename: fname,
                content_type: ct_main.clone(),
                decoded_size: decoded.len(),
                sha256: digest,
                risky,
                double_extension,
            });
        } else {
            ctx.msg.truncated = true;
        }
        return;
    }

    if ct_main.starts_with("text/plain") {
        let text = decode_with_charset(&decoded, &charset);
        extract_urls(&text, &mut ctx.msg.urls, ctx.url_seen);
        if ctx.msg.text_preview.is_none() {
            let clean = sanitize_terminal_text(
                &truncate_utf8_bytes(&text, MAX_MAIL_BODY_PREVIEW_BYTES),
                true,
            );
            if charge_mail_budget(ctx.total_budget, clean.len()) {
                ctx.msg.text_preview = Some(clean);
            } else {
                ctx.msg.truncated = true;
            }
        }
    } else if ct_main.starts_with("text/html") {
        let raw_html = decode_with_charset(&decoded, &charset);
        extract_urls(&raw_html, &mut ctx.msg.urls, ctx.url_seen);
        if ctx.msg.html_preview.is_none() {
            let preview = strip_html_tags(&raw_html);
            if charge_mail_budget(ctx.total_budget, preview.len()) {
                ctx.msg.html_preview = Some(preview);
            } else {
                ctx.msg.truncated = true;
            }
        }
    }
}

fn url_host(url: &str) -> Option<&str> {
    let bytes = url.as_bytes();
    let rest = if bytes.len() >= 8 && bytes[..8].eq_ignore_ascii_case(b"https://") {
        &url[8..]
    } else if bytes.len() >= 7 && bytes[..7].eq_ignore_ascii_case(b"http://") {
        &url[7..]
    } else {
        return None;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let auth = &rest[..end];
    let host_port = auth.rsplit_once('@').map(|(_, h)| h).unwrap_or(auth);
    if host_port.starts_with('[') {
        host_port.find(']').map(|b| &host_port[1..b])
    } else {
        Some(host_port.split(':').next().unwrap_or(host_port))
    }
}

fn is_ip_literal(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
}

fn score_phishing(msg: &mut MailMessage) {
    let mut score: u16 = 0;
    let mut reasons = Vec::new();

    let from_dom = msg.from_addr.as_deref().and_then(email_domain);
    let reply_dom = msg.reply_to_addr.as_deref().and_then(email_domain);
    let ret_dom = msg.return_path_addr.as_deref().and_then(email_domain);

    if let (Some(fd), Some(rd)) = (&from_dom, &reply_dom)
        && fd != rd
    {
        score += 25;
        reasons.push(format!("From 域名 ({fd}) 与 Reply-To 域名 ({rd}) 不一致"));
    }
    if let (Some(fd), Some(rpd)) = (&from_dom, &ret_dom)
        && fd != rpd
    {
        score += 15;
        reasons.push(format!(
            "From 域名 ({fd}) 与 Return-Path 域名 ({rpd}) 不一致"
        ));
    }

    if let (Some(disp), Some(fd)) = (&msg.from_display, &from_dom) {
        let dl = disp.to_ascii_lowercase();
        if let Some(spoof_dom) = email_domain(&dl)
            && !spoof_dom.contains(fd.as_str())
            && !fd.contains(&spoof_dom)
        {
            score += 25;
            reasons.push(format!(
                "显示名疑似仿冒邮箱域名 ({spoof_dom})，与实际发件域名 ({fd}) 不符"
            ));
        }
    }

    if let Some(ref spf) = msg.auth.spf {
        match spf.as_str() {
            "fail" => {
                score += 20;
                reasons.push("SPF 校验失败 (fail)".to_string());
            }
            "softfail" => {
                score += 10;
                reasons.push("SPF 校验软失败 (softfail)".to_string());
            }
            _ => {}
        }
    }
    if msg.auth.dkim.as_deref() == Some("fail") {
        score += 20;
        reasons.push("DKIM 签名校验失败 (fail)".to_string());
    }
    if msg.auth.dmarc.as_deref() == Some("fail") {
        score += 25;
        reasons.push("DMARC 策略校验失败 (fail)".to_string());
    }

    let mut has_punycode = [
        from_dom.as_deref(),
        reply_dom.as_deref(),
        ret_dom.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|d| d.contains("xn--"));
    let mut has_ip_url = false;
    for url in &msg.urls {
        if let Some(h) = url_host(url) {
            if h.to_ascii_lowercase().contains("xn--") {
                has_punycode = true;
            }
            if is_ip_literal(h) {
                has_ip_url = true;
            }
        }
    }
    if has_punycode {
        score += 20;
        reasons.push("发件域或链接包含 IDN Punycode (xn--) 同形异义风险".to_string());
    }
    if has_ip_url {
        score += 15;
        reasons.push("正文包含直接 IP 字面量链接".to_string());
    }

    for att in &msg.attachments {
        if att.double_extension {
            score += 30;
            reasons.push(format!("高危双扩展名附件：{}", att.filename));
        } else if att.risky {
            score += 25;
            reasons.push(format!("高危可执行/脚本附件：{}", att.filename));
        }
    }

    let capped = score.min(100) as u8;
    msg.risk_score = capped;
    msg.risk_level = if capped >= 50 {
        "高危"
    } else if capped >= 25 {
        "可疑"
    } else if capped > 0 {
        "低风险"
    } else {
        "正常"
    }
    .to_string();
    msg.risk_reasons = reasons;
}

#[allow(clippy::too_many_arguments)]
fn parse_mail_message(
    raw: &[u8],
    protocol: &str,
    stream_id: u32,
    src_ip: String,
    dst_ip: String,
    first_frame: u32,
    last_frame: u32,
    total_budget: &mut usize,
) -> MailMessage {
    let (hdr_bytes, body_bytes) = split_headers_and_body(raw);
    let headers = parse_rfc5322_headers(hdr_bytes);

    let mut msg = MailMessage {
        protocol: protocol.to_string(),
        stream_id,
        src_ip,
        dst_ip,
        first_frame,
        last_frame,
        ..MailMessage::default()
    };

    let mut headers_exhausted = false;
    for (k, v) in &headers {
        // Header names/values count against the shared 16 MiB mail byte budget.
        if !charge_mail_budget(total_budget, k.len().saturating_add(v.len())) {
            msg.truncated = true;
            headers_exhausted = true;
            break;
        }
        match k.as_str() {
            "from" if msg.from_addr.is_none() && msg.from_display.is_none() => {
                let (d, a, tr) = parse_mailbox(v);
                if tr {
                    msg.truncated = true;
                }
                msg.from_display = d;
                msg.from_addr = a;
            }
            "reply-to" if msg.reply_to_addr.is_none() => {
                let (_, a, tr) = parse_mailbox(v);
                if tr {
                    msg.truncated = true;
                }
                msg.reply_to_addr = a;
            }
            "return-path" if msg.return_path_addr.is_none() => {
                let (_, a, tr) = parse_mailbox(v);
                if tr {
                    msg.truncated = true;
                }
                msg.return_path_addr = a;
            }
            "to" if msg.to_addrs.len() < 16 => {
                for part in v.split(',') {
                    if msg.to_addrs.len() >= 16 {
                        break;
                    }
                    let (_, addr, tr) = parse_mailbox(part);
                    if tr {
                        msg.truncated = true;
                    }
                    if let Some(addr) = addr {
                        msg.to_addrs.push(addr);
                    }
                }
            }
            "subject" if msg.subject.is_empty() => {
                let (decoded, tr) = decode_rfc2047_checked(v);
                if tr {
                    msg.truncated = true;
                }
                msg.subject = sanitize_terminal_inline(&truncate_utf8_bytes(&decoded, 4096));
            }
            "date" if msg.date.is_none() => {
                msg.date = Some(sanitize_terminal_inline(&truncate_utf8_bytes(v, 128)));
            }
            "message-id" if msg.message_id.is_none() => {
                msg.message_id = Some(sanitize_terminal_inline(&truncate_utf8_bytes(v, 256)));
            }
            "received" if msg.received_hops.len() < MAX_MAIL_RECEIVED_HOPS => {
                msg.received_hops
                    .push(sanitize_terminal_inline(&truncate_utf8_bytes(v, 512)));
            }
            _ => {}
        }
    }
    if headers_exhausted {
        msg.auth = MailAuthVerdicts::default();
    } else {
        msg.auth = parse_auth_results(&headers);
    }

    let mut url_seen = HashSet::new();
    let mut ctx = MimeCollectCtx {
        msg: &mut msg,
        url_seen: &mut url_seen,
        part_count: 0,
        total_budget,
    };
    collect_mime_entity(&headers, body_bytes, 0, &mut ctx);
    score_phishing(&mut msg);
    msg
}

/// Analyze SMTP/POP3/IMAP emails inside a capture index (zero credential retention).
pub fn analyze_mail(index: &CaptureIndex) -> MailReport {
    analyze_mail_cancellable(index, None)
}

fn is_smtp_port(port: u16) -> bool {
    matches!(port, 25 | 465 | 587 | 2525)
}

fn is_pop3_port(port: u16) -> bool {
    matches!(port, 110 | 995)
}

fn is_imap_port(port: u16) -> bool {
    matches!(port, 143 | 993)
}

/// Cancellable variant of [`analyze_mail`].
pub fn analyze_mail_cancellable(index: &CaptureIndex, cancel: Option<&AtomicBool>) -> MailReport {
    let mut report = MailReport::default();
    let mut file = match index.open_verified_capture_file() {
        Ok(f) => f,
        Err(e) => {
            report.truncated = true;
            let note = format!(
                "无法打开原始抓包文件（{}），邮件分析不可用：{e}",
                index.path.display()
            );
            push_note_once(&mut report.notes, &note);
            return report;
        }
    };
    let mut scratch = Vec::new();
    let mut read_error_noted = false;

    for stream in &index.streams {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            break;
        }
        if stream.proto != TransportProto::Tcp {
            continue;
        }
        // Implicit TLS ports (SMTPS 465, IMAPS 993, POP3S 995) carry only ciphertext,
        // so skip plaintext protocol reassembly on their streams.
        if matches!(stream.dst_port, 465 | 993 | 995) || matches!(stream.src_port, 465 | 993 | 995)
        {
            continue;
        }
        if report.messages.len() >= MAX_MAIL_MESSAGES
            || report.total_bytes_processed >= MAX_MAIL_TOTAL_BYTES
        {
            report.truncated = true;
            push_note_once(
                &mut report.notes,
                "邮件数量或总字节预算已达上限，后续流已截断",
            );
            break;
        }

        let smtp_dst = is_smtp_port(stream.dst_port);
        let smtp_src = is_smtp_port(stream.src_port);
        let pop3_dst = is_pop3_port(stream.dst_port);
        let pop3_src = is_pop3_port(stream.src_port);
        let imap_dst = is_imap_port(stream.dst_port);
        let imap_src = is_imap_port(stream.src_port);

        let is_mail_port = smtp_dst || smtp_src || pop3_dst || pop3_src || imap_dst || imap_src;
        // Only follow streams on mail ports to avoid unnecessary full-capture I/O.
        if !is_mail_port {
            continue;
        }
        let payload_res = if smtp_dst || smtp_src {
            index.follow_tcp_stream_chronological_from(
                &mut file,
                &mut scratch,
                stream.id,
                MAX_MAIL_STREAM_BYTES,
            )
        } else {
            index.follow_stream_from(&mut file, &mut scratch, stream.id, MAX_MAIL_STREAM_BYTES)
        };
        let Ok(payload) = payload_res else {
            report.truncated = true;
            if !read_error_noted {
                read_error_noted = true;
                push_note_once(
                    &mut report.notes,
                    "部分邮件流在读取重组时失败，结果可能不完整",
                );
            }
            continue;
        };
        if payload.segments.is_empty() {
            continue;
        }
        if payload.truncated {
            report.truncated = true;
        }

        let has_a2b = payload
            .segments
            .iter()
            .any(|seg| !seg.is_b2a && !seg.data.is_empty());
        let has_b2a = payload
            .segments
            .iter()
            .any(|seg| seg.is_b2a && !seg.data.is_empty());
        // Chronological SMTP extraction consumes `segments` directly; avoid building two
        // additional 4 MiB-direction byte copies when that path is selected.
        let smtp_uses_segments = (smtp_dst && has_b2a) || (smtp_src && !smtp_dst && has_a2b);
        let mut a2b = Vec::new();
        let mut b2a = Vec::new();
        if !smtp_uses_segments {
            for seg in &payload.segments {
                let dst = if seg.is_b2a { &mut b2a } else { &mut a2b };
                if dst.len() < MAX_MAIL_STREAM_BYTES {
                    let take = seg.data.len().min(MAX_MAIL_STREAM_BYTES - dst.len());
                    dst.extend_from_slice(&seg.data[..take]);
                }
            }
        }

        // Strict protocol dispatch by port / banner / commands (orient client->server once).
        let (proto_name, msgs, proto_trunc): (&'static str, Vec<Vec<u8>>, bool) =
            if smtp_dst || (!smtp_src && looks_smtp_protocol(&a2b, &b2a)) {
                let (m, tr) = if !has_b2a {
                    extract_smtp_messages(&a2b, &b2a)
                } else {
                    extract_smtp_messages_from_segments(&payload.segments, false)
                };
                ("SMTP", m, tr)
            } else if smtp_src || looks_smtp_protocol(&b2a, &a2b) {
                let (m, tr) = if !has_a2b {
                    extract_smtp_messages(&b2a, &a2b)
                } else {
                    extract_smtp_messages_from_segments(&payload.segments, true)
                };
                ("SMTP", m, tr)
            } else if pop3_dst || (!pop3_src && looks_pop3_protocol(&a2b, &b2a)) {
                let (m, tr) = extract_pop3_messages(&a2b, &b2a);
                ("POP3", m, tr)
            } else if pop3_src || looks_pop3_protocol(&b2a, &a2b) {
                let (m, tr) = extract_pop3_messages(&b2a, &a2b);
                ("POP3", m, tr)
            } else if imap_dst || (!imap_src && looks_imap_protocol(&b2a)) {
                let (m, tr) = extract_imap_messages(&b2a);
                ("IMAP", m, tr)
            } else if imap_src || looks_imap_protocol(&a2b) {
                let (m, tr) = extract_imap_messages(&a2b);
                ("IMAP", m, tr)
            } else {
                continue;
            };
        if proto_trunc {
            report.truncated = true;
        }

        let first_frame = stream.first_pkt.saturating_add(1);
        let last_frame = stream.last_pkt.saturating_add(1);
        for raw_msg in msgs {
            if report.messages.len() >= MAX_MAIL_MESSAGES
                || report.total_bytes_processed >= MAX_MAIL_TOTAL_BYTES
            {
                report.truncated = true;
                break;
            }
            let mut msg = parse_mail_message(
                &raw_msg,
                proto_name,
                stream.id,
                stream.src_ip.to_string(),
                stream.dst_ip.to_string(),
                first_frame,
                last_frame,
                &mut report.total_bytes_processed,
            );
            if proto_trunc || payload.truncated {
                msg.truncated = true;
            }
            if msg.truncated {
                report.truncated = true;
            }
            report.messages.push(msg);
        }
    }

    report.messages.sort_by(|a, b| {
        b.risk_score
            .cmp(&a.risk_score)
            .then_with(|| a.first_frame.cmp(&b.first_frame))
    });
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_rfc2047_and_detects_phishing_heuristics() {
        let subj_encoded = format!(
            "=?UTF-8?B?{}?=",
            B64_STANDARD.encode("紧急账单通知".as_bytes())
        );
        let raw = format!(
            "From: \"admin@bank.example\" <attacker@xn--b1aew.test>\r\n\
             Reply-To: collect@evil-reply.test\r\n\
             Return-Path: <bounce@mailer.test>\r\n\
             To: victim@corp.test\r\n\
             Subject: {subj_encoded}\r\n\
             Authentication-Results: mx.corp.test; spf=fail; dkim=fail; dmarc=fail\r\n\
             Received: from unknown (1.2.3.4) by mx.corp.test\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"BOUND123\"\r\n\
             \r\n\
             --BOUND123\r\n\
             Content-Type: text/html; charset=utf-8\r\n\
             Content-Transfer-Encoding: quoted-printable\r\n\
             \r\n\
             <html><script>alert(1)</script><body>请点击 <a href=3D\"http://198.51.100.10/login\">验证</a></body></html>\r\n\
             --BOUND123\r\n\
             Content-Type: application/octet-stream; name=\"invoice.pdf.exe\"\r\n\
             Content-Disposition: attachment; filename=\"invoice.pdf.exe\"\r\n\
             Content-Transfer-Encoding: base64\r\n\
             \r\n\
             YmVuaWduLWRhdGE=\r\n\
             --BOUND123--\r\n"
        );
        let mut budget = 0usize;
        let msg = parse_mail_message(
            raw.as_bytes(),
            "SMTP",
            1,
            "10.0.0.1".into(),
            "10.0.0.2".into(),
            1,
            10,
            &mut budget,
        );
        assert_eq!(msg.subject, "紧急账单通知");
        assert_eq!(msg.auth.spf.as_deref(), Some("fail"));
        assert_eq!(msg.auth.dkim.as_deref(), Some("fail"));
        assert_eq!(msg.auth.dmarc.as_deref(), Some("fail"));
        assert_eq!(msg.received_hops.len(), 1);
        assert!(msg.html_preview.as_deref().unwrap_or("").contains("请点击"));
        assert!(
            !msg.html_preview
                .as_deref()
                .unwrap_or("")
                .contains("alert(1)")
        );
        assert!(msg.urls.iter().any(|u| u == "http://198.51.100.10/login"));
        assert_eq!(msg.attachments.len(), 1);
        assert!(msg.attachments[0].double_extension);
        assert!(msg.attachments[0].risky);
        assert_eq!(msg.attachments[0].decoded_size, b"benign-data".len());
        assert_eq!(msg.risk_level, "高危");
        assert!(msg.risk_score >= 50);
    }

    #[test]
    fn extracts_smtp_dot_unstuffed_and_discards_auth() {
        let c2s = b"EHLO client.test\r\n\
AUTH LOGIN\r\n\
c2VjcmV0LXVzZXI=\r\n\
c2VjcmV0LXBhc3M=\r\n\
MAIL FROM:<a@test.example>\r\n\
RCPT TO:<b@test.example>\r\n\
DATA\r\n\
From: a@test.example\r\n\
Subject: hello\r\n\
\r\n\
..leading dot line\r\n\
.\r\n\
QUIT\r\n";
        let s2c = b"220 mx.test ESMTP\r\n250 OK\r\n354 End data\r\n250 Queued\r\n";
        let (msgs, trunc) = extract_smtp_messages(c2s, s2c);
        assert!(!trunc);
        assert_eq!(msgs.len(), 1);
        let body = String::from_utf8_lossy(&msgs[0]);
        assert!(body.contains(".leading dot line"));
        assert!(!body.contains("c2VjcmV0LXBhc3M="));
    }

    #[test]
    fn rejected_smtp_data_never_leaks_auth_credentials() {
        let secret = "c2VjcmV0LXBsYWluLXB3";
        let c2s = format!(
            "EHLO client.test\r\n\
             DATA\r\n\
             AUTH PLAIN {secret}\r\n\
             MAIL FROM:<a@test.example>\r\n\
             DATA\r\n\
             From: a@test.example\r\n\
             Subject: real\r\n\
             \r\n\
             body\r\n\
             .\r\n\
             QUIT\r\n"
        );
        // Only 503 rejected: 0 messages extracted!
        let s2c_reject = b"220 mx.test ESMTP\r\n250 OK\r\n503 Bad sequence\r\n";
        let (msgs, _) = extract_smtp_messages(c2s.as_bytes(), s2c_reject);
        assert!(msgs.is_empty());

        // First DATA rejected (contains AUTH), second DATA accepted (354).
        let s2c_mixed =
            b"220 mx.test ESMTP\r\n250 OK\r\n503 Bad\r\n235 OK\r\n250 OK\r\n354 Go\r\n250 OK\r\n";
        let (msgs2, _) = extract_smtp_messages(c2s.as_bytes(), s2c_mixed);
        assert_eq!(msgs2.len(), 1);
        let body = String::from_utf8_lossy(&msgs2[0]);
        assert!(!body.contains(secret));
        assert!(body.contains("Subject: real"));
    }

    #[test]
    fn pop3_ignores_greeting_with_colon_and_imap_ignores_rfc822_size_header() {
        let pop_c2s = b"USER a\r\nPASS secret\r\nRETR 1\r\nQUIT\r\n";
        let pop_s2c = b"+OK server ready: <123@mx>\r\n+OK\r\n+OK 40 octets\r\nFrom: p@example.test\r\nSubject: ok\r\n\r\nhi\r\n.\r\n";
        let (pop_msgs, _) = extract_pop3_messages(pop_c2s, pop_s2c);
        assert_eq!(pop_msgs.len(), 1);
        let pop_text = String::from_utf8_lossy(&pop_msgs[0]);
        assert!(!pop_text.contains("server ready"));
        assert!(pop_text.starts_with("From: p@example.test"));

        let hdr_lit = b"From: x@example.test\r\nSubject: only-hdr\r\n";
        let imap_s2c = format!(
            "* 1 FETCH (RFC822.SIZE 100 RFC822.HEADER {{{}}}\r\n",
            hdr_lit.len()
        );
        let mut imap_bytes = imap_s2c.into_bytes();
        imap_bytes.extend_from_slice(hdr_lit);
        imap_bytes.extend_from_slice(b")\r\n");
        let (imap_msgs, _) = extract_imap_messages(&imap_bytes);
        assert!(imap_msgs.is_empty());
    }

    #[test]
    fn mime_boundary_prevents_prefix_collision_and_handles_quoted_semicolons() {
        let ct = "multipart/mixed; boundary=\"a;b\"";
        assert_eq!(header_param(ct, "boundary").as_deref(), Some("a;b"));
        let cd = "attachment; filename=\"x;y.txt\"";
        assert_eq!(header_param(cd, "filename").as_deref(), Some("x;y.txt"));

        let body = b"preamble --BOUND inline\r\n\
--BOUND_EXTRA\r\n\
should not start here\r\n\
--BOUND\r\n\
Content-Type: text/plain\r\n\
\r\n\
hello --BOUND inside line\r\n\
--BOUND_STILL_BODY\r\n\
--BOUND--\r\n";
        let parts = split_multipart_body(body, "BOUND");
        assert_eq!(parts.len(), 1);
        let part_str = String::from_utf8_lossy(parts[0]);
        assert!(part_str.contains("hello --BOUND inside line"));
        assert!(part_str.contains("--BOUND_STILL_BODY"));
        assert!(!part_str.contains("should not start here"));
    }

    #[test]
    fn phishing_edge_cases_uppercase_url_trailing_dot_and_html_entities() {
        let mut urls = Vec::new();
        let mut seen = HashSet::new();
        extract_urls(
            "Visit HTTP://198.51.100.1/a and Https://xn--test.example/b",
            &mut urls,
            &mut seen,
        );
        assert_eq!(urls.len(), 2);
        assert_eq!(url_host(&urls[0]), Some("xn--test.example"));
        assert_eq!(url_host(&urls[1]), Some("198.51.100.1"));

        let (risky, dbl) = analyze_attachment_name("invoice.pdf.exe.");
        assert!(risky);
        assert!(dbl);

        let stripped = strip_html_tags(
            "<scripting>ok</scripting><p>it&#39;s &apos;fine&apos; &#x41;</p><script>bad()</script>",
        );
        assert!(stripped.contains("ok"));
        assert!(stripped.contains("it's 'fine' A"));
        assert!(!stripped.contains("bad()"));
    }

    #[test]
    fn base64_with_crlf_does_not_falsely_truncate() {
        let payload = vec![b'A'; 40];
        let mut b64 = B64_STANDARD.encode(&payload).into_bytes();
        // Insert CRLFs so raw length exceeds 2 * max_bytes while non-whitespace fits.
        let mut wrapped = Vec::new();
        for ch in b64.drain(..) {
            wrapped.push(ch);
            wrapped.extend_from_slice(b"\r\n");
        }
        let (decoded, trunc) = decode_transfer(&wrapped, "base64", 40);
        assert!(!trunc);
        assert_eq!(decoded, payload);
    }

    #[test]
    fn smtp_multi_data_chronological_sync_rejects_first_data_with_secret() {
        let secret = "c2VjcmV0LXBsYWluLXRva2Vu";
        let segments = vec![
            StreamSegment {
                is_b2a: true,
                data: b"220 mx.test ESMTP\r\n".to_vec(),
            },
            StreamSegment {
                is_b2a: false,
                data: b"EHLO client.test\r\n".to_vec(),
            },
            StreamSegment {
                is_b2a: true,
                data: b"250-mx.test\r\n250 OK\r\n".to_vec(),
            },
            StreamSegment {
                is_b2a: false,
                data: b"DATA\r\n".to_vec(),
            },
            StreamSegment {
                is_b2a: true,
                data: b"503 Bad sequence of commands\r\n".to_vec(),
            },
            // Spoofed/rejected DATA payload containing headers + blank line + AUTH PLAIN secret + '.'
            StreamSegment {
                is_b2a: false,
                data: format!(
                    "From: spoof@evil.test\r\nSubject: decoy\r\n\r\nAUTH PLAIN {secret}\r\n.\r\n"
                )
                .into_bytes(),
            },
            StreamSegment {
                is_b2a: false,
                data: b"DATA\r\n".to_vec(),
            },
            StreamSegment {
                is_b2a: true,
                data: b"354 End data with <CR><LF>.<CR><LF>\r\n".to_vec(),
            },
            StreamSegment {
                is_b2a: false,
                data:
                    b"From: alice@example.test\r\nSubject: real-email\r\n\r\nhello world\r\n.\r\n"
                        .to_vec(),
            },
            StreamSegment {
                is_b2a: true,
                data: b"250 Queued\r\n".to_vec(),
            },
        ];
        let (msgs, trunc) = extract_smtp_messages_from_segments(&segments, false);
        assert!(!trunc);
        assert_eq!(msgs.len(), 1);
        let body = String::from_utf8_lossy(&msgs[0]);
        assert!(body.contains("Subject: real-email"));
        assert!(!body.contains("decoy"));
        assert!(!body.contains(secret));
    }

    #[test]
    fn header_params_ignore_single_quotes_and_unescape_double_quotes() {
        let cd = "attachment; filename=Bob's_report.pdf; size=123";
        assert_eq!(
            header_param(cd, "filename").as_deref(),
            Some("Bob's_report.pdf")
        );
        assert_eq!(header_param(cd, "size").as_deref(), Some("123"));

        let ct = "multipart/mixed; boundary=a'b; charset=utf-8";
        assert_eq!(header_param(ct, "boundary").as_deref(), Some("a'b"));
        assert_eq!(header_param(ct, "charset").as_deref(), Some("utf-8"));

        let quoted = r#"attachment; filename="a\";b\\c.txt"; size=42"#;
        assert_eq!(
            header_param(quoted, "filename").as_deref(),
            Some(r#"a";b\c.txt"#)
        );
        assert_eq!(header_param(quoted, "size").as_deref(), Some("42"));
    }

    #[test]
    fn unterminated_smtp_and_pop3_messages_set_truncated() {
        let smtp_c2s = b"EHLO a\r\nDATA\r\nFrom: a@test.example\r\nSubject: cut\r\n\r\npartial";
        let (msgs, trunc) = extract_smtp_messages(smtp_c2s, b"");
        assert!(trunc, "one-way unterminated SMTP DATA must set truncated");
        assert_eq!(msgs.len(), 1);

        let smtp_segs = vec![
            StreamSegment {
                is_b2a: true,
                data: b"220 mx.test ESMTP\r\n".to_vec(),
            },
            StreamSegment {
                is_b2a: false,
                data: b"DATA\r\n".to_vec(),
            },
            StreamSegment {
                is_b2a: true,
                data: b"354 Go\r\n".to_vec(),
            },
            StreamSegment {
                is_b2a: false,
                data: b"From: a@test.example\r\nSubject: seg-cut\r\n\r\npartial".to_vec(),
            },
        ];
        let (seg_msgs, seg_trunc) = extract_smtp_messages_from_segments(&smtp_segs, false);
        assert!(
            seg_trunc,
            "segment unterminated SMTP DATA must set truncated"
        );
        assert_eq!(seg_msgs.len(), 1);

        let pop_c2s = b"RETR 1\r\n";
        let pop_s2c = b"+OK 50 octets\r\nFrom: p@test.example\r\nSubject: cut\r\n\r\npartial";
        let (pop_msgs, pop_trunc) = extract_pop3_messages(pop_c2s, pop_s2c);
        assert!(pop_trunc, "unterminated POP3 RETR must set truncated");
        assert_eq!(pop_msgs.len(), 1);

        // Trailing `+OK Bye` after a complete message must NOT trigger truncation.
        let pop_complete =
            b"+OK 20 octets\r\nFrom: p@test.example\r\nSubject: ok\r\n\r\nhi\r\n.\r\n+OK Bye\r\n";
        let (pop_msgs2, pop_trunc2) = extract_pop3_messages(b"RETR 1\r\nRETR 2\r\n", pop_complete);
        assert!(!pop_trunc2, "+OK Bye must not set truncated");
        assert_eq!(pop_msgs2.len(), 1);
    }

    #[test]
    fn imap_literal_size_rejects_double_plus_and_leading_plus() {
        let valid_msg = b"From: i@example.test\r\nSubject: ok\r\n\r\nhi";
        let len = valid_msg.len();

        let make_imap = |size_tok: &str| {
            let mut b = format!("* 1 FETCH (BODY[] {{{size_tok}}}\r\n").into_bytes();
            b.extend_from_slice(valid_msg);
            b.extend_from_slice(b")\r\n");
            b
        };

        assert_eq!(
            extract_imap_messages(&make_imap(&format!("{len}"))).0.len(),
            1
        );
        assert_eq!(
            extract_imap_messages(&make_imap(&format!("{len}+")))
                .0
                .len(),
            1
        );
        assert!(
            extract_imap_messages(&make_imap(&format!("{len}++")))
                .0
                .is_empty()
        );
        assert!(
            extract_imap_messages(&make_imap(&format!("+{len}")))
                .0
                .is_empty()
        );
    }

    #[test]
    fn strip_html_tags_allows_whitespace_before_closing_angle_bracket() {
        assert_eq!(strip_html_tags("<script>x</script >hello"), "hello");
        assert_eq!(
            strip_html_tags("<style>a{color:red}</style\t\n>world"),
            "world"
        );
        assert_eq!(
            strip_html_tags("<script>a</scriptx>still-hidden</script  >visible"),
            "visible"
        );
    }

    #[test]
    fn smtp_pipelining_keeps_awaiting_data_reply_across_rcpt_error() {
        let segments = vec![
            StreamSegment {
                is_b2a: true,
                data: b"220 mx.test ESMTP\r\n".to_vec(),
            },
            StreamSegment {
                is_b2a: false,
                data: b"EHLO client.test\r\n".to_vec(),
            },
            StreamSegment {
                is_b2a: true,
                data: b"250-mx.test\r\n250 PIPELINING\r\n".to_vec(),
            },
            // Client pipelines MAIL FROM + two RCPT TOs + DATA before reading replies.
            StreamSegment {
                is_b2a: false,
                data: b"MAIL FROM:<a@test>\r\nRCPT TO:<bad@test>\r\nRCPT TO:<good@test>\r\nDATA\r\n"
                    .to_vec(),
            },
            // Server rejects the bad RCPT with 550, accepts the good one with 250, then sends 354.
            StreamSegment {
                is_b2a: true,
                data: b"250 OK\r\n550 No such user\r\n250 OK\r\n354 End data with <CR><LF>.<CR><LF>\r\n"
                    .to_vec(),
            },
            StreamSegment {
                is_b2a: false,
                data: b"From: a@test\r\nSubject: pipelined-ok\r\n\r\nhello pipelining\r\n.\r\n"
                    .to_vec(),
            },
            StreamSegment {
                is_b2a: true,
                data: b"250 Queued\r\n".to_vec(),
            },
        ];
        let (msgs, trunc) = extract_smtp_messages_from_segments(&segments, false);
        assert!(!trunc);
        assert_eq!(msgs.len(), 1);
        let body = String::from_utf8_lossy(&msgs[0]);
        assert!(body.contains("Subject: pipelined-ok"));
        assert!(body.contains("hello pipelining"));
    }
}
