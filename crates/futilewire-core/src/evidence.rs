//! Offline evidence bundle exporter with optional deterministic redaction.
//!
//! Creates a brand-new directory outside the original capture directory tree and
//! writes six deterministic files:
//! - `alerts.csv` (RFC 4180 UTF-8 CSV with formula-injection neutralization)
//! - `report.html` (self-contained, CSP `default-src 'none'`, full HTML escaping, zero scripts/external links)
//! - `report.json` (structured summary, metadata/hashes only — no raw payloads)
//! - `report.md` (concise Chinese Markdown report)
//! - `storyline.csv` (RFC 4180 UTF-8 CSV with formula-injection neutralization)
//! - `SHA256SUMS.txt` (streamed lowercase SHA-256 digests of the five files above)

use std::collections::{HashMap, HashSet};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::auth_lateral::AuthLateralReport;
use crate::error::CoreError;
use crate::extract::{ExtractedArtifact, try_is_inside_capture_tree};
use crate::intel::{AttackMapping, IntelReport, StorylineReport};
use crate::lan_anomaly::LanAnomalyReport;
use crate::model::{CaptureIndex, CaptureStats, sanitize_terminal_inline, sanitize_terminal_text};
use crate::tls::TlsSummary;
use crate::web_audit::WebFinding;
use crate::webshell::{TunnelFinding, WebshellFinding};

/// Current evidence bundle schema version.
pub const EVIDENCE_BUNDLE_VERSION: &str = "1.0";

static EVIDENCE_TMP_SERIAL: AtomicU64 = AtomicU64::new(0);

/// Input snapshot assembled by CLI or GUI to freeze an offline evidence bundle.
pub struct EvidenceInput<'a> {
    pub capture_path: &'a Path,
    pub index: &'a CaptureIndex,
    pub filter_expr: Option<&'a str>,
    pub matched_packets: Option<usize>,
    pub storyline: &'a StorylineReport,
    pub intel: &'a IntelReport,
    pub web_findings: &'a [WebFinding],
    pub webshell_findings: &'a [WebshellFinding],
    pub tunnel_findings: &'a [TunnelFinding],
    pub artifacts: &'a [ExtractedArtifact],
    pub tls_summary: &'a TlsSummary,
    pub auth_lateral: Option<&'a AuthLateralReport>,
    pub lan_anomaly: Option<&'a LanAnomalyReport>,
    pub diagnostics: &'a [String],
}

/// Export options for [`export_evidence_bundle`].
#[derive(Clone, Debug)]
pub struct EvidenceBundleOptions {
    pub redact: bool,
    pub bundle_version: String,
    /// Optional explicit timestamp (useful for deterministic builds/tests).
    /// When `None`, the current UTC ISO-8601 time is emitted.
    pub generated_at: Option<String>,
}

impl Default for EvidenceBundleOptions {
    fn default() -> Self {
        Self {
            redact: false,
            bundle_version: EVIDENCE_BUNDLE_VERSION.to_string(),
            generated_at: None,
        }
    }
}

/// Summary report returned after writing an evidence bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceBundleReport {
    pub out_dir: PathBuf,
    pub files: Vec<String>,
    pub redacted: bool,
    pub sha256sums_path: PathBuf,
    pub redaction_count: usize,
}

// ---------------------------------------------------------------------------
// Escaping & formatting helpers
// ---------------------------------------------------------------------------

/// Escape all HTML-significant characters for safe text/attribute insertion.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c if (c as u32) < 0x20 && c != '\n' && c != '\t' => {
                out.push_str(&format!("&#x{:x};", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Neutralize CSV formula injection and encode as an RFC 4180 field.
///
/// Prefixes `'` whenever the raw value (or the value after leading Unicode whitespace,
/// C0 controls, `\u{200B}`, or `\u{FEFF}`) begins with `=`, `+`, `-`, `@`, `\t`, or `\r`.
/// Also neutralizes dangerous line-starts following `\n` or `\r` inside multiline cells.
pub fn csv_field(raw: &str) -> String {
    let is_ignorable =
        |c: char| c.is_whitespace() || c.is_control() || matches!(c, '\u{200B}' | '\u{FEFF}');
    let is_dangerous_char = |c: char| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r');
    let line_starts_dangerous = |s: &str| {
        s.chars().next().is_some_and(is_dangerous_char)
            || s.trim_start_matches(is_ignorable)
                .chars()
                .next()
                .is_some_and(is_dangerous_char)
    };
    let mut neutralized = String::with_capacity(raw.len() + 2);
    if line_starts_dangerous(raw) {
        neutralized.push('\'');
    }
    for (idx, ch) in raw.char_indices() {
        neutralized.push(ch);
        if ch == '\n' || ch == '\r' {
            let rest = &raw[idx + ch.len_utf8()..];
            // Avoid inserting between `\r` and `\n` in a CRLF sequence.
            if ch == '\r' && rest.starts_with('\n') {
                continue;
            }
            if !rest.is_empty() && line_starts_dangerous(rest) {
                neutralized.push('\'');
            }
        }
    }
    let needs_quote =
        neutralized.contains([',', '"', '\n', '\r', '\t']) || neutralized.starts_with('\'');
    if needs_quote {
        let mut out = String::with_capacity(neutralized.len() + 2);
        out.push('"');
        for ch in neutralized.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
        out
    } else {
        neutralized
    }
}

fn is_indexed_placeholder(s: &str, prefix: &str) -> bool {
    let Some(rest) = s.strip_prefix(prefix) else {
        return false;
    };
    rest.len() >= 3 && rest.bytes().all(|b| b.is_ascii_digit())
}

fn md_cell(raw: &str) -> String {
    sanitize_terminal_inline(raw).replace('|', "\\|")
}

fn utc_iso8601_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;

    // Howard Hinnant's civil_from_days algorithm (pure std, zero external deps).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

// ---------------------------------------------------------------------------
// Deterministic Redactor
// ---------------------------------------------------------------------------

struct RedactRegexes {
    pem: Regex,
    auth_header: Regex,
    cookie_header: Regex,
    jwt: Regex,
    bearer: Regex,
    json_secret_escaped: Regex,
    json_secret_double: Regex,
    json_secret_single: Regex,
    kv_secret: Regex,
    user_home_win: Regex,
    user_home_posix: Regex,
    email: Regex,
    mac: Regex,
    ipv6_candidate: Regex,
    ipv4_candidate: Regex,
    domain: Regex,
}

fn redact_regexes() -> &'static RedactRegexes {
    static RE: OnceLock<RedactRegexes> = OnceLock::new();
    RE.get_or_init(|| RedactRegexes {
        pem: Regex::new(
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .expect("valid pem regex"),
        auth_header: Regex::new(
            r"(?im)\b((?:Proxy-)?Authorization|X-API-Key|X-Auth-Token)\s*:\s*([^\r\n]+)",
        )
        .expect("valid auth header regex"),
        cookie_header: Regex::new(r"(?im)\b((?:Set-)?Cookie)\s*:\s*([^\r\n]+)")
            .expect("valid cookie header regex"),
        jwt: Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
            .expect("valid jwt regex"),
        bearer: Regex::new(r"(?i)\b(Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{8,})")
            .expect("valid bearer regex"),
        json_secret_escaped: Regex::new(
            r#"(?i)(\\"(?:password|passwd|pwd|access_token|refresh_token|id_token|token|api_key|apikey|client_secret|secret|auth|key|x-api-key|x-auth-token)\\"\s*:\s*\\")((?:\\\\\\\\|\\\\\\"|[^\\"]|\\[^"])+)(\\")"#,
        )
        .expect("valid escaped json secret regex"),
        json_secret_double: Regex::new(
            r#"(?i)("(?:password|passwd|pwd|access_token|refresh_token|id_token|token|api_key|apikey|client_secret|secret|auth|key|x-api-key|x-auth-token)"\s*:\s*")((?:\\.|[^"\\])+)(")"#,
        )
        .expect("valid json secret regex"),
        json_secret_single: Regex::new(
            r#"(?i)('(?:password|passwd|pwd|access_token|refresh_token|id_token|token|api_key|apikey|client_secret|secret|auth|key|x-api-key|x-auth-token)'\s*:\s*')((?:\\.|[^'\\])+)(')"#,
        )
        .expect("valid single-quoted json secret regex"),
        kv_secret: Regex::new(
            r"(?i)((?:\b(?:password|passwd|pwd|access_token|refresh_token|id_token|token|api_key|apikey|client_secret|secret|auth|key)|密钥|口令|密码|令牌|凭据))=([^&\s;\x22'<>]+)",
        )
        .expect("valid kv secret regex"),
        user_home_win: Regex::new(r#"(?i)\b([A-Za-z]:[\\/]Users[\\/])([^\\/\s\x22'<>:;,|*?]+)"#)
            .expect("valid windows user home regex"),
        user_home_posix: Regex::new(r#"(/Users/|/home/)([^\\/\s\x22'<>:;,|*?]+)"#)
            .expect("valid posix user home regex"),
        email: Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
            .expect("valid email regex"),
        mac: Regex::new(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}").expect("valid mac regex"),
        ipv6_candidate: Regex::new(r"[0-9A-Fa-f:.]{2,45}")
            .expect("valid ipv6 candidate regex"),
        ipv4_candidate: Regex::new(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")
            .expect("valid ipv4 candidate regex"),
        domain: Regex::new(
            r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b",
        )
        .expect("valid domain regex"),
    })
}

fn is_non_domain_suffix(tld: &str) -> bool {
    matches!(
        tld.to_ascii_lowercase().as_str(),
        "pcap"
            | "pcapng"
            | "btsnoop"
            | "html"
            | "htm"
            | "json"
            | "csv"
            | "txt"
            | "log"
            | "bin"
            | "php"
            | "phtml"
            | "jsp"
            | "jspx"
            | "asp"
            | "aspx"
            | "exe"
            | "dll"
            | "elf"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "svg"
            | "pdf"
            | "tar"
            | "gz"
            | "yar"
            | "yara"
            | "toml"
            | "yaml"
            | "yml"
            | "js"
            | "css"
            | "xml"
            | "sql"
            | "scan"
            | "beacon"
            | "sqli"
            | "icmp"
            | "number"
            | "stream"
            | "addr"
            | "port"
    )
}

/// Per-bundle deterministic redactor mapping unique sensitive values to stable placeholders.
#[derive(Default)]
pub struct Redactor {
    ipv4_map: HashMap<String, String>,
    ipv6_map: HashMap<String, String>,
    host_map: HashMap<String, String>,
    email_map: HashMap<String, String>,
    user_map: HashMap<String, String>,
    mac_map: HashMap<String, String>,
    secret_map: HashMap<String, String>,
    token_map: HashMap<String, String>,
    capture_literals: Vec<String>,
    total_replacements: usize,
}

impl Redactor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn redaction_count(&self) -> usize {
        self.total_replacements
    }

    fn map_or_insert(
        map: &mut HashMap<String, String>,
        key: String,
        prefix: &str,
        bracketed: bool,
        counter: &mut usize,
    ) -> String {
        *counter = counter.saturating_add(1);
        if let Some(existing) = map.get(&key) {
            return existing.clone();
        }
        let n = map.len() + 1;
        let val = if bracketed {
            format!("[{prefix}-{n:03}]")
        } else {
            format!("{prefix}-{n:03}")
        };
        map.insert(key, val.clone());
        val
    }

    pub fn redact_ipv4(&mut self, ip: &str) -> String {
        Self::map_or_insert(
            &mut self.ipv4_map,
            ip.to_string(),
            "IPv4",
            false,
            &mut self.total_replacements,
        )
    }

    pub fn redact_ipv6(&mut self, ip: &str) -> String {
        let canonical = ip
            .parse::<Ipv6Addr>()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| ip.to_ascii_lowercase());
        Self::map_or_insert(
            &mut self.ipv6_map,
            canonical,
            "IPv6",
            false,
            &mut self.total_replacements,
        )
    }

    pub fn redact_host_exact(&mut self, host: &str) -> String {
        let trimmed = host.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        if let Ok(v4) = trimmed.parse::<Ipv4Addr>() {
            return self.redact_ipv4(&v4.to_string());
        }
        if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
            return self.redact_ipv6(&v6.to_string());
        }
        if let Some(rest) = trimmed.strip_prefix('[')
            && let Some((inner, tail)) = rest.split_once(']')
            && inner.parse::<Ipv6Addr>().is_ok()
        {
            return format!("[{}]{tail}", self.redact_ipv6(inner));
        }
        if trimmed.matches(':').count() == 1
            && let Some((h, port)) = trimmed.rsplit_once(':')
            && port.chars().all(|c| c.is_ascii_digit())
            && !port.is_empty()
        {
            return format!("{}:{port}", self.redact_host_exact(h));
        }
        if trimmed.starts_with("HOST-")
            || trimmed.starts_with("IPv4-")
            || trimmed.starts_with("IPv6-")
        {
            return trimmed.to_string();
        }
        Self::map_or_insert(
            &mut self.host_map,
            trimmed.to_ascii_lowercase(),
            "HOST",
            false,
            &mut self.total_replacements,
        )
    }

    /// Pre-register a known secret so `redact_text` (e.g. `密钥=...`) and
    /// `redact_secret_exact` assign the identical placeholder without inflating counts.
    pub fn register_secret_exact(&mut self, secret: &str) {
        if secret.is_empty() || secret.starts_with("[REDACTED-") {
            return;
        }
        if !self.secret_map.contains_key(secret) {
            let n = self.secret_map.len() + 1;
            self.secret_map
                .insert(secret.to_string(), format!("[REDACTED-SECRET-{n:03}]"));
        }
    }

    pub fn redact_secret_exact(&mut self, secret: &str) -> String {
        if secret.is_empty() {
            return String::new();
        }
        if secret.starts_with("[REDACTED-") {
            return secret.to_string();
        }
        Self::map_or_insert(
            &mut self.secret_map,
            secret.to_string(),
            "REDACTED-SECRET",
            true,
            &mut self.total_replacements,
        )
    }

    pub fn redact_token_exact(&mut self, token: &str) -> String {
        if token.is_empty() {
            return String::new();
        }
        if token.starts_with("[REDACTED-") {
            return token.to_string();
        }
        Self::map_or_insert(
            &mut self.token_map,
            token.to_string(),
            "REDACTED-TOKEN",
            true,
            &mut self.total_replacements,
        )
    }

    pub fn redact_email_exact(&mut self, email: &str) -> String {
        Self::map_or_insert(
            &mut self.email_map,
            email.to_ascii_lowercase(),
            "EMAIL",
            false,
            &mut self.total_replacements,
        )
    }

    pub fn register_user_exact(&mut self, user: &str) {
        if user.is_empty() || is_indexed_placeholder(user, "USER-") {
            return;
        }
        if !self.user_map.contains_key(user) {
            let n = self.user_map.len() + 1;
            self.user_map
                .insert(user.to_string(), format!("USER-{n:03}"));
        }
    }

    pub fn redact_user_exact(&mut self, user: &str) -> String {
        if user.is_empty() || is_indexed_placeholder(user, "USER-") {
            return user.to_string();
        }
        Self::map_or_insert(
            &mut self.user_map,
            user.to_string(),
            "USER",
            false,
            &mut self.total_replacements,
        )
    }

    pub fn register_mac_exact(&mut self, mac: &str) {
        if mac.is_empty() || is_indexed_placeholder(mac, "MAC-") {
            return;
        }
        let key = mac.to_ascii_lowercase();
        if !self.mac_map.contains_key(&key) {
            let n = self.mac_map.len() + 1;
            self.mac_map.insert(key, format!("MAC-{n:03}"));
        }
    }

    pub fn redact_mac_exact(&mut self, mac: &str) -> String {
        if mac.is_empty() || is_indexed_placeholder(mac, "MAC-") {
            return mac.to_string();
        }
        Self::map_or_insert(
            &mut self.mac_map,
            mac.to_ascii_lowercase(),
            "MAC",
            false,
            &mut self.total_replacements,
        )
    }

    /// Redact free-form text deterministically while preserving version strings (e.g. `0.3.0`),
    /// timestamps, and ATT&CK identifiers (`TA0001`, `T1190`).
    pub fn redact_text(&mut self, input: &str) -> String {
        if input.is_empty() {
            return String::new();
        }
        let re = redact_regexes();

        // 0. Original capture paths / filenames registered via `redact_capture_path`
        //    (ASCII case-insensitive so mixed-case Windows paths and filenames are scrubbed)
        let base = if let Some((replaced, count)) =
            replace_literals_ascii_case_insensitive(input, &self.capture_literals, "[CAPTURE_FILE]")
        {
            self.total_replacements = self.total_replacements.saturating_add(count);
            std::borrow::Cow::Owned(replaced)
        } else {
            std::borrow::Cow::Borrowed(input)
        };

        // 1. PEM private keys
        let s = re
            .pem
            .replace_all(&base, |caps: &regex::Captures<'_>| {
                self.redact_secret_exact(&caps[0])
            })
            .into_owned();

        // 2. Authorization / API key headers (preserve scheme for identical JWT/token mapping)
        let s = re
            .auth_header
            .replace_all(&s, |caps: &regex::Captures<'_>| {
                let name = &caps[1];
                let val = caps[2].trim();
                if let Some((scheme, rest)) = val.split_once(' ')
                    && (scheme.eq_ignore_ascii_case("bearer")
                        || scheme.eq_ignore_ascii_case("basic"))
                {
                    let tok = rest.trim();
                    let placeholder = self.redact_token_exact(tok);
                    format!("{name}: {scheme} {placeholder}")
                } else {
                    let placeholder = self.redact_token_exact(val);
                    format!("{name}: {placeholder}")
                }
            })
            .into_owned();

        // 3. Cookie / Set-Cookie headers
        let s = re
            .cookie_header
            .replace_all(&s, |caps: &regex::Captures<'_>| {
                let name = &caps[1];
                let val = caps[2].trim();
                let placeholder = self.redact_secret_exact(val);
                format!("{name}: {placeholder}")
            })
            .into_owned();

        // 4. Standalone JWT tokens
        let s = re
            .jwt
            .replace_all(&s, |caps: &regex::Captures<'_>| {
                self.redact_token_exact(&caps[0])
            })
            .into_owned();

        // 5. Bearer / Basic tokens
        let s = re
            .bearer
            .replace_all(&s, |caps: &regex::Captures<'_>| {
                let scheme = &caps[1];
                let tok = &caps[2];
                format!("{scheme} {}", self.redact_token_exact(tok))
            })
            .into_owned();

        // 5.5 JSON / escaped-JSON / single-quoted credential pairs
        let s = re
            .json_secret_escaped
            .replace_all(&s, |caps: &regex::Captures<'_>| {
                let prefix = &caps[1];
                let val = &caps[2];
                let suffix = &caps[3];
                if val.starts_with("[REDACTED-") {
                    return caps[0].to_string();
                }
                format!("{prefix}{}{suffix}", self.redact_secret_exact(val))
            })
            .into_owned();
        let s = re
            .json_secret_double
            .replace_all(&s, |caps: &regex::Captures<'_>| {
                let prefix = &caps[1];
                let val = &caps[2];
                let suffix = &caps[3];
                if val.starts_with("[REDACTED-") {
                    return caps[0].to_string();
                }
                format!("{prefix}{}{suffix}", self.redact_secret_exact(val))
            })
            .into_owned();
        let s = re
            .json_secret_single
            .replace_all(&s, |caps: &regex::Captures<'_>| {
                let prefix = &caps[1];
                let val = &caps[2];
                let suffix = &caps[3];
                if val.starts_with("[REDACTED-") {
                    return caps[0].to_string();
                }
                format!("{prefix}{}{suffix}", self.redact_secret_exact(val))
            })
            .into_owned();

        // 6. Query-string / key-value credentials (English + Chinese labels)
        let s = re
            .kv_secret
            .replace_all(&s, |caps: &regex::Captures<'_>| {
                let k = &caps[1];
                let v = &caps[2];
                if v.starts_with("[REDACTED-") {
                    return caps[0].to_string();
                }
                format!("{k}={}", self.redact_secret_exact(v))
            })
            .into_owned();

        // 6.5 OS user home directory usernames
        let s = re
            .user_home_win
            .replace_all(&s, |caps: &regex::Captures<'_>| {
                let prefix = &caps[1];
                let user = &caps[2];
                if user == "[USER]" {
                    return caps[0].to_string();
                }
                self.total_replacements = self.total_replacements.saturating_add(1);
                format!("{prefix}[USER]")
            })
            .into_owned();
        let s = replace_with_boundary_check(&re.user_home_posix, &s, |raw, before, _after| {
            if before.is_some_and(|c| c.is_ascii_alphanumeric()) {
                return None;
            }
            let caps = re.user_home_posix.captures(raw)?;
            let prefix = &caps[1];
            let user = &caps[2];
            if user == "[USER]" {
                return None;
            }
            self.total_replacements = self.total_replacements.saturating_add(1);
            Some(format!("{prefix}[USER]"))
        });

        // 7. Email addresses (before domains so user@domain maps cleanly to EMAIL-NNN)
        let s = re
            .email
            .replace_all(&s, |caps: &regex::Captures<'_>| {
                self.redact_email_exact(&caps[0])
            })
            .into_owned();

        // 7.5 MAC addresses (before IPv6 candidates so colon-separated MACs map to MAC-NNN)
        let s = replace_with_boundary_check(&re.mac, &s, |raw, before, after| {
            if before.is_some_and(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
                || after.is_some_and(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
            {
                return None;
            }
            Some(self.redact_mac_exact(raw))
        });

        // 8. IPv6 addresses (strictly validated with `std::net::Ipv6Addr::parse`)
        let s = replace_with_boundary_check(&re.ipv6_candidate, &s, |raw, before, after| {
            // Skip plain HH:MM:SS timestamps and strings lacking double/multiple colons.
            let colon_count = raw.chars().filter(|&c| c == ':').count();
            if colon_count < 2 {
                return None;
            }
            if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == ':' || c == '.')
                || after.is_some_and(|c| c.is_ascii_alphanumeric() || c == ':' || c == '.')
            {
                return None;
            }
            // Reject pure decimal HH:MM:SS time patterns (no hex letters, no `::`, 2 colons).
            if !raw.contains("::")
                && colon_count == 2
                && raw.chars().all(|c| c.is_ascii_digit() || c == ':')
            {
                return None;
            }
            // Try parsing `raw` directly first so `2001:db8::`, `fe80::`, `::`, and
            // IPv4-mapped `::ffff:192.0.2.1` stay intact.
            if raw.parse::<Ipv6Addr>().is_ok() {
                return Some(self.redact_ipv6(raw));
            }
            // Only on parse failure, strip a single trailing delimiter (`.` or lone `:`).
            let candidate = if let Some(stripped) = raw.strip_suffix('.') {
                stripped
            } else if raw.ends_with(':') && !raw.ends_with("::") {
                &raw[..raw.len() - 1]
            } else {
                return None;
            };
            if candidate.parse::<Ipv6Addr>().is_ok() {
                let suffix = &raw[candidate.len()..];
                Some(format!("{}{suffix}", self.redact_ipv6(candidate)))
            } else {
                None
            }
        });

        // 9. IPv4 addresses (strictly validated, rejecting versions like 0.3.0 or 1.2.3.4.5)
        let s = replace_with_boundary_check(&re.ipv4_candidate, &s, |raw, before, after| {
            if before.is_some_and(|c| c.is_ascii_digit() || c == '.')
                || after.is_some_and(|c| c.is_ascii_digit() || c == '.')
            {
                return None;
            }
            if raw.parse::<Ipv4Addr>().is_ok() {
                Some(self.redact_ipv4(raw))
            } else {
                None
            }
        });

        // 10. Domain / host names (skip known file extensions & internal placeholders)
        re.domain
            .replace_all(&s, |caps: &regex::Captures<'_>| {
                let m = &caps[0];
                if m.starts_with("HOST-")
                    || m.starts_with("IPv4-")
                    || m.starts_with("IPv6-")
                    || m.starts_with("EMAIL-")
                {
                    return m.to_string();
                }
                let tld = m.rsplit('.').next().unwrap_or("");
                if is_non_domain_suffix(tld) {
                    return m.to_string();
                }
                // Skip dotted software names that are just numeric+suffix or short uppercase IDs.
                if m.chars().all(|c| c.is_ascii_digit() || c == '.') {
                    return m.to_string();
                }
                self.redact_host_exact(m)
            })
            .into_owned()
    }

    /// Return `[CAPTURE_FILE]` and register the path (both `/` and `\` forms)
    /// plus its basename so parent directories, usernames, and sensitive capture
    /// filenames are never leaked in redacted mode.
    pub fn redact_capture_path(&mut self, path: &Path) -> String {
        let raw = path.display().to_string();
        for candidate in [raw.clone(), raw.replace('\\', "/"), raw.replace('/', "\\")] {
            if !candidate.is_empty()
                && !self
                    .capture_literals
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(&candidate))
            {
                self.capture_literals.push(candidate);
            }
        }
        if let Some(name) = raw.rsplit(['/', '\\']).find(|s| !s.is_empty())
            && name.len() >= 3
            && !self
                .capture_literals
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(name))
        {
            self.capture_literals.push(name.to_string());
        }
        self.capture_literals
            .sort_by_key(|s| std::cmp::Reverse(s.len()));
        self.total_replacements = self.total_replacements.saturating_add(1);
        "[CAPTURE_FILE]".to_string()
    }
}

/// Replace registered literals using ASCII case-insensitive longest-first single-pass matching.
///
/// Precondition: `literals` should be sorted by descending byte length.
fn replace_literals_ascii_case_insensitive(
    input: &str,
    literals: &[String],
    replacement: &str,
) -> Option<(String, usize)> {
    if literals.is_empty() || input.is_empty() {
        return None;
    }
    let hay = input.as_bytes();
    let mut out: Option<String> = None;
    let mut last = 0usize;
    let mut count = 0usize;
    let mut i = 0usize;
    while i < hay.len() {
        let mut matched_len = 0usize;
        for lit in literals {
            let needle = lit.as_bytes();
            if needle.is_empty() || i + needle.len() > hay.len() {
                continue;
            }
            if hay[i..i + needle.len()].eq_ignore_ascii_case(needle) {
                matched_len = needle.len();
                break;
            }
        }
        if matched_len > 0 {
            let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
            buf.push_str(&input[last..i]);
            buf.push_str(replacement);
            i += matched_len;
            last = i;
            count += 1;
        } else {
            i += 1;
        }
    }
    out.map(|mut buf| {
        buf.push_str(&input[last..]);
        (buf, count)
    })
}

fn replace_with_boundary_check<F>(re: &Regex, input: &str, mut f: F) -> String
where
    F: FnMut(&str, Option<char>, Option<char>) -> Option<String>,
{
    let mut out = String::with_capacity(input.len());
    let mut last = 0usize;
    for m in re.find_iter(input) {
        let before = input[..m.start()].chars().next_back();
        let after = input[m.end()..].chars().next();
        out.push_str(&input[last..m.start()]);
        if let Some(repl) = f(m.as_str(), before, after) {
            out.push_str(&repl);
        } else {
            out.push_str(m.as_str());
        }
        last = m.end();
    }
    out.push_str(&input[last..]);
    out
}

// ---------------------------------------------------------------------------
// Canonical bundle snapshot (single source of truth for all 5 content files)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BundleAttackMapping {
    tactic: String,
    tactic_id: String,
    technique_id: String,
    technique_name: String,
    confidence: String,
    evidence: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BundleEndpoint {
    ip: String,
    risk_score: u32,
    risk_level: String,
    bytes_sent: u64,
    bytes_recv: u64,
    alerts_total: usize,
    reasons: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BundleBeacon {
    src_ip: String,
    dst_ip: String,
    dst_port: u16,
    proto: String,
    sample_count: usize,
    median_interval_ms: f64,
    jitter_ratio: f64,
    score: f32,
    severity: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BundleStorylineEvent {
    id: usize,
    stage: String,
    severity: String,
    title: String,
    detail: String,
    src_ip: Option<String>,
    dst_ip: Option<String>,
    stream_id: Option<u32>,
    frame_number: Option<u32>,
    ts_rel_ms: Option<i64>,
    source_module: String,
    attack_mappings: Vec<BundleAttackMapping>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BundleAlertRow {
    source: String,
    stream_id: u32,
    frame_number: Option<u32>,
    severity: String,
    category: String,
    title: String,
    location: String,
    detail: String,
    attack_tags: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BundleArtifactMeta {
    id: usize,
    stream_id: u32,
    source: String,
    filename: String,
    detected_mime: String,
    detected_ext: String,
    size: usize,
    sha256: String,
    md5: String,
    entropy: f32,
    risks: Vec<String>,
    truncated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BundleTlsCount {
    value: String,
    count: u64,
    first_frame: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BundleTlsSummary {
    tls_packets: u64,
    client_hello_count: u64,
    server_hello_count: u64,
    pcapng_dsb_count: u64,
    tls_dsb_count: u64,
    ja3_top: Vec<BundleTlsCount>,
    ja3s_top: Vec<BundleTlsCount>,
    sni_top: Vec<BundleTlsCount>,
    alpn_top: Vec<BundleTlsCount>,
    version_top: Vec<BundleTlsCount>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BundleAuthGroup {
    src_ip: String,
    dst_ip: String,
    dst_port: u16,
    protocol: String,
    username: String,
    attempts: u64,
    successes: u64,
    failures: u64,
    is_bruteforce: bool,
    compromised_suspected: bool,
    first_frame: u32,
    last_frame: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BundleLateralHint {
    src_ip: String,
    distinct_target_count: usize,
    targets: Vec<String>,
    ports: Vec<u16>,
    first_frame: u32,
    last_frame: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BundleAuthLateral {
    total_events: usize,
    groups: Vec<BundleAuthGroup>,
    lateral_hints: Vec<BundleLateralHint>,
    truncated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BundleArpAnomaly {
    ip: String,
    macs: Vec<String>,
    mac_changes: u64,
    gratuitous_count: u64,
    is_gateway_hint: bool,
    first_frame: u32,
    last_frame: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BundleDhcpServer {
    server_ip: String,
    server_mac: String,
    offer_count: u64,
    ack_count: u64,
    router_ips: Vec<String>,
    dns_ips: Vec<String>,
    first_frame: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BundleIcmpRedirect {
    src_ip: String,
    dst_ip: String,
    gateway_ip: String,
    code: u8,
    inner_dst_ip: Option<String>,
    count: u64,
    first_frame: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BundleLanAnomaly {
    arp_spoof_count: usize,
    arp_anomalies: Vec<BundleArpAnomaly>,
    rogue_dhcp_suspected: bool,
    dhcp_servers: Vec<BundleDhcpServer>,
    icmp_redirects: Vec<BundleIcmpRedirect>,
    truncated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BundleReportJson {
    bundle_version: String,
    tool_version: String,
    generated_at: String,
    redacted: bool,
    capture_file: String,
    capture_format: String,
    filter_expr: Option<String>,
    matched_packets: Option<usize>,
    stats: CaptureStats,
    summary: String,
    top_endpoints: Vec<BundleEndpoint>,
    beacons: Vec<BundleBeacon>,
    storyline: Vec<BundleStorylineEvent>,
    alerts: Vec<BundleAlertRow>,
    tls_summary: BundleTlsSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auth_lateral: Option<BundleAuthLateral>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lan_anomaly: Option<BundleLanAnomaly>,
    artifacts: Vec<BundleArtifactMeta>,
    diagnostics: Vec<String>,
}

fn opt_redact(redactor: &mut Option<Redactor>, s: &str) -> String {
    match redactor {
        Some(r) => r.redact_text(s),
        None => s.to_string(),
    }
}

fn opt_redact_host(redactor: &mut Option<Redactor>, s: &str) -> String {
    match redactor {
        Some(r) => r.redact_host_exact(s),
        None => s.to_string(),
    }
}

fn opt_redact_opt_host(redactor: &mut Option<Redactor>, s: &Option<String>) -> Option<String> {
    s.as_deref().map(|v| opt_redact_host(redactor, v))
}

fn opt_redact_secret(redactor: &mut Option<Redactor>, s: &str) -> String {
    match redactor {
        Some(r) => r.redact_secret_exact(s),
        None => s.to_string(),
    }
}

fn opt_redact_user(redactor: &mut Option<Redactor>, s: &str) -> String {
    match redactor {
        Some(r) => r.redact_user_exact(s),
        None => s.to_string(),
    }
}

fn opt_redact_mac(redactor: &mut Option<Redactor>, s: &str) -> String {
    match redactor {
        Some(r) => r.redact_mac_exact(s),
        None => s.to_string(),
    }
}

fn redact_auth_lateral_text(r: &mut Redactor, text: &str, users: &[String]) -> String {
    let mut s = text.to_string();
    for user in users {
        if user.is_empty() {
            continue;
        }
        let paren_needle = format!("({user})");
        if s.contains(&paren_needle) {
            let placeholder = r.redact_user_exact(user);
            let replacement = format!("({placeholder})");
            let count = s.matches(&paren_needle).count();
            if count > 1 {
                r.total_replacements = r.total_replacements.saturating_add(count - 1);
            }
            s = s.replace(&paren_needle, &replacement);
        }
        let colon_needle = format!("：{user}");
        if s.contains(&colon_needle) {
            let mut out = String::with_capacity(s.len());
            let mut rest = s.as_str();
            let mut replaced = 0usize;
            let mut placeholder: Option<String> = None;
            while let Some(pos) = rest.find(&colon_needle) {
                let end = pos + colon_needle.len();
                let boundary_ok = rest[end..].chars().next().is_none_or(|c| {
                    c.is_whitespace()
                        || matches!(c, '，' | '。' | '；' | ',' | ';' | ')' | '）' | ']' | '|')
                });
                if boundary_ok {
                    out.push_str(&rest[..pos]);
                    out.push('：');
                    let ph = placeholder
                        .get_or_insert_with(|| r.redact_user_exact(user))
                        .as_str();
                    out.push_str(ph);
                    replaced += 1;
                    rest = &rest[end..];
                } else {
                    out.push_str(&rest[..end]);
                    rest = &rest[end..];
                }
            }
            if replaced > 0 {
                out.push_str(rest);
                if replaced > 1 {
                    r.total_replacements = r.total_replacements.saturating_add(replaced - 1);
                }
                s = out;
            }
        }
    }
    r.redact_text(&s)
}

fn opt_redact_with_auth_users(
    redactor: &mut Option<Redactor>,
    s: &str,
    auth_users: Option<&[String]>,
) -> String {
    match (redactor, auth_users) {
        (Some(r), Some(users)) => redact_auth_lateral_text(r, s, users),
        (Some(r), None) => r.redact_text(s),
        (None, _) => s.to_string(),
    }
}

fn build_attack_mappings(
    src: &[AttackMapping],
    redactor: &mut Option<Redactor>,
    auth_users: Option<&[String]>,
) -> Vec<BundleAttackMapping> {
    src.iter()
        .map(|m| BundleAttackMapping {
            tactic: m.tactic.clone(),
            tactic_id: m.tactic_id.clone(),
            technique_id: m.technique_id.clone(),
            technique_name: m.technique_name.clone(),
            confidence: m.confidence.clone(),
            evidence: opt_redact_with_auth_users(redactor, &m.evidence, auth_users),
        })
        .collect()
}

fn build_snapshot(
    input: &EvidenceInput<'_>,
    opts: &EvidenceBundleOptions,
) -> (BundleReportJson, usize) {
    let mut redactor: Option<Redactor> = opts.redact.then(Redactor::new);
    let mut auth_users: Vec<String> = Vec::new();
    if opts.redact
        && let Some(al) = input.auth_lateral
    {
        let mut seen = HashSet::new();
        for g in &al.groups {
            if !g.username.is_empty() && seen.insert(g.username.clone()) {
                auth_users.push(g.username.clone());
            }
        }
        for ev in &al.events {
            if !ev.username.is_empty() && seen.insert(ev.username.clone()) {
                auth_users.push(ev.username.clone());
            }
        }
    }

    let capture_file = match redactor.as_mut() {
        Some(r) => {
            // Pre-register all webshell matched keys so `storyline` (`密钥=...`) and
            // `alerts` share the exact same `[REDACTED-SECRET-NNN]` placeholder.
            for ws in input.webshell_findings {
                if let Some(ref k) = ws.matched_key {
                    r.register_secret_exact(k);
                }
            }
            // Pre-register all M4 usernames and MACs before redacting storyline so
            // all 5 bundle files assign identical USER-NNN / MAC-NNN placeholders.
            for u in &auth_users {
                r.register_user_exact(u);
            }
            if let Some(lan) = input.lan_anomaly {
                for a in &lan.arp_anomalies {
                    for m in &a.macs {
                        r.register_mac_exact(m);
                    }
                }
                for d in &lan.dhcp_servers {
                    r.register_mac_exact(&d.server_mac);
                }
            }
            r.redact_capture_path(input.capture_path)
        }
        None => input.capture_path.display().to_string(),
    };
    // Match longer usernames first so `：abx` is replaced before `：ab`.
    auth_users.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    let generated_at = opts.generated_at.clone().unwrap_or_else(utc_iso8601_now);
    let filter_expr = input.filter_expr.map(|f| opt_redact(&mut redactor, f));
    let summary = opt_redact(&mut redactor, &input.storyline.summary);

    let top_endpoints: Vec<BundleEndpoint> = input
        .intel
        .endpoints
        .iter()
        .take(50)
        .map(|e| BundleEndpoint {
            ip: opt_redact_host(&mut redactor, &e.ip),
            risk_score: e.risk_score,
            risk_level: e.risk_level.label().to_string(),
            bytes_sent: e.bytes_sent,
            bytes_recv: e.bytes_recv,
            alerts_total: e.alerts.total(),
            reasons: e
                .reasons
                .iter()
                .map(|r| opt_redact(&mut redactor, r))
                .collect(),
        })
        .collect();

    let beacons: Vec<BundleBeacon> = input
        .intel
        .beacons
        .iter()
        .take(50)
        .map(|b| BundleBeacon {
            src_ip: opt_redact_host(&mut redactor, &b.src_ip),
            dst_ip: opt_redact_host(&mut redactor, &b.dst_ip),
            dst_port: b.dst_port,
            proto: b.proto.clone(),
            sample_count: b.sample_count,
            median_interval_ms: b.median_interval_ms,
            jitter_ratio: b.jitter_ratio,
            score: b.score,
            severity: b.severity.label().to_string(),
        })
        .collect();

    let storyline: Vec<BundleStorylineEvent> = input
        .storyline
        .events
        .iter()
        .map(|ev| {
            let ev_auth_users = (ev.source_module == "auth_lateral" && !auth_users.is_empty())
                .then_some(auth_users.as_slice());
            BundleStorylineEvent {
                id: ev.id,
                stage: ev.stage.label().to_string(),
                severity: ev.severity.label().to_string(),
                title: opt_redact_with_auth_users(&mut redactor, &ev.title, ev_auth_users),
                detail: opt_redact_with_auth_users(&mut redactor, &ev.detail, ev_auth_users),
                src_ip: opt_redact_opt_host(&mut redactor, &ev.src_ip),
                dst_ip: opt_redact_opt_host(&mut redactor, &ev.dst_ip),
                stream_id: ev.stream_id,
                frame_number: ev.frame_number,
                ts_rel_ms: ev.ts_rel_ms,
                source_module: ev.source_module.clone(),
                attack_mappings: build_attack_mappings(
                    &ev.attack_mappings,
                    &mut redactor,
                    ev_auth_users,
                ),
            }
        })
        .collect();

    let mut alerts = Vec::new();
    for wf in input.web_findings {
        let attack_tag = match wf.category {
            crate::web_audit::WebVulnCategory::FileUpload => "TA0003/T1505.003",
            crate::web_audit::WebVulnCategory::InfoLeak => "TA0006/T1552",
            _ => "TA0001/T1190",
        };
        alerts.push(BundleAlertRow {
            source: "web_audit".to_string(),
            stream_id: wf.stream_id,
            frame_number: wf.frame_number,
            severity: wf.severity.label().to_string(),
            category: wf.category.label().to_string(),
            title: opt_redact(&mut redactor, &format!("{} {}", wf.method, wf.path)),
            location: opt_redact(&mut redactor, &wf.location),
            detail: opt_redact(
                &mut redactor,
                &format!("规则={} | 摘录={}", wf.rule, wf.decoded_excerpt),
            ),
            attack_tags: vec![attack_tag.to_string()],
        });
    }
    for ws in input.webshell_findings {
        let mut detail = format!("加密={} | 置信度={}", ws.cipher, ws.confidence.label());
        if let Some(ref k) = ws.matched_key {
            let masked_key = opt_redact_secret(&mut redactor, k);
            detail.push_str(&format!(" | 密钥={masked_key}"));
        }
        if let Some(ref dr) = ws.decrypted_request {
            let preview: String = dr.chars().take(120).collect();
            detail.push_str(&format!(" | 请求={}", opt_redact(&mut redactor, &preview)));
        }
        let host = opt_redact_host(&mut redactor, &ws.host);
        let path = opt_redact(&mut redactor, &ws.path);
        alerts.push(BundleAlertRow {
            source: "webshell".to_string(),
            stream_id: ws.stream_id,
            frame_number: ws.frame_number,
            severity: match ws.confidence {
                crate::webshell::WebshellConfidence::Confirmed => "危急",
                crate::webshell::WebshellConfidence::High => "高",
                crate::webshell::WebshellConfidence::Medium => "中",
            }
            .to_string(),
            category: ws.family.label().to_string(),
            title: format!("{} {host}{path}", opt_redact(&mut redactor, &ws.variant)),
            location: format!("stream {}", ws.stream_id),
            detail,
            attack_tags: vec!["TA0003/T1505.003".to_string()],
        });
    }
    for tn in input.tunnel_findings {
        let tech = match tn.kind {
            crate::webshell::TunnelKind::Suo5
            | crate::webshell::TunnelKind::ReGeorg
            | crate::webshell::TunnelKind::CobaltStrike => "TA0011/T1071.001",
            _ => "TA0011/T1572",
        };
        alerts.push(BundleAlertRow {
            source: "tunnel".to_string(),
            stream_id: tn.stream_id,
            frame_number: tn.frame_number,
            severity: match tn.confidence {
                crate::webshell::WebshellConfidence::Confirmed => "危急",
                crate::webshell::WebshellConfidence::High => "高",
                crate::webshell::WebshellConfidence::Medium => "中",
            }
            .to_string(),
            category: tn.kind.label().to_string(),
            title: opt_redact(&mut redactor, &tn.endpoint),
            location: format!("stream {}", tn.stream_id),
            detail: opt_redact(&mut redactor, &tn.indicators.join("；")),
            attack_tags: vec![tech.to_string()],
        });
    }

    let artifacts: Vec<BundleArtifactMeta> = input
        .artifacts
        .iter()
        .map(|a| BundleArtifactMeta {
            id: a.id,
            stream_id: a.stream_id,
            source: format!("{:?}", a.source),
            filename: opt_redact(&mut redactor, &a.filename),
            detected_mime: a.detected_mime.clone(),
            detected_ext: a.detected_ext.clone(),
            size: a.size,
            sha256: a.sha256.clone(),
            md5: a.md5.clone(),
            entropy: a.entropy,
            risks: a.risks.iter().map(|r| format!("{r:?}")).collect(),
            truncated: a.truncated,
        })
        .collect();

    let tls_summary = BundleTlsSummary {
        tls_packets: input.tls_summary.tls_packets,
        client_hello_count: input.tls_summary.client_hello_count,
        server_hello_count: input.tls_summary.server_hello_count,
        pcapng_dsb_count: input.tls_summary.pcapng_dsb_count,
        tls_dsb_count: input.tls_summary.tls_dsb_count,
        ja3_top: input
            .tls_summary
            .ja3_top
            .iter()
            .take(30)
            .map(|e| BundleTlsCount {
                value: e.value.clone(),
                count: e.count,
                first_frame: e.first_frame,
            })
            .collect(),
        ja3s_top: input
            .tls_summary
            .ja3s_top
            .iter()
            .take(30)
            .map(|e| BundleTlsCount {
                value: e.value.clone(),
                count: e.count,
                first_frame: e.first_frame,
            })
            .collect(),
        sni_top: input
            .tls_summary
            .sni_top
            .iter()
            .take(30)
            .map(|e| BundleTlsCount {
                value: opt_redact_host(&mut redactor, &e.value),
                count: e.count,
                first_frame: e.first_frame,
            })
            .collect(),
        alpn_top: input
            .tls_summary
            .alpn_top
            .iter()
            .take(30)
            .map(|e| BundleTlsCount {
                value: opt_redact(&mut redactor, &e.value),
                count: e.count,
                first_frame: e.first_frame,
            })
            .collect(),
        version_top: input
            .tls_summary
            .version_top
            .iter()
            .take(30)
            .map(|e| BundleTlsCount {
                value: e.value.clone(),
                count: e.count,
                first_frame: e.first_frame,
            })
            .collect(),
    };

    let auth_lateral = input.auth_lateral.map(|a| BundleAuthLateral {
        total_events: a.total_events,
        groups: a
            .groups
            .iter()
            .take(100)
            .map(|g| BundleAuthGroup {
                src_ip: opt_redact_host(&mut redactor, &g.src_ip),
                dst_ip: opt_redact_host(&mut redactor, &g.dst_ip),
                dst_port: g.dst_port,
                protocol: g.protocol.clone(),
                username: opt_redact_user(&mut redactor, &g.username),
                attempts: g.attempts,
                successes: g.successes,
                failures: g.failures,
                is_bruteforce: g.is_bruteforce,
                compromised_suspected: g.compromised_suspected,
                first_frame: g.first_frame,
                last_frame: g.last_frame,
            })
            .collect(),
        lateral_hints: a
            .lateral_hints
            .iter()
            .take(50)
            .map(|h| BundleLateralHint {
                src_ip: opt_redact_host(&mut redactor, &h.src_ip),
                distinct_target_count: h.distinct_target_count,
                targets: h
                    .targets
                    .iter()
                    .map(|ip| opt_redact_host(&mut redactor, ip))
                    .collect(),
                ports: h.ports.clone(),
                first_frame: h.first_frame,
                last_frame: h.last_frame,
            })
            .collect(),
        truncated: a.events_truncated || a.groups_truncated || a.lateral_truncated,
    });

    let lan_anomaly = input.lan_anomaly.map(|l| BundleLanAnomaly {
        arp_spoof_count: l.arp_spoof_count,
        arp_anomalies: l
            .arp_anomalies
            .iter()
            .take(100)
            .map(|e| BundleArpAnomaly {
                ip: opt_redact_host(&mut redactor, &e.ip),
                macs: e
                    .macs
                    .iter()
                    .map(|m| opt_redact_mac(&mut redactor, m))
                    .collect(),
                mac_changes: e.mac_changes,
                gratuitous_count: e.gratuitous_count,
                is_gateway_hint: e.is_gateway_hint,
                first_frame: e.first_frame,
                last_frame: e.last_frame,
            })
            .collect(),
        rogue_dhcp_suspected: l.rogue_dhcp_suspected,
        dhcp_servers: l
            .dhcp_servers
            .iter()
            .map(|d| BundleDhcpServer {
                server_ip: opt_redact_host(&mut redactor, &d.server_ip),
                server_mac: opt_redact_mac(&mut redactor, &d.server_mac),
                offer_count: d.offer_count,
                ack_count: d.ack_count,
                router_ips: d
                    .router_ips
                    .iter()
                    .map(|ip| opt_redact_host(&mut redactor, ip))
                    .collect(),
                dns_ips: d
                    .dns_ips
                    .iter()
                    .map(|ip| opt_redact_host(&mut redactor, ip))
                    .collect(),
                first_frame: d.first_frame,
            })
            .collect(),
        icmp_redirects: l
            .icmp_redirects
            .iter()
            .take(100)
            .map(|r| BundleIcmpRedirect {
                src_ip: opt_redact_host(&mut redactor, &r.src_ip),
                dst_ip: opt_redact_host(&mut redactor, &r.dst_ip),
                gateway_ip: opt_redact_host(&mut redactor, &r.gateway_ip),
                code: r.code,
                inner_dst_ip: r
                    .inner_dst_ip
                    .as_deref()
                    .map(|ip| opt_redact_host(&mut redactor, ip)),
                count: r.count,
                first_frame: r.first_frame,
            })
            .collect(),
        truncated: l.truncated,
    });

    let mut diagnostics: Vec<String> = input
        .diagnostics
        .iter()
        .map(|d| opt_redact(&mut redactor, d))
        .collect();
    for note in input.storyline.degradation_notes() {
        diagnostics.push(opt_redact(&mut redactor, &note));
    }

    let redaction_count = redactor.as_ref().map_or(0, Redactor::redaction_count);

    let report = BundleReportJson {
        bundle_version: opts.bundle_version.clone(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        generated_at,
        redacted: opts.redact,
        capture_file,
        capture_format: format!("{:?}", input.index.format),
        filter_expr,
        matched_packets: input.matched_packets,
        stats: input.index.stats.clone(),
        summary,
        top_endpoints,
        beacons,
        storyline,
        alerts,
        tls_summary,
        auth_lateral,
        lan_anomaly,
        artifacts,
        diagnostics,
    };

    (report, redaction_count)
}

// ---------------------------------------------------------------------------
// Renderers (HTML / CSV / Markdown)
// ---------------------------------------------------------------------------

fn render_alerts_csv(report: &BundleReportJson) -> String {
    let mut out = String::from(
        "source,stream_id,frame_number,severity,category,title,location,detail,attack_mappings\n",
    );
    for a in &report.alerts {
        let frame = a.frame_number.map(|v| v.to_string()).unwrap_or_default();
        let tags = a.attack_tags.join("; ");
        let cols = [
            csv_field(&a.source),
            csv_field(&a.stream_id.to_string()),
            csv_field(&frame),
            csv_field(&a.severity),
            csv_field(&a.category),
            csv_field(&a.title),
            csv_field(&a.location),
            csv_field(&a.detail),
            csv_field(&tags),
        ];
        out.push_str(&cols.join(","));
        out.push('\n');
    }
    out
}

fn render_storyline_csv(report: &BundleReportJson) -> String {
    let mut out = String::from(
        "id,stage,severity,title,detail,src_ip,dst_ip,stream_id,frame_number,ts_rel_ms,source_module,attack_tactics,attack_techniques\n",
    );
    for ev in &report.storyline {
        let src = ev.src_ip.as_deref().unwrap_or("");
        let dst = ev.dst_ip.as_deref().unwrap_or("");
        let sid = ev.stream_id.map(|v| v.to_string()).unwrap_or_default();
        let frm = ev.frame_number.map(|v| v.to_string()).unwrap_or_default();
        let ts = ev.ts_rel_ms.map(|v| v.to_string()).unwrap_or_default();
        let tactics = ev
            .attack_mappings
            .iter()
            .map(|m| m.tactic_id.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        let techs = ev
            .attack_mappings
            .iter()
            .map(|m| m.technique_id.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        let cols = [
            csv_field(&ev.id.to_string()),
            csv_field(&ev.stage),
            csv_field(&ev.severity),
            csv_field(&ev.title),
            csv_field(&ev.detail),
            csv_field(src),
            csv_field(dst),
            csv_field(&sid),
            csv_field(&frm),
            csv_field(&ts),
            csv_field(&ev.source_module),
            csv_field(&tactics),
            csv_field(&techs),
        ];
        out.push_str(&cols.join(","));
        out.push('\n');
    }
    out
}

fn render_markdown(report: &BundleReportJson) -> String {
    let mut out = String::new();
    out.push_str("# futilewire 离线证据包报告\n\n");
    out.push_str(&format!(
        "- 证据包版本：`{}`\n",
        md_cell(&report.bundle_version)
    ));
    out.push_str(&format!(
        "- 工具版本：`{}`\n",
        md_cell(&report.tool_version)
    ));
    out.push_str(&format!(
        "- 生成时间：`{}`\n",
        md_cell(&report.generated_at)
    ));
    out.push_str(&format!(
        "- 脱敏模式：`{}`\n",
        if report.redacted {
            "已启用 (--redact)"
        } else {
            "未启用"
        }
    ));
    out.push_str(&format!(
        "- 抓包文件：`{}`\n",
        md_cell(&report.capture_file)
    ));
    out.push_str(&format!(
        "- 容器格式：`{}`\n",
        md_cell(&report.capture_format)
    ));
    out.push_str(&format!("- 数据包数：{}\n", report.stats.packet_count));
    if let Some(ref f) = report.filter_expr {
        let hit = match report.matched_packets {
            Some(n) => format!("命中 {n} 包"),
            None => "未统计".to_string(),
        };
        out.push_str(&format!("- 过滤表达式：`{}`（{hit}）\n", md_cell(f)));
    }
    out.push_str(&format!(
        "- 摘要：{}\n\n",
        sanitize_terminal_text(&report.summary, false)
    ));

    if !report.top_endpoints.is_empty() {
        out.push_str("## 高风险端点\n\n");
        out.push_str(
            "| IP | 风险分 | 等级 | 发送/接收 (B) | 告警 | 依据 |\n|---|---|---|---|---|---|\n",
        );
        for e in &report.top_endpoints {
            let reason = if e.reasons.is_empty() {
                "-".to_string()
            } else {
                e.reasons.join("；")
            };
            out.push_str(&format!(
                "| `{}` | {} | {} | {}/{} | {} | {} |\n",
                md_cell(&e.ip),
                e.risk_score,
                md_cell(&e.risk_level),
                e.bytes_sent,
                e.bytes_recv,
                e.alerts_total,
                md_cell(&reason)
            ));
        }
        out.push('\n');
    }

    out.push_str(&format!("## 攻击线事件 ({})\n\n", report.storyline.len()));
    if report.storyline.is_empty() {
        out.push_str("无显著攻击线事件。\n\n");
    } else {
        out.push_str(
            "| # | 阶段 | 严重度 | ATT&CK | 标题 | 帧/流 | 详情 |\n|---|---|---|---|---|---|---|\n",
        );
        for ev in &report.storyline {
            let attack = ev
                .attack_mappings
                .iter()
                .map(|m| format!("{}/{}", m.tactic_id, m.technique_id))
                .collect::<Vec<_>>()
                .join(", ");
            let loc = format!(
                "F={}/S={}",
                ev.frame_number
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                ev.stream_id
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".to_string())
            );
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} |\n",
                ev.id,
                md_cell(&ev.stage),
                md_cell(&ev.severity),
                md_cell(if attack.is_empty() { "-" } else { &attack }),
                md_cell(&ev.title),
                loc,
                md_cell(&ev.detail)
            ));
        }
        out.push('\n');
    }

    out.push_str(&format!("## 告警明细 ({})\n\n", report.alerts.len()));
    if report.alerts.is_empty() {
        out.push_str("无 Web / Webshell / 隧道告警。\n\n");
    } else {
        out.push_str(
            "| 来源 | 严重度 | 类别 | ATT&CK | 标题 | 详情 |\n|---|---|---|---|---|---|\n",
        );
        for a in &report.alerts {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                md_cell(&a.source),
                md_cell(&a.severity),
                md_cell(&a.category),
                md_cell(&a.attack_tags.join(", ")),
                md_cell(&a.title),
                md_cell(&a.detail)
            ));
        }
        out.push('\n');
    }

    out.push_str("## TLS / JA3 摘要\n\n");
    out.push_str(&format!(
        "- TLS 包数：{} | ClientHello：{} | ServerHello：{} | DSB：{}\n",
        report.tls_summary.tls_packets,
        report.tls_summary.client_hello_count,
        report.tls_summary.server_hello_count,
        report.tls_summary.pcapng_dsb_count
    ));
    if !report.tls_summary.ja3_top.is_empty() {
        out.push_str("- JA3 TOP：\n");
        for j in report.tls_summary.ja3_top.iter().take(10) {
            out.push_str(&format!(
                "  - `{}`（{} 次，首帧 #{}）\n",
                md_cell(&j.value),
                j.count,
                j.first_frame
            ));
        }
    }
    out.push('\n');

    if let Some(ref al) = report.auth_lateral {
        out.push_str(&format!(
            "## 认证与横向移动（事件 {} 条，聚合组 {} 条，横向线索 {} 条）\n\n",
            al.total_events,
            al.groups.len(),
            al.lateral_hints.len()
        ));
        if !al.groups.is_empty() {
            out.push_str(
                "| 协议 | 源 -> 目标 | 用户 | 尝试/失败/成功 | 标志 |\n|---|---|---|---|---|\n",
            );
            for g in al.groups.iter().take(30) {
                let flags = match (g.compromised_suspected, g.is_bruteforce) {
                    (true, _) => "疑失陷",
                    (false, true) => "爆破",
                    _ => "-",
                };
                out.push_str(&format!(
                    "| {} | `{}` -> `{}:{}` | `{}` | {}/{}/{} | {} |\n",
                    md_cell(&g.protocol),
                    md_cell(&g.src_ip),
                    md_cell(&g.dst_ip),
                    g.dst_port,
                    md_cell(if g.username.is_empty() {
                        "-"
                    } else {
                        &g.username
                    }),
                    g.attempts,
                    g.failures,
                    g.successes,
                    flags
                ));
            }
            out.push('\n');
        }
        if !al.lateral_hints.is_empty() {
            out.push_str("| 源 IP | 目标数 | 端口 | 目标样本 | 帧范围 |\n|---|---|---|---|---|\n");
            for h in al.lateral_hints.iter().take(30) {
                let ports = h
                    .ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                let targets = h
                    .targets
                    .iter()
                    .take(5)
                    .map(|t| t.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push_str(&format!(
                    "| `{}` | {} | `{}` | `{}` | #{}-#{} |\n",
                    md_cell(&h.src_ip),
                    h.distinct_target_count,
                    md_cell(&ports),
                    md_cell(&targets),
                    h.first_frame,
                    h.last_frame
                ));
            }
            out.push('\n');
        }
    }

    if let Some(ref lan) = report.lan_anomaly
        && (lan.arp_spoof_count > 0
            || lan.rogue_dhcp_suspected
            || !lan.dhcp_servers.is_empty()
            || !lan.icmp_redirects.is_empty())
    {
        out.push_str(&format!(
            "## 内网 L2–L3 异常（ARP {}，DHCP 服务器 {}，ICMP Redirect {}）\n\n",
            lan.arp_spoof_count,
            lan.dhcp_servers.len(),
            lan.icmp_redirects.len()
        ));
        for a in lan.arp_anomalies.iter().take(20) {
            out.push_str(&format!(
                "- ARP `{}`{}：MAC `{}`（变更 {} / 无故 {}）\n",
                md_cell(&a.ip),
                if a.is_gateway_hint {
                    "（网关）"
                } else {
                    ""
                },
                md_cell(&a.macs.join(", ")),
                a.mac_changes,
                a.gratuitous_count
            ));
        }
        if lan.rogue_dhcp_suspected {
            out.push_str("- **伪造 DHCP 预警**：检测到多台 DHCPv4 服务器响应 OFFER/ACK\n");
        }
        if !lan.dhcp_servers.is_empty() {
            out.push_str(
                "\n| DHCP 服务器 IP | MAC | OFFER/ACK | 网关 | DNS | 首帧 |\n|---|---|---|---|---|---|\n",
            );
            for d in lan.dhcp_servers.iter().take(30) {
                let routers = if d.router_ips.is_empty() {
                    "-".to_string()
                } else {
                    d.router_ips.join(", ")
                };
                let dns = if d.dns_ips.is_empty() {
                    "-".to_string()
                } else {
                    d.dns_ips.join(", ")
                };
                out.push_str(&format!(
                    "| `{}` | `{}` | {}/{} | `{}` | `{}` | #{} |\n",
                    md_cell(&d.server_ip),
                    md_cell(&d.server_mac),
                    d.offer_count,
                    d.ack_count,
                    md_cell(&routers),
                    md_cell(&dns),
                    d.first_frame
                ));
            }
            out.push('\n');
        }
        for r in lan.icmp_redirects.iter().take(20) {
            out.push_str(&format!(
                "- ICMP Redirect (code={}) `{}` -> `{}` 网关 `{}`（{} 次）\n",
                r.code,
                md_cell(&r.src_ip),
                md_cell(&r.dst_ip),
                md_cell(&r.gateway_ip),
                r.count
            ));
        }
        out.push('\n');
    }

    out.push_str(&format!(
        "## 提取产物元数据 ({}，不含原始载荷)\n\n",
        report.artifacts.len()
    ));
    if report.artifacts.is_empty() {
        out.push_str("无提取产物。\n\n");
    } else {
        out.push_str("| ID | 来源 | 文件名 | MIME | 字节 | SHA-256 |\n|---|---|---|---|---|---|\n");
        for a in &report.artifacts {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | `{}` |\n",
                a.id,
                md_cell(&a.source),
                md_cell(&a.filename),
                md_cell(&a.detected_mime),
                a.size,
                md_cell(&a.sha256)
            ));
        }
        out.push('\n');
    }

    if !report.diagnostics.is_empty() {
        out.push_str("## 诊断说明\n\n");
        for d in &report.diagnostics {
            out.push_str(&format!("- {}\n", sanitize_terminal_text(d, false)));
        }
    }

    out
}

fn render_html(report: &BundleReportJson) -> String {
    let mut out = String::with_capacity(8192);
    out.push_str("<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n<meta charset=\"utf-8\">\n");
    out.push_str(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline';\">\n",
    );
    out.push_str("<title>futilewire 离线证据包报告</title>\n");
    out.push_str(
        "<style>\
body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;background:#f8fafc;color:#0f172a;margin:0;padding:24px;line-height:1.5}\
.wrap{max-width:1160px;margin:0 auto}\
h1{font-size:22px;margin:0 0 8px}\
h2{font-size:16px;margin:24px 0 8px;border-bottom:1px solid #cbd5e1;padding-bottom:4px}\
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;margin:14px 0}\
.card{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:12px 14px}\
.k{font-size:12px;color:#64748b}\
.v{font-size:14px;font-weight:600;word-break:break-all}\
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e2e8f0;font-size:13px}\
th,td{padding:7px 9px;border-bottom:1px solid #e2e8f0;text-align:left;vertical-align:top;word-break:break-word}\
th{background:#f1f5f9;font-weight:600}\
code{font-family:ui-monospace,Consolas,monospace;font-size:12px;background:#f1f5f9;padding:1px 4px;border-radius:4px}\
.badge{display:inline-block;font-size:11px;padding:1px 6px;border-radius:4px;background:#e0f2fe;color:#0369a1;margin:0 3px 2px 0}\
.warn{background:#fef3c7;color:#92400e}\
</style>\n</head>\n<body>\n<div class=\"wrap\">\n",
    );

    out.push_str("<h1>futilewire 离线证据包报告</h1>\n");
    out.push_str(&format!("<p>{}</p>\n", escape_html(&report.summary)));

    out.push_str("<div class=\"meta\">");
    for (k, v) in [
        ("证据包版本", report.bundle_version.as_str()),
        ("工具版本", report.tool_version.as_str()),
        ("生成时间", report.generated_at.as_str()),
        (
            "脱敏状态",
            if report.redacted {
                "已启用 (--redact)"
            } else {
                "未启用"
            },
        ),
        ("抓包文件", report.capture_file.as_str()),
        ("容器格式", report.capture_format.as_str()),
    ] {
        out.push_str(&format!(
            "<div class=\"card\"><div class=\"k\">{}</div><div class=\"v\">{}</div></div>",
            escape_html(k),
            escape_html(v)
        ));
    }
    out.push_str(&format!(
        "<div class=\"card\"><div class=\"k\">数据包 / 告警 / 事件</div><div class=\"v\">{} / {} / {}</div></div>",
        report.stats.packet_count,
        report.alerts.len(),
        report.storyline.len()
    ));
    if let Some(ref f) = report.filter_expr {
        let hit = match report.matched_packets {
            Some(n) => format!("命中 {n} 包"),
            None => "未统计".to_string(),
        };
        out.push_str(&format!(
            "<div class=\"card\"><div class=\"k\">过滤表达式</div><div class=\"v\"><code>{}</code>（{}）</div></div>",
            escape_html(f),
            escape_html(&hit)
        ));
    }
    out.push_str("</div>\n");

    if !report.top_endpoints.is_empty() {
        out.push_str("<h2>高风险端点</h2>\n<table><thead><tr><th>IP</th><th>风险分</th><th>等级</th><th>发送/接收 (B)</th><th>告警</th><th>依据</th></tr></thead><tbody>\n");
        for e in &report.top_endpoints {
            out.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}/{}</td><td>{}</td><td>{}</td></tr>\n",
                escape_html(&e.ip),
                e.risk_score,
                escape_html(&e.risk_level),
                e.bytes_sent,
                e.bytes_recv,
                e.alerts_total,
                escape_html(&e.reasons.join("；"))
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str(&format!(
        "<h2>攻击线事件 ({})</h2>\n",
        report.storyline.len()
    ));
    if report.storyline.is_empty() {
        out.push_str("<p>无显著攻击线事件。</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>#</th><th>阶段</th><th>严重度</th><th>ATT&amp;CK</th><th>标题</th><th>帧/流</th><th>详情</th></tr></thead><tbody>\n");
        for ev in &report.storyline {
            let mut tags = String::new();
            for m in &ev.attack_mappings {
                tags.push_str(&format!(
                    "<span class=\"badge\">{} / {}</span>",
                    escape_html(&m.tactic_id),
                    escape_html(&m.technique_id)
                ));
            }
            let loc = format!(
                "F={}/S={}",
                ev.frame_number
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                ev.stream_id
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".to_string())
            );
            out.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                ev.id,
                escape_html(&ev.stage),
                escape_html(&ev.severity),
                tags,
                escape_html(&ev.title),
                escape_html(&loc),
                escape_html(&ev.detail)
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str(&format!("<h2>告警明细 ({})</h2>\n", report.alerts.len()));
    if report.alerts.is_empty() {
        out.push_str("<p>无 Web / Webshell / 隧道告警。</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>来源</th><th>严重度</th><th>类别</th><th>ATT&amp;CK</th><th>标题</th><th>详情</th></tr></thead><tbody>\n");
        for a in &report.alerts {
            out.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                escape_html(&a.source),
                escape_html(&a.severity),
                escape_html(&a.category),
                escape_html(&a.attack_tags.join(", ")),
                escape_html(&a.title),
                escape_html(&a.detail)
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str("<h2>TLS / JA3 摘要</h2>\n");
    out.push_str(&format!(
        "<p>TLS 包数：{} | ClientHello：{} | ServerHello：{} | PCAPNG DSB：{}</p>\n",
        report.tls_summary.tls_packets,
        report.tls_summary.client_hello_count,
        report.tls_summary.server_hello_count,
        report.tls_summary.pcapng_dsb_count
    ));
    if !report.tls_summary.ja3_top.is_empty() {
        out.push_str(
            "<table><thead><tr><th>JA3</th><th>计数</th><th>首帧</th></tr></thead><tbody>\n",
        );
        for j in report.tls_summary.ja3_top.iter().take(20) {
            out.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td>#{}</td></tr>\n",
                escape_html(&j.value),
                j.count,
                j.first_frame
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    if let Some(ref al) = report.auth_lateral {
        out.push_str(&format!(
            "<h2>认证与横向移动</h2>\n<p>认证事件：{} | 聚合组：{} | 横向移动线索：{}</p>\n",
            al.total_events,
            al.groups.len(),
            al.lateral_hints.len()
        ));
        if !al.groups.is_empty() {
            out.push_str("<table><thead><tr><th>协议</th><th>源</th><th>目标</th><th>用户</th><th>尝试/失败/成功</th><th>标志</th></tr></thead><tbody>\n");
            for g in al.groups.iter().take(30) {
                let flags = match (g.compromised_suspected, g.is_bruteforce) {
                    (true, _) => "疑失陷",
                    (false, true) => "爆破",
                    _ => "-",
                };
                out.push_str(&format!(
                    "<tr><td>{}</td><td><code>{}</code></td><td><code>{}:{}</code></td><td><code>{}</code></td><td>{}/{}/{}</td><td>{}</td></tr>\n",
                    escape_html(&g.protocol),
                    escape_html(&g.src_ip),
                    escape_html(&g.dst_ip),
                    g.dst_port,
                    escape_html(if g.username.is_empty() { "-" } else { &g.username }),
                    g.attempts,
                    g.failures,
                    g.successes,
                    flags
                ));
            }
            out.push_str("</tbody></table>\n");
        }
        if !al.lateral_hints.is_empty() {
            out.push_str("<table><thead><tr><th>源 IP</th><th>目标数</th><th>端口</th><th>目标样本</th><th>帧范围</th></tr></thead><tbody>\n");
            for h in al.lateral_hints.iter().take(30) {
                let ports = h
                    .ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                let targets = h
                    .targets
                    .iter()
                    .take(5)
                    .map(|t| t.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push_str(&format!(
                    "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td>#{}-#{}</td></tr>\n",
                    escape_html(&h.src_ip),
                    h.distinct_target_count,
                    escape_html(&ports),
                    escape_html(&targets),
                    h.first_frame,
                    h.last_frame
                ));
            }
            out.push_str("</tbody></table>\n");
        }
    }

    if let Some(ref lan) = report.lan_anomaly
        && (lan.arp_spoof_count > 0
            || lan.rogue_dhcp_suspected
            || !lan.dhcp_servers.is_empty()
            || !lan.icmp_redirects.is_empty())
    {
        out.push_str(&format!(
            "<h2>内网 L2–L3 异常</h2>\n<p>ARP 异常：{} | DHCP 服务器：{}（伪造预警={}） | ICMP Redirect：{}</p>\n",
            lan.arp_spoof_count,
            lan.dhcp_servers.len(),
            lan.rogue_dhcp_suspected,
            lan.icmp_redirects.len()
        ));
        if !lan.arp_anomalies.is_empty() {
            out.push_str("<table><thead><tr><th>IP</th><th>网关</th><th>MAC 列表</th><th>变更/无故</th></tr></thead><tbody>\n");
            for a in lan.arp_anomalies.iter().take(20) {
                out.push_str(&format!(
                    "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td>{}/{}</td></tr>\n",
                    escape_html(&a.ip),
                    if a.is_gateway_hint { "是" } else { "否" },
                    escape_html(&a.macs.join(", ")),
                    a.mac_changes,
                    a.gratuitous_count
                ));
            }
            out.push_str("</tbody></table>\n");
        }
        if !lan.dhcp_servers.is_empty() {
            out.push_str("<table><thead><tr><th>DHCP 服务器 IP</th><th>MAC</th><th>OFFER/ACK</th><th>网关</th><th>DNS</th><th>首帧</th></tr></thead><tbody>\n");
            for d in lan.dhcp_servers.iter().take(30) {
                let routers = if d.router_ips.is_empty() {
                    "-".to_string()
                } else {
                    d.router_ips.join(", ")
                };
                let dns = if d.dns_ips.is_empty() {
                    "-".to_string()
                } else {
                    d.dns_ips.join(", ")
                };
                out.push_str(&format!(
                    "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}/{}</td><td><code>{}</code></td><td><code>{}</code></td><td>#{}</td></tr>\n",
                    escape_html(&d.server_ip),
                    escape_html(&d.server_mac),
                    d.offer_count,
                    d.ack_count,
                    escape_html(&routers),
                    escape_html(&dns),
                    d.first_frame
                ));
            }
            out.push_str("</tbody></table>\n");
        }
        if !lan.icmp_redirects.is_empty() {
            out.push_str("<table><thead><tr><th>Code</th><th>源 IP</th><th>目标 IP</th><th>重定向网关</th><th>内层目标</th><th>次数</th></tr></thead><tbody>\n");
            for r in lan.icmp_redirects.iter().take(20) {
                out.push_str(&format!(
                    "<tr><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>\n",
                    r.code,
                    escape_html(&r.src_ip),
                    escape_html(&r.dst_ip),
                    escape_html(&r.gateway_ip),
                    escape_html(r.inner_dst_ip.as_deref().unwrap_or("-")),
                    r.count
                ));
            }
            out.push_str("</tbody></table>\n");
        }
    }

    out.push_str(&format!(
        "<h2>提取产物元数据 ({})</h2>\n",
        report.artifacts.len()
    ));
    if report.artifacts.is_empty() {
        out.push_str("<p>无提取产物。</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>ID</th><th>来源</th><th>文件名</th><th>MIME</th><th>字节</th><th>SHA-256</th></tr></thead><tbody>\n");
        for a in &report.artifacts {
            out.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>\n",
                a.id,
                escape_html(&a.source),
                escape_html(&a.filename),
                escape_html(&a.detected_mime),
                a.size,
                escape_html(&a.sha256)
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    if !report.diagnostics.is_empty() {
        out.push_str("<h2>诊断说明</h2><ul>\n");
        for d in &report.diagnostics {
            out.push_str(&format!("<li>{}</li>\n", escape_html(d)));
        }
        out.push_str("</ul>\n");
    }

    out.push_str("</div>\n</body>\n</html>\n");
    out
}

// ---------------------------------------------------------------------------
// Atomic directory/file writing & SHA256SUMS.txt
// ---------------------------------------------------------------------------

struct BundleDirGuard {
    dir: PathBuf,
    committed: bool,
}

impl Drop for BundleDirGuard {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

fn write_file_atomic_new(dir: &Path, rel_name: &str, bytes: &[u8]) -> Result<PathBuf, CoreError> {
    let dest = dir.join(rel_name);
    let serial = EVIDENCE_TMP_SERIAL.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{rel_name}.tmp.{}.{}", std::process::id(), serial));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    if let Err(err) = f.write_all(bytes).and_then(|_| f.flush()) {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err(err.into());
    }
    drop(f);

    match std::fs::hard_link(&tmp, &dest) {
        Ok(()) => {
            let _ = std::fs::remove_file(&tmp);
            Ok(dest)
        }
        Err(err) if err.kind() == io::ErrorKind::Unsupported => {
            if std::fs::symlink_metadata(&dest).is_ok() {
                let _ = std::fs::remove_file(&tmp);
                return Err(CoreError::Malformed(format!(
                    "证据包目标文件已存在：{}",
                    dest.display()
                )));
            }
            if let Err(rerr) = std::fs::rename(&tmp, &dest) {
                let _ = std::fs::remove_file(&tmp);
                return Err(rerr.into());
            }
            Ok(dest)
        }
        Err(err) => {
            let _ = std::fs::remove_file(&tmp);
            Err(err.into())
        }
    }
}

fn sha256_file_hex(path: &Path) -> Result<String, CoreError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Export an offline evidence bundle into a **new** directory `out_dir`.
///
/// Refuses existing paths, symlinks, and any directory inside the original capture tree.
/// Cleans up the newly created directory on failure.
pub fn export_evidence_bundle(
    input: &EvidenceInput<'_>,
    out_dir: &Path,
    opts: &EvidenceBundleOptions,
) -> Result<EvidenceBundleReport, CoreError> {
    if out_dir.as_os_str().is_empty() {
        return Err(CoreError::InvalidArgument(
            "证据包输出目录不能为空".to_string(),
        ));
    }
    if try_is_inside_capture_tree(input.capture_path, out_dir)?
        || (input.index.path != input.capture_path
            && try_is_inside_capture_tree(&input.index.path, out_dir)?)
    {
        return Err(CoreError::Malformed(
            "证据包目录不能位于原抓包文件所在目录及其子目录内".to_string(),
        ));
    }
    match std::fs::symlink_metadata(out_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::Malformed(format!(
                    "安全拒绝：目标路径是符号链接：{}",
                    out_dir.display()
                )));
            }
            return Err(CoreError::Malformed(format!(
                "安全拒绝：证据包目录已存在（请指定新目录）：{}",
                out_dir.display()
            )));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    if let Some(parent) = out_dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(CoreError::Malformed(format!(
                        "安全拒绝：父目录是符号链接或非目录：{}",
                        parent.display()
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                std::fs::create_dir_all(parent)?;
            }
            Err(err) => return Err(err.into()),
        }
        if try_is_inside_capture_tree(input.capture_path, out_dir)?
            || (input.index.path != input.capture_path
                && try_is_inside_capture_tree(&input.index.path, out_dir)?)
        {
            return Err(CoreError::Malformed(
                "证据包目录不能位于原抓包文件所在目录及其子目录内".to_string(),
            ));
        }
    }

    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut db = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        db.mode(0o700);
    }
    db.create(out_dir)?;
    let mut guard = BundleDirGuard {
        dir: out_dir.to_path_buf(),
        committed: false,
    };

    let (snapshot, redaction_count) = build_snapshot(input, opts);

    let json_bytes = serde_json::to_vec_pretty(&snapshot)
        .map_err(|e| CoreError::Malformed(format!("序列化 report.json 失败：{e}")))?;
    let html_bytes = render_html(&snapshot).into_bytes();
    let md_bytes = render_markdown(&snapshot).into_bytes();
    let alerts_csv = render_alerts_csv(&snapshot).into_bytes();
    let storyline_csv = render_storyline_csv(&snapshot).into_bytes();

    // Deterministic sorted order.
    let contents: [(&str, &[u8]); 5] = [
        ("alerts.csv", &alerts_csv),
        ("report.html", &html_bytes),
        ("report.json", &json_bytes),
        ("report.md", &md_bytes),
        ("storyline.csv", &storyline_csv),
    ];

    let mut written_files: Vec<String> = Vec::with_capacity(6);
    let mut checksums = String::new();
    let mut seen = HashSet::new();
    for (name, bytes) in contents {
        debug_assert!(seen.insert(name));
        let path = write_file_atomic_new(out_dir, name, bytes)?;
        let digest = sha256_file_hex(&path)?;
        checksums.push_str(&format!("{digest}  {name}\n"));
        written_files.push(name.to_string());
    }

    let sha_path = write_file_atomic_new(out_dir, "SHA256SUMS.txt", checksums.as_bytes())?;
    written_files.push("SHA256SUMS.txt".to_string());
    guard.committed = true;

    Ok(EvidenceBundleReport {
        out_dir: out_dir.to_path_buf(),
        files: written_files,
        redacted: opts.redact,
        sha256sums_path: sha_path,
        redaction_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extract::{ArtifactRisk, ArtifactSource};
    use crate::intel::{AttackMapping, StorylineEvent, StorylineStage};
    use crate::model::{CaptureFormat, CaptureStats};
    use crate::web_audit::{Severity, WebVulnCategory};
    use crate::webshell::{WebshellConfidence, WebshellFamily};
    use std::collections::HashMap;
    use std::sync::atomic::AtomicUsize;

    static TEST_SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "futilewire_evidence_{label}_{}_{}",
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

    fn dummy_index(path: PathBuf) -> CaptureIndex {
        CaptureIndex {
            path,
            format: CaptureFormat::Pcap,
            base_ts_us: 0,
            packets: Vec::new(),
            dir_b2a: Vec::new(),
            streams: Vec::new(),
            meta: HashMap::new(),
            secrets: Vec::new(),
            stats: CaptureStats {
                file_size: 24,
                packet_count: 1,
                ..Default::default()
            },
            stream_packets: Vec::new(),
            ts_missing: Vec::new(),
            reassembled_frags: HashMap::new(),
            non_stream_endpoints: HashMap::new(),
            tcp_flags_per_pkt: Vec::new(),
            btsnoop_datalink: 0,
            btsnoop_flags: Vec::new(),
            max_global_bytes: 1024 * 1024,
        }
    }

    #[test]
    fn csv_neutralizes_all_formula_prefixes() {
        assert_eq!(csv_field("=cmd|' /C calc'!A0"), "\"'=cmd|' /C calc'!A0\"");
        assert_eq!(csv_field("+1+2"), "\"'+1+2\"");
        assert_eq!(csv_field("-1"), "\"'-1\"");
        assert_eq!(csv_field("@SUM(A1)"), "\"'@SUM(A1)\"");
        assert_eq!(csv_field("\t=1"), "\"'\t=1\"");
        assert_eq!(csv_field("\r=1"), "\"'\r'=1\"");
        assert_eq!(csv_field("  =1"), "\"'  =1\"");
        assert_eq!(csv_field("\n=1"), "\"'\n'=1\"");
        assert_eq!(csv_field("\x0b=1"), "\"'\x0b=1\"");
        assert_eq!(csv_field("\u{00a0}=1"), "\"'\u{00a0}=1\"");
        assert_eq!(csv_field("\u{3000}=1"), "\"'\u{3000}=1\"");
        assert_eq!(csv_field("\u{feff}=1"), "\"'\u{feff}=1\"");
        assert_eq!(csv_field("\u{200b}=1"), "\"'\u{200b}=1\"");
        assert_eq!(csv_field("ok\n=1+1"), "\"ok\n'=1+1\"");
        assert_eq!(csv_field("ok\r\n=1+1"), "\"ok\r\n'=1+1\"");
        assert_eq!(csv_field("ok\n  =1+1"), "\"ok\n'  =1+1\"");
        assert_eq!(csv_field("ok\nnormal"), "\"ok\nnormal\"");
        assert_eq!(csv_field("normal"), "normal");
        assert_eq!(csv_field("a,\"b\""), "\"a,\"\"b\"\"\"");
    }

    #[test]
    fn html_escapes_xss_payloads() {
        let escaped = escape_html("<script>alert(1)</script> \"x\" 'y' & z");
        assert!(!escaped.contains("<script>"));
        assert!(escaped.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(escaped.contains("&quot;x&quot;"));
        assert!(escaped.contains("&#x27;y&#x27;"));
        assert!(escaped.contains("&amp;"));
    }

    #[test]
    fn redactor_maps_consistently_without_mangling_versions_or_attack_ids() {
        let mut r = Redactor::new();
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart";
        let txt = format!(
            "v0.3.0 TA0001 T1190 src=192.0.2.10 dst=2001:db8::42 host=evil.example.org mail=alice@example.org Authorization: Bearer {jwt}\nCookie: sid=supersecret99\npassword=hunter2"
        );
        let out = r.redact_text(&txt);
        assert!(out.contains("0.3.0"), "version must not be mangled: {out}");
        assert!(
            out.contains("TA0001"),
            "tactic ID must not be mangled: {out}"
        );
        assert!(
            out.contains("T1190"),
            "technique ID must not be mangled: {out}"
        );
        assert!(!out.contains("192.0.2.10"));
        assert!(!out.contains("2001:db8::42"));
        assert!(!out.contains("evil.example.org"));
        assert!(!out.contains("alice@example.org"));
        assert!(!out.contains(jwt));
        assert!(!out.contains("supersecret99"));
        assert!(!out.contains("hunter2"));
        // Re-running yields identical placeholders.
        assert_eq!(r.redact_text("192.0.2.10"), "IPv4-001");
        assert_eq!(r.redact_text("2001:db8::42"), "IPv6-001");
        assert_eq!(r.redact_text("evil.example.org"), "HOST-001");
        assert_eq!(r.redact_text("alice@example.org"), "EMAIL-001");
        // Timestamps must not be misidentified as IPv6.
        assert_eq!(
            r.redact_text("2026-12-26T00:52:26Z"),
            "2026-12-26T00:52:26Z"
        );
        assert_eq!(r.redact_text("12:34:56"), "12:34:56");
    }

    #[test]
    fn evidence_bundle_writes_all_files_checksums_and_redacts_consistently() {
        let cap_dir = TestDir::new("cap");
        let parent_out = TestDir::new("out_parent");
        let cap_path = cap_dir.0.join("secret_alice.pcap");
        std::fs::write(&cap_path, b"dummy").unwrap();
        let idx = dummy_index(cap_path.clone());

        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.abcdef123456";
        let web_findings = vec![WebFinding {
            stream_id: 1,
            frame_number: Some(2),
            method: "GET".to_string(),
            path: "/search?password=pw123&q=<script>alert(1)</script>".to_string(),
            status: Some(200),
            location: "=cmd|' /C calc'!A0".to_string(),
            category: WebVulnCategory::Sqli,
            severity: Severity::High,
            rule: "SQLi UNION SELECT".to_string(),
            raw_excerpt: format!("Authorization: Bearer {jwt}"),
            decoded_excerpt: "admin@corp.example from 198.51.100.7 and 2001:db8::99".to_string(),
            decode_chain: Vec::new(),
        }];
        let webshell_findings = vec![WebshellFinding {
            stream_id: 2,
            frame_number: Some(5),
            host: "shell.evil.test".to_string(),
            method: "POST".to_string(),
            path: "/a.php".to_string(),
            status: Some(200),
            family: WebshellFamily::Behinder,
            variant: "Behinder v3".to_string(),
            confidence: WebshellConfidence::High,
            cipher: "AES-128-ECB".to_string(),
            matched_key: Some("rebeyond_secret".to_string()),
            indicators: vec!["Cookie: PHPSESSID=xyz789".to_string()],
            request_preview: String::new(),
            response_preview: String::new(),
            decrypted_request: Some("whoami".to_string()),
            decrypted_response: None,
            entropy_req: 7.5,
            entropy_resp: 7.2,
            truncated: false,
        }];
        let artifacts = vec![ExtractedArtifact {
            id: 0,
            parent_id: None,
            stream_id: 1,
            source: ArtifactSource::HttpResponse,
            filename: "payload.bin".to_string(),
            declared_mime: "application/octet-stream".to_string(),
            detected_mime: "application/octet-stream".to_string(),
            detected_ext: "bin".to_string(),
            size: 16,
            sha256: "deadbeef".repeat(8),
            md5: "cafebabe".repeat(4),
            entropy: 3.1,
            risks: vec![ArtifactRisk::HighEntropy],
            notes: Vec::new(),
            tail_offset: None,
            truncated: false,
            content_retained: true,
            data: b"RAW_SECRET_BYTES".to_vec(),
        }];
        let storyline = StorylineReport {
            file: cap_path.display().to_string(),
            format: "Pcap".to_string(),
            stats: idx.stats.clone(),
            summary: "报告摘要 v0.3.0 涉及 198.51.100.7 与 shell.evil.test".to_string(),
            top_endpoints: Vec::new(),
            beacons: Vec::new(),
            scans: Vec::new(),
            events: vec![StorylineEvent {
                id: 1,
                stage: StorylineStage::InitialAccess,
                severity: Severity::High,
                title: "<script>alert(1)</script> 198.51.100.7".to_string(),
                detail: format!("=1+1 mail=admin@corp.example Authorization: Bearer {jwt}"),
                src_ip: Some("198.51.100.7".to_string()),
                dst_ip: Some("2001:db8::99".to_string()),
                stream_id: Some(1),
                frame_number: Some(2),
                ts_rel_ms: Some(100),
                source_module: "web_audit".to_string(),
                attack_mappings: vec![AttackMapping {
                    tactic: "初始访问 (Initial Access)".to_string(),
                    tactic_id: "TA0001".to_string(),
                    technique_id: "T1190".to_string(),
                    technique_name: "利用面向公众的应用".to_string(),
                    confidence: "高".to_string(),
                    evidence: "SQLi 198.51.100.7".to_string(),
                }],
            }],
            total_events: 1,
            truncated: false,
            total_clues: 0,
            clues_truncated: false,
            top_lists_truncated: false,
            packet_fallback_skipped: false,
            beacon_samples_truncated: false,
            beacon_keys_truncated: false,
            sni_truncated: false,
        };
        let intel = IntelReport::default();
        let tls = TlsSummary::default();
        let input = EvidenceInput {
            capture_path: &cap_path,
            index: &idx,
            filter_expr: Some("ip.addr == 198.51.100.7"),
            matched_packets: Some(1),
            storyline: &storyline,
            intel: &intel,
            web_findings: &web_findings,
            webshell_findings: &webshell_findings,
            tunnel_findings: &[],
            artifacts: &artifacts,
            tls_summary: &tls,
            auth_lateral: None,
            lan_anomaly: None,
            diagnostics: &["diagnostic ok".to_string()],
        };
        let out_dir = parent_out.0.join("bundle");
        let opts = EvidenceBundleOptions {
            redact: true,
            bundle_version: "1.0".to_string(),
            generated_at: Some("2026-12-26T00:00:00Z".to_string()),
        };

        let rep = export_evidence_bundle(&input, &out_dir, &opts).unwrap();
        assert!(rep.redacted);
        assert_eq!(rep.files.len(), 6);

        // Verify SHA256SUMS.txt matches every listed file.
        let sums = std::fs::read_to_string(&rep.sha256sums_path).unwrap();
        let mut checked = 0usize;
        for line in sums.lines() {
            let (expected_hex, fname) = line.split_once("  ").expect("sha256 format");
            let actual = sha256_file_hex(&out_dir.join(fname)).unwrap();
            assert_eq!(actual, expected_hex, "hash mismatch for {fname}");
            checked += 1;
        }
        assert_eq!(checked, 5);

        let html = std::fs::read_to_string(out_dir.join("report.html")).unwrap();
        let json = std::fs::read_to_string(out_dir.join("report.json")).unwrap();
        let md = std::fs::read_to_string(out_dir.join("report.md")).unwrap();
        let alerts_csv = std::fs::read_to_string(out_dir.join("alerts.csv")).unwrap();
        let sl_csv = std::fs::read_to_string(out_dir.join("storyline.csv")).unwrap();

        // HTML security invariants
        assert!(html.contains("default-src 'none'; style-src 'unsafe-inline';"));
        assert!(!html.to_ascii_lowercase().contains("<script"));
        assert!(!html.contains("href=\"http"));
        assert!(!html.contains("src=\"http"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

        // Zero raw secrets / raw artifact payloads / raw sensitive identifiers across ALL files
        for (name, content) in [
            ("html", &html),
            ("json", &json),
            ("md", &md),
            ("alerts.csv", &alerts_csv),
            ("storyline.csv", &sl_csv),
        ] {
            for forbidden in [
                "198.51.100.7",
                "2001:db8::99",
                "shell.evil.test",
                "admin@corp.example",
                "pw123",
                "rebeyond_secret",
                "RAW_SECRET_BYTES",
                "secret_alice.pcap",
                jwt,
            ] {
                assert!(
                    !content.contains(forbidden),
                    "leaked `{forbidden}` in {name}"
                );
            }
            assert!(content.contains("IPv4-001"), "missing IPv4-001 in {name}");
            assert!(content.contains("TA0001"), "missing TA0001 in {name}");
            assert!(content.contains("T1190"), "missing T1190 in {name}");
        }
        assert!(json.contains("\"capture_file\": \"[CAPTURE_FILE]\""));
        assert!(json.contains("0.3.0"));
        assert!(alerts_csv.contains("\"'=cmd|' /C calc'!A0\""));
        assert!(sl_csv.contains("'=1+1"));

        // Refuse existing directory
        assert!(export_evidence_bundle(&input, &out_dir, &opts).is_err());
        // Refuse capture directory tree
        let inside = cap_dir.0.join("bundle_inside");
        assert!(export_evidence_bundle(&input, &inside, &opts).is_err());
        assert!(!inside.exists());
    }

    #[test]
    fn build_storyline_webshell_matched_key_redacts_consistently_across_all_files() {
        let cap_dir = TestDir::new("ws_key_cap");
        let parent_out = TestDir::new("ws_key_out");
        let cap_path = cap_dir.0.join("ws_sample.pcap");
        std::fs::write(&cap_path, b"dummy").unwrap();
        let idx = dummy_index(cap_path.clone());
        let intel = IntelReport::default();
        let tls = TlsSummary::default();
        let raw_key = "rebeyond_k3y_z9x8";
        let webshell_findings = vec![WebshellFinding {
            stream_id: 7,
            frame_number: Some(3),
            host: "shell.example.sh".to_string(),
            method: "POST".to_string(),
            path: "/shell.php".to_string(),
            status: Some(200),
            family: WebshellFamily::Behinder,
            variant: "Behinder v3".to_string(),
            confidence: WebshellConfidence::Confirmed,
            cipher: "AES-128-ECB".to_string(),
            matched_key: Some(raw_key.to_string()),
            indicators: Vec::new(),
            request_preview: String::new(),
            response_preview: String::new(),
            decrypted_request: Some("whoami".to_string()),
            decrypted_response: None,
            entropy_req: 7.4,
            entropy_resp: 7.1,
            truncated: false,
        }];
        let storyline = crate::intel::build_storyline(
            cap_path.display().to_string(),
            &idx,
            &intel,
            &[],
            &webshell_findings,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        );
        assert!(
            storyline
                .events
                .iter()
                .any(|e| e.detail.contains(&format!("密钥={raw_key}"))),
            "expected raw key in unredacted storyline event"
        );
        let input = EvidenceInput {
            capture_path: &cap_path,
            index: &idx,
            filter_expr: None,
            matched_packets: None,
            storyline: &storyline,
            intel: &intel,
            web_findings: &[],
            webshell_findings: &webshell_findings,
            tunnel_findings: &[],
            artifacts: &[],
            tls_summary: &tls,
            auth_lateral: None,
            lan_anomaly: None,
            diagnostics: &[],
        };
        let out_dir = parent_out.0.join("bundle");
        let opts = EvidenceBundleOptions {
            redact: true,
            generated_at: Some("2026-12-26T00:00:00Z".to_string()),
            ..EvidenceBundleOptions::default()
        };
        export_evidence_bundle(&input, &out_dir, &opts).unwrap();

        let alerts_csv = std::fs::read_to_string(out_dir.join("alerts.csv")).unwrap();
        let sl_csv = std::fs::read_to_string(out_dir.join("storyline.csv")).unwrap();
        for name in [
            "report.html",
            "report.json",
            "report.md",
            "alerts.csv",
            "storyline.csv",
        ] {
            let content = std::fs::read_to_string(out_dir.join(name)).unwrap();
            assert!(!content.contains(raw_key), "leaked raw key in {name}");
            assert!(
                content.contains("[REDACTED-SECRET-001]"),
                "missing shared placeholder in {name}"
            );
        }
        assert!(alerts_csv.contains("密钥=[REDACTED-SECRET-001]"));
        assert!(sl_csv.contains("密钥=[REDACTED-SECRET-001]"));
    }

    #[test]
    fn redactor_handles_json_and_escaped_json_secrets() {
        let mut r = Redactor::new();
        let raw = r#"{"password":"json_pw_1","api_key":"ak_live_2","X-API-Key":"xak_3"} {\"token\":\"esc_tok_4\",\"client_secret\":\"esc_sec_5\"} {'secret':'sq_sec_6'} 口令=zh_pw_1 密码=zh_pw_2 令牌=zh_tok_3 凭据=zh_cred_4 密钥=zh_key_5"#;
        let out = r.redact_text(raw);
        for secret in [
            "json_pw_1",
            "ak_live_2",
            "xak_3",
            "esc_tok_4",
            "esc_sec_5",
            "sq_sec_6",
            "zh_pw_1",
            "zh_pw_2",
            "zh_tok_3",
            "zh_cred_4",
            "zh_key_5",
        ] {
            assert!(!out.contains(secret), "leaked `{secret}` in `{out}`");
        }
        assert!(
            out.contains(r#"{"password":"[REDACTED-SECRET-"#),
            "json structure broken: {out}"
        );
        assert!(
            out.contains(r#"\"token\":\"[REDACTED-SECRET-"#),
            "escaped json structure broken: {out}"
        );
        assert!(
            out.contains(r#"{'secret':'[REDACTED-SECRET-"#),
            "single-quoted json structure broken: {out}"
        );
        // Also verify escaped quotes inside JSON values do not leak the tail.
        let escaped_val = r#"{"password":"part1\"part2"}"#;
        let out2 = r.redact_text(escaped_val);
        assert!(
            !out2.contains("part1") && !out2.contains("part2"),
            "leaked in {out2}"
        );
        assert!(out2.starts_with(r#"{"password":"[REDACTED-SECRET-"#) && out2.ends_with(r#""}"#));
    }

    #[test]
    fn redactor_redacts_active_tlds_consistently() {
        let mut r = Redactor::new();
        for domain in [
            "c2.evil.sh",
            "drop.example.zip",
            "notes.evil.md",
            "api.evil.rs",
            "cmd.evil.py",
        ] {
            let exact = r.redact_host_exact(domain);
            let inline = r.redact_text(&format!("beacon -> {domain}/cb"));
            assert!(
                exact.starts_with("HOST-"),
                "expected HOST- placeholder for {domain}, got {exact}"
            );
            assert!(
                !inline.contains(domain),
                "leaked {domain} in inline text: {inline}"
            );
            assert!(
                inline.contains(&exact),
                "expected {exact} in inline text for {domain}: {inline}"
            );
        }
        let preserved = "v0.3.0 T1505.003 file=payload.bin path=/a.php cap=capture.pcap";
        assert_eq!(r.redact_text(preserved), preserved);
    }

    #[test]
    fn redactor_handles_ipv6_mapped_and_compressed_consistently() {
        let mut r = Redactor::new();
        let mapped1 = r.redact_host_exact("::ffff:192.0.2.1");
        let mapped2 = r.redact_host_exact("::ffff:198.51.100.10");
        let prefix1 = r.redact_host_exact("2001:db8::");
        let link_local = r.redact_host_exact("fe80::");
        let unspec = r.redact_host_exact("::");

        let txt = "a=::ffff:192.0.2.1 b=::ffff:198.51.100.10 c=2001:db8:: d=fe80::/10 e=:: f=2001:db8::/32 g=2001:db8::.";
        let out = r.redact_text(txt);
        assert_eq!(
            out,
            format!(
                "a={mapped1} b={mapped2} c={prefix1} d={link_local}/10 e={unspec} f={prefix1}/32 g={prefix1}."
            )
        );
        assert!(!out.contains("IPv4-"));
        assert!(!out.contains("::ffff:"));
        // Non-IPv6 tokens remain unmangled.
        let benign = "std::net::Ipv6Addr 12:34:56 2026-12-26T00:52:26Z";
        assert_eq!(r.redact_text(benign), benign);
    }

    #[test]
    fn redactor_scrubs_capture_paths_and_os_user_homes() {
        let cap_dir = TestDir::new("path_scrub_cap");
        let parent_out = TestDir::new("path_scrub_out");
        let cap_path = cap_dir.0.join("secret_case_bob.pcap");
        std::fs::write(&cap_path, b"dummy").unwrap();
        let idx = dummy_index(cap_path.clone());
        let cap_fwd = cap_path.display().to_string().replace('\\', "/");
        let cap_bwd = cap_path.display().to_string().replace('/', "\\");
        let diag = format!(
            "src={cap_fwd} win={cap_bwd} file=secret_case_bob.pcap u1=C:\\Users\\alice\\Downloads\\a.pcap u2=C:/Users/alice/docs u3=/home/bob/work u4=/Users/carol/tmp"
        );
        let storyline = StorylineReport {
            file: cap_path.display().to_string(),
            format: "Pcap".to_string(),
            stats: idx.stats.clone(),
            summary: diag.clone(),
            top_endpoints: Vec::new(),
            beacons: Vec::new(),
            scans: Vec::new(),
            events: Vec::new(),
            total_events: 0,
            truncated: false,
            total_clues: 0,
            clues_truncated: false,
            top_lists_truncated: false,
            packet_fallback_skipped: false,
            beacon_samples_truncated: false,
            beacon_keys_truncated: false,
            sni_truncated: false,
        };
        let input = EvidenceInput {
            capture_path: &cap_path,
            index: &idx,
            filter_expr: None,
            matched_packets: None,
            storyline: &storyline,
            intel: &IntelReport::default(),
            web_findings: &[],
            webshell_findings: &[],
            tunnel_findings: &[],
            artifacts: &[],
            tls_summary: &TlsSummary::default(),
            auth_lateral: None,
            lan_anomaly: None,
            diagnostics: &[diag],
        };
        let out_dir = parent_out.0.join("bundle");
        let opts = EvidenceBundleOptions {
            redact: true,
            generated_at: Some("2026-12-26T00:00:00Z".to_string()),
            ..EvidenceBundleOptions::default()
        };
        export_evidence_bundle(&input, &out_dir, &opts).unwrap();
        for name in ["report.html", "report.json", "report.md"] {
            let content = std::fs::read_to_string(out_dir.join(name)).unwrap();
            for leaked in [
                "secret_case_bob.pcap",
                r"C:\Users\alice",
                "C:/Users/alice",
                "/home/bob",
                "/Users/carol",
            ] {
                assert!(!content.contains(leaked), "leaked `{leaked}` in {name}");
            }
            assert!(content.contains("[CAPTURE_FILE]"));
            assert!(content.contains("[USER]"));
        }
    }

    #[test]
    fn redactor_scrubs_capture_paths_case_insensitively() {
        let mut r = Redactor::new();
        let cap_path = Path::new(r"C:\Users\Alice\Case_Bob.pcap");
        assert_eq!(r.redact_capture_path(cap_path), "[CAPTURE_FILE]");

        let out = r.redact_text(
            r"lower=c:\users\alice\case_bob.pcap fwd=c:/users/alice/case_bob.pcap upper=CASE_BOB.PCAP mixed=CaSe_BoB.PcAp",
        );
        assert_eq!(
            out,
            "lower=[CAPTURE_FILE] fwd=[CAPTURE_FILE] upper=[CAPTURE_FILE] mixed=[CAPTURE_FILE]"
        );

        // Literal overlapping `[CAPTURE_FILE]` text must not corrupt the inserted placeholder.
        let mut r2 = Redactor::new();
        assert_eq!(
            r2.redact_capture_path(Path::new("/tmp/capture")),
            "[CAPTURE_FILE]"
        );
        assert_eq!(r2.redact_text("src=/tmp/CAPTURE"), "src=[CAPTURE_FILE]");
    }

    #[test]
    fn render_markdown_and_html_show_uncounted_when_matched_packets_is_none() {
        let cap_dir = TestDir::new("uncounted_cap");
        let parent_out = TestDir::new("uncounted_out");
        let cap_path = cap_dir.0.join("cap.pcap");
        std::fs::write(&cap_path, b"dummy").unwrap();
        let idx = dummy_index(cap_path.clone());
        let storyline = StorylineReport {
            file: cap_path.display().to_string(),
            format: "Pcap".to_string(),
            stats: idx.stats.clone(),
            summary: "ok".to_string(),
            top_endpoints: Vec::new(),
            beacons: Vec::new(),
            scans: Vec::new(),
            events: Vec::new(),
            total_events: 0,
            truncated: false,
            total_clues: 0,
            clues_truncated: false,
            top_lists_truncated: false,
            packet_fallback_skipped: false,
            beacon_samples_truncated: false,
            beacon_keys_truncated: false,
            sni_truncated: false,
        };
        let input = EvidenceInput {
            capture_path: &cap_path,
            index: &idx,
            filter_expr: Some("tcp.port == 80"),
            matched_packets: None,
            storyline: &storyline,
            intel: &IntelReport::default(),
            web_findings: &[],
            webshell_findings: &[],
            tunnel_findings: &[],
            artifacts: &[],
            tls_summary: &TlsSummary::default(),
            auth_lateral: None,
            lan_anomaly: None,
            diagnostics: &[],
        };
        let out_dir = parent_out.0.join("bundle");
        export_evidence_bundle(&input, &out_dir, &EvidenceBundleOptions::default()).unwrap();
        let md = std::fs::read_to_string(out_dir.join("report.md")).unwrap();
        let html = std::fs::read_to_string(out_dir.join("report.html")).unwrap();
        assert!(md.contains("未统计"), "md missing 未统计: {md}");
        assert!(!md.contains("命中 0 包"), "md wrongly showed 0: {md}");
        assert!(html.contains("未统计"), "html missing 未统计: {html}");
        assert!(!html.contains("命中 0 包"), "html wrongly showed 0: {html}");
    }

    #[test]
    fn evidence_bundle_refuses_index_path_capture_tree() {
        let index_dir = TestDir::new("dual_idx");
        let evidence_dir = TestDir::new("dual_ev");
        let index_cap = index_dir.0.join("temp_copy.pcap");
        let evidence_cap = evidence_dir.0.join("orig.pcap");
        std::fs::write(&index_cap, b"dummy").unwrap();
        std::fs::write(&evidence_cap, b"dummy").unwrap();
        let idx = dummy_index(index_cap);
        let storyline = StorylineReport {
            file: evidence_cap.display().to_string(),
            format: "Pcap".to_string(),
            stats: idx.stats.clone(),
            summary: "ok".to_string(),
            top_endpoints: Vec::new(),
            beacons: Vec::new(),
            scans: Vec::new(),
            events: Vec::new(),
            total_events: 0,
            truncated: false,
            total_clues: 0,
            clues_truncated: false,
            top_lists_truncated: false,
            packet_fallback_skipped: false,
            beacon_samples_truncated: false,
            beacon_keys_truncated: false,
            sni_truncated: false,
        };
        let input = EvidenceInput {
            capture_path: &evidence_cap,
            index: &idx,
            filter_expr: None,
            matched_packets: None,
            storyline: &storyline,
            intel: &IntelReport::default(),
            web_findings: &[],
            webshell_findings: &[],
            tunnel_findings: &[],
            artifacts: &[],
            tls_summary: &TlsSummary::default(),
            auth_lateral: None,
            lan_anomaly: None,
            diagnostics: &[],
        };
        let inside_index = index_dir.0.join("bundle_in_idx");
        assert!(
            export_evidence_bundle(&input, &inside_index, &EvidenceBundleOptions::default())
                .is_err()
        );
        assert!(!inside_index.exists());
        let inside_ev = evidence_dir.0.join("bundle_in_ev");
        assert!(
            export_evidence_bundle(&input, &inside_ev, &EvidenceBundleOptions::default()).is_err()
        );
        assert!(!inside_ev.exists());
    }

    #[test]
    fn evidence_bundle_redacts_m4_usernames_ips_and_macs() {
        use crate::auth_lateral::{AuthGroup, AuthLateralReport, LateralMovementHint};
        use crate::intel::extend_storyline_with_m4;
        use crate::lan_anomaly::{
            ArpAnomalyEntry, DhcpServerEntry, IcmpRedirectEntry, LanAnomalyReport,
        };

        let cap_dir = TestDir::new("m4_cap");
        let out_root = TestDir::new("m4_out");
        let cap_path = cap_dir.0.join("sample.pcap");
        std::fs::write(&cap_path, b"dummy").unwrap();
        let idx = dummy_index(cap_path.clone());
        let mut storyline = StorylineReport {
            file: cap_path.display().to_string(),
            format: "Pcap".to_string(),
            stats: idx.stats.clone(),
            summary: "ok".to_string(),
            top_endpoints: Vec::new(),
            beacons: Vec::new(),
            scans: Vec::new(),
            events: Vec::new(),
            total_events: 0,
            truncated: false,
            total_clues: 0,
            clues_truncated: false,
            top_lists_truncated: false,
            packet_fallback_skipped: false,
            beacon_samples_truncated: false,
            beacon_keys_truncated: false,
            sni_truncated: false,
        };
        let auth = AuthLateralReport {
            total_events: 18,
            groups: vec![
                AuthGroup {
                    src_ip: "10.9.8.7".to_string(),
                    dst_ip: "10.9.8.50".to_string(),
                    dst_port: 21,
                    protocol: "FTP".to_string(),
                    username: "sensitive_admin_user".to_string(),
                    attempts: 6,
                    successes: 1,
                    failures: 5,
                    is_bruteforce: true,
                    compromised_suspected: true,
                    first_frame: 1,
                    last_frame: 6,
                },
                AuthGroup {
                    src_ip: "10.9.8.7".to_string(),
                    dst_ip: "10.9.8.51".to_string(),
                    dst_port: 23,
                    protocol: "Telnet".to_string(),
                    username: "USER-admin".to_string(),
                    attempts: 6,
                    successes: 1,
                    failures: 5,
                    is_bruteforce: true,
                    compromised_suspected: true,
                    first_frame: 7,
                    last_frame: 12,
                },
                AuthGroup {
                    src_ip: "10.9.8.7".to_string(),
                    dst_ip: "10.9.8.52".to_string(),
                    dst_port: 3306,
                    protocol: "MySQL".to_string(),
                    username: "q7".to_string(),
                    attempts: 6,
                    successes: 1,
                    failures: 5,
                    is_bruteforce: true,
                    compromised_suspected: true,
                    first_frame: 13,
                    last_frame: 18,
                },
            ],
            lateral_hints: vec![LateralMovementHint {
                src_ip: "10.9.8.7".to_string(),
                distinct_target_count: 3,
                targets: vec![
                    "10.9.8.50".to_string(),
                    "10.9.8.51".to_string(),
                    "10.9.8.52".to_string(),
                ],
                ports: vec![21, 23, 3306],
                first_frame: 1,
                last_frame: 18,
                targets_truncated: false,
            }],
            ..Default::default()
        };
        let lan = LanAnomalyReport {
            arp_spoof_count: 1,
            arp_anomalies: vec![ArpAnomalyEntry {
                ip: "10.9.8.1".to_string(),
                macs: vec![
                    "AA:BB:CC:DD:EE:01".to_string(),
                    "aa:bb:cc:dd:ee:02".to_string(),
                ],
                mac_changes: 1,
                gratuitous_count: 0,
                is_gateway_hint: true,
                is_spoof_suspected: true,
                first_frame: 1,
                last_frame: 2,
            }],
            rogue_dhcp_suspected: true,
            dhcp_servers: vec![DhcpServerEntry {
                server_ip: "10.9.8.1".to_string(),
                server_mac: "aa:bb:cc:dd:ee:01".to_string(),
                offer_count: 1,
                ack_count: 0,
                router_ips: vec!["10.9.8.1".to_string()],
                dns_ips: vec!["10.9.8.53".to_string()],
                first_frame: 3,
                last_frame: 3,
            }],
            icmp_redirects: vec![IcmpRedirectEntry {
                src_ip: "10.9.8.9".to_string(),
                dst_ip: "10.9.8.10".to_string(),
                gateway_ip: "10.9.8.99".to_string(),
                code: 1,
                inner_dst_ip: Some("10.9.8.200".to_string()),
                count: 2,
                first_frame: 20,
                last_frame: 21,
            }],
            ..Default::default()
        };
        extend_storyline_with_m4(&mut storyline, &auth, &lan);
        let input = EvidenceInput {
            capture_path: &cap_path,
            index: &idx,
            filter_expr: None,
            matched_packets: None,
            storyline: &storyline,
            intel: &IntelReport::default(),
            web_findings: &[],
            webshell_findings: &[],
            tunnel_findings: &[],
            artifacts: &[],
            tls_summary: &TlsSummary::default(),
            auth_lateral: Some(&auth),
            lan_anomaly: Some(&lan),
            diagnostics: &[],
        };
        let out_dir = out_root.0.join("bundle");
        let opts = EvidenceBundleOptions {
            redact: true,
            generated_at: Some("2026-12-26T00:00:00Z".to_string()),
            ..EvidenceBundleOptions::default()
        };
        export_evidence_bundle(&input, &out_dir, &opts).unwrap();
        for fname in [
            "report.json",
            "report.md",
            "report.html",
            "alerts.csv",
            "storyline.csv",
        ] {
            let txt = std::fs::read_to_string(out_dir.join(fname)).unwrap();
            let lower = txt.to_ascii_lowercase();
            for leaked in [
                "sensitive_admin_user",
                "USER-admin",
                "q7",
                "10.9.8.7",
                "10.9.8.50",
                "10.9.8.51",
                "10.9.8.52",
                "10.9.8.1",
                "10.9.8.53",
                "10.9.8.9",
                "10.9.8.10",
                "10.9.8.99",
                "10.9.8.200",
            ] {
                assert!(!txt.contains(leaked), "{fname} leaked {leaked}");
            }
            for leaked_mac in ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"] {
                assert!(!lower.contains(leaked_mac), "{fname} leaked {leaked_mac}");
            }
            if fname != "alerts.csv" {
                for expected in ["USER-001", "USER-002", "USER-003", "MAC-001", "MAC-002"] {
                    assert!(txt.contains(expected), "{fname} missing {expected}");
                }
            }
        }
        // Verify lateral_hints, dhcp_servers, and icmp_redirects render in Markdown and HTML.
        let md = std::fs::read_to_string(out_dir.join("report.md")).unwrap();
        let html = std::fs::read_to_string(out_dir.join("report.html")).unwrap();
        assert!(md.contains("21,23,3306"), "report.md missing lateral_hints");
        assert!(
            md.contains("DHCP 服务器 IP"),
            "report.md missing dhcp_servers"
        );
        assert!(
            md.contains("ICMP Redirect (code=1)"),
            "report.md missing icmp_redirects"
        );
        assert!(
            html.contains("21,23,3306"),
            "report.html missing lateral_hints"
        );
        assert!(
            html.contains("DHCP 服务器 IP"),
            "report.html missing dhcp_servers"
        );
        assert!(
            html.contains("<th>重定向网关</th>"),
            "report.html missing icmp_redirects"
        );
        // Verify ATT&CK ID preserved cleanly
        assert!(md.contains("TA0001/T1078"));
    }
}
