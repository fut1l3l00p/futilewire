use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};

use crate::auth_lateral::AuthLateralReport;
use crate::error::CoreError;
use crate::intel::StorylineReport;
use crate::lan_anomaly::LanAnomalyReport;

use super::{MAX_REDACTION_REGEX_SIZE, RedactionConfig, validate_redaction_config};

fn is_indexed_placeholder(s: &str, prefix: &str) -> bool {
    let Some(rest) = s.strip_prefix(prefix) else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

fn starts_with_indexed_placeholder_ws(s: &str, prefix: &str) -> bool {
    s.split([' ', '\t'])
        .next()
        .is_some_and(|first| first.len() < s.len() && is_indexed_placeholder(first, prefix))
}

// ---------------------------------------------------------------------------
// Deterministic Redactor
// ---------------------------------------------------------------------------

const RX_PEM: usize = 0;
const RX_AUTH_HEADER: usize = 1;
const RX_COOKIE_HEADER: usize = 2;
const RX_JWT: usize = 3;
const RX_BEARER: usize = 4;
const RX_JSON_SECRET_ESCAPED: usize = 5;
const RX_JSON_SECRET_DOUBLE: usize = 6;
const RX_JSON_SECRET_SINGLE: usize = 7;
const RX_KV_SECRET: usize = 8;
const RX_QUOTED_USER_DOUBLE: usize = 9;
const RX_QUOTED_USER_SINGLE: usize = 10;
const RX_KV_USER_SPACED: usize = 11;
const RX_USER_HOME_WIN: usize = 12;
const RX_USER_HOME_POSIX: usize = 13;
const RX_EMAIL: usize = 14;
const RX_MAC: usize = 15;
const RX_IPV6_CANDIDATE: usize = 16;
const RX_IPV4_CANDIDATE: usize = 17;
const RX_DOMAIN: usize = 18;

const REDACT_RULE_PATTERNS: [&str; 19] = [
    r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    r"(?im)\b((?:Proxy-)?Authorization|X-API-Key|X-Auth-Token)\s*:\s*([^\r\n]+)",
    r"(?im)\b((?:Set-)?Cookie)\s*:\s*([^\r\n]+)",
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*",
    r"(?i)\b(Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{8,})",
    r#"(?i)(\\"(?:password|passwd|pwd|access_token|refresh_token|id_token|token|api_key|apikey|client_secret|secret|auth|key|x-api-key|x-auth-token)\\"\s*:\s*\\")((?:\\\\\\\\|\\\\\\"|[^\\"]|\\[^"])+)(\\")"#,
    r#"(?i)("(?:password|passwd|pwd|access_token|refresh_token|id_token|token|api_key|apikey|client_secret|secret|auth|key|x-api-key|x-auth-token)"\s*:\s*")((?:\\.|[^"\\])+)(")"#,
    r#"(?i)('(?:password|passwd|pwd|access_token|refresh_token|id_token|token|api_key|apikey|client_secret|secret|auth|key|x-api-key|x-auth-token)'\s*:\s*')((?:\\.|[^'\\])+)(')"#,
    r#"(?i)((?:\b(?:password|passwd|pwd|access_token|refresh_token|id_token|token|api_key|apikey|client_secret|secret|auth|key|x-api-key|x-auth-token)\b|密钥|口令|密码|令牌|凭据)[ \t]*[:=：][ \t]*)("[^"\r\n]+"|'[^'\r\n]+'|[^&\s;'"<>]+)"#,
    r#"(?i)(\b(?:username|user_name|user|account|login)\s*=\s*")([^"\r\n]{1,128})(")"#,
    r"(?i)(\b(?:username|user_name|user|account|login)\s*=\s*')([^'\r\n]{1,128})(')",
    r"(?i)(\b(?:username|user_name|user|account|login)\s*=\s*)([A-Za-z0-9._@-]{1,64}(?:[ \t]+[A-Za-z][A-Za-z'-]{0,31}){0,2})",
    r#"(?i)\b([A-Za-z]:[\\/]Users[\\/])([^\\/\s\x22'<>:;,|*?]+)"#,
    r#"(/Users/|/home/)([^\\/\s\x22'<>:;,|*?]+)"#,
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b",
    r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}",
    r"[0-9A-Fa-f:.]{2,45}",
    r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b",
];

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
    quoted_user_double: Regex,
    quoted_user_single: Regex,
    kv_user_spaced: Regex,
    user_home_win: Regex,
    user_home_posix: Regex,
    email: Regex,
    mac: Regex,
    ipv6_candidate: Regex,
    ipv4_candidate: Regex,
    domain: Regex,
    prefilter: RegexSet,
}

// Compile-time constant regex literals; invalid patterns are impossible.
#[allow(clippy::expect_used)]
// 静态 OnceLock 仅使用编译期常量正则字面量初始化，无需动态错误处理。
fn redact_regexes() -> &'static RedactRegexes {
    static RE: OnceLock<RedactRegexes> = OnceLock::new();
    RE.get_or_init(|| {
        let mut set_builder = RegexSetBuilder::new(REDACT_RULE_PATTERNS);
        set_builder
            .size_limit(4 * 1024 * 1024)
            .dfa_size_limit(4 * 1024 * 1024);
        let prefilter = set_builder
            .build()
            .expect("valid redaction regex prefilter");
        RedactRegexes {
            pem: Regex::new(REDACT_RULE_PATTERNS[RX_PEM]).expect("valid pem regex"),
            auth_header: Regex::new(REDACT_RULE_PATTERNS[RX_AUTH_HEADER])
                .expect("valid auth header regex"),
            cookie_header: Regex::new(REDACT_RULE_PATTERNS[RX_COOKIE_HEADER])
                .expect("valid cookie header regex"),
            jwt: Regex::new(REDACT_RULE_PATTERNS[RX_JWT]).expect("valid jwt regex"),
            bearer: Regex::new(REDACT_RULE_PATTERNS[RX_BEARER]).expect("valid bearer regex"),
            json_secret_escaped: Regex::new(REDACT_RULE_PATTERNS[RX_JSON_SECRET_ESCAPED])
                .expect("valid escaped json secret regex"),
            json_secret_double: Regex::new(REDACT_RULE_PATTERNS[RX_JSON_SECRET_DOUBLE])
                .expect("valid json secret regex"),
            json_secret_single: Regex::new(REDACT_RULE_PATTERNS[RX_JSON_SECRET_SINGLE])
                .expect("valid single-quoted json secret regex"),
            kv_secret: Regex::new(REDACT_RULE_PATTERNS[RX_KV_SECRET])
                .expect("valid kv secret regex"),
            quoted_user_double: Regex::new(REDACT_RULE_PATTERNS[RX_QUOTED_USER_DOUBLE])
                .expect("valid double-quoted user regex"),
            quoted_user_single: Regex::new(REDACT_RULE_PATTERNS[RX_QUOTED_USER_SINGLE])
                .expect("valid single-quoted user regex"),
            kv_user_spaced: Regex::new(REDACT_RULE_PATTERNS[RX_KV_USER_SPACED])
                .expect("valid spaced kv user regex"),
            user_home_win: Regex::new(REDACT_RULE_PATTERNS[RX_USER_HOME_WIN])
                .expect("valid windows user home regex"),
            user_home_posix: Regex::new(REDACT_RULE_PATTERNS[RX_USER_HOME_POSIX])
                .expect("valid posix user home regex"),
            email: Regex::new(REDACT_RULE_PATTERNS[RX_EMAIL]).expect("valid email regex"),
            mac: Regex::new(REDACT_RULE_PATTERNS[RX_MAC]).expect("valid mac regex"),
            ipv6_candidate: Regex::new(REDACT_RULE_PATTERNS[RX_IPV6_CANDIDATE])
                .expect("valid ipv6 candidate regex"),
            ipv4_candidate: Regex::new(REDACT_RULE_PATTERNS[RX_IPV4_CANDIDATE])
                .expect("valid ipv4 candidate regex"),
            domain: Regex::new(REDACT_RULE_PATTERNS[RX_DOMAIN]).expect("valid domain regex"),
            prefilter,
        }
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

fn placeholder_token_len_at(s: &str) -> Option<usize> {
    for prefix in ["[CAPTURE_FILE]", "[USER]"] {
        if s.starts_with(prefix) {
            return Some(prefix.len());
        }
    }
    for prefix in ["[REDACTED-SECRET-", "[REDACTED-TOKEN-"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0 && rest.as_bytes().get(digits) == Some(&b']') {
                return Some(prefix.len() + digits + 1);
            }
        }
    }
    for prefix in ["HOST-", "IPv4-", "IPv6-", "EMAIL-", "USER-", "MAC-"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0 {
                return Some(prefix.len() + digits);
            }
        }
    }
    None
}

fn is_placeholder_boundary_char(c: char) -> bool {
    !c.is_alphanumeric() && !matches!(c, '_' | '-' | '.' | '/' | '\\')
}

fn placeholder_spans(input: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut i = 0usize;
    while i < input.len() {
        if let Some(len) = placeholder_token_len_at(&input[i..]) {
            let end = i + len;
            let token = &input[i..end];
            // Bracketed placeholders are always self-delimited; bare indexed
            // placeholders only count when not wrapped by path/word characters.
            let bracketed = token.starts_with('[');
            let before_ok = input[..i]
                .chars()
                .next_back()
                .is_none_or(is_placeholder_boundary_char);
            let after_ok = input[end..]
                .chars()
                .next()
                .is_none_or(is_placeholder_boundary_char);
            if bracketed || (before_ok && after_ok) {
                spans.push((i, end));
            }
            i = end;
        } else {
            i += input[i..].chars().next().map(char::len_utf8).unwrap_or(1);
        }
    }
    spans
}

#[derive(Default)]
struct LiteralMatcher {
    ac: Option<AhoCorasick>,
    patterns: Vec<String>,
    replacements: Vec<String>,
    dirty: bool,
    case_insensitive: bool,
}

impl LiteralMatcher {
    fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    fn rebuild(
        &mut self,
        patterns: Vec<String>,
        replacements: Vec<String>,
        case_insensitive: bool,
    ) {
        let mut builder = AhoCorasickBuilder::new();
        builder.match_kind(MatchKind::LeftmostLongest);
        builder.ascii_case_insensitive(case_insensitive);
        self.ac = if patterns.is_empty() {
            None
        } else {
            builder.build(&patterns).ok()
        };
        self.patterns = patterns;
        self.replacements = replacements;
        self.case_insensitive = case_insensitive;
        self.dirty = false;
    }

    fn iter_match(&self, input: &str) -> Vec<(usize, usize, usize)> {
        let mut matches = Vec::new();
        if self.patterns.is_empty() || input.is_empty() {
            return matches;
        }
        if let Some(ac) = self.ac.as_ref() {
            for m in ac.find_iter(input) {
                let id = m.pattern().as_usize();
                if id < self.patterns.len() {
                    matches.push((id, m.start(), m.end()));
                }
            }
            return matches;
        }
        let hay = input.as_bytes();
        let mut i = 0usize;
        while i < hay.len() {
            let mut best: Option<(usize, usize)> = None;
            for (id, pat) in self.patterns.iter().enumerate() {
                let needle = pat.as_bytes();
                if needle.is_empty() || i + needle.len() > hay.len() {
                    continue;
                }
                let is_match = if self.case_insensitive {
                    hay[i..i + needle.len()].eq_ignore_ascii_case(needle)
                } else {
                    &hay[i..i + needle.len()] == needle
                };
                if is_match && best.is_none_or(|(best_len, _)| needle.len() > best_len) {
                    best = Some((needle.len(), id));
                }
            }
            if let Some((len, id)) = best {
                matches.push((id, i, i + len));
                i += len;
            } else {
                i += input[i..].chars().next().map(char::len_utf8).unwrap_or(1);
            }
        }
        matches
    }

    fn matched_pattern_ids(&self, input: &str) -> Vec<usize> {
        let mut ids = Vec::new();
        for (id, _, _) in self.iter_match(input) {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        ids
    }

    fn replace_all_with_options<F>(
        &self,
        input: &str,
        replacements: &[String],
        skip_placeholder_overlap: bool,
        mut accept: F,
    ) -> Option<(String, usize)>
    where
        F: FnMut(usize, usize, usize) -> bool,
    {
        if self.patterns.is_empty() || input.is_empty() {
            return None;
        }
        let spans = if skip_placeholder_overlap {
            placeholder_spans(input)
        } else {
            Vec::new()
        };
        let mut out: Option<String> = None;
        let mut last = 0usize;
        let mut count = 0usize;
        let mut span_idx = 0usize;
        for (id, start, end) in self.iter_match(input) {
            let Some(repl) = replacements.get(id) else {
                continue;
            };
            if skip_placeholder_overlap {
                while span_idx < spans.len() && spans[span_idx].1 <= start {
                    span_idx += 1;
                }
                if span_idx < spans.len() && spans[span_idx].0 < end && start < spans[span_idx].1 {
                    continue;
                }
            }
            if !accept(id, start, end) {
                continue;
            }
            let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
            buf.push_str(&input[last..start]);
            buf.push_str(repl);
            last = end;
            count += 1;
        }
        let mut buf = out?;
        buf.push_str(&input[last..]);
        Some((buf, count))
    }

    fn replace_all_with(&self, input: &str, replacements: &[String]) -> Option<(String, usize)> {
        self.replace_all_with_options(input, replacements, true, |_, _, _| true)
    }

    fn replace_all(&self, input: &str) -> Option<(String, usize)> {
        self.replace_all_with(input, &self.replacements)
    }

    fn replace_all_unprotected(&self, input: &str) -> Option<(String, usize)> {
        self.replace_all_with_options(input, &self.replacements, false, |_, _, _| true)
    }
}

/// Per-bundle deterministic redactor mapping unique sensitive values to stable placeholders.
#[derive(Default)]
pub struct Redactor {
    ipv4_map: HashMap<String, String>,
    ipv6_map: HashMap<String, String>,
    host_map: HashMap<String, String>,
    email_map: HashMap<String, String>,
    user_map: HashMap<String, String>,
    user_matcher: LiteralMatcher,
    mac_map: HashMap<String, String>,
    secret_map: HashMap<String, String>,
    secret_matcher: LiteralMatcher,
    token_map: HashMap<String, String>,
    capture_literals: Vec<String>,
    capture_matcher: LiteralMatcher,
    preserve_domains: Vec<String>,
    preserve_ips: HashSet<String>,
    extra_literals: Vec<String>,
    extra_matcher: LiteralMatcher,
    extra_regexes: Vec<Regex>,
    total_replacements: usize,
}

impl Redactor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a redactor with validated [`RedactionConfig`] customizations.
    pub fn with_config(cfg: &RedactionConfig) -> Result<Self, CoreError> {
        validate_redaction_config(cfg)?;
        let mut r = Self::new();
        for d in &cfg.preserve_domains {
            let clean = d.trim().trim_end_matches('.').to_ascii_lowercase();
            if !clean.is_empty() {
                r.preserve_domains.push(clean);
            }
        }
        for ip in &cfg.preserve_ips {
            let trimmed = ip.trim();
            if let Ok(v4) = trimmed.parse::<Ipv4Addr>() {
                r.preserve_ips.insert(v4.to_string());
            } else if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
                r.preserve_ips.insert(v6.to_string());
            }
        }
        for lit in &cfg.extra_literal_secrets {
            let trimmed = lit.trim();
            if !trimmed.is_empty() {
                r.extra_literals.push(trimmed.to_string());
            }
        }
        if !r.extra_literals.is_empty() {
            r.extra_literals.sort_by_key(|s| std::cmp::Reverse(s.len()));
            r.extra_matcher.mark_dirty();
        }
        for pat in &cfg.extra_regex_patterns {
            let compiled = RegexBuilder::new(pat)
                .size_limit(MAX_REDACTION_REGEX_SIZE)
                .build()
                .map_err(|e| {
                    CoreError::InvalidArgument(format!("extra_regex_patterns 正则无效：{e}"))
                })?;
            r.extra_regexes.push(compiled);
        }
        Ok(r)
    }

    fn is_domain_preserved(&self, host: &str) -> bool {
        let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
        self.preserve_domains.iter().any(|p| {
            lower == *p
                || lower
                    .strip_suffix(p.as_str())
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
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
        if self.preserve_ips.contains(ip) {
            return ip.to_string();
        }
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
        if self.preserve_ips.contains(&canonical) {
            return ip.to_string();
        }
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
        if is_indexed_placeholder(trimmed, "HOST-")
            || is_indexed_placeholder(trimmed, "IPv4-")
            || is_indexed_placeholder(trimmed, "IPv6-")
            || is_indexed_placeholder(trimmed, "EMAIL-")
        {
            return trimmed.to_string();
        }
        if self.is_domain_preserved(trimmed) {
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
        let mut inserted = false;
        let placeholder = if let Some(existing) = self.secret_map.get(secret) {
            existing.clone()
        } else {
            let n = self.secret_map.len() + 1;
            let ph = format!("[REDACTED-SECRET-{n:03}]");
            self.secret_map.insert(secret.to_string(), ph.clone());
            inserted = true;
            ph
        };
        // Also bind compact components of derived-key labels such as
        // `rebeyond (md5[..16]=e45e329feb5d925b)` to the same placeholder so
        // standalone base keys / derived prefixes cannot leak elsewhere.
        if let Some((base, rest)) = secret.split_once(" (md5[..16]=") {
            if !base.is_empty() && !self.secret_map.contains_key(base) {
                self.secret_map
                    .insert(base.to_string(), placeholder.clone());
                inserted = true;
            }
            if let Some(derived) = rest.strip_suffix(')')
                && !derived.is_empty()
                && derived.bytes().all(|b| b.is_ascii_hexdigit())
                && !self.secret_map.contains_key(derived)
            {
                self.secret_map
                    .insert(derived.to_string(), placeholder.clone());
                inserted = true;
            }
        }
        if inserted {
            self.secret_matcher.mark_dirty();
        }
    }

    fn ensure_secret_matcher(&mut self) {
        if !self.secret_matcher.dirty {
            return;
        }
        let entries = sorted_literal_entries(&self.secret_map);
        let mut patterns = Vec::with_capacity(entries.len());
        let mut replacements = Vec::with_capacity(entries.len());
        for (pattern, placeholder) in entries {
            patterns.push(pattern);
            replacements.push(placeholder);
        }
        self.secret_matcher.rebuild(patterns, replacements, false);
    }

    fn ensure_user_matcher(&mut self) {
        if !self.user_matcher.dirty {
            return;
        }
        let entries = sorted_literal_entries(&self.user_map);
        let mut patterns = Vec::with_capacity(entries.len());
        let mut replacements = Vec::with_capacity(entries.len());
        for (pattern, placeholder) in entries {
            patterns.push(pattern);
            replacements.push(placeholder);
        }
        self.user_matcher.rebuild(patterns, replacements, false);
    }

    fn ensure_capture_matcher(&mut self) {
        if !self.capture_matcher.dirty {
            return;
        }
        let patterns = self.capture_literals.clone();
        let replacements = vec!["[CAPTURE_FILE]".to_string(); patterns.len()];
        self.capture_matcher.rebuild(patterns, replacements, true);
    }

    fn ensure_extra_matcher(&mut self) {
        if !self.extra_matcher.dirty {
            return;
        }
        let patterns = self.extra_literals.clone();
        let replacements = vec![String::new(); patterns.len()];
        self.extra_matcher.rebuild(patterns, replacements, true);
    }

    fn apply_capture_literals(&mut self, input: &str) -> Option<(String, usize)> {
        if self.capture_literals.is_empty() {
            return None;
        }
        self.ensure_capture_matcher();
        self.capture_matcher.replace_all_unprotected(input)
    }

    fn apply_secret_literals(&mut self, input: &str) -> Option<(String, usize)> {
        if self.secret_map.is_empty() {
            return None;
        }
        self.ensure_secret_matcher();
        self.secret_matcher.replace_all(input)
    }

    fn apply_user_literals(&mut self, input: &str) -> Option<(String, usize)> {
        if self.user_map.is_empty() {
            return None;
        }
        self.ensure_user_matcher();
        self.user_matcher.replace_all_with_options(
            input,
            &self.user_matcher.replacements,
            true,
            |_id, start, end| {
                let matched = &input[start..end];
                if matched.chars().count() > 3 {
                    return true;
                }
                let before = input[..start].chars().next_back();
                let after = input[end..].chars().next();
                !before.is_some_and(|c| c.is_alphanumeric())
                    && !after.is_some_and(|c| c.is_alphanumeric())
            },
        )
    }

    fn apply_extra_literals(&mut self, input: &str) -> Option<(String, usize)> {
        if self.extra_literals.is_empty() {
            return None;
        }
        self.ensure_extra_matcher();
        let matched = self.extra_matcher.matched_pattern_ids(input);
        if matched.is_empty() {
            return None;
        }
        let literals = self.extra_literals.clone();
        let mut replacements = vec![String::new(); literals.len()];
        for (idx, lit) in literals.iter().enumerate() {
            if matched.contains(&idx) {
                self.register_secret_exact(lit);
                replacements[idx] = self
                    .secret_map
                    .get(lit)
                    .cloned()
                    .unwrap_or_else(|| lit.clone());
            }
        }
        self.extra_matcher.replace_all_with(input, &replacements)
    }

    pub fn redact_secret_exact(&mut self, secret: &str) -> String {
        if secret.is_empty() {
            return String::new();
        }
        if secret.starts_with("[REDACTED-") {
            return secret.to_string();
        }
        if !self.secret_map.contains_key(secret) {
            self.secret_matcher.mark_dirty();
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
            self.user_matcher.mark_dirty();
        }
    }

    pub fn redact_user_exact(&mut self, user: &str) -> String {
        if user.is_empty() || is_indexed_placeholder(user, "USER-") {
            return user.to_string();
        }
        if !self.user_map.contains_key(user) {
            self.user_matcher.mark_dirty();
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
        let mut s = input.to_string();

        // 0. Literal passes: capture paths and registered secrets. Registered
        // usernames are applied after built-in credential regexes so usernames
        // like `password`/`token`/`Bearer` cannot corrupt credential keys.
        if let Some((replaced, count)) = self.apply_capture_literals(&s) {
            self.total_replacements = self.total_replacements.saturating_add(count);
            s = replaced;
        }
        if let Some((replaced, count)) = self.apply_secret_literals(&s) {
            self.total_replacements = self.total_replacements.saturating_add(count);
            s = replaced;
        }

        // Fast pre-check: skip the RegexSet and all regex passes for plain text
        // that cannot contain any built-in indicator/credential syntax.
        if Self::quick_might_need_regex(&s) {
            let hits = re.prefilter.matches(&s);

            // 1. PEM private keys
            if hits.matched(RX_PEM) {
                s = re
                    .pem
                    .replace_all(&s, |caps: &regex::Captures<'_>| {
                        self.redact_secret_exact(&caps[0])
                    })
                    .into_owned();
            }

            // 2. Authorization / API key headers (preserve scheme for identical JWT/token mapping)
            if hits.matched(RX_AUTH_HEADER) {
                s = re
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
            }

            // 3. Cookie / Set-Cookie headers
            if hits.matched(RX_COOKIE_HEADER) {
                s = re
                    .cookie_header
                    .replace_all(&s, |caps: &regex::Captures<'_>| {
                        let name = &caps[1];
                        let val = caps[2].trim();
                        let placeholder = self.redact_secret_exact(val);
                        format!("{name}: {placeholder}")
                    })
                    .into_owned();
            }

            // 4. Standalone JWT tokens
            if hits.matched(RX_JWT) {
                s = re
                    .jwt
                    .replace_all(&s, |caps: &regex::Captures<'_>| {
                        self.redact_token_exact(&caps[0])
                    })
                    .into_owned();
            }

            // 5. Bearer / Basic tokens
            if hits.matched(RX_BEARER) {
                s = re
                    .bearer
                    .replace_all(&s, |caps: &regex::Captures<'_>| {
                        let scheme = &caps[1];
                        let tok = &caps[2];
                        format!("{scheme} {}", self.redact_token_exact(tok))
                    })
                    .into_owned();
            }

            // 5.5 JSON / escaped-JSON / single-quoted credential pairs
            if hits.matched(RX_JSON_SECRET_ESCAPED) {
                s = re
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
            }
            if hits.matched(RX_JSON_SECRET_DOUBLE) {
                s = re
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
            }
            if hits.matched(RX_JSON_SECRET_SINGLE) {
                s = re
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
            }

            // 6. Query-string / key-value / YAML / INI credentials (English + Chinese labels)
            if hits.matched(RX_KV_SECRET) {
                s = re
                    .kv_secret
                    .replace_all(&s, |caps: &regex::Captures<'_>| {
                        let prefix = &caps[1];
                        let raw_val = &caps[2];
                        let (quote, val) = Self::split_quoted_credential(raw_val);
                        if val.is_empty() || val.starts_with("[REDACTED-") {
                            return caps[0].to_string();
                        }
                        format!("{prefix}{quote}{}{quote}", self.redact_secret_exact(val))
                    })
                    .into_owned();
            }

            // 6.2 Quoted and space-containing usernames (e.g. username="John Doe" or user=John Doe)
            if hits.matched(RX_QUOTED_USER_DOUBLE) {
                s = re
                    .quoted_user_double
                    .replace_all(&s, |caps: &regex::Captures<'_>| {
                        let prefix = &caps[1];
                        let val = caps[2].trim();
                        let suffix = &caps[3];
                        if val.is_empty() || is_indexed_placeholder(val, "USER-") {
                            return caps[0].to_string();
                        }
                        format!("{prefix}{}{suffix}", self.redact_user_exact(val))
                    })
                    .into_owned();
            }
            if hits.matched(RX_QUOTED_USER_SINGLE) {
                s = re
                    .quoted_user_single
                    .replace_all(&s, |caps: &regex::Captures<'_>| {
                        let prefix = &caps[1];
                        let val = caps[2].trim();
                        let suffix = &caps[3];
                        if val.is_empty() || is_indexed_placeholder(val, "USER-") {
                            return caps[0].to_string();
                        }
                        format!("{prefix}{}{suffix}", self.redact_user_exact(val))
                    })
                    .into_owned();
            }
            if hits.matched(RX_KV_USER_SPACED) {
                let mut out = String::with_capacity(s.len());
                let mut last = 0usize;
                for caps in re.kv_user_spaced.captures_iter(&s) {
                    let Some(whole) = caps.get(0) else {
                        continue;
                    };
                    let prefix = &caps[1];
                    let raw_val = &caps[2];
                    let after = s[whole.end()..].chars().next();
                    let (val, tail) = trim_kv_user_candidate(raw_val, after);
                    out.push_str(&s[last..whole.start()]);
                    if val.is_empty()
                        || val.starts_with('"')
                        || val.starts_with('\'')
                        || is_indexed_placeholder(val, "USER-")
                        || starts_with_indexed_placeholder_ws(val, "USER-")
                        || (val.eq_ignore_ascii_case("http") && after == Some('/'))
                    {
                        out.push_str(whole.as_str());
                    } else {
                        out.push_str(prefix);
                        out.push_str(&self.redact_user_exact(val));
                        out.push_str(tail);
                    }
                    last = whole.end();
                }
                out.push_str(&s[last..]);
                s = out;
            }

            // 6.5 OS user home directory usernames
            if hits.matched(RX_USER_HOME_WIN) {
                s = re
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
            }
            if hits.matched(RX_USER_HOME_POSIX) {
                s = replace_with_boundary_check(&re.user_home_posix, &s, |raw, before, _after| {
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
            }

            // 7. Email addresses (before domains so user@domain maps cleanly to EMAIL-NNN)
            if hits.matched(RX_EMAIL) {
                s = re
                    .email
                    .replace_all(&s, |caps: &regex::Captures<'_>| {
                        self.redact_email_exact(&caps[0])
                    })
                    .into_owned();
            }

            // 7.5 MAC addresses (before IPv6 candidates so colon-separated MACs map to MAC-NNN)
            if hits.matched(RX_MAC) {
                s = replace_with_boundary_check(&re.mac, &s, |raw, before, after| {
                    if before.is_some_and(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
                        || after.is_some_and(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
                    {
                        return None;
                    }
                    Some(self.redact_mac_exact(raw))
                });
            }

            // 8. IPv6 addresses (strictly validated with `std::net::Ipv6Addr::parse`)
            if hits.matched(RX_IPV6_CANDIDATE) {
                s = replace_with_boundary_check(&re.ipv6_candidate, &s, |raw, before, after| {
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
            }

            // 9. IPv4 addresses (strictly validated, rejecting versions like 0.3.0 or 1.2.3.4.5)
            if hits.matched(RX_IPV4_CANDIDATE) {
                s = replace_with_boundary_check(&re.ipv4_candidate, &s, |raw, before, after| {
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
            }

            // 10. Domain / host names (skip known file extensions & internal placeholders)
            if hits.matched(RX_DOMAIN) {
                s = re
                    .domain
                    .replace_all(&s, |caps: &regex::Captures<'_>| {
                        let m = &caps[0];
                        if is_indexed_placeholder(m, "HOST-")
                            || is_indexed_placeholder(m, "IPv4-")
                            || is_indexed_placeholder(m, "IPv6-")
                            || is_indexed_placeholder(m, "EMAIL-")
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
                    .into_owned();
            }
        }

        // Registered usernames run after built-in credential/token/JSON/KV regexes
        // so usernames that collide with credential keys cannot break redaction.
        if let Some((replaced, count)) = self.apply_user_literals(&s) {
            self.total_replacements = self.total_replacements.saturating_add(count);
            s = replaced;
        }

        // 6.1 Extra user-configured literal secrets & regexes always run;
        // `quick_might_need_regex` only gates the built-in regex passes.
        if let Some((replaced, count)) = self.apply_extra_literals(&s) {
            self.total_replacements = self.total_replacements.saturating_add(count);
            s = replaced;
        }
        if !self.extra_regexes.is_empty() {
            let extra = self.extra_regexes.clone();
            for pat in &extra {
                s = pat
                    .replace_all(&s, |caps: &regex::Captures<'_>| {
                        let m = &caps[0];
                        if m.starts_with("[REDACTED-") {
                            return m.to_string();
                        }
                        self.redact_secret_exact(m)
                    })
                    .into_owned();
            }
        }

        // Rescan the same string for secrets / usernames newly discovered during
        // this call so earlier occurrences are redacted with the same placeholders.
        if self.secret_matcher.dirty
            && let Some((replaced, count)) = self.apply_secret_literals(&s)
        {
            self.total_replacements = self.total_replacements.saturating_add(count);
            s = replaced;
        }
        if self.user_matcher.dirty
            && let Some((replaced, count)) = self.apply_user_literals(&s)
        {
            self.total_replacements = self.total_replacements.saturating_add(count);
            s = replaced;
        }
        s
    }

    fn quick_might_need_regex(input: &str) -> bool {
        input.bytes().any(|b| {
            matches!(
                b,
                b'@' | b':'
                    | b'='
                    | b'/'
                    | b'\\'
                    | b'"'
                    | b'\''
                    | b'.'
                    | b'-'
                    | b'_'
                    | b'B'
                    | b'b'
                    | b'e'
                    | b'E'
                    | b'0'..=b'9'
                    | 0x80..=0xff
            )
        })
    }

    fn split_quoted_credential(raw: &str) -> (&str, &str) {
        if raw.len() >= 2 {
            let bytes = raw.as_bytes();
            let first = bytes[0];
            let last = bytes[raw.len() - 1];
            if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
                return (&raw[..1], &raw[1..raw.len() - 1]);
            }
        }
        ("", raw)
    }

    /// Return `[CAPTURE_FILE]` and register the path (both `/` and `\` forms)
    /// plus its basename so parent directories, usernames, and sensitive capture
    /// filenames are never leaked in redacted mode.
    pub fn redact_capture_path(&mut self, path: &Path) -> String {
        let raw = path.display().to_string();
        let before = self.capture_literals.len();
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
        if self.capture_literals.len() != before {
            self.capture_literals
                .sort_by_key(|s| std::cmp::Reverse(s.len()));
            self.capture_matcher.mark_dirty();
        }
        self.total_replacements = self.total_replacements.saturating_add(1);
        "[CAPTURE_FILE]".to_string()
    }
}

fn is_non_name_kv_word(word: &str) -> bool {
    matches!(
        word.to_ascii_lowercase().as_str(),
        "http"
            | "https"
            | "rtsp"
            | "sip"
            | "ftp"
            | "smtp"
            | "password"
            | "passwd"
            | "pwd"
            | "pass"
            | "token"
            | "secret"
            | "key"
            | "role"
            | "host"
            | "from"
            | "to"
            | "with"
            | "and"
            | "or"
            | "in"
            | "at"
            | "for"
            | "via"
    )
}

fn trim_kv_user_candidate(candidate: &str, after: Option<char>) -> (&str, &str) {
    let mut end = candidate.len();
    let mut next_char = after;
    while let Some(ws_pos) = candidate[..end].rfind([' ', '\t']) {
        let word = &candidate[ws_pos + 1..end];
        let followed_by_delim = matches!(next_char, Some('=' | '/' | '?' | '(' | '['));
        if followed_by_delim || is_non_name_kv_word(word) {
            end = ws_pos;
            while end > 0 && matches!(candidate.as_bytes()[end - 1], b' ' | b'\t') {
                end -= 1;
            }
            next_char = candidate[end..].chars().next();
            continue;
        }
        break;
    }
    // Scan remaining tokens left-to-right (from index 1) and stop at the first connector word
    // so e.g. `"alice via proxy"` trims to `"alice"` and preserves `" via proxy"`.
    let bytes = candidate.as_bytes();
    let mut pos = 0usize;
    let mut token_idx = 0usize;
    while pos < end {
        while pos < end && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        if pos >= end {
            break;
        }
        let tok_start = pos;
        while pos < end && !matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        let word = &candidate[tok_start..pos];
        if token_idx >= 1 && is_non_name_kv_word(word) {
            let mut cut = tok_start;
            while cut > 0 && matches!(bytes[cut - 1], b' ' | b'\t') {
                cut -= 1;
            }
            end = cut;
            break;
        }
        token_idx += 1;
    }
    (&candidate[..end], &candidate[end..])
}

fn sorted_literal_entries(map: &HashMap<String, String>) -> Vec<(String, String)> {
    let mut entries: Vec<(String, String)> =
        map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    entries.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    entries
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

pub(super) fn opt_redact(redactor: &mut Option<Redactor>, s: &str) -> String {
    match redactor {
        Some(r) => r.redact_text(s),
        None => s.to_string(),
    }
}

pub(super) fn opt_redact_host(redactor: &mut Option<Redactor>, s: &str) -> String {
    match redactor {
        Some(r) => r.redact_host_exact(s),
        None => s.to_string(),
    }
}

pub(super) fn opt_redact_opt_host(
    redactor: &mut Option<Redactor>,
    s: &Option<String>,
) -> Option<String> {
    s.as_deref().map(|v| opt_redact_host(redactor, v))
}

pub(super) fn opt_redact_secret(redactor: &mut Option<Redactor>, s: &str) -> String {
    match redactor {
        Some(r) => r.redact_secret_exact(s),
        None => s.to_string(),
    }
}

pub(super) fn opt_redact_user(redactor: &mut Option<Redactor>, s: &str) -> String {
    match redactor {
        Some(r) => r.redact_user_exact(s),
        None => s.to_string(),
    }
}

pub(super) fn opt_redact_mac(redactor: &mut Option<Redactor>, s: &str) -> String {
    match redactor {
        Some(r) => r.redact_mac_exact(s),
        None => s.to_string(),
    }
}

fn redact_auth_lateral_text(r: &mut Redactor, text: &str, users: &[String]) -> String {
    for user in users {
        r.register_user_exact(user);
    }
    // Registration + unified literal/redaction pass handles `(user)`, `：user`,
    // multi-word usernames, and placeholder-safe rescans without duplicate manual
    // string replacement.
    r.redact_text(text)
}

pub(super) fn opt_redact_with_auth_users(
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

/// Deterministically redact sensitive fields of a [`StorylineReport`] in place.
///
/// Pre-registers `capture_path`, optional `auth_report` usernames, and optional
/// `lan_report` MACs (including DHCPv6 server MACs) so placeholders remain
/// consistent across summary, endpoints, beacons, scans, events, and ATT&CK evidence.
pub fn redact_storyline_report(
    report: &mut StorylineReport,
    capture_path: &Path,
    auth_report: Option<&AuthLateralReport>,
    lan_report: Option<&LanAnomalyReport>,
    redactor: &mut Redactor,
) {
    redactor.redact_capture_path(capture_path);

    let mut auth_users: Vec<String> = Vec::new();
    if let Some(al) = auth_report {
        let mut seen = HashSet::new();
        for g in &al.groups {
            if !g.username.is_empty() && seen.insert(g.username.clone()) {
                redactor.register_user_exact(&g.username);
                auth_users.push(g.username.clone());
            }
        }
        for ev in &al.events {
            if !ev.username.is_empty() && seen.insert(ev.username.clone()) {
                redactor.register_user_exact(&ev.username);
                auth_users.push(ev.username.clone());
            }
        }
        auth_users.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    }

    if let Some(lan) = lan_report {
        for a in &lan.arp_anomalies {
            for m in &a.macs {
                redactor.register_mac_exact(m);
            }
        }
        for d in &lan.dhcp_servers {
            redactor.register_mac_exact(&d.server_mac);
        }
        for d6 in &lan.dhcpv6_servers {
            redactor.register_mac_exact(&d6.server_mac);
        }
    }

    report.file = redactor.redact_text(&report.file);
    report.summary = if auth_users.is_empty() {
        redactor.redact_text(&report.summary)
    } else {
        redact_auth_lateral_text(redactor, &report.summary, &auth_users)
    };
    for ep in &mut report.top_endpoints {
        ep.ip = redactor.redact_host_exact(&ep.ip);
        for reason in &mut ep.reasons {
            *reason = redactor.redact_text(reason);
        }
    }
    for b in &mut report.beacons {
        b.src_ip = redactor.redact_host_exact(&b.src_ip);
        b.dst_ip = redactor.redact_host_exact(&b.dst_ip);
        if let Some(note) = b.note.take() {
            b.note = Some(redactor.redact_text(&note));
        }
    }
    for sc in &mut report.scans {
        sc.src_ip = redactor.redact_host_exact(&sc.src_ip);
        if !sc.target.starts_with("*:") && sc.target != "*" {
            sc.target = redactor.redact_host_exact(&sc.target);
        }
    }
    for ev in &mut report.events {
        let ev_users = (ev.source_module == "auth_lateral" && !auth_users.is_empty())
            .then_some(auth_users.as_slice());
        ev.title = match ev_users {
            Some(users) => redact_auth_lateral_text(redactor, &ev.title, users),
            None => redactor.redact_text(&ev.title),
        };
        ev.detail = match ev_users {
            Some(users) => redact_auth_lateral_text(redactor, &ev.detail, users),
            None => redactor.redact_text(&ev.detail),
        };
        ev.src_ip = ev.src_ip.take().map(|ip| redactor.redact_host_exact(&ip));
        ev.dst_ip = ev.dst_ip.take().map(|ip| redactor.redact_host_exact(&ip));
        for m in &mut ev.attack_mappings {
            m.tactic = redactor.redact_text(&m.tactic);
            m.tactic_id = redactor.redact_text(&m.tactic_id);
            m.technique_id = redactor.redact_text(&m.technique_id);
            m.technique_name = redactor.redact_text(&m.technique_name);
            m.confidence = redactor.redact_text(&m.confidence);
            m.evidence = if auth_users.is_empty() {
                redactor.redact_text(&m.evidence)
            } else {
                redact_auth_lateral_text(redactor, &m.evidence, &auth_users)
            };
        }
    }
}
