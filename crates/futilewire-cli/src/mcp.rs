//! Read-only stdio JSON-RPC 2.0 / MCP server (`futilewire-cli mcp`).
//!
//! Security guarantees:
//! - Strictly read-only: zero disk writes, zero capture-directory writes, zero subprocesses.
//! - Bounded input line size (`MAX_MCP_LINE_BYTES = 1 MiB`) to prevent OOM.
//! - Bounded output payload size (`MAX_MCP_RESULT_BYTES = 256 KiB`) with UTF-8 safe truncation.
//! - All diagnostics and errors go to stderr ONLY; stdout carries newline-delimited JSON-RPC.

use std::cell::RefCell;
use std::collections::HashSet;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use futilewire_core::fs_safe::{
    FileIdentity, file_identity_from_file, open_readonly_regular_no_follow,
};
use futilewire_core::{
    CaptureIndex, FilterError, HttpTransaction, MAX_IOC_RULE_FILES, ReassemblyConfig, Redactor,
    WebshellKeyConfig, analyze_auth_lateral, analyze_dns_covert, analyze_dns_deep,
    analyze_icmp_covert, analyze_ics, analyze_intel, analyze_iov, analyze_lan_anomalies,
    analyze_mail, analyze_proxy_tunnels, analyze_sql_blind, analyze_tls_summary, analyze_webshells,
    analyze_websocket, audit_http_transactions, build_storyline, diff_captures_cancellable,
    extend_storyline_with_ics_iov, extend_storyline_with_m4, extract_artifacts,
    extract_http_transactions, filter_packets, find_default_clues, index_capture, is_yara_enabled,
    load_dbc_file, load_ioc_rule_files, load_noise_whitelist_file, match_ioc_rules_cancellable,
    redact_storyline_report, search_clues, search_clues_decoded,
};
use serde_json::{Map, Value, json};

/// Maximum accepted JSON-RPC request line length (1 MiB).
pub const MAX_MCP_LINE_BYTES: usize = 1024 * 1024;
/// Maximum returned tool text payload length (256 KiB).
pub const MAX_MCP_RESULT_BYTES: usize = 256 * 1024;
/// Protocol version announced by `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

const DEFAULT_FILTER_LIMIT: usize = 50;
const DEFAULT_QUERY_LIMIT: usize = 100;
const MAX_QUERY_LIMIT: usize = 500;
const DEFAULT_STREAM_MAX_BYTES: usize = 32 * 1024;
const MAX_STREAM_MAX_BYTES: usize = 256 * 1024;
const MCP_HTTP_BUDGET_BYTES: usize = 16 * 1024 * 1024;
const MCP_ARTIFACT_BUDGET_BYTES: usize = 16 * 1024 * 1024;
const MAX_OVERSIZED_LINE_DRAIN_BYTES: usize = 16 * 1024 * 1024;
const CAPTURE_CACHE_CAPACITY: usize = 4;
const MAX_PATH_LITERALS_PER_MESSAGE: usize = 64;
const MAX_PATH_LITERAL_LEN: usize = 4096;
const MAX_ANCESTOR_VARIANTS: usize = 8;

enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    TooLong,
}

/// Stream-discard the remainder of an oversized physical line through its
/// terminating `\n` (or EOF) without allocating. Returns `Eof` only when a
/// hostile/unbounded stream exceeds the drain budget, forcing the server to
/// disconnect instead of consuming input forever.
fn drain_oversized_line(reader: &mut impl BufRead) -> io::Result<BoundedLine> {
    let mut drained = 0usize;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            return Ok(BoundedLine::TooLong);
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            reader.consume(pos + 1);
            return Ok(BoundedLine::TooLong);
        }
        let chunk_len = avail.len();
        reader.consume(chunk_len);
        drained = drained.saturating_add(chunk_len);
        if drained > MAX_OVERSIZED_LINE_DRAIN_BYTES {
            return Ok(BoundedLine::Eof);
        }
    }
}

fn read_bounded_line(reader: &mut impl BufRead, max_bytes: usize) -> io::Result<BoundedLine> {
    let mut buf = Vec::new();
    let mut has_any = false;
    // Allow up to 2 extra bytes for trailing CRLF before enforcing the payload cap.
    let hard_cap = max_bytes.saturating_add(2);

    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            if !has_any {
                return Ok(BoundedLine::Eof);
            }
            break;
        }
        has_any = true;
        if let Some(nl_pos) = avail.iter().position(|&b| b == b'\n') {
            let chunk_len = nl_pos + 1;
            if buf.len().saturating_add(chunk_len) > hard_cap {
                // Consume through the newline so the same physical line's tail
                // can never be parsed as a fresh JSON-RPC request.
                reader.consume(chunk_len);
                return Ok(BoundedLine::TooLong);
            }
            buf.extend_from_slice(&avail[..chunk_len]);
            reader.consume(chunk_len);
            break;
        }
        let chunk_len = avail.len();
        if buf.len().saturating_add(chunk_len) > hard_cap {
            buf.clear();
            return drain_oversized_line(reader);
        }
        buf.extend_from_slice(avail);
        reader.consume(chunk_len);
    }

    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    } else if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    if buf.len() > max_bytes {
        return Ok(BoundedLine::TooLong);
    }
    Ok(BoundedLine::Line(buf))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CaptureCacheKey {
    canonical_path: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
    file_identity: FileIdentity,
}

type CaptureCacheValue = (Arc<CaptureIndex>, Option<Arc<Vec<HttpTransaction>>>);

struct CaptureCacheEntry {
    key: CaptureCacheKey,
    index: Arc<CaptureIndex>,
    http_txns: Option<Arc<Vec<HttpTransaction>>>,
}

struct CaptureIndexCache {
    entries: Vec<CaptureCacheEntry>,
}

impl CaptureIndexCache {
    fn new() -> Self {
        Self {
            entries: Vec::with_capacity(CAPTURE_CACHE_CAPACITY),
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
    }

    fn get(&mut self, key: &CaptureCacheKey) -> Option<CaptureCacheValue> {
        let pos = self.entries.iter().position(|entry| &entry.key == key)?;
        let entry = self.entries.remove(pos);
        let index = Arc::clone(&entry.index);
        let http_txns = entry.http_txns.clone();
        self.entries.insert(0, entry);
        Some((index, http_txns))
    }

    fn insert(&mut self, key: CaptureCacheKey, index: Arc<CaptureIndex>) {
        self.entries
            .retain(|entry| entry.key != key && entry.key.canonical_path != key.canonical_path);
        self.entries.insert(
            0,
            CaptureCacheEntry {
                key,
                index,
                http_txns: None,
            },
        );
        self.entries.truncate(CAPTURE_CACHE_CAPACITY);
    }

    fn store_http_txns(&mut self, key: &CaptureCacheKey, txns: &Arc<Vec<HttpTransaction>>) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| &entry.key == key) {
            entry.http_txns = Some(Arc::clone(txns));
        }
    }
}

thread_local! {
    static CAPTURE_CACHE: RefCell<CaptureIndexCache> =
        RefCell::new(CaptureIndexCache::new());
}

/// A capture whose path was opened and identity-verified through `fs_safe`,
/// together with its index and lazily cached HTTP transaction derivation.
struct LoadedCapture {
    key: CaptureCacheKey,
    index: Arc<CaptureIndex>,
    cached_txns: Option<Arc<Vec<HttpTransaction>>>,
}

impl LoadedCapture {
    fn http_transactions(&self) -> Arc<Vec<HttpTransaction>> {
        if let Some(txns) = &self.cached_txns {
            return Arc::clone(txns);
        }
        let txns = Arc::new(extract_http_transactions(
            self.index.as_ref(),
            MCP_HTTP_BUDGET_BYTES,
        ));
        CAPTURE_CACHE.with(|cache| {
            cache.borrow_mut().store_http_txns(&self.key, &txns);
        });
        txns
    }
}

fn capture_cache_key(path: &Path) -> Result<CaptureCacheKey, ToolError> {
    let file = open_readonly_regular_no_follow(path, None, "抓包文件")
        .map_err(|e| ToolError::failed(format!("无法安全打开抓包文件：{e}")))?;
    let file_identity = file_identity_from_file(&file)
        .map_err(|e| ToolError::failed(format!("无法获取抓包文件身份：{e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| ToolError::failed(format!("无法读取抓包文件状态：{e}")))?;
    let canonical_path = std::fs::canonicalize(path)
        .map_err(|e| ToolError::failed(format!("无法规范化抓包文件路径：{e}")))?;
    drop(file);
    Ok(CaptureCacheKey {
        canonical_path,
        len: meta.len(),
        modified: meta.modified().ok(),
        file_identity,
    })
}

fn load_capture(path: &Path) -> Result<LoadedCapture, ToolError> {
    // Open and derive identity from the live handle before consulting or
    // binding the cache, preventing stale index reuse after file replacement.
    let key = capture_cache_key(path)?;
    if let Some((index, cached_txns)) = CAPTURE_CACHE.with(|cache| cache.borrow_mut().get(&key)) {
        return Ok(LoadedCapture {
            key,
            index,
            cached_txns,
        });
    }

    let index = Arc::new(
        index_capture(path, &ReassemblyConfig::default(), |_| {})
            .map_err(|e| ToolError::failed(format!("索引抓包失败：{e}")))?,
    );

    // Re-open and verify identity after indexing; refuse to bind an index that
    // may describe a different file than the caller validated.
    let key_after = capture_cache_key(path)?;
    if key_after != key {
        return Err(ToolError::failed(
            "抓包文件在索引期间发生变化，请重试".to_string(),
        ));
    }
    let verified_handle = index
        .open_verified_capture_file()
        .map_err(|e| ToolError::failed(format!("无法复核抓包文件索引身份：{e}")))?;
    let verified_identity = file_identity_from_file(&verified_handle)
        .map_err(|e| ToolError::failed(format!("无法复核抓包文件身份：{e}")))?;
    if verified_identity != key.file_identity {
        return Err(ToolError::failed(
            "抓包文件索引身份与当前文件不一致，请重试".to_string(),
        ));
    }

    CAPTURE_CACHE.with(|cache| {
        cache.borrow_mut().insert(key.clone(), Arc::clone(&index));
    });
    Ok(LoadedCapture {
        key,
        index,
        cached_txns: None,
    })
}

fn write_json_line(out: &mut impl Write, val: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *out, val).map_err(io::Error::other)?;
    out.write_all(b"\n")?;
    out.flush()
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

const MAX_MCP_ERROR_ECHO_BYTES: usize = 256;
const MAX_MCP_ERROR_MESSAGE_BYTES: usize = 4096;

fn truncate_utf8_owned(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    const SUFFIX: &str = "...(truncated)";
    if max_bytes <= SUFFIX.len() {
        let (prefix, _) = truncate_utf8(s, max_bytes);
        return prefix.to_string();
    }
    let (prefix, _) = truncate_utf8(s, max_bytes - SUFFIX.len());
    format!("{prefix}{SUFFIX}")
}

fn jsonrpc_err(id: Value, code: i64, message: impl Into<String>) -> Value {
    let message = truncate_utf8_owned(&message.into(), MAX_MCP_ERROR_MESSAGE_BYTES);
    let id = match serde_json::to_string(&id) {
        Ok(serialized) if serialized.len() > MAX_MCP_ERROR_ECHO_BYTES => Value::Null,
        Ok(_) => id,
        Err(_) => Value::Null,
    };
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        },
    })
}

fn tool_text_ok(text: String) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": text,
        }],
        "isError": false,
    })
}

fn tool_text_err(message: impl Into<String>) -> Value {
    let message = truncate_utf8_owned(&message.into(), MAX_MCP_ERROR_MESSAGE_BYTES);
    json!({
        "content": [{
            "type": "text",
            "text": message,
        }],
        "isError": true,
    })
}

fn truncate_utf8(s: &str, max_bytes: usize) -> (&str, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (&s[..end], true)
}

fn format_bounded_value(mut value: Value, mut redactor: Option<&mut Redactor>) -> String {
    if let Some(ref mut r) = redactor {
        redact_json_strings(&mut value, r);
    }
    let serialized = serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_string());
    if serialized.len() <= MAX_MCP_RESULT_BYTES {
        return serialized;
    }
    // Back off binary-search style so the wrapped JSON stays <= MAX_MCP_RESULT_BYTES.
    let mut target = MAX_MCP_RESULT_BYTES.saturating_sub(256);
    loop {
        let (prefix, _) = truncate_utf8(&serialized, target);
        let wrapped = json!({
            "truncated": true,
            "max_bytes": MAX_MCP_RESULT_BYTES,
            "original_bytes": serialized.len(),
            "notice": "输出超过 MCP 单次返回上限，已按 UTF-8 字符边界安全截断。",
            "preview": prefix,
        });
        let text = serde_json::to_string(&wrapped).unwrap_or_else(|_| {
            r#"{"truncated":true,"notice":"output exceeded limit"}"#.to_string()
        });
        if text.len() <= MAX_MCP_RESULT_BYTES || target == 0 {
            return text;
        }
        target /= 2;
    }
}

fn redact_json_strings(val: &mut Value, redactor: &mut Redactor) {
    match val {
        Value::String(s) => {
            *s = redactor.redact_text(s);
        }
        Value::Array(arr) => {
            for item in arr {
                redact_json_strings(item, redactor);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                redact_json_strings(v, redactor);
            }
        }
        _ => {}
    }
}

#[derive(Debug)]
enum ToolError {
    /// Input / parameter validation failure (JSON-RPC `-32602`).
    InvalidParams(String),
    /// Bounded tool execution failure (reported as MCP tool error result).
    Failed(String),
}

impl ToolError {
    fn invalid_params(message: impl Into<String>) -> Self {
        Self::InvalidParams(message.into())
    }

    fn failed(message: impl Into<String>) -> Self {
        Self::Failed(message.into())
    }
}

impl From<String> for ToolError {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

const PATH_PLACEHOLDER: &str = "[PATH]";

fn resolve_readonly_file(raw: &str, label: &str) -> Result<PathBuf, ToolError> {
    if raw.is_empty() {
        return Err(ToolError::failed(format!("{label} 路径不能为空")));
    }
    if raw.contains('\0') || raw.contains('\r') || raw.contains('\n') {
        return Err(ToolError::failed(format!(
            "安全拒绝：{label} 路径包含非法控制字符"
        )));
    }
    let path = Path::new(raw);
    let file = open_readonly_regular_no_follow(path, None, label)
        .map_err(|e| ToolError::failed(format!("无法安全打开 {label}：{e}")))?;
    let canonical = std::fs::canonicalize(path)
        .map_err(|e| ToolError::failed(format!("无法规范化 {label} 路径：{e}")))?;
    drop(file);
    Ok(canonical)
}

struct PathLiteralSet {
    out: Vec<String>,
    seen: HashSet<String>,
}

impl PathLiteralSet {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            seen: HashSet::new(),
        }
    }

    fn is_full(&self) -> bool {
        self.out.len() >= MAX_PATH_LITERALS_PER_MESSAGE
    }

    fn push(&mut self, candidate: String) {
        if self.is_full() || candidate.len() < 3 {
            return;
        }
        let key = candidate.to_ascii_lowercase();
        if self.seen.insert(key) {
            self.out.push(candidate);
        }
    }

    fn into_sorted_vec(mut self) -> Vec<String> {
        self.out.sort_by_key(|s| std::cmp::Reverse(s.len()));
        self.out
    }
}

fn push_path_variants(literals: &mut PathLiteralSet, raw: &str) {
    if raw.is_empty() {
        return;
    }
    if raw.len() > MAX_PATH_LITERAL_LEN {
        let (prefix, _) = truncate_utf8(raw, MAX_PATH_LITERAL_LEN);
        literals.push(prefix.to_string());
        return;
    }
    literals.push(raw.to_string());
    literals.push(raw.replace('\\', "/"));
    literals.push(raw.replace('/', "\\"));
    if let Some(name) = Path::new(raw).file_name().and_then(|n| n.to_str()) {
        literals.push(name.to_string());
    }
    if let Ok(canon) = std::fs::canonicalize(raw) {
        let canon_str = canon.display().to_string();
        if canon_str.len() > MAX_PATH_LITERAL_LEN {
            let (prefix, _) = truncate_utf8(&canon_str, MAX_PATH_LITERAL_LEN);
            literals.push(prefix.to_string());
        } else {
            literals.push(canon_str.clone());
            literals.push(canon_str.replace('\\', "/"));
            literals.push(canon_str.replace('/', "\\"));
            if let Some(name) = canon.file_name().and_then(|n| n.to_str()) {
                literals.push(name.to_string());
            }
        }
    }
}

fn build_path_literals(paths: &[&Path]) -> Vec<String> {
    let mut literals = PathLiteralSet::new();
    for path in paths {
        if literals.is_full() {
            break;
        }
        push_path_variants(&mut literals, &path.display().to_string());
    }
    literals.into_sorted_vec()
}

fn arg_path_strings(args: &Map<String, Value>) -> Vec<String> {
    let mut out = Vec::new();
    for key in ["path", "baseline", "target", "noise_rules_path", "dbc_path"] {
        if let Some(Value::String(s)) = args.get(key) {
            out.push(s.clone());
        }
    }
    if let Some(Value::Array(items)) = args.get("rules") {
        for item in items {
            if let Some(s) = item.as_str() {
                out.push(s.to_string());
            }
        }
    }
    out
}

fn push_ancestor_variants(literals: &mut PathLiteralSet, path: &Path) {
    let mut level = 0usize;
    for ancestor in path.ancestors().skip(1) {
        if level >= MAX_ANCESTOR_VARIANTS || literals.is_full() {
            break;
        }
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        let text = ancestor.display().to_string();
        if text.len() > MAX_PATH_LITERAL_LEN {
            let (prefix, _) = truncate_utf8(&text, MAX_PATH_LITERAL_LEN);
            literals.push(prefix.to_string());
            level += 1;
            continue;
        }
        literals.push(text.clone());
        literals.push(text.replace('\\', "/"));
        literals.push(text.replace('/', "\\"));
        level += 1;
    }
}

fn build_path_literals_from_args(args: &Map<String, Value>) -> Vec<String> {
    let mut literals = PathLiteralSet::new();
    for raw in arg_path_strings(args) {
        if literals.is_full() {
            break;
        }
        let oversized = raw.len() > MAX_PATH_LITERAL_LEN;
        push_path_variants(&mut literals, &raw);
        if oversized {
            // Oversized paths only scrub the truncated raw prefix; skip
            // ancestor expansion and canonicalization entirely.
            continue;
        }
        let path = Path::new(&raw);
        push_ancestor_variants(&mut literals, path);
        if let Ok(canon) = std::fs::canonicalize(path)
            && canon.as_os_str().len() <= MAX_PATH_LITERAL_LEN
        {
            push_ancestor_variants(&mut literals, &canon);
        }
    }
    literals.into_sorted_vec()
}

fn replace_literal_case_insensitive(
    haystack: &str,
    needle: &str,
    replacement: &str,
) -> Option<String> {
    if needle.is_empty() {
        return None;
    }
    let hay = haystack.as_bytes();
    let needle_lower: Vec<u8> = needle.bytes().map(|b| b.to_ascii_lowercase()).collect();
    if needle_lower.len() > hay.len() {
        return None;
    }
    let mut out = String::with_capacity(haystack.len());
    let mut i = 0usize;
    let mut last = 0usize;
    let mut changed = false;
    while i + needle_lower.len() <= hay.len() {
        let matches = hay[i..i + needle_lower.len()]
            .iter()
            .zip(&needle_lower)
            .all(|(a, b)| a.to_ascii_lowercase() == *b);
        if matches {
            out.push_str(&haystack[last..i]);
            out.push_str(replacement);
            i += needle_lower.len();
            last = i;
            changed = true;
        } else {
            i += 1;
        }
    }
    if !changed {
        return None;
    }
    out.push_str(&haystack[last..]);
    Some(out)
}

fn scrub_literals_in_text(mut text: String, literals: &[String]) -> String {
    for literal in literals {
        if let Some(updated) = replace_literal_case_insensitive(&text, literal, PATH_PLACEHOLDER) {
            text = updated;
        }
    }
    text
}

fn scrub_literals_in_value(value: &mut Value, literals: &[String]) {
    match value {
        Value::String(s) => {
            *s = scrub_literals_in_text(s.clone(), literals);
        }
        Value::Array(items) => {
            for item in items {
                scrub_literals_in_value(item, literals);
            }
        }
        Value::Object(map) => {
            for (_, item) in map.iter_mut() {
                scrub_literals_in_value(item, literals);
            }
        }
        _ => {}
    }
}

fn make_redactor_for_paths(enabled: bool, paths: &[&Path]) -> Option<Redactor> {
    if !enabled {
        return None;
    }
    let mut redactor = Redactor::new();
    for path in paths {
        redactor.redact_capture_path(path);
    }
    Some(redactor)
}

fn finalize_tool_value(mut value: Value, redact: bool, paths: &[&Path]) -> String {
    let literals = build_path_literals(paths);
    if !literals.is_empty() {
        scrub_literals_in_value(&mut value, &literals);
    }
    let mut redactor = make_redactor_for_paths(redact, paths);
    format_bounded_value(value, redactor.as_mut())
}

fn sanitize_error_message(message: &str, args: &Map<String, Value>) -> String {
    let literals = build_path_literals_from_args(args);
    let mut text = scrub_literals_in_text(message.to_string(), &literals);
    if args.get("redact").and_then(Value::as_bool).unwrap_or(false) {
        let mut redactor = Redactor::new();
        for raw in arg_path_strings(args) {
            let path = PathBuf::from(&raw);
            redactor.redact_capture_path(&path);
            if let Ok(canon) = std::fs::canonicalize(&path)
                && canon != path
            {
                redactor.redact_capture_path(&canon);
            }
        }
        text = redactor.redact_text(&text);
    }
    text
}

fn req_str<'a>(args: &'a Map<String, Value>, key: &str) -> Result<&'a str, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Err(ToolError::invalid_params(format!(
            "缺少必需字符串参数 `{key}`"
        ))),
        Some(Value::String(s)) => Ok(s.as_str()),
        Some(_) => Err(ToolError::invalid_params(format!(
            "参数 `{key}` 必须是字符串"
        ))),
    }
}

fn opt_str<'a>(args: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(ToolError::invalid_params(format!(
            "参数 `{key}` 必须是字符串"
        ))),
    }
}

fn opt_bool(args: &Map<String, Value>, key: &str, default: bool) -> Result<bool, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(ToolError::invalid_params(format!(
            "参数 `{key}` 必须是布尔值"
        ))),
    }
}

fn opt_usize_clamped(
    args: &Map<String, Value>,
    key: &str,
    default: usize,
    min: usize,
    max: usize,
) -> Result<usize, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .map(|v| v.clamp(min, max))
            .ok_or_else(|| ToolError::invalid_params(format!("参数 `{key}` 必须是非负整数"))),
        Some(_) => Err(ToolError::invalid_params(format!(
            "参数 `{key}` 必须是整数"
        ))),
    }
}

fn tool_definitions() -> Value {
    json!({
        "tools": [
            {
                "name": "env_status",
                "description": "只读检查 futilewire 版本、YARA feature 状态与本机 tshark 可发现路径（不执行外部命令）。",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            },
            {
                "name": "triage_capture",
                "description": "只读分诊抓包文件，输出协议/包数/流统计与可选降噪汇总。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "PCAP/PCAPNG/btsnoop 文件路径" },
                        "redact": { "type": "boolean", "default": false, "description": "是否对输出执行确定性脱敏" },
                        "noise_rules_path": { "type": "string", "description": "可选自定义降噪白名单 JSON 文件路径" }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }
            },
            {
                "name": "filter_packets",
                "description": "使用纯 Rust 显示过滤引擎检索匹配包号（不启动外部 tshark 进程）。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "抓包文件路径" },
                        "expr": { "type": "string", "description": "Wireshark 风格过滤表达式" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 50 },
                        "redact": { "type": "boolean", "default": false, "description": "是否对输出执行确定性脱敏" }
                    },
                    "required": ["path", "expr"],
                    "additionalProperties": false
                }
            },
            {
                "name": "follow_stream",
                "description": "只读重组指定 TCP/UDP 流的有界载荷预览。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "抓包文件路径" },
                        "stream_id": { "type": "integer", "minimum": 0, "description": "0-based 流 ID" },
                        "max_bytes": { "type": "integer", "minimum": 1, "maximum": 262144, "default": 32768 },
                        "redact": { "type": "boolean", "default": false }
                    },
                    "required": ["path", "stream_id"],
                    "additionalProperties": false
                }
            },
            {
                "name": "query_storyline",
                "description": "只读构建离线因果攻击线报告（默认含 M4 认证横向与 LAN 异常扩展）。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "抓包文件路径" },
                        "with_m4": { "type": "boolean", "default": true },
                        "redact": { "type": "boolean", "default": false }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }
            },
            {
                "name": "query_tls",
                "description": "只读汇总 TLS 版本、SNI、ALPN 与 JA3/JA3S 指纹。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "抓包文件路径" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 },
                        "redact": { "type": "boolean", "default": false, "description": "是否对输出执行确定性脱敏" }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }
            },
            {
                "name": "query_dns_deep",
                "description": "只读深度 DNS 分析（NXDOMAIN 爆破、DGA 初筛、DoH/DoT、Fast-Flux）。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "抓包文件路径" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 },
                        "redact": { "type": "boolean", "default": false, "description": "是否对输出执行确定性脱敏" }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }
            },
            {
                "name": "query_auth_lan",
                "description": "只读提取认证事件/横向移动线索及 L2–L3 内网异常（不含明文口令/哈希）。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "抓包文件路径" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 },
                        "redact": { "type": "boolean", "default": false, "description": "是否对输出执行确定性脱敏" }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }
            },
            {
                "name": "query_websocket_mail",
                "description": "只读提取 RFC 6455 WebSocket 会话消息及 SMTP/POP3/IMAP 邮件钓鱼分析结果。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "抓包文件路径" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 },
                        "redact": { "type": "boolean", "default": false, "description": "是否对输出执行确定性脱敏" }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }
            },
            {
                "name": "search_clues",
                "description": "只读跨 HTTP 解压正文与流载荷检索默认线索或自定义正则表达式。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "抓包文件路径" },
                        "regex": { "type": "string", "description": "可选自定义正则表达式" },
                        "decoded": { "type": "boolean", "default": false, "description": "是否同时检索 URL/Base64/Hex 解码文本" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 },
                        "redact": { "type": "boolean", "default": false, "description": "是否对输出执行确定性脱敏" }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }
            },
            {
                "name": "diff_pcaps",
                "description": "只读对比基线与目标抓包文件的新增/消失端点、域名、JA3/JA3S、端口与告警增量。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "baseline": { "type": "string", "description": "基线抓包文件路径" },
                        "target": { "type": "string", "description": "目标抓包文件路径" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 },
                        "redact": { "type": "boolean", "default": false, "description": "是否对输出执行确定性脱敏" }
                    },
                    "required": ["baseline", "target"],
                    "additionalProperties": false
                }
            },
            {
                "name": "match_ioc",
                "description": "只读加载离线 IOC/Sigma-like/Suricata EVE 规则文件并与抓包交叉匹配。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "抓包文件路径" },
                        "rules": {
                            "type": "array",
                            "items": { "type": "string" },
                            "minItems": 1,
                            "maxItems": 32,
                            "description": "IOC/Sigma/EVE 规则文件路径列表"
                        },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 },
                        "redact": { "type": "boolean", "default": false, "description": "是否对输出执行确定性脱敏" }
                    },
                    "required": ["path", "rules"],
                    "additionalProperties": false
                }
            },
            {
                "name": "query_ics",
                "description": "只读分析工控/OT 协议（Modbus/S7comm/IEC-104/DNP3/EtherNet-IP/BACnet/OPC UA）事件、设备与 ATT&CK for ICS 异常。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "抓包文件路径" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 },
                        "redact": { "type": "boolean", "default": false, "description": "是否对输出执行确定性脱敏" }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }
            },
            {
                "name": "query_iov",
                "description": "只读分析车联网/IoV 协议（CAN/CAN-FD/UDS/OBD-II/DoIP/SOME/IP/J1939）与可选 DBC 信号波形摘要。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "抓包文件路径" },
                        "dbc_path": { "type": "string", "description": "可选 DBC 信号数据库文件路径" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 },
                        "redact": { "type": "boolean", "default": false, "description": "是否对输出执行确定性脱敏" }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }
            }
        ]
    })
}

fn call_env_status() -> Result<String, ToolError> {
    let tshark_path = futilewire_tshark::discover_tshark(None);
    // Never expose local absolute paths; report only the discovered binary name.
    let tshark_name = tshark_path
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .map(|n| n.to_string());
    let val = json!({
        "server": "futilewire-mcp",
        "version": env!("CARGO_PKG_VERSION"),
        "read_only": true,
        "yara_enabled": is_yara_enabled(),
        "tshark_discovered": tshark_path.is_some(),
        "tshark_path": tshark_name,
        "max_line_bytes": MAX_MCP_LINE_BYTES,
        "max_result_bytes": MAX_MCP_RESULT_BYTES,
    });
    Ok(format_bounded_value(val, None))
}

fn call_triage_capture(args: &Map<String, Value>) -> Result<String, ToolError> {
    let path = resolve_readonly_file(req_str(args, "path")?, "抓包文件")?;
    let redact = opt_bool(args, "redact", false)?;
    let noise_path = opt_str(args, "noise_rules_path")?
        .map(|raw| resolve_readonly_file(raw, "降噪规则"))
        .transpose()?;

    let capture = load_capture(&path)?;
    let index = capture.index.as_ref();

    let noise_summary = if let Some(ref np) = noise_path {
        let wl = load_noise_whitelist_file(np).map_err(|e| format!("加载降噪规则失败：{e}"))?;
        let txns = capture.http_transactions();
        let mut http_suppressed = 0usize;
        let mut http_exempt = 0usize;
        for txn in txns.as_slice() {
            let (src_ip, dst_ip) = index
                .streams
                .get(txn.stream_id as usize)
                .map(|s| (Some(s.src_ip), Some(s.dst_ip)))
                .unwrap_or((None, None));
            match wl.evaluate_http_txn(txn, src_ip, dst_ip, None) {
                futilewire_core::NoiseDecision::Suppress { .. } => http_suppressed += 1,
                futilewire_core::NoiseDecision::Exempt { .. } => http_exempt += 1,
                futilewire_core::NoiseDecision::Keep => {}
            }
        }
        Some(json!({
            "rule_count": wl.rule_count(),
            "http_total": txns.len(),
            "http_suppressed": http_suppressed,
            "http_exempt": http_exempt,
        }))
    } else {
        None
    };

    let val = json!({
        "file": path.display().to_string(),
        "format": format!("{:?}", index.format),
        "stats": index.stats,
        "stream_count": index.streams.len(),
        "meta_entries": index.meta.len(),
        "tshark_discovered": futilewire_tshark::discover_tshark(None).is_some(),
        "noise_summary": noise_summary,
    });
    let mut paths: Vec<&Path> = vec![path.as_path()];
    if let Some(np) = noise_path.as_deref() {
        paths.push(np);
    }
    Ok(finalize_tool_value(val, redact, &paths))
}

fn call_filter_packets(args: &Map<String, Value>) -> Result<String, ToolError> {
    let path = resolve_readonly_file(req_str(args, "path")?, "抓包文件")?;
    let expr = req_str(args, "expr")?;
    let limit = opt_usize_clamped(args, "limit", DEFAULT_FILTER_LIMIT, 1, MAX_QUERY_LIMIT)?;
    let redact = opt_bool(args, "redact", false)?;

    let capture = load_capture(&path)?;
    let index = capture.index.as_ref();
    let matched = match filter_packets(index, expr) {
        Ok(idxs) => idxs,
        Err(FilterError::NeedsTshark(field)) => {
            return Err(ToolError::invalid_params(format!(
                "MCP 服务运行于严格离线只读模式（禁止派生外部进程），不支持需 tshark 的字段 `{field}`"
            )));
        }
        Err(FilterError::Syntax(msg)) => {
            return Err(ToolError::invalid_params(format!(
                "过滤表达式语法错误：{msg}"
            )));
        }
        Err(FilterError::UnknownField(field)) => {
            return Err(ToolError::invalid_params(format!("未知过滤字段：{field}")));
        }
        Err(e) => return Err(ToolError::failed(e.to_string())),
    };
    let total_matches = matched.len();
    let truncated = total_matches > limit;
    let sample: Vec<Value> = matched
        .iter()
        .take(limit)
        .map(|&idx| {
            let (src, dst) = index.packet_endpoints_fast(idx as usize);
            json!({
                "frame": idx.saturating_add(1),
                "protocol": index.packet_protocol_label(idx as usize),
                "src": src,
                "dst": dst,
                "summary": index.packet_summary(idx as usize),
            })
        })
        .collect();
    drop(matched);

    let val = json!({
        "engine": "rust-core",
        "expr": expr,
        "match_count": total_matches,
        "truncated": truncated,
        "packets": sample,
    });
    Ok(finalize_tool_value(val, redact, &[path.as_path()]))
}

fn call_follow_stream(args: &Map<String, Value>) -> Result<String, ToolError> {
    let path = resolve_readonly_file(req_str(args, "path")?, "抓包文件")?;
    let stream_id = match args.get("stream_id") {
        None | Some(Value::Null) => {
            return Err(ToolError::invalid_params(
                "缺少必需非负整数参数 `stream_id`",
            ));
        }
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| ToolError::invalid_params("参数 `stream_id` 必须是非负 32 位整数"))?,
        Some(_) => {
            return Err(ToolError::invalid_params("参数 `stream_id` 必须是整数"));
        }
    };
    let max_bytes = opt_usize_clamped(
        args,
        "max_bytes",
        DEFAULT_STREAM_MAX_BYTES,
        1,
        MAX_STREAM_MAX_BYTES,
    )?;
    let redact = opt_bool(args, "redact", false)?;

    let capture = load_capture(&path)?;
    let index = capture.index.as_ref();
    let payload = index
        .follow_stream(stream_id, max_bytes)
        .map_err(|e| ToolError::failed(format!("重组流 {stream_id} 失败：{e}")))?;

    let mut remaining = max_bytes;
    let mut segs_json = Vec::new();
    let mut truncated = payload.truncated;
    for seg in &payload.segments {
        if remaining == 0 {
            truncated = true;
            break;
        }
        let take_len = seg.data.len().min(remaining);
        if take_len < seg.data.len() {
            truncated = true;
        }
        let slice = &seg.data[..take_len];
        remaining = remaining.saturating_sub(take_len);
        segs_json.push(json!({
            "direction": if seg.is_b2a { "server_to_client" } else { "client_to_server" },
            "bytes": take_len,
            "text": String::from_utf8_lossy(slice).into_owned(),
        }));
    }

    let (proto, src, dst) = index
        .streams
        .get(stream_id as usize)
        .map(|s| {
            (
                format!("{:?}", s.proto),
                format!("{}:{}", s.src_ip, s.src_port),
                format!("{}:{}", s.dst_ip, s.dst_port),
            )
        })
        .unwrap_or_else(|| ("Unknown".to_string(), String::new(), String::new()));

    let val = json!({
        "stream_id": stream_id,
        "proto": proto,
        "src": src,
        "dst": dst,
        "max_bytes": max_bytes,
        "truncated": truncated,
        "segments": segs_json,
    });
    Ok(finalize_tool_value(val, redact, &[path.as_path()]))
}

fn call_query_storyline(args: &Map<String, Value>) -> Result<String, ToolError> {
    let path = resolve_readonly_file(req_str(args, "path")?, "抓包文件")?;
    let with_m4 = opt_bool(args, "with_m4", true)?;
    let redact = opt_bool(args, "redact", false)?;

    let capture = load_capture(&path)?;
    let index = capture.index.as_ref();
    let txns = capture.http_transactions();
    let txns_slice = txns.as_slice();
    let artifacts = extract_artifacts(index, txns_slice, MCP_ARTIFACT_BUDGET_BYTES);
    let clues = find_default_clues(index, txns_slice, 200);
    let web_findings = if txns_slice.is_empty() {
        Vec::new()
    } else {
        audit_http_transactions(txns_slice, 500)
    };
    let webshell_findings = if txns_slice.is_empty() {
        Vec::new()
    } else {
        analyze_webshells(txns_slice, &WebshellKeyConfig::default())
    };
    let tunnel_findings = analyze_proxy_tunnels(index, txns_slice);
    let sql_blinds = if txns_slice.is_empty() {
        Vec::new()
    } else {
        analyze_sql_blind(index, txns_slice)
    };
    let dns_coverts = analyze_dns_covert(index);
    let icmp_coverts = analyze_icmp_covert(index);
    let intel = analyze_intel(
        index,
        txns_slice,
        &web_findings,
        &webshell_findings,
        &tunnel_findings,
        &sql_blinds,
        &dns_coverts,
        &icmp_coverts,
    );
    let mut report = build_storyline(
        path.display().to_string(),
        index,
        &intel,
        &web_findings,
        &webshell_findings,
        &tunnel_findings,
        &sql_blinds,
        &dns_coverts,
        &icmp_coverts,
        &artifacts,
        &clues,
    );
    let (auth_report, lan_report) = if with_m4 {
        let ar = analyze_auth_lateral(index, txns_slice, None);
        let lr = analyze_lan_anomalies(index, None);
        extend_storyline_with_m4(&mut report, &ar, &lr);
        let ics = analyze_ics(index).map_err(|e| format!("ICS 分析失败：{e}"))?;
        let iov = analyze_iov(index, None).map_err(|e| format!("IoV 分析失败：{e}"))?;
        extend_storyline_with_ics_iov(&mut report, index, Some(&ics), Some(&iov));
        (Some(ar), Some(lr))
    } else {
        (None, None)
    };

    if redact {
        let mut r = Redactor::new();
        redact_storyline_report(
            &mut report,
            &path,
            auth_report.as_ref(),
            lan_report.as_ref(),
            &mut r,
        );
    }
    let val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
    Ok(finalize_tool_value(val, false, &[path.as_path()]))
}

fn call_query_tls(args: &Map<String, Value>) -> Result<String, ToolError> {
    let path = resolve_readonly_file(req_str(args, "path")?, "抓包文件")?;
    let limit = opt_usize_clamped(args, "limit", DEFAULT_QUERY_LIMIT, 1, MAX_QUERY_LIMIT)?;
    let redact = opt_bool(args, "redact", false)?;
    let capture = load_capture(&path)?;
    let index = capture.index.as_ref();
    let mut summary = analyze_tls_summary(index);
    let truncated = summary.truncated
        || summary.version_top.len() > limit
        || summary.sni_top.len() > limit
        || summary.alpn_top.len() > limit
        || summary.ja3_top.len() > limit
        || summary.ja3s_top.len() > limit;
    summary.version_top.truncate(limit);
    summary.sni_top.truncate(limit);
    summary.alpn_top.truncate(limit);
    summary.ja3_top.truncate(limit);
    summary.ja3s_top.truncate(limit);
    summary.truncated = truncated;
    let val = serde_json::to_value(&summary).map_err(|e| e.to_string())?;
    Ok(finalize_tool_value(val, redact, &[path.as_path()]))
}

fn call_query_dns_deep(args: &Map<String, Value>) -> Result<String, ToolError> {
    let path = resolve_readonly_file(req_str(args, "path")?, "抓包文件")?;
    let limit = opt_usize_clamped(args, "limit", DEFAULT_QUERY_LIMIT, 1, MAX_QUERY_LIMIT)?;
    let redact = opt_bool(args, "redact", false)?;
    let capture = load_capture(&path)?;
    let index = capture.index.as_ref();
    let txns = capture.http_transactions();
    let mut report = analyze_dns_deep(index, txns.as_slice());
    let truncated = report.truncated
        || report.nxdomain_bursts.len() > limit
        || report.dga_candidates.len() > limit
        || report.doh_dot_endpoints.len() > limit
        || report.fast_flux_domains.len() > limit;
    report.nxdomain_bursts.truncate(limit);
    report.dga_candidates.truncate(limit);
    report.doh_dot_endpoints.truncate(limit);
    report.fast_flux_domains.truncate(limit);
    report.truncated = truncated;
    let val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
    Ok(finalize_tool_value(val, redact, &[path.as_path()]))
}

fn call_query_auth_lan(args: &Map<String, Value>) -> Result<String, ToolError> {
    let path = resolve_readonly_file(req_str(args, "path")?, "抓包文件")?;
    let limit = opt_usize_clamped(args, "limit", DEFAULT_QUERY_LIMIT, 1, MAX_QUERY_LIMIT)?;
    let redact = opt_bool(args, "redact", false)?;
    let capture = load_capture(&path)?;
    let index = capture.index.as_ref();
    let txns = capture.http_transactions();
    let mut auth = analyze_auth_lateral(index, txns.as_slice(), None);
    let mut lan = analyze_lan_anomalies(index, None);
    let mut auth_truncated =
        auth.events_truncated || auth.groups_truncated || auth.lateral_truncated;
    if auth.events.len() > limit {
        auth.events.truncate(limit);
        auth.events_truncated = true;
        auth_truncated = true;
    }
    if auth.groups.len() > limit {
        auth.groups.truncate(limit);
        auth.groups_truncated = true;
        auth_truncated = true;
    }
    if auth.lateral_hints.len() > limit {
        auth.lateral_hints.truncate(limit);
        auth.lateral_truncated = true;
        auth_truncated = true;
    }
    let mut lan_truncated = lan.truncated
        || lan.arp_truncated
        || lan.dhcp_truncated
        || lan.dhcpv6_truncated
        || lan.icmp_truncated
        || lan.icmpv6_truncated;
    if lan.arp_anomalies.len() > limit {
        lan.arp_anomalies.truncate(limit);
        lan.arp_truncated = true;
        lan_truncated = true;
    }
    if lan.dhcp_servers.len() > limit {
        lan.dhcp_servers.truncate(limit);
        lan.dhcp_truncated = true;
        lan_truncated = true;
    }
    if lan.dhcpv6_servers.len() > limit {
        lan.dhcpv6_servers.truncate(limit);
        lan.dhcpv6_truncated = true;
        lan_truncated = true;
    }
    if lan.icmp_redirects.len() > limit {
        lan.icmp_redirects.truncate(limit);
        lan.icmp_truncated = true;
        lan_truncated = true;
    }
    if lan.icmpv6_redirects.len() > limit {
        lan.icmpv6_redirects.truncate(limit);
        lan.icmpv6_truncated = true;
        lan_truncated = true;
    }
    lan.truncated = lan_truncated;
    let truncated = auth_truncated || lan.truncated;
    let val = json!({
        "auth_lateral": auth,
        "lan_anomaly": lan,
        "truncated": truncated,
    });
    Ok(finalize_tool_value(val, redact, &[path.as_path()]))
}

fn call_query_websocket_mail(args: &Map<String, Value>) -> Result<String, ToolError> {
    let path = resolve_readonly_file(req_str(args, "path")?, "抓包文件")?;
    let limit = opt_usize_clamped(args, "limit", DEFAULT_QUERY_LIMIT, 1, MAX_QUERY_LIMIT)?;
    let redact = opt_bool(args, "redact", false)?;
    let capture = load_capture(&path)?;
    let index = capture.index.as_ref();
    let mut ws = analyze_websocket(index);
    let mut any_session_messages_truncated = false;
    for s in &mut ws.sessions {
        if s.messages.len() > limit {
            s.messages.truncate(limit);
            s.truncated = true;
            any_session_messages_truncated = true;
        }
    }
    if any_session_messages_truncated {
        ws.truncated = true;
    }
    if ws.sessions.len() > limit {
        ws.sessions.truncate(limit);
        ws.truncated = true;
    }
    let mut mail = analyze_mail(index);
    if mail.messages.len() > limit {
        mail.messages.truncate(limit);
        mail.truncated = true;
    }
    let val = json!({
        "websocket": ws,
        "mail": mail,
    });
    Ok(finalize_tool_value(val, redact, &[path.as_path()]))
}

const DEFAULT_DECODED_CLUE_REGEX: &str = r"(?i)(flag|ctf)\{[^}\r\n]{1,200}\}";

fn call_search_clues(args: &Map<String, Value>) -> Result<String, ToolError> {
    let path = resolve_readonly_file(req_str(args, "path")?, "抓包文件")?;
    let decoded = opt_bool(args, "decoded", false)?;
    let limit = opt_usize_clamped(args, "limit", DEFAULT_QUERY_LIMIT, 1, MAX_QUERY_LIMIT)?;
    let redact = opt_bool(args, "redact", false)?;
    let regex_opt = opt_str(args, "regex")?;

    let capture = load_capture(&path)?;
    let index = capture.index.as_ref();
    let txns = capture.http_transactions();
    let txns_slice = txns.as_slice();
    // Always ask for one extra hit past the clamped client limit so truncation
    // is detected without unbounded memory/CPU amplification.
    let max_hits = limit.min(MAX_QUERY_LIMIT).saturating_add(1);
    let hits = match regex_opt {
        Some(pat) if decoded => search_clues_decoded(index, txns_slice, pat, max_hits)
            .map_err(|e| format!("线索搜索失败：{e}"))?,
        Some(pat) => search_clues(index, txns_slice, pat, max_hits)
            .map_err(|e| format!("线索搜索失败：{e}"))?,
        None if decoded => {
            let mut combined = find_default_clues(index, txns_slice, max_hits);
            if let Ok(extra) =
                search_clues_decoded(index, txns_slice, DEFAULT_DECODED_CLUE_REGEX, max_hits)
            {
                let mut seen: std::collections::HashSet<String> =
                    combined.iter().map(|h| h.matched.clone()).collect();
                for hit in extra {
                    if seen.insert(hit.matched.clone()) {
                        combined.push(hit);
                    }
                }
            }
            combined.truncate(max_hits);
            combined
        }
        None => find_default_clues(index, txns_slice, max_hits),
    };
    let total_matches = hits.len();
    let truncated = total_matches > limit;
    let hits: Vec<_> = hits.into_iter().take(limit).collect();
    let val = json!({
        "count": hits.len(),
        "total_matches": total_matches,
        "truncated": truncated,
        "decoded": decoded,
        "regex": regex_opt,
        "hits": hits,
    });
    Ok(finalize_tool_value(val, redact, &[path.as_path()]))
}

fn call_diff_pcaps(args: &Map<String, Value>) -> Result<String, ToolError> {
    let baseline = resolve_readonly_file(req_str(args, "baseline")?, "基线抓包文件")?;
    let target = resolve_readonly_file(req_str(args, "target")?, "目标抓包文件")?;
    let limit = opt_usize_clamped(args, "limit", DEFAULT_QUERY_LIMIT, 1, MAX_QUERY_LIMIT)?;
    let redact = opt_bool(args, "redact", false)?;
    let report = diff_captures_cancellable(
        &baseline,
        &target,
        &ReassemblyConfig::default(),
        limit,
        None,
    )
    .map_err(|e| format!("双包对比失败：{e}"))?;
    let val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
    Ok(finalize_tool_value(
        val,
        redact,
        &[baseline.as_path(), target.as_path()],
    ))
}

fn call_match_ioc(args: &Map<String, Value>) -> Result<String, ToolError> {
    let path = resolve_readonly_file(req_str(args, "path")?, "抓包文件")?;
    let limit = opt_usize_clamped(args, "limit", DEFAULT_QUERY_LIMIT, 1, MAX_QUERY_LIMIT)?;
    let redact = opt_bool(args, "redact", false)?;
    let raw_rules = match args.get("rules") {
        None | Some(Value::Null) => {
            return Err(ToolError::invalid_params("缺少必需数组参数 `rules`"));
        }
        Some(Value::Array(arr)) if arr.is_empty() => {
            return Err(ToolError::invalid_params("参数 `rules` 不能为空"));
        }
        Some(Value::Array(arr)) => arr,
        Some(_) => {
            return Err(ToolError::invalid_params("参数 `rules` 必须是字符串数组"));
        }
    };
    if raw_rules.len() > MAX_IOC_RULE_FILES {
        return Err(ToolError::invalid_params(format!(
            "规则文件数量超过上限 {MAX_IOC_RULE_FILES}"
        )));
    }
    let mut rule_paths = Vec::with_capacity(raw_rules.len());
    for (i, item) in raw_rules.iter().enumerate() {
        let s = item
            .as_str()
            .ok_or_else(|| ToolError::invalid_params(format!("rules[{i}] 必须是字符串路径")))?;
        rule_paths.push(resolve_readonly_file(s, &format!("rules[{i}]"))?);
    }

    let ruleset = load_ioc_rule_files(&rule_paths).map_err(|e| format!("加载规则失败：{e}"))?;
    let capture = load_capture(&path)?;
    let index = capture.index.as_ref();
    let txns = capture.http_transactions();
    let txns_slice = txns.as_slice();
    let artifacts = extract_artifacts(index, txns_slice, MCP_ARTIFACT_BUDGET_BYTES);
    let tls = analyze_tls_summary(index);
    let dns_deep = analyze_dns_deep(index, txns_slice);
    let mut report = match_ioc_rules_cancellable(
        &ruleset,
        index,
        txns_slice,
        &artifacts,
        &tls,
        Some(&dns_deep),
        None,
    );
    if report.matches.len() > limit {
        report.matches.truncate(limit);
        report.truncated = true;
    }
    let val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
    let mut paths: Vec<&Path> = Vec::with_capacity(rule_paths.len() + 1);
    paths.push(path.as_path());
    for rule_path in &rule_paths {
        paths.push(rule_path.as_path());
    }
    Ok(finalize_tool_value(val, redact, &paths))
}

fn call_query_ics(args: &Map<String, Value>) -> Result<String, ToolError> {
    let path = resolve_readonly_file(req_str(args, "path")?, "抓包文件")?;
    let limit = opt_usize_clamped(args, "limit", DEFAULT_QUERY_LIMIT, 1, MAX_QUERY_LIMIT)?;
    let redact = opt_bool(args, "redact", false)?;

    let capture = load_capture(&path)?;
    let index = capture.index.as_ref();
    let mut report = analyze_ics(index).map_err(|e| format!("ICS 分析失败：{e}"))?;
    if report.events.len() > limit {
        report.events.truncate(limit);
        report.events_truncated = true;
    }
    if report.anomalies.len() > limit {
        report.anomalies.truncate(limit);
        report.anomalies_truncated = true;
    }
    if report.devices.len() > limit {
        report.devices.truncate(limit);
        report.devices_truncated = true;
    }
    let val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
    Ok(finalize_tool_value(val, redact, &[path.as_path()]))
}

fn call_query_iov(args: &Map<String, Value>) -> Result<String, ToolError> {
    let path = resolve_readonly_file(req_str(args, "path")?, "抓包文件")?;
    let dbc_path = opt_str(args, "dbc_path")?
        .map(|raw| resolve_readonly_file(raw, "DBC 文件"))
        .transpose()?;
    let limit = opt_usize_clamped(args, "limit", DEFAULT_QUERY_LIMIT, 1, MAX_QUERY_LIMIT)?;
    let redact = opt_bool(args, "redact", false)?;

    let dbc = match dbc_path.as_ref() {
        Some(p) => Some(load_dbc_file(p).map_err(|e| format!("加载 DBC 文件失败：{e}"))?),
        None => None,
    };
    let capture = load_capture(&path)?;
    let index = capture.index.as_ref();
    let mut report = analyze_iov(index, dbc.as_ref()).map_err(|e| format!("IoV 分析失败：{e}"))?;
    if report.events.len() > limit {
        report.events.truncate(limit);
        report.events_truncated = true;
    }
    if report.anomalies.len() > limit {
        report.anomalies.truncate(limit);
        report.anomalies_truncated = true;
    }
    if report.can_ids.len() > limit {
        report.can_ids.truncate(limit);
        report.can_ids_truncated = true;
    }
    if report.dbc_series.len() > limit {
        report.dbc_series.truncate(limit);
        report.dbc_series_truncated = true;
    }
    let val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
    let mut paths: Vec<&Path> = vec![path.as_path()];
    if let Some(dbc_path) = dbc_path.as_deref() {
        paths.push(dbc_path);
    }
    Ok(finalize_tool_value(val, redact, &paths))
}

fn allowed_tool_args(name: &str) -> Option<&'static [&'static str]> {
    Some(match name {
        "env_status" => &[],
        "triage_capture" => &["path", "redact", "noise_rules_path"],
        "filter_packets" => &["path", "expr", "limit", "redact"],
        "follow_stream" => &["path", "stream_id", "max_bytes", "redact"],
        "query_storyline" => &["path", "with_m4", "redact"],
        "query_tls" => &["path", "limit", "redact"],
        "query_dns_deep" => &["path", "limit", "redact"],
        "query_auth_lan" => &["path", "limit", "redact"],
        "query_websocket_mail" => &["path", "limit", "redact"],
        "search_clues" => &["path", "regex", "decoded", "limit", "redact"],
        "diff_pcaps" => &["baseline", "target", "limit", "redact"],
        "match_ioc" => &["path", "rules", "limit", "redact"],
        "query_ics" => &["path", "limit", "redact"],
        "query_iov" => &["path", "dbc_path", "limit", "redact"],
        _ => return None,
    })
}

fn dispatch_tool(name: &str, args: &Map<String, Value>) -> Result<Value, (i64, String)> {
    let Some(allowed) = allowed_tool_args(name) else {
        let echo = truncate_utf8_owned(name, MAX_MCP_ERROR_ECHO_BYTES);
        return Err((
            -32602,
            sanitize_error_message(&format!("未知工具：{echo}"), args),
        ));
    };
    let mut unknown: Vec<&str> = args
        .keys()
        .map(String::as_str)
        .filter(|key| !allowed.contains(key))
        .collect();
    if !unknown.is_empty() {
        unknown.sort_unstable();
        let joined = unknown.join("`, `");
        return Err((
            -32602,
            sanitize_error_message(
                &format!("参数错误：工具 `{name}` 不支持未声明参数 `{joined}`"),
                args,
            ),
        ));
    }
    let res: Result<String, ToolError> = match name {
        "env_status" => call_env_status(),
        "triage_capture" => call_triage_capture(args),
        "filter_packets" => call_filter_packets(args),
        "follow_stream" => call_follow_stream(args),
        "query_storyline" => call_query_storyline(args),
        "query_tls" => call_query_tls(args),
        "query_dns_deep" => call_query_dns_deep(args),
        "query_auth_lan" => call_query_auth_lan(args),
        "query_websocket_mail" => call_query_websocket_mail(args),
        "search_clues" => call_search_clues(args),
        "diff_pcaps" => call_diff_pcaps(args),
        "match_ioc" => call_match_ioc(args),
        "query_ics" => call_query_ics(args),
        "query_iov" => call_query_iov(args),
        _ => Err(ToolError::invalid_params(format!(
            "未知工具：{}",
            truncate_utf8_owned(name, MAX_MCP_ERROR_ECHO_BYTES)
        ))),
    };
    match res {
        Ok(text) => Ok(tool_text_ok(text)),
        Err(ToolError::InvalidParams(msg)) => Err((-32602, sanitize_error_message(&msg, args))),
        Err(ToolError::Failed(msg)) => Ok(tool_text_err(sanitize_error_message(&msg, args))),
    }
}

fn handle_request_line(line: &[u8]) -> Option<Value> {
    if line.iter().all(u8::is_ascii_whitespace) {
        return None;
    }
    let req: Value = match serde_json::from_slice(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(jsonrpc_err(
                Value::Null,
                -32700,
                format!("Parse error: {e}"),
            ));
        }
    };
    let Some(obj) = req.as_object() else {
        return Some(jsonrpc_err(
            Value::Null,
            -32600,
            "Invalid Request: expected JSON object",
        ));
    };
    let id_opt = match obj.get("id") {
        None => None,
        Some(v) if v.is_string() || v.is_number() || v.is_null() => Some(v.clone()),
        Some(_) => {
            return Some(jsonrpc_err(
                Value::Null,
                -32600,
                "Invalid Request: id must be a string, number, or null",
            ));
        }
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(jsonrpc_err(
            id_opt.unwrap_or(Value::Null),
            -32600,
            "Invalid Request: jsonrpc must be \"2.0\"",
        ));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(jsonrpc_err(
            id_opt.unwrap_or(Value::Null),
            -32600,
            "Invalid Request: missing string method",
        ));
    };

    // Notifications carry no `id` and MUST NOT produce a response.
    let id = id_opt?;

    match method {
        "initialize" => Some(jsonrpc_ok(
            id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "futilewire-mcp",
                    "version": env!("CARGO_PKG_VERSION"),
                },
            }),
        )),
        "ping" => Some(jsonrpc_ok(id, json!({}))),
        "tools/list" => Some(jsonrpc_ok(id, tool_definitions())),
        "tools/call" => {
            let Some(params) = obj.get("params").and_then(Value::as_object) else {
                return Some(jsonrpc_err(id, -32602, "Invalid params: expected object"));
            };
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(jsonrpc_err(id, -32602, "Invalid params: missing tool name"));
            };
            let empty = Map::new();
            let args = match params.get("arguments") {
                None | Some(Value::Null) => &empty,
                Some(Value::Object(m)) => m,
                Some(_) => {
                    return Some(jsonrpc_err(
                        id,
                        -32602,
                        "Invalid params: arguments must be an object",
                    ));
                }
            };
            match dispatch_tool(name, args) {
                Ok(result) => Some(jsonrpc_ok(id, result)),
                Err((code, msg)) => Some(jsonrpc_err(id, code, msg)),
            }
        }
        _ => {
            let echo = truncate_utf8_owned(method, MAX_MCP_ERROR_ECHO_BYTES);
            Some(jsonrpc_err(id, -32601, format!("Method not found: {echo}")))
        }
    }
}

/// Run the read-only stdio JSON-RPC 2.0 / MCP server until EOF.
#[inline(never)]
pub fn run_mcp_stdio() -> Result<(), String> {
    CAPTURE_CACHE.with(|cache| cache.borrow_mut().clear());
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = io::BufWriter::new(stdout.lock());

    loop {
        match read_bounded_line(&mut reader, MAX_MCP_LINE_BYTES)
            .map_err(|e| format!("读取 MCP 标准输入失败：{e}"))?
        {
            BoundedLine::Eof => break,
            BoundedLine::TooLong => {
                let err = jsonrpc_err(
                    Value::Null,
                    -32600,
                    format!("Request line exceeds maximum limit ({MAX_MCP_LINE_BYTES} bytes)"),
                );
                write_json_line(&mut writer, &err)
                    .map_err(|e| format!("写入 MCP 标准输出失败：{e}"))?;
            }
            BoundedLine::Line(line) => {
                if let Some(resp) = handle_request_line(&line) {
                    write_json_line(&mut writer, &resp)
                        .map_err(|e| format!("写入 MCP 标准输出失败：{e}"))?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_line_rejects_oversized_input_and_recovers() {
        let mut raw = vec![b'a'; MAX_MCP_LINE_BYTES + 10];
        raw.push(b'\n');
        raw.extend_from_slice(br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
        raw.push(b'\n');

        let mut cur = io::Cursor::new(raw);
        assert!(matches!(
            read_bounded_line(&mut cur, MAX_MCP_LINE_BYTES).unwrap(),
            BoundedLine::TooLong
        ));
        match read_bounded_line(&mut cur, MAX_MCP_LINE_BYTES).unwrap() {
            BoundedLine::Line(l) => {
                let resp = handle_request_line(&l).expect("ping response");
                assert_eq!(resp["result"], json!({}));
            }
            _ => panic!("expected recovery line after TooLong"),
        }
    }

    #[test]
    fn bounded_line_allows_exact_max_bytes_with_crlf_and_rejects_plus_one() {
        let max = 64usize;
        let mut exact = vec![b'x'; max];
        exact.extend_from_slice(b"\r\n");
        let mut cur = io::Cursor::new(exact);
        match read_bounded_line(&mut cur, max).unwrap() {
            BoundedLine::Line(l) => assert_eq!(l.len(), max),
            _ => panic!("expected exact max_bytes + CRLF to succeed"),
        }

        let mut plus_one_lf = vec![b'y'; max + 1];
        plus_one_lf.push(b'\n');
        let mut cur2 = io::Cursor::new(plus_one_lf);
        assert!(matches!(
            read_bounded_line(&mut cur2, max).unwrap(),
            BoundedLine::TooLong
        ));

        let mut plus_one_crlf = vec![b'z'; max + 1];
        plus_one_crlf.extend_from_slice(b"\r\n");
        let mut cur3 = io::Cursor::new(plus_one_crlf);
        assert!(matches!(
            read_bounded_line(&mut cur3, max).unwrap(),
            BoundedLine::TooLong
        ));
    }

    #[test]
    fn format_bounded_value_truncates_utf8_safely() {
        let huge = "中文安全分析数据".repeat(40_000);
        let text = format_bounded_value(json!({ "blob": huge }), None);
        assert!(text.len() <= MAX_MCP_RESULT_BYTES);
        let parsed: Value = serde_json::from_str(&text).expect("valid wrapped json");
        assert_eq!(parsed["truncated"], true);
    }

    #[test]
    fn initialize_and_tools_list_have_expected_14_tools() {
        let init =
            handle_request_line(br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
                .expect("init response");
        assert_eq!(init["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        assert_eq!(init["result"]["serverInfo"]["name"], "futilewire-mcp");

        // Notification produces no response.
        assert!(
            handle_request_line(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
                .is_none()
        );

        let list = handle_request_line(br#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
            .expect("list response");
        let tools = list["result"]["tools"].as_array().expect("tools array");
        assert_eq!(tools.len(), 14);
        for name in ["query_ics", "query_iov"] {
            assert!(
                tools.iter().any(|t| t["name"] == name),
                "missing tool definition {name}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn resolve_readonly_file_rejects_symlinked_parent_dir() {
        let base = std::env::temp_dir().join(format!(
            "futilewire_mcp_sym_parent_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let real_dir = base.join("real");
        let link_dir = base.join("link");
        std::fs::create_dir_all(&real_dir).unwrap();
        let file_path = real_dir.join("sample.pcap");
        std::fs::write(&file_path, b"pcap").unwrap();
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        let via_real = resolve_readonly_file(file_path.to_str().unwrap(), "capture");
        assert!(via_real.is_ok(), "expected real path to pass: {via_real:?}");

        let via_link_path = link_dir.join("sample.pcap");
        let via_link = resolve_readonly_file(via_link_path.to_str().unwrap(), "capture");
        let _ = std::fs::remove_dir_all(&base);
        assert!(
            via_link.is_err(),
            "expected symlinked parent directory to be rejected"
        );
    }

    #[cfg(windows)]
    #[test]
    fn resolve_readonly_file_rejects_reparse_parent_dir() {
        let base = std::env::temp_dir().join(format!(
            "futilewire_mcp_junc_parent_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let real_dir = base.join("real");
        let junc_dir = base.join("junc");
        std::fs::create_dir_all(&real_dir).unwrap();
        let file_path = real_dir.join("sample.pcap");
        std::fs::write(&file_path, b"pcap").unwrap();

        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                junc_dir.to_str().unwrap(),
                real_dir.to_str().unwrap(),
            ])
            .status()
            .expect("spawn mklink /J");
        assert!(status.success(), "mklink /J failed: {status}");

        let via_real = resolve_readonly_file(file_path.to_str().unwrap(), "capture");
        assert!(via_real.is_ok(), "expected real path to pass: {via_real:?}");

        let via_junc_path = junc_dir.join("sample.pcap");
        let via_junc = resolve_readonly_file(via_junc_path.to_str().unwrap(), "capture");
        let _ = std::fs::remove_dir(&junc_dir);
        let _ = std::fs::remove_dir_all(&base);
        assert!(
            via_junc.is_err(),
            "expected junction/reparse parent directory to be rejected"
        );
    }

    fn mcp_test_pcap(network: u32, packets: &[Vec<u8>]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        data.extend_from_slice(&2u16.to_le_bytes());
        data.extend_from_slice(&4u16.to_le_bytes());
        data.extend_from_slice(&0i32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&65535u32.to_le_bytes());
        data.extend_from_slice(&network.to_le_bytes());
        for (i, pkt) in packets.iter().enumerate() {
            let sec = 1_700_000_000u32 + i as u32;
            data.extend_from_slice(&sec.to_le_bytes());
            data.extend_from_slice(&(i as u32 * 1000).to_le_bytes());
            data.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            data.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            data.extend_from_slice(pkt);
        }
        data
    }

    fn mcp_tcp_packet(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut tcp = Vec::with_capacity(20 + payload.len());
        tcp.extend_from_slice(&sport.to_be_bytes());
        tcp.extend_from_slice(&dport.to_be_bytes());
        tcp.extend_from_slice(&1000u32.to_be_bytes());
        tcp.extend_from_slice(&0u32.to_be_bytes());
        tcp.push(0x50);
        tcp.push(0x18);
        tcp.extend_from_slice(&0xffffu16.to_be_bytes());
        tcp.extend_from_slice(&0u16.to_be_bytes());
        tcp.extend_from_slice(&0u16.to_be_bytes());
        tcp.extend_from_slice(payload);
        let mut p = Vec::with_capacity(14 + 20 + tcp.len());
        p.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
        p.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        p.extend_from_slice(&0x0800u16.to_be_bytes());
        p.push(0x45);
        p.push(0x00);
        p.extend_from_slice(&((20 + tcp.len()) as u16).to_be_bytes());
        p.extend_from_slice(&0x0001u16.to_be_bytes());
        p.extend_from_slice(&0x4000u16.to_be_bytes());
        p.push(64);
        p.push(6);
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(&tcp);
        p
    }

    fn mcp_modbus_frame(tid: u16, unit: u8, pdu: &[u8]) -> Vec<u8> {
        let len = (1 + pdu.len()) as u16;
        let mut f = Vec::with_capacity(6 + len as usize);
        f.extend_from_slice(&tid.to_be_bytes());
        f.extend_from_slice(&0u16.to_be_bytes());
        f.extend_from_slice(&len.to_be_bytes());
        f.push(unit);
        f.extend_from_slice(pdu);
        f
    }

    fn mcp_socketcan(id: u32, data: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(8 + data.len());
        v.extend_from_slice(&id.to_be_bytes());
        v.push(data.len() as u8);
        v.push(0);
        v.push(0);
        v.push(0);
        v.extend_from_slice(data);
        v
    }

    #[test]
    fn query_ics_truncates_and_redacts() {
        let mut payload = mcp_modbus_frame(1, 1, &[0x03, 0x00, 0x00, 0x00, 0x01]);
        payload.extend_from_slice(&mcp_modbus_frame(2, 1, &[0x06, 0x00, 0x0A, 0x12, 0x34]));
        let pkt = mcp_tcp_packet([10, 0, 0, 1], [10, 0, 0, 2], 40000, 502, &payload);

        let dir = std::env::temp_dir().join(format!(
            "futilewire_mcp_ics_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ics.pcap");
        std::fs::write(&path, mcp_test_pcap(1, &[pkt])).unwrap();

        let args = json!({ "path": path.to_str().unwrap() })
            .as_object()
            .unwrap()
            .clone();
        let text = call_query_ics(&args).expect("query_ics");
        let parsed: Value = serde_json::from_str(&text).expect("valid json");
        assert!(!parsed["events"].as_array().unwrap().is_empty());
        assert!(
            parsed["anomalies"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["rule_id"] == "ICS-MODBUS-WRITE")
        );
        assert!(!parsed["devices"].as_array().unwrap().is_empty());

        let args = json!({
            "path": path.to_str().unwrap(),
            "limit": 1,
            "redact": true
        })
        .as_object()
        .unwrap()
        .clone();
        let text = call_query_ics(&args).expect("query_ics redacted");
        let parsed: Value = serde_json::from_str(&text).expect("valid json");
        assert_eq!(parsed["events"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["events_truncated"], true);
        assert!(!text.contains("10.0.0.1"), "redaction leaked IP: {text}");
        assert!(!text.contains("10.0.0.2"), "redaction leaked IP: {text}");

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn query_iov_loads_dbc_truncates_and_redacts() {
        let mut packets = Vec::new();
        let mut t = 0u32;
        for _ in 0..4 {
            packets.push((mcp_socketcan(0x7E0, &[0x02, 0x27, 0x01, 0, 0, 0, 0, 0]), t));
            t += 1000;
            packets.push((
                mcp_socketcan(0x7E8, &[0x03, 0x7F, 0x27, 0x35, 0, 0, 0, 0]),
                t,
            ));
            t += 1000;
        }
        packets.push((mcp_socketcan(0x100, &[0xE8, 0x03, 0, 0, 0, 0, 0, 0]), t));
        let mut pcap = Vec::new();
        pcap.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&0i32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        let network = u32::from(futilewire_core::linktype::CAN_SOCKETCAN);
        pcap.extend_from_slice(&network.to_le_bytes());
        for (i, (pkt, ts_us)) in packets.iter().enumerate() {
            let sec = 1_700_000_000u32 + (ts_us / 1_000_000);
            let usec = ts_us % 1_000_000 + i as u32;
            pcap.extend_from_slice(&sec.to_le_bytes());
            pcap.extend_from_slice(&usec.to_le_bytes());
            pcap.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            pcap.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            pcap.extend_from_slice(pkt);
        }

        let dir = std::env::temp_dir().join(format!(
            "futilewire_mcp_iov_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("iov.pcap");
        std::fs::write(&path, &pcap).unwrap();
        let dbc_path = dir.join("test.dbc");
        std::fs::write(
            &dbc_path,
            "BO_ 256 Engine: 8 ECU\n SG_ RPM : 0|16@1+ (0.25,0) [0|16383.75] \"RPM\" ECU\n",
        )
        .unwrap();

        let args = json!({
            "path": path.to_str().unwrap(),
            "dbc_path": dbc_path.to_str().unwrap(),
            "limit": 100
        })
        .as_object()
        .unwrap()
        .clone();
        let text = call_query_iov(&args).expect("query_iov");
        let parsed: Value = serde_json::from_str(&text).expect("valid json");
        assert_eq!(parsed["dbc_loaded"], true);
        assert!(!parsed["can_ids"].as_array().unwrap().is_empty());
        assert!(!parsed["dbc_series"].as_array().unwrap().is_empty());
        assert!(!parsed["events"].as_array().unwrap().is_empty());
        assert!(
            parsed["anomalies"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["rule_id"] == "IOV-UDS-SECACCESS-BRUTE")
        );

        let args = json!({
            "path": path.to_str().unwrap(),
            "dbc_path": dbc_path.to_str().unwrap(),
            "limit": 1,
            "redact": true
        })
        .as_object()
        .unwrap()
        .clone();
        let text = call_query_iov(&args).expect("query_iov redacted");
        let parsed: Value = serde_json::from_str(&text).expect("valid json");
        assert!(parsed["events"].as_array().unwrap().len() <= 1);
        assert!(parsed["anomalies"].as_array().unwrap().len() <= 1);
        assert!(parsed["can_ids"].as_array().unwrap().len() <= 1);
        assert!(parsed["dbc_series"].as_array().unwrap().len() <= 1);
        assert_eq!(parsed["events_truncated"], true);

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&dbc_path);
        let _ = std::fs::remove_dir(&dir);
    }

    fn mcp_temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "futilewire_mcp_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn mcp_arp_frame(mac: [u8; 6], ip: [u8; 4]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0xff; 6]);
        f.extend_from_slice(&mac);
        f.extend_from_slice(&0x0806u16.to_be_bytes());
        f.extend_from_slice(&1u16.to_be_bytes());
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        f.extend_from_slice(&[6, 4, 0, 2]);
        f.extend_from_slice(&mac);
        f.extend_from_slice(&ip);
        f.extend_from_slice(&[0; 6]);
        f.extend_from_slice(&[10, 0, 0, 5]);
        f
    }

    #[test]
    fn mcp_error_responses_are_utf8_safely_bounded() {
        let huge_method = "方法".repeat(5000);
        let req = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": huge_method,
        });
        let line = serde_json::to_vec(&req).unwrap();
        let resp = handle_request_line(&line).expect("error response");
        let serialized = serde_json::to_string(&resp).unwrap();
        assert!(serialized.len() <= MAX_MCP_RESULT_BYTES);
        let msg = resp["error"]["message"].as_str().expect("message");
        assert!(msg.len() <= MAX_MCP_ERROR_MESSAGE_BYTES);
        assert!(msg.contains("Method not found"), "msg={msg}");
        assert!(std::str::from_utf8(msg.as_bytes()).is_ok());

        let huge_tool = "工具".repeat(5000);
        let req = json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {"name": huge_tool, "arguments": {}},
        });
        let line = serde_json::to_vec(&req).unwrap();
        let resp = handle_request_line(&line).expect("unknown tool error");
        assert_eq!(resp["error"]["code"], -32602);
        let msg = resp["error"]["message"].as_str().expect("message");
        assert!(msg.len() <= MAX_MCP_ERROR_MESSAGE_BYTES);
        assert!(msg.contains("未知工具"), "msg={msg}");
        assert!(serde_json::to_string(&resp).unwrap().len() <= MAX_MCP_RESULT_BYTES);

        let huge_error = jsonrpc_err(Value::Null, -32603, "错".repeat(10_000));
        assert!(serde_json::to_string(&huge_error).unwrap().len() <= MAX_MCP_RESULT_BYTES);
    }

    #[test]
    fn query_auth_lan_writes_truncated_flags_for_arrays_and_lan() {
        let dir = mcp_temp_dir("auth_trunc");
        let path = dir.join("auth_lan.pcap");
        // Two ARP spoofed IPs -> two ARP anomaly entries.
        let mut pkts = vec![
            mcp_arp_frame([0x02, 0, 0, 0, 0, 1], [10, 0, 0, 50]),
            mcp_arp_frame([0x02, 0, 0, 0, 0, 2], [10, 0, 0, 50]),
            mcp_arp_frame([0x02, 0, 0, 0, 0, 3], [10, 0, 0, 51]),
            mcp_arp_frame([0x02, 0, 0, 0, 0, 4], [10, 0, 0, 51]),
        ];
        // Two HTTP Basic auth exchanges with distinct users.
        let req1 = b"GET /admin HTTP/1.1\r\nHost: srv\r\nAuthorization: Basic YWxpY2U6cHc=\r\n\r\n";
        let resp1 = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n";
        let req2 = b"GET /api HTTP/1.1\r\nHost: srv\r\nAuthorization: Basic Ym9iOnB3\r\n\r\n";
        let resp2 = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n";
        pkts.push(mcp_tcp_packet(
            [10, 0, 0, 5],
            [10, 0, 0, 20],
            50100,
            80,
            req1,
        ));
        pkts.push(mcp_tcp_packet(
            [10, 0, 0, 20],
            [10, 0, 0, 5],
            80,
            50100,
            resp1,
        ));
        pkts.push(mcp_tcp_packet(
            [10, 0, 0, 5],
            [10, 0, 0, 20],
            50101,
            80,
            req2,
        ));
        pkts.push(mcp_tcp_packet(
            [10, 0, 0, 20],
            [10, 0, 0, 5],
            80,
            50101,
            resp2,
        ));
        std::fs::write(&path, mcp_test_pcap(1, &pkts)).unwrap();

        let args = json!({
            "path": path.to_str().unwrap(),
            "limit": 1,
        })
        .as_object()
        .unwrap()
        .clone();
        let text = call_query_auth_lan(&args).expect("query_auth_lan");
        let parsed: Value = serde_json::from_str(&text).expect("valid json");
        assert_eq!(parsed["truncated"], true);
        assert_eq!(parsed["auth_lateral"]["events_truncated"], true);
        assert_eq!(parsed["auth_lateral"]["groups_truncated"], true);
        assert!(parsed["auth_lateral"]["events"].as_array().unwrap().len() <= 1);
        assert!(parsed["auth_lateral"]["groups"].as_array().unwrap().len() <= 1);
        assert_eq!(parsed["lan_anomaly"]["truncated"], true);
        assert_eq!(parsed["lan_anomaly"]["arp_truncated"], true);
        assert_eq!(
            parsed["lan_anomaly"]["arp_anomalies"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn query_websocket_mail_sets_top_level_ws_truncated_on_session_message_truncation() {
        let dir = mcp_temp_dir("ws_trunc");
        let path = dir.join("ws.pcap");
        let req = b"GET /ws HTTP/1.1\r\nHost: srv\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        let mut resp = Vec::new();
        resp.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n");
        // Two unmasked server text frames: "hi", "yo".
        resp.extend_from_slice(&[0x81, 0x02, b'h', b'i']);
        resp.extend_from_slice(&[0x81, 0x02, b'y', b'o']);
        let pkts = vec![
            mcp_tcp_packet([10, 0, 0, 1], [10, 0, 0, 2], 40000, 80, req),
            mcp_tcp_packet([10, 0, 0, 2], [10, 0, 0, 1], 80, 40000, &resp),
        ];
        std::fs::write(&path, mcp_test_pcap(1, &pkts)).unwrap();

        let args = json!({
            "path": path.to_str().unwrap(),
            "limit": 1,
        })
        .as_object()
        .unwrap()
        .clone();
        let text = call_query_websocket_mail(&args).expect("query_websocket_mail");
        let parsed: Value = serde_json::from_str(&text).expect("valid json");
        let sessions = parsed["websocket"]["sessions"]
            .as_array()
            .expect("sessions");
        assert_eq!(sessions.len(), 1, "expected 1 ws session: {parsed}");
        assert_eq!(sessions[0]["messages"].as_array().unwrap().len(), 1);
        assert_eq!(sessions[0]["truncated"], true);
        assert_eq!(parsed["websocket"]["truncated"], true);

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn search_clues_decoded_without_regex_searches_decoded_text() {
        let dir = mcp_temp_dir("search_decoded");
        let path = dir.join("decoded.pcap");
        let req = b"GET / HTTP/1.1\r\nHost: ex.test\r\n\r\n";
        let body = "noise flag%7Bmcp_decoded%7D end";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let pkts = vec![
            mcp_tcp_packet([10, 0, 0, 1], [10, 0, 0, 2], 40000, 80, req),
            mcp_tcp_packet([10, 0, 0, 2], [10, 0, 0, 1], 80, 40000, resp.as_bytes()),
        ];
        std::fs::write(&path, mcp_test_pcap(1, &pkts)).unwrap();

        let args = json!({
            "path": path.to_str().unwrap(),
            "decoded": true,
            "limit": 10,
        })
        .as_object()
        .unwrap()
        .clone();
        let text = call_search_clues(&args).expect("search_clues");
        let parsed: Value = serde_json::from_str(&text).expect("valid json");
        assert_eq!(parsed["decoded"], true);
        let hits = parsed["hits"].as_array().expect("hits");
        assert!(
            hits.iter().any(|h| h["matched"] == "flag{mcp_decoded}"),
            "decoded flag not found: {parsed}"
        );

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }
}
