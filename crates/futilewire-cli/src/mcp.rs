//! Read-only stdio JSON-RPC 2.0 / MCP server (`futilewire-cli mcp`).
//!
//! Security guarantees:
//! - Strictly read-only: zero disk writes, zero capture-directory writes, zero subprocesses.
//! - Bounded input line size (`MAX_MCP_LINE_BYTES = 1 MiB`) to prevent OOM.
//! - Bounded output payload size (`MAX_MCP_RESULT_BYTES = 256 KiB`) with UTF-8 safe truncation.
//! - All diagnostics and errors go to stderr ONLY; stdout carries newline-delimited JSON-RPC.

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use futilewire_core::{
    FilterError, MAX_IOC_RULE_FILES, ReassemblyConfig, Redactor, WebshellKeyConfig,
    analyze_auth_lateral, analyze_dns_covert, analyze_dns_deep, analyze_icmp_covert, analyze_ics,
    analyze_intel, analyze_iov, analyze_lan_anomalies, analyze_mail, analyze_proxy_tunnels,
    analyze_sql_blind, analyze_tls_summary, analyze_webshells, analyze_websocket,
    audit_http_transactions, build_storyline, diff_captures_cancellable, extend_storyline_with_m4,
    extract_artifacts, extract_http_transactions, filter_packets, find_default_clues,
    index_capture, is_yara_enabled, load_dbc_file, load_ioc_rule_files, load_noise_whitelist_file,
    match_ioc_rules_cancellable, redact_storyline_report, search_clues, search_clues_decoded,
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

enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    TooLong,
}

fn read_bounded_line(reader: &mut impl BufRead, max_bytes: usize) -> io::Result<BoundedLine> {
    let mut buf = Vec::new();
    let mut has_any = false;
    let mut too_long = false;
    // Allow up to 2 extra bytes for trailing CRLF before enforcing the payload cap.
    let hard_cap = max_bytes.saturating_add(2);

    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            if !has_any && !too_long {
                return Ok(BoundedLine::Eof);
            }
            break;
        }
        has_any = true;
        if let Some(nl_pos) = avail.iter().position(|&b| b == b'\n') {
            let chunk_len = nl_pos + 1;
            if !too_long {
                if buf.len().saturating_add(chunk_len) > hard_cap {
                    too_long = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(&avail[..chunk_len]);
                }
            }
            reader.consume(chunk_len);
            break;
        }
        let chunk_len = avail.len();
        if !too_long {
            if buf.len().saturating_add(chunk_len) > hard_cap {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(avail);
            }
        }
        reader.consume(chunk_len);
    }

    if too_long {
        return Ok(BoundedLine::TooLong);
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

#[cfg(windows)]
fn is_windows_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_windows_reparse_point(_meta: &std::fs::Metadata) -> bool {
    false
}

fn validate_readonly_file(raw: &str, label: &str) -> Result<PathBuf, String> {
    if raw.is_empty() {
        return Err(format!("{label} 路径不能为空"));
    }
    if raw.contains('\0') || raw.contains('\r') || raw.contains('\n') {
        return Err(format!("安全拒绝：{label} 路径包含非法控制字符"));
    }
    let path = Path::new(raw);
    let check_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("无法获取当前工作目录以校验 {label} 祖先路径：{e}"))?
            .join(path)
    };
    for anc in check_path.ancestors() {
        if anc.as_os_str().is_empty() {
            continue;
        }
        match std::fs::symlink_metadata(anc) {
            Ok(anc_meta) => {
                if anc_meta.file_type().is_symlink() || is_windows_reparse_point(&anc_meta) {
                    return Err(format!(
                        "安全拒绝：{label} 路径或其祖先不得为符号链接或重解析点（{}）",
                        anc.display()
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "无法校验 {label} 祖先路径（{}）：{e}",
                    anc.display()
                ));
            }
        }
    }
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("无法访问 {label}（{}）：{e}", path.display()))?;
    if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
        return Err(format!("安全拒绝：{label} 不得为符号链接或重解析点"));
    }
    if !meta.file_type().is_file() {
        return Err(format!("安全拒绝：{label} 必须是常规文件"));
    }
    let canon = std::fs::canonicalize(path)
        .map_err(|e| format!("无法规范化 {label} 路径（{}）：{e}", path.display()))?;
    let canon_meta = std::fs::symlink_metadata(&canon)
        .map_err(|e| format!("无法校验规范化 {label}（{}）：{e}", canon.display()))?;
    if canon_meta.file_type().is_symlink()
        || is_windows_reparse_point(&canon_meta)
        || !canon_meta.file_type().is_file()
    {
        return Err(format!("安全拒绝：{label} 规范路径不是常规文件"));
    }
    Ok(canon)
}

fn req_str<'a>(args: &'a Map<String, Value>, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("缺少必需字符串参数 `{key}`"))
}

fn opt_bool(args: &Map<String, Value>, key: &str, default: bool) -> Result<bool, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("参数 `{key}` 必须是布尔值")),
    }
}

fn opt_usize_clamped(
    args: &Map<String, Value>,
    key: &str,
    default: usize,
    min: usize,
    max: usize,
) -> Result<usize, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .map(|v| v.clamp(min, max))
            .ok_or_else(|| format!("参数 `{key}` 必须是非负整数")),
        Some(_) => Err(format!("参数 `{key}` 必须是整数")),
    }
}

fn make_redactor_for_capture(enabled: bool, capture_path: &Path) -> Option<Redactor> {
    if !enabled {
        return None;
    }
    let mut r = Redactor::new();
    r.redact_capture_path(capture_path);
    Some(r)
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
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 50 }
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
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 }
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
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 }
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
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 }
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
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 }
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
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 }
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
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 }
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
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 }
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

fn call_env_status() -> Result<String, String> {
    let tshark_path = futilewire_tshark::discover_tshark(None);
    let val = json!({
        "server": "futilewire-mcp",
        "version": env!("CARGO_PKG_VERSION"),
        "read_only": true,
        "yara_enabled": is_yara_enabled(),
        "tshark_discovered": tshark_path.is_some(),
        "tshark_path": tshark_path.map(|p| p.display().to_string()),
        "max_line_bytes": MAX_MCP_LINE_BYTES,
        "max_result_bytes": MAX_MCP_RESULT_BYTES,
    });
    Ok(format_bounded_value(val, None))
}

fn call_triage_capture(args: &Map<String, Value>) -> Result<String, String> {
    let path = validate_readonly_file(req_str(args, "path")?, "capture")?;
    let redact = opt_bool(args, "redact", false)?;
    let noise_path = match args.get("noise_rules_path") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(validate_readonly_file(s, "noise_rules_path")?),
        Some(_) => return Err("参数 `noise_rules_path` 必须是字符串".to_string()),
    };

    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {})
        .map_err(|e| format!("索引抓包失败：{e}"))?;

    let noise_summary = if let Some(ref np) = noise_path {
        let wl = load_noise_whitelist_file(np).map_err(|e| format!("加载降噪规则失败：{e}"))?;
        let txns = extract_http_transactions(&index, MCP_HTTP_BUDGET_BYTES);
        let mut http_suppressed = 0usize;
        let mut http_exempt = 0usize;
        for txn in &txns {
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
    let mut redactor = make_redactor_for_capture(redact, &path);
    Ok(format_bounded_value(val, redactor.as_mut()))
}

fn call_filter_packets(args: &Map<String, Value>) -> Result<String, String> {
    let path = validate_readonly_file(req_str(args, "path")?, "capture")?;
    let expr = req_str(args, "expr")?;
    let limit = opt_usize_clamped(args, "limit", DEFAULT_FILTER_LIMIT, 1, MAX_QUERY_LIMIT)?;

    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {})
        .map_err(|e| format!("索引抓包失败：{e}"))?;
    let matched = match filter_packets(&index, expr) {
        Ok(idxs) => idxs,
        Err(FilterError::NeedsTshark(field)) => {
            return Err(format!(
                "MCP 服务运行于严格离线只读模式（禁止派生外部进程），不支持需 tshark 的字段 `{field}`"
            ));
        }
        Err(e) => return Err(e.to_string()),
    };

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

    let val = json!({
        "engine": "rust-core",
        "expr": expr,
        "match_count": matched.len(),
        "truncated": matched.len() > limit,
        "packets": sample,
    });
    Ok(format_bounded_value(val, None))
}

fn call_follow_stream(args: &Map<String, Value>) -> Result<String, String> {
    let path = validate_readonly_file(req_str(args, "path")?, "capture")?;
    let stream_id = args
        .get("stream_id")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| "缺少或无效的非负整数参数 `stream_id`".to_string())?;
    let max_bytes = opt_usize_clamped(
        args,
        "max_bytes",
        DEFAULT_STREAM_MAX_BYTES,
        1,
        MAX_STREAM_MAX_BYTES,
    )?;
    let redact = opt_bool(args, "redact", false)?;

    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {})
        .map_err(|e| format!("索引抓包失败：{e}"))?;
    let payload = index
        .follow_stream(stream_id, max_bytes)
        .map_err(|e| format!("重组流 {stream_id} 失败：{e}"))?;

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
    let mut redactor = make_redactor_for_capture(redact, &path);
    Ok(format_bounded_value(val, redactor.as_mut()))
}

fn call_query_storyline(args: &Map<String, Value>) -> Result<String, String> {
    let path = validate_readonly_file(req_str(args, "path")?, "capture")?;
    let with_m4 = opt_bool(args, "with_m4", true)?;
    let redact = opt_bool(args, "redact", false)?;

    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {})
        .map_err(|e| format!("索引抓包失败：{e}"))?;
    let txns = extract_http_transactions(&index, MCP_HTTP_BUDGET_BYTES);
    let artifacts = extract_artifacts(&index, &txns, MCP_ARTIFACT_BUDGET_BYTES);
    let clues = find_default_clues(&index, &txns, 200);
    let web_findings = if txns.is_empty() {
        Vec::new()
    } else {
        audit_http_transactions(&txns, 500)
    };
    let webshell_findings = if txns.is_empty() {
        Vec::new()
    } else {
        analyze_webshells(&txns, &WebshellKeyConfig::default())
    };
    let tunnel_findings = analyze_proxy_tunnels(&index, &txns);
    let sql_blinds = if txns.is_empty() {
        Vec::new()
    } else {
        analyze_sql_blind(&index, &txns)
    };
    let dns_coverts = analyze_dns_covert(&index);
    let icmp_coverts = analyze_icmp_covert(&index);
    let intel = analyze_intel(
        &index,
        &txns,
        &web_findings,
        &webshell_findings,
        &tunnel_findings,
        &sql_blinds,
        &dns_coverts,
        &icmp_coverts,
    );
    let mut report = build_storyline(
        path.display().to_string(),
        &index,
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
        let ar = analyze_auth_lateral(&index, &txns, None);
        let lr = analyze_lan_anomalies(&index, None);
        extend_storyline_with_m4(&mut report, &ar, &lr);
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
    Ok(format_bounded_value(val, None))
}

fn call_query_tls(args: &Map<String, Value>) -> Result<String, String> {
    let path = validate_readonly_file(req_str(args, "path")?, "capture")?;
    let limit = opt_usize_clamped(args, "limit", DEFAULT_QUERY_LIMIT, 1, MAX_QUERY_LIMIT)?;
    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {})
        .map_err(|e| format!("索引抓包失败：{e}"))?;
    let mut summary = analyze_tls_summary(&index);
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
    Ok(format_bounded_value(val, None))
}

fn call_query_dns_deep(args: &Map<String, Value>) -> Result<String, String> {
    let path = validate_readonly_file(req_str(args, "path")?, "capture")?;
    let limit = opt_usize_clamped(args, "limit", DEFAULT_QUERY_LIMIT, 1, MAX_QUERY_LIMIT)?;
    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {})
        .map_err(|e| format!("索引抓包失败：{e}"))?;
    let txns = extract_http_transactions(&index, MCP_HTTP_BUDGET_BYTES);
    let mut report = analyze_dns_deep(&index, &txns);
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
    Ok(format_bounded_value(val, None))
}

fn call_query_auth_lan(args: &Map<String, Value>) -> Result<String, String> {
    let path = validate_readonly_file(req_str(args, "path")?, "capture")?;
    let limit = opt_usize_clamped(args, "limit", DEFAULT_QUERY_LIMIT, 1, MAX_QUERY_LIMIT)?;
    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {})
        .map_err(|e| format!("索引抓包失败：{e}"))?;
    let txns = extract_http_transactions(&index, MCP_HTTP_BUDGET_BYTES);
    let mut auth = analyze_auth_lateral(&index, &txns, None);
    let mut lan = analyze_lan_anomalies(&index, None);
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
    Ok(format_bounded_value(val, None))
}

fn call_query_websocket_mail(args: &Map<String, Value>) -> Result<String, String> {
    let path = validate_readonly_file(req_str(args, "path")?, "capture")?;
    let limit = opt_usize_clamped(args, "limit", DEFAULT_QUERY_LIMIT, 1, MAX_QUERY_LIMIT)?;
    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {})
        .map_err(|e| format!("索引抓包失败：{e}"))?;
    let mut ws = analyze_websocket(&index);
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
    let mut mail = analyze_mail(&index);
    if mail.messages.len() > limit {
        mail.messages.truncate(limit);
        mail.truncated = true;
    }
    let val = json!({
        "websocket": ws,
        "mail": mail,
    });
    Ok(format_bounded_value(val, None))
}

fn call_search_clues(args: &Map<String, Value>) -> Result<String, String> {
    let path = validate_readonly_file(req_str(args, "path")?, "capture")?;
    let decoded = opt_bool(args, "decoded", false)?;
    let limit = opt_usize_clamped(args, "limit", DEFAULT_QUERY_LIMIT, 1, MAX_QUERY_LIMIT)?;
    let regex_opt = match args.get("regex") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err("参数 `regex` 必须是字符串".to_string()),
    };

    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {})
        .map_err(|e| format!("索引抓包失败：{e}"))?;
    let txns = extract_http_transactions(&index, MCP_HTTP_BUDGET_BYTES);
    let hits = match regex_opt {
        Some(pat) if decoded => search_clues_decoded(&index, &txns, pat, limit)
            .map_err(|e| format!("线索搜索失败：{e}"))?,
        Some(pat) => {
            search_clues(&index, &txns, pat, limit).map_err(|e| format!("线索搜索失败：{e}"))?
        }
        None if decoded => crate::search_default_clues_with_decoded(&index, &txns, limit),
        None => find_default_clues(&index, &txns, limit),
    };
    let val = json!({
        "count": hits.len(),
        "decoded": decoded,
        "regex": regex_opt,
        "hits": hits,
    });
    Ok(format_bounded_value(val, None))
}

fn call_diff_pcaps(args: &Map<String, Value>) -> Result<String, String> {
    let baseline = validate_readonly_file(req_str(args, "baseline")?, "baseline")?;
    let target = validate_readonly_file(req_str(args, "target")?, "target")?;
    let limit = opt_usize_clamped(args, "limit", DEFAULT_QUERY_LIMIT, 1, MAX_QUERY_LIMIT)?;
    let report = diff_captures_cancellable(
        &baseline,
        &target,
        &ReassemblyConfig::default(),
        limit,
        None,
    )
    .map_err(|e| format!("双包对比失败：{e}"))?;
    let val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
    Ok(format_bounded_value(val, None))
}

fn call_match_ioc(args: &Map<String, Value>) -> Result<String, String> {
    let path = validate_readonly_file(req_str(args, "path")?, "capture")?;
    let limit = opt_usize_clamped(args, "limit", DEFAULT_QUERY_LIMIT, 1, MAX_QUERY_LIMIT)?;
    let raw_rules = args
        .get("rules")
        .and_then(Value::as_array)
        .ok_or_else(|| "缺少必需数组参数 `rules`".to_string())?;
    if raw_rules.is_empty() {
        return Err("参数 `rules` 不能为空".to_string());
    }
    if raw_rules.len() > MAX_IOC_RULE_FILES {
        return Err(format!("规则文件数量超过上限 {MAX_IOC_RULE_FILES}"));
    }
    let mut rule_paths = Vec::with_capacity(raw_rules.len());
    for (i, item) in raw_rules.iter().enumerate() {
        let s = item
            .as_str()
            .ok_or_else(|| format!("rules[{i}] 必须是字符串路径"))?;
        rule_paths.push(validate_readonly_file(s, &format!("rules[{i}]"))?);
    }

    let ruleset = load_ioc_rule_files(&rule_paths).map_err(|e| format!("加载规则失败：{e}"))?;
    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {})
        .map_err(|e| format!("索引抓包失败：{e}"))?;
    let txns = extract_http_transactions(&index, MCP_HTTP_BUDGET_BYTES);
    let artifacts = extract_artifacts(&index, &txns, MCP_ARTIFACT_BUDGET_BYTES);
    let tls = analyze_tls_summary(&index);
    let dns_deep = analyze_dns_deep(&index, &txns);
    let mut report = match_ioc_rules_cancellable(
        &ruleset,
        &index,
        &txns,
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
    Ok(format_bounded_value(val, None))
}

fn call_query_ics(args: &Map<String, Value>) -> Result<String, String> {
    let path = validate_readonly_file(req_str(args, "path")?, "抓包文件")?;
    let limit = opt_usize_clamped(args, "limit", DEFAULT_QUERY_LIMIT, 1, MAX_QUERY_LIMIT)?;
    let redact = opt_bool(args, "redact", false)?;

    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {})
        .map_err(|e| format!("索引抓包失败：{e}"))?;
    let mut report = analyze_ics(&index).map_err(|e| format!("ICS 分析失败：{e}"))?;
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
    let mut redactor = make_redactor_for_capture(redact, &path);
    Ok(format_bounded_value(val, redactor.as_mut()))
}

fn call_query_iov(args: &Map<String, Value>) -> Result<String, String> {
    let path = validate_readonly_file(req_str(args, "path")?, "抓包文件")?;
    let dbc_path = match args.get("dbc_path") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(validate_readonly_file(s, "DBC 文件")?),
        Some(_) => return Err("参数 `dbc_path` 必须是字符串".to_string()),
    };
    let limit = opt_usize_clamped(args, "limit", DEFAULT_QUERY_LIMIT, 1, MAX_QUERY_LIMIT)?;
    let redact = opt_bool(args, "redact", false)?;

    let dbc = match dbc_path.as_ref() {
        Some(p) => Some(load_dbc_file(p).map_err(|e| format!("加载 DBC 文件失败：{e}"))?),
        None => None,
    };
    let index = index_capture(&path, &ReassemblyConfig::default(), |_| {})
        .map_err(|e| format!("索引抓包失败：{e}"))?;
    let mut report = analyze_iov(&index, dbc.as_ref()).map_err(|e| format!("IoV 分析失败：{e}"))?;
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
    let mut redactor = make_redactor_for_capture(redact, &path);
    Ok(format_bounded_value(val, redactor.as_mut()))
}

fn dispatch_tool(name: &str, args: &Map<String, Value>) -> Result<Value, (i64, String)> {
    let res = match name {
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
        _ => {
            let echo = truncate_utf8_owned(name, MAX_MCP_ERROR_ECHO_BYTES);
            return Err((-32602, format!("未知工具：{echo}")));
        }
    };
    Ok(match res {
        Ok(text) => tool_text_ok(text),
        Err(msg) => tool_text_err(msg),
    })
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
    let id_opt = obj.get("id").cloned();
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
    fn validate_readonly_file_rejects_symlinked_parent_dir() {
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

        let via_real = validate_readonly_file(file_path.to_str().unwrap(), "capture");
        assert!(via_real.is_ok(), "expected real path to pass: {via_real:?}");

        let via_link_path = link_dir.join("sample.pcap");
        let via_link = validate_readonly_file(via_link_path.to_str().unwrap(), "capture");
        let _ = std::fs::remove_dir_all(&base);
        assert!(
            via_link.is_err(),
            "expected symlinked parent directory to be rejected"
        );
    }

    #[cfg(windows)]
    #[test]
    fn validate_readonly_file_rejects_reparse_parent_dir() {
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

        let via_real = validate_readonly_file(file_path.to_str().unwrap(), "capture");
        assert!(via_real.is_ok(), "expected real path to pass: {via_real:?}");

        let via_junc_path = junc_dir.join("sample.pcap");
        let via_junc = validate_readonly_file(via_junc_path.to_str().unwrap(), "capture");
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
