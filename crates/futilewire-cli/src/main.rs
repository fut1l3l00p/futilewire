use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod mcp;

use clap::{Parser, Subcommand};
use futilewire_core::{
    AuthLateralReport, BtReport, CaptureStats, DEFAULT_YARA_RULES, DecodeLimits, DecodeOp,
    EvidenceBundleOptions, EvidenceInput, ExtractedArtifact, FilterError, IntelReport,
    LanAnomalyReport, MAX_TUNNEL_FINDINGS, MAX_TUNNEL_STREAMS, MAX_WEBSHELL_FINDINGS,
    MAX_WEBSHELL_KEYS, ReassemblyConfig, Redactor, TlsSummary, WebshellKeyConfig, WifiReport,
    YaraMatch, analyze_auth_lateral, analyze_bluetooth, analyze_dns_covert, analyze_dns_deep,
    analyze_icmp_covert, analyze_ics, analyze_intel, analyze_iov, analyze_lan_anomalies,
    analyze_mail, analyze_proxy_tunnels, analyze_sql_blind, analyze_tls_summary, analyze_usb_hid,
    analyze_webshells, analyze_webshells_with_extra_keys, analyze_websocket, analyze_wifi,
    audit_http_transactions, auto_decode, build_storyline, compile_yara_rules, export_artifact,
    export_evidence_bundle, export_subpcap_all, export_subpcap_by_indices,
    export_subpcap_by_ranges, extend_storyline_with_ics_iov, extend_storyline_with_m4,
    extract_artifacts, extract_candidate_keys_from_artifacts, extract_http_transactions,
    filter_packets, find_default_clues, index_capture, is_yara_enabled, load_dbc_file,
    load_noise_whitelist_file, load_redaction_config_file, load_webshell_key_file,
    load_yara_rules_file, parse_frame_ranges, redact_storyline_report, render_hc22000,
    render_storyline_markdown, run_decode_chain, scan_bytes_with_compiled, search_clues,
};
use futilewire_tshark::{LateralEnrichReport, TlsDecryptReport, TsharkBridge, TsharkError};
use serde::Serialize;

#[derive(Parser)]
#[command(
    name = "futilewire-cli",
    version,
    about = "futilewire 原生控制台离线流量分析入口（与 GUI 共享内核）"
)]
struct Cli {
    /// Optional custom path to tshark executable
    #[arg(long, global = true)]
    tshark: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// 检查本机运行环境与 tshark 动态字段映射状态
    Env {
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 快速输出抓包总览、协议统计与流摘要
    Triage {
        /// PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 可选自定义降噪白名单 JSON 规则文件（异常报文强制安全豁免）
        #[arg(long)]
        noise_rules: Option<PathBuf>,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 使用双层显示过滤（纯 Rust + 可选 tshark -Y 兜底）检索匹配包号
    Filter {
        /// PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// Wireshark 风格显示过滤表达式
        expr: String,
        /// 最多打印前 N 条匹配记录
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 批量提取 HTTP/FTP/SMTP 文件并可选剥离图种/尾部夹带子文件
    Extract {
        /// PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 导出目标目录（禁止与原抓包目录相同）
        #[arg(short, long)]
        out: PathBuf,
        /// 自动剥离图片尾随/内嵌魔数子文件
        #[arg(long)]
        carve_polyglot: bool,
        /// 保留原始文件名（默认使用哈希命名；仍会清洗危险字符）
        #[arg(long)]
        preserve_name: bool,
        /// 使用内置或自定义 YARA 规则扫描提取产物（需 `--features yara` 编译）
        #[arg(long)]
        yara: bool,
        /// 自定义 YARA 规则文件路径（留空则使用内置 rules/default.yar）
        #[arg(long)]
        yara_rules: Option<PathBuf>,
        /// 以 JSON 清单格式输出
        #[arg(long)]
        json: bool,
    },
    /// 跨 HTTP 解压正文与重组流检索 Flag/凭证或自定义正则
    Search {
        /// PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 自定义正则表达式（留空则运行默认线索扫描）
        #[arg(short, long)]
        regex: Option<String>,
        /// 同时在 URL/Base64/Hex 解码后的文本中检索（覆盖 HTTP URL/头/正文 与非 HTTP 流有界正文）
        #[arg(long)]
        decoded: bool,
        /// 最多返回命中条数
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 导出离线因果攻击线报告（含端点画像、心跳周期、Web/Webshell/隧道/盲注/隐蔽信道与线索）
    Storyline {
        /// PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 报告格式：md 或 json
        #[arg(long, default_value = "md", value_parser = ["md", "json"])]
        format: String,
        /// 追加 M4 认证横向与 LAN 异常分析事件（与 GUI / 证据包一致）
        #[arg(long)]
        with_m4: bool,
        /// 对导出攻击线文本执行确定性脱敏
        #[arg(long)]
        redact: bool,
        /// 将报告写入指定文件（默认输出到标准输出）
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// 执行自动递归或手动链式多层解码（如 --chain url,b64,gzip）
    Decode {
        /// 待解码文本（省略则从标准输入读取，上限 64 MB）
        input: Option<String>,
        /// 手动解码链（逗号分隔：url/html/unicode/b64/base32/hex/gzip/deflate/br/zstd/rot13/reverse/xor:0x42/xorkey:k/gbk/sqlcomment/ws）
        #[arg(long, conflicts_with = "auto")]
        chain: Option<String>,
        /// 自动递归解码（未指定 --chain 时默认开启）
        #[arg(long, conflicts_with = "chain")]
        auto: bool,
        /// 自动递归最大深度（默认 8）
        #[arg(long)]
        max_depth: Option<usize>,
        /// 最大膨胀倍率（默认 100）
        #[arg(long)]
        max_ratio: Option<usize>,
        /// 单步输出字节上限（默认 16777216）
        #[arg(long)]
        max_step_bytes: Option<usize>,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// Web 全位置剥壳归一化与漏洞矩阵检测（SQLi/RCE/SSTI/XSS/SSRF/XXE/LFI/上传/反序列化）
    WebAudit {
        /// PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 最多输出告警条数
        #[arg(long, default_value_t = 200)]
        limit: usize,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// CTF 专项还原：SQL 盲注、ICMP/DNS 隐蔽信道、USB 键鼠
    Ctf {
        /// PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 分析模式：sqli | icmp | dns | usb
        #[arg(long, value_parser = ["sqli", "icmp", "dns", "usb"])]
        mode: String,
        /// 输出完整载荷（针对 dns/icmp，默认仅预览）
        #[arg(long)]
        full: bool,
        /// 将隐蔽信道的完整载荷字节写入文件（仅 icmp/dns，严禁写入抓包所在目录树）
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// 与 `-o` 搭配使用，指定要导出的候选索引（0-based，默认 0）
        #[arg(long, default_value_t = 0)]
        index: usize,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// Webshell（菜刀/蚁剑/冰蝎/哥斯拉/魔改）与代理隧道识别解密
    Webshell {
        /// PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 自定义密码或 8/16 字节原始 ASCII、16/32-hex 密钥（可重复传入，最多 64 个）
        #[arg(long = "key")]
        keys: Vec<String>,
        /// 从普通非符号链接字典文件加载额外密钥（<=2 MiB，最多 4096 条，去重）
        #[arg(long = "key-file")]
        key_file: Option<PathBuf>,
        /// 自动从抓包内小型文本/脚本上传包提取候选密钥（最多 256 条）
        #[arg(long = "auto-keys")]
        auto_keys: bool,
        /// 禁用内置默认密钥尝试（仅使用 `--key` 指定密钥）
        #[arg(long)]
        no_defaults: bool,
        /// 仅输出代理隧道检测结果
        #[arg(long)]
        tunnels_only: bool,
        /// 每类最多输出条数
        #[arg(long, default_value_t = 200)]
        limit: usize,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 端点风险仪表盘、改进版心跳周期检测与扫描/长连接/SNI/非标端口异常分析
    Intel {
        /// PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 仅输出心跳周期候选
        #[arg(long)]
        beacons_only: bool,
        /// 每类最多输出条数
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 无线流量专项分析（WiFi 802.11 / .hc22000 导出 / wpa-pwd 解密回灌 / 蓝牙 BLE & OBEX）
    Wireless {
        /// PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 分析模式：wifi、bt 或 all
        #[arg(long, default_value = "all", value_parser = ["wifi", "bt", "all"])]
        mode: String,
        /// 纯 Rust 导出 Hashcat 22000 (.hc22000) 文件（禁止写入原抓包目录）
        #[arg(long)]
        export_hc22000: Option<PathBuf>,
        /// 导出蓝牙 OBEX 提取文件的目标目录（禁止写入原抓包目录）
        #[arg(long)]
        extract_obex: Option<PathBuf>,
        /// 保留 OBEX 原始文件名（默认使用哈希命名；仍会清洗危险字符）
        #[arg(long)]
        preserve_name: bool,
        /// 使用 tshark 经 wpa-pwd（pass 或 pass:ssid）解密 WiFi 抓包后回灌分析（可重复指定）
        #[arg(long = "wpa-pwd")]
        wpa_pwds: Vec<String>,
        /// 保存解密回灌后的中间 PCAP 路径（省略则使用系统暂存目录）
        #[arg(long)]
        decrypted_out: Option<PathBuf>,
        /// 当本机 tshark 可用时对蓝牙 ATT/OBEX 做交叉字段补全统计
        #[arg(long)]
        tshark_enrich: bool,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 纯 Rust JA3/JA3S 指纹汇总与可选 tshark TLS Key Log / PCAPNG DSB 解密回灌
    Tls {
        /// PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// NSS Key Log Format 文件路径（仅用于 tshark 解密回灌；禁止位于抓包目录树内）
        #[arg(long)]
        keylog: Option<PathBuf>,
        /// 使用 tshark 解密（提供 --keylog 或检测到 PCAPNG TLS DSB 时生效）
        #[arg(long)]
        tshark_decrypt: bool,
        /// 预览指定 TCP 流的 TLS 解密明文（需配合 --tshark-decrypt 或 --keylog）
        #[arg(long)]
        follow_stream: Option<u32>,
        /// 每类结果最多输出条数
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 按过滤表达式或 1-based 帧号范围流式导出子 PCAP / PCAPNG / btsnoop（默认剔除 DSB 密钥块）
    ExportPcap {
        /// 原始 PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 输出新文件路径（禁止覆盖既有文件或写入抓包目录树）
        #[arg(short, long)]
        out: PathBuf,
        /// Wireshark 风格显示过滤表达式（与 --frames 互斥）
        #[arg(long, conflicts_with = "frames")]
        filter: Option<String>,
        /// 1-based 帧号或范围（如 1,3-5,10；与 --filter 互斥）
        #[arg(long, conflicts_with = "filter")]
        frames: Option<String>,
        /// 最多导出包数上限
        #[arg(long)]
        limit: Option<usize>,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 一键生成离线证据包（HTML/JSON/CSV/Markdown + SHA256SUMS.txt），支持确定性 --redact 脱敏
    Evidence {
        /// 原始 PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 证据包输出新目录（禁止已存在目录或位于抓包目录树）
        #[arg(short, long)]
        out: PathBuf,
        /// 可选显示过滤表达式（对告警、攻击线、Artifact、端点/心跳执行基于匹配帧/流的派生过滤）
        #[arg(long)]
        filter: Option<String>,
        /// 启用确定性脱敏导出（IP/域名/邮箱/Auth/Cookie/JWT/密钥/抓包路径）
        #[arg(long)]
        redact: bool,
        /// 可选自定义脱敏配置 JSON 文件（<=256 KiB，常规非符号链接文件；指定时隐式启用 --redact）
        #[arg(long)]
        redact_config: Option<PathBuf>,
        /// 以 JSON 格式输出导出摘要
        #[arg(long)]
        json: bool,
    },
    /// 认证事件提取、登录爆破/疑失陷聚合与内网横向移动线索（严禁存储口令/令牌/哈希）
    Auth {
        /// PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 当本机 tshark 可用时追加 NTLM/Kerberos/SMB2-3/HTTP2-QUIC 元数据增强
        #[arg(long)]
        tshark_enrich: bool,
        /// 每类最多输出条数
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 纯 Rust L2–L3 内网异常检测（ARP 欺骗/网关变更、Rogue DHCP、ICMP Redirect）
    Lan {
        /// PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 每类最多输出条数
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 工控/OT 协议专项分析（Modbus/S7comm/IEC-104/DNP3/EtherNet-IP/BACnet/OPC UA）
    Ics {
        /// PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 最多输出前 N 条事件/异常/设备
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// 将报告写入指定新文件（禁止位于抓包目录树内，禁止覆盖）
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 车联网/IoV 专项分析（CAN/CAN-FD/UDS/OBD-II/DoIP/SOME/IP/J1939 + 可选 DBC 波形）
    #[command(visible_alias = "can")]
    Iov {
        /// PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 可选 DBC 信号数据库文件路径（只读单句柄加载）
        #[arg(long)]
        dbc: Option<PathBuf>,
        /// 最多输出前 N 条事件/异常/CAN ID/DBC 波形
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// 将报告写入指定新文件（禁止位于抓包目录树内，禁止覆盖）
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 纯 Rust RFC 6455 WebSocket 帧重组与消息预览
    Websocket {
        /// PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 每个会话最多输出消息数（0 表示不限，仍受内核硬上限约束）
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// SMTP/POP3/IMAP 邮件正文/头提取与钓鱼特征初筛（零明文凭据存储）
    Mail {
        /// PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 最多输出邮件条数
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 深度 DNS 专项分析（NXDOMAIN 爆破、DGA 初筛、DoH/DoT 识别、Fast-Flux 抖动）
    Dns {
        /// PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 每类最多输出条数
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 只读对比两份抓包文件（新增/消失端点、域名、JA3/JA3S、端口与告警增量）
    DiffPcap {
        /// 基线抓包文件路径（严格只读）
        baseline: PathBuf,
        /// 目标抓包文件路径（严格只读）
        target: PathBuf,
        /// 每类最多输出条数（1..=500）
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 多分片抓包流式合并为标准 PCAPNG（支持 --offset 时钟偏移校准，默认剔除 DSB）
    MergePcap {
        /// 待合并的抓包文件列表（2..=64 个，严格只读）
        #[arg(required = true, num_args = 2..=64)]
        files: Vec<PathBuf>,
        /// 输出 PCAPNG 路径（禁止位于任何输入目录树内，禁止覆盖）
        #[arg(short = 'o', long)]
        out: PathBuf,
        /// 按 1-based 输入序号指定毫秒级时钟偏移，可重复（如 --offset 2=+1500）
        #[arg(long = "offset", value_name = "IDX=MS")]
        offsets: Vec<String>,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 离线 IOC / Suricata EVE / 声明式 Sigma 规则匹配与主机时间线交叉关联（接口 A）
    Ioc {
        /// PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 规则/IOC 文件路径（支持 CSV/JSON/Suricata EVE JSONL/Sigma YAML 或 JSON，可重复传入）
        #[arg(long = "rules", required = true, num_args = 1..=32)]
        rules: Vec<PathBuf>,
        /// 最多输出命中条数
        #[arg(long, default_value_t = 200)]
        limit: usize,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
    /// 受控交接包导出（接口 B）：导出安全命名 Artifact + handoff_manifest.json + SHA256SUMS.txt
    Handoff {
        /// 原始 PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 输出新交接目录路径（禁止位于抓包目录树内，禁止覆盖）
        #[arg(short = 'o', long)]
        out: PathBuf,
        /// 可选离线 IOC / Sigma / EVE 规则文件，用于将交叉命中写入交接清单
        #[arg(long = "rules", num_args = 1..=32)]
        rules: Vec<PathBuf>,
        /// 启用确定性脱敏导出
        #[arg(long)]
        redact: bool,
        /// 以 JSON 格式输出摘要
        #[arg(long)]
        json: bool,
    },
    /// 批量只读目录分诊（拒绝 symlink，按风险降序排名输出）
    TriageDir {
        /// 待扫描抓包目录路径（严格只读）
        dir: PathBuf,
        /// 递归扫描子目录（最大深度 16）
        #[arg(long)]
        recursive: bool,
        /// 最多分析文件数（默认 128，上限 1024）
        #[arg(long, default_value_t = futilewire_core::DEFAULT_TRIAGE_MAX_FILES)]
        max_files: usize,
        /// 单文件分析超时秒数（默认 60，上限 600）
        #[arg(long, default_value_t = futilewire_core::DEFAULT_TRIAGE_TIMEOUT_SECS)]
        timeout_per_file: u64,
        /// 可选离线 IOC / Sigma / EVE 规则文件
        #[arg(long = "rules", num_args = 1..=32)]
        rules: Vec<PathBuf>,
        /// 输出格式：text、md 或 json
        #[arg(long, default_value = "text", value_parser = ["text", "md", "json"])]
        format: String,
        /// 可选报告输出文件（禁止位于扫描目录树内，禁止覆盖）
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
    },
    /// 启动本地只读 stdio JSON-RPC 2.0 / MCP 服务（零写盘、有界输出、禁止外部命令执行）
    Mcp,
}

#[derive(Serialize)]
struct TriageNoiseSummary {
    rule_count: usize,
    http_total: usize,
    http_suppressed: usize,
    http_exempt: usize,
    ja3_total: usize,
    ja3_suppressed: usize,
    ja3_exempt: usize,
    exempt_samples: Vec<String>,
}

#[derive(Serialize)]
struct EnvReport {
    tshark_summary: String,
    tshark_available: bool,
    field_mappings: Vec<(String, Option<String>)>,
}

#[derive(Serialize)]
struct TriageReport {
    file: String,
    format: String,
    stats: CaptureStats,
    stream_count: usize,
    meta_entries: usize,
    packet_record_bytes: usize,
    tshark_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    noise_summary: Option<TriageNoiseSummary>,
}

#[derive(Serialize)]
struct FilterReport {
    engine: String,
    expr: String,
    match_count: usize,
    sample_frames: Vec<u32>,
}

fn ensure_output_outside_capture_tree(file: &Path, out: &Path) -> Result<(), String> {
    let target_dir = if out.is_dir() {
        out
    } else {
        out.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    };
    let inside = futilewire_core::extract::try_is_inside_capture_tree(file, target_dir)
        .map_err(|e| format!("无法校验导出路径边界（安全拒绝）：{e}"))?;
    if inside {
        return Err(
            "导出目录不能位于原抓包文件所在目录或其子目录内（禁止向抓包目录树写入文件）"
                .to_string(),
        );
    }
    Ok(())
}

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        meta.file_type().is_symlink() || (meta.file_attributes() & 0x0400) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn ensure_existing_ancestors_are_real_dirs(out: &Path) -> Result<(), String> {
    let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };
    for ancestor in parent.ancestors() {
        let norm = if ancestor.as_os_str().is_empty() {
            Path::new(".")
        } else {
            ancestor
        };
        match std::fs::symlink_metadata(norm) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                    return Err(format!(
                        "安全拒绝：输出路径祖先是符号链接、重解析点或非目录 {}",
                        norm.display()
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(format!("无法校验输出路径祖先 {}：{err}", norm.display()));
            }
        }
    }
    Ok(())
}

/// Write bytes exclusively to a new file outside the capture directory tree,
/// refusing symlinks/reparse points, directories, and existing regular/hard-linked files.
fn safe_write_new_file(capture: &Path, out: &Path, bytes: &[u8]) -> Result<(), String> {
    ensure_output_outside_capture_tree(capture, out)?;
    ensure_existing_ancestors_are_real_dirs(out)?;
    if let Ok(meta) = std::fs::symlink_metadata(out) {
        if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            return Err(format!(
                "安全拒绝：目标路径是符号链接、重解析点或非常规文件 {}",
                out.display()
            ));
        }
        return Err(format!(
            "安全拒绝：目标文件已存在（请指定新路径，防止覆盖证据）{}",
            out.display()
        ));
    }
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建导出目录失败：{e}"))?;
        ensure_existing_ancestors_are_real_dirs(out)?;
        ensure_output_outside_capture_tree(capture, out)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(out)
        .map_err(|e| format!("排他创建输出文件失败 {}：{e}", out.display()))?;
    use std::io::Write as _;
    if let Err(e) = f.write_all(bytes).and_then(|_| f.flush()) {
        drop(f);
        let _ = std::fs::remove_file(out);
        return Err(format!("写入文件失败 {}：{e}", out.display()));
    }
    Ok(())
}

fn reject_existing_output_file(out: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(out) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                Err(format!(
                    "安全拒绝：目标路径是符号链接、重解析点或非常规文件 {}",
                    out.display()
                ))
            } else {
                Err(format!(
                    "安全拒绝：目标文件已存在（请指定新路径，防止覆盖证据）{}",
                    out.display()
                ))
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("无法校验输出目标 {}：{err}", out.display())),
    }
}

fn create_sibling_temp_path(dest: &Path) -> Result<PathBuf, String> {
    static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let parent = dest.parent().filter(|p| !p.as_os_str().is_empty());
    for _ in 0..16 {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!(".futilewire_tmp.{}.{}.{}", std::process::id(), ts, seq);
        let candidate = match parent {
            Some(dir) => dir.join(&name),
            None => PathBuf::from(&name),
        };
        match std::fs::symlink_metadata(&candidate) {
            Ok(_) => continue,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(candidate),
            Err(err) => return Err(format!("无法校验临时输出路径：{err}")),
        }
    }
    Err("无法生成唯一的临时输出路径".to_string())
}

fn commit_temp_file_exclusive(tmp: &Path, dest: &Path) -> Result<(), String> {
    match std::fs::hard_link(tmp, dest) {
        Ok(()) => {
            let _ = std::fs::remove_file(tmp);
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Err(format!(
            "安全拒绝：目标文件已存在（请指定新路径，防止覆盖证据）{}",
            dest.display()
        )),
        Err(err) if err.kind() == std::io::ErrorKind::Unsupported => {
            if std::fs::symlink_metadata(dest).is_ok() {
                return Err(format!(
                    "安全拒绝：目标文件已存在（请指定新路径，防止覆盖证据）{}",
                    dest.display()
                ));
            }
            std::fs::rename(tmp, dest)
                .map_err(|e| format!("提交输出文件失败 {}：{e}", dest.display()))
        }
        Err(err) => Err(format!("提交输出文件失败 {}：{err}", dest.display())),
    }
}

const DEFAULT_DECODED_CLUE_REGEX: &str = r"(?i)(flag|ctf)\{[^}\r\n]{1,200}\}";

/// Default clue scan followed by decoded search (when `--decoded` is enabled), requesting
/// extra candidates so de-duplication by `matched` still fills up to `limit`.
pub(crate) fn search_default_clues_with_decoded(
    index: &futilewire_core::CaptureIndex,
    txns: &[futilewire_core::HttpTransaction],
    limit: usize,
) -> Vec<futilewire_core::ClueHit> {
    let mut base = find_default_clues(index, txns, limit);
    if limit == 0 || base.len() >= limit {
        return base;
    }
    let candidate_limit = limit
        .saturating_mul(2)
        .max(limit.saturating_add(base.len()));
    if let Ok(extra) = futilewire_core::search_clues_decoded(
        index,
        txns,
        DEFAULT_DECODED_CLUE_REGEX,
        candidate_limit,
    ) {
        for h in extra {
            if base.len() >= limit {
                break;
            }
            if !base.iter().any(|b| b.matched == h.matched) {
                base.push(h);
            }
        }
    }
    base.truncate(limit);
    base
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let custom_tshark = cli.tshark;

    match cli.command {
        Commands::Env { json } => {
            let bridge = TsharkBridge::detect(custom_tshark.as_deref());
            let mappings: Vec<(String, Option<String>)> = bridge
                .resolved_mappings()
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect();
            if json {
                let report = EnvReport {
                    tshark_summary: bridge.summary_line(),
                    tshark_available: bridge.is_available(),
                    field_mappings: mappings,
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!("{}", bridge.summary_line());
                if bridge.is_available() {
                    println!("动态字段映射：");
                    for (k, v) in mappings {
                        println!("  {k:<20} -> {}", v.as_deref().unwrap_or("（未找到）"));
                    }
                }
            }
        }
        Commands::Triage {
            file,
            noise_rules,
            json,
        } => {
            cmd_triage(&file, noise_rules.as_deref(), json)?;
        }
        Commands::Filter {
            file,
            expr,
            limit,
            json,
        } => {
            let index = index_capture(&file, &ReassemblyConfig::default(), |_| {})
                .map_err(|e| e.to_string())?;

            let (engine, frames): (&str, Vec<u32>) = match filter_packets(&index, &expr) {
                Ok(idxs) => ("rust-core", idxs.into_iter().map(|i| i + 1).collect()),
                Err(FilterError::NeedsTshark(field)) => {
                    let bridge = TsharkBridge::detect(custom_tshark.as_deref());
                    if !bridge.is_available() {
                        return Err(format!(
                            "字段 `{field}` 需要本机 tshark 支持，但{}",
                            bridge.summary_line()
                        ));
                    }
                    let matched: Vec<u32> = bridge
                        .filter_frame_numbers(&file, &expr)
                        .map_err(|e| e.to_string())?
                        .into_iter()
                        .filter(|&frame| frame != 0 && frame <= index.packets.len() as u32)
                        .collect();
                    ("tshark-fallback", matched)
                }
                Err(e) => return Err(e.to_string()),
            };

            let sample: Vec<u32> = frames.iter().copied().take(limit).collect();
            if json {
                let report = FilterReport {
                    engine: engine.to_string(),
                    expr,
                    match_count: frames.len(),
                    sample_frames: sample,
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!("过滤引擎：{engine} | 匹配：{} 包", frames.len());
                for frame_no in sample {
                    let idx = frame_no.saturating_sub(1) as usize;
                    let (src, dst) = index.packet_endpoints_fast(idx);
                    println!(
                        "  #{:<6} {:<9} {} -> {} | {}",
                        frame_no,
                        futilewire_core::sanitize_terminal_inline(index.packet_protocol_label(idx)),
                        futilewire_core::sanitize_terminal_inline(&src),
                        futilewire_core::sanitize_terminal_inline(&dst),
                        futilewire_core::sanitize_terminal_inline(&index.packet_summary(idx))
                    );
                }
            }
        }
        Commands::Extract {
            file,
            out,
            carve_polyglot,
            preserve_name,
            yara,
            yara_rules,
            json,
        } => {
            ensure_output_outside_capture_tree(&file, &out)?;
            let compiled_yara = if yara || yara_rules.is_some() {
                if !is_yara_enabled() {
                    return Err(
                        "当前二进制未启用 `yara` feature，请使用 `cargo build -p futilewire-cli --features yara` 编译"
                            .to_string(),
                    );
                }
                let src = if let Some(ref rp) = yara_rules {
                    load_yara_rules_file(rp).map_err(|e| e.to_string())?
                } else {
                    DEFAULT_YARA_RULES.to_string()
                };
                // Compile once and fail fast even if the capture yields 0 artifacts (M10-06).
                Some(compile_yara_rules(&src).map_err(|e| e.to_string())?)
            } else {
                None
            };

            let index = index_capture(&file, &ReassemblyConfig::default(), |_| {})
                .map_err(|e| e.to_string())?;
            let txns = extract_http_transactions(&index, 16 * 1024 * 1024);
            let mut artifacts = extract_artifacts(&index, &txns, 64 * 1024 * 1024);
            if carve_polyglot {
                let mut next_base = artifacts.iter().map(|a| a.id).max().unwrap_or(0) + 1;
                let mut carved = Vec::new();
                let mut rem_bytes = futilewire_core::MAX_CARVED_GLOBAL_BYTES;
                let mut rem_slots =
                    futilewire_core::MAX_EXTRACTED_ARTIFACTS.saturating_sub(artifacts.len());
                for a in &artifacts {
                    if rem_bytes == 0 || rem_slots == 0 {
                        break;
                    }
                    let children = futilewire_core::carve_polyglot_children_with_budget(
                        a,
                        next_base,
                        &mut rem_bytes,
                        &mut rem_slots,
                    );
                    next_base = next_base.saturating_add(children.len());
                    carved.extend(children);
                }
                artifacts.extend(carved);
            }

            let mut exported_paths: Vec<Option<PathBuf>> = Vec::new();
            let mut artifact_yara_hits: Vec<Option<Vec<YaraMatch>>> = Vec::new();
            let mut skipped_empty = 0usize;
            for a in &artifacts {
                if a.truncated && a.data.is_empty() {
                    skipped_empty += 1;
                    eprintln!(
                        "警告：工件 #{} ({}) 因内存预算未保留正文内容，已跳过导出",
                        a.id,
                        futilewire_core::sanitize_terminal_inline(&a.filename)
                    );
                    exported_paths.push(None);
                    artifact_yara_hits.push(compiled_yara.as_ref().map(|_| Vec::new()));
                    continue;
                }
                if preserve_name && futilewire_core::extract::is_dangerous_extension(&a.filename) {
                    eprintln!(
                        "警告：保留的文件名带有危险后缀，请勿直接执行：{}",
                        futilewire_core::sanitize_terminal_inline(&a.filename)
                    );
                }
                let path = export_artifact(a, &out, preserve_name).map_err(|e| e.to_string())?;
                if let Some(ref compiled) = compiled_yara {
                    let hits = scan_bytes_with_compiled(&a.data, compiled)
                        .map_err(|e| format!("YARA 扫描工件 #{} 失败：{e}", a.id))?;
                    if !hits.is_empty() && !json {
                        let names: Vec<_> = hits.iter().map(|h| h.rule.as_str()).collect();
                        eprintln!(
                            "YARA 命中：工件 #{} ({}) -> {}",
                            a.id,
                            futilewire_core::sanitize_terminal_inline(&a.filename),
                            futilewire_core::sanitize_terminal_inline(&names.join(", "))
                        );
                    }
                    artifact_yara_hits.push(Some(hits));
                } else {
                    artifact_yara_hits.push(None);
                }
                exported_paths.push(Some(path));
            }

            if json {
                #[derive(Serialize)]
                struct ExtractJsonItem<'a> {
                    #[serde(flatten)]
                    artifact: &'a ExtractedArtifact,
                    exported_path: Option<String>,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    skipped_reason: Option<&'static str>,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    yara_hits: Option<&'a [YaraMatch]>,
                }
                let items: Vec<ExtractJsonItem<'_>> = artifacts
                    .iter()
                    .zip(exported_paths.iter())
                    .zip(artifact_yara_hits.iter())
                    .map(|((a, exp), hits)| ExtractJsonItem {
                        artifact: a,
                        exported_path: exp.as_ref().map(|p| p.display().to_string()),
                        skipped_reason: if exp.is_none() {
                            Some("budget_content_not_retained")
                        } else {
                            None
                        },
                        yara_hits: hits.as_deref(),
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&items).map_err(|e| e.to_string())?
                );
            } else {
                let ok_count = exported_paths.iter().filter(|p| p.is_some()).count();
                let yara_total_hits: usize = artifact_yara_hits
                    .iter()
                    .filter_map(|h| h.as_ref())
                    .map(|v| v.len())
                    .sum();
                println!(
                    "共提取 {} 个文件，导出 {ok_count} 个至 {}{}{}：",
                    artifacts.len(),
                    futilewire_core::sanitize_terminal_inline(&out.display().to_string()),
                    if skipped_empty > 0 {
                        format!("（跳过 {skipped_empty} 个预算未保留正文的空制品）")
                    } else {
                        String::new()
                    },
                    if compiled_yara.is_some() {
                        format!("（YARA 命中 {yara_total_hits} 条）")
                    } else {
                        String::new()
                    }
                );
                for ((a, p), yhits) in artifacts
                    .iter()
                    .zip(exported_paths.iter())
                    .zip(artifact_yara_hits.iter())
                {
                    let ord = index
                        .proto_stream_ord_for(a.stream_id)
                        .unwrap_or(a.stream_id);
                    let dest_str = match p {
                        Some(path) => path
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .map(|s| futilewire_core::sanitize_terminal_inline(&s))
                            .unwrap_or_default(),
                        None => "[跳过：预算未保留正文]".to_string(),
                    };
                    let mime = if a.detected_mime.is_empty() {
                        "unknown".to_string()
                    } else {
                        futilewire_core::sanitize_terminal_inline(&a.detected_mime)
                    };
                    println!(
                        "  [#{:<2}] {:?} | 流 #{} | {} 字节{} | {} | 风险: {:?} -> {}",
                        a.id,
                        a.source,
                        ord,
                        a.size,
                        if a.truncated { " [截断]" } else { "" },
                        mime,
                        a.risks,
                        dest_str
                    );
                    if let Some(hits) = yhits
                        && !hits.is_empty()
                    {
                        let summary: Vec<String> = hits
                            .iter()
                            .map(|h| match &h.severity {
                                Some(s) => format!("{} ({s})", h.rule),
                                None => h.rule.clone(),
                            })
                            .collect();
                        println!(
                            "      YARA: {}",
                            futilewire_core::sanitize_terminal_inline(&summary.join(", "))
                        );
                    }
                }
            }
        }
        Commands::Search {
            file,
            regex,
            decoded,
            limit,
            json,
        } => {
            let index = index_capture(&file, &ReassemblyConfig::default(), |_| {})
                .map_err(|e| e.to_string())?;
            let txns = extract_http_transactions(&index, 16 * 1024 * 1024);
            let hits = match (regex, decoded) {
                (Some(pat), true) => {
                    futilewire_core::search::search_clues_decoded(&index, &txns, &pat, limit)
                        .map_err(|e| e.to_string())?
                }
                (Some(pat), false) => {
                    search_clues(&index, &txns, &pat, limit).map_err(|e| e.to_string())?
                }
                (None, true) => search_default_clues_with_decoded(&index, &txns, limit),
                (None, false) => find_default_clues(&index, &txns, limit),
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&hits).map_err(|e| e.to_string())?
                );
            } else {
                println!("命中 {} 条线索：", hits.len());
                for h in hits {
                    let stream_ord = h
                        .stream_id
                        .map(|sid| index.proto_stream_ord_for(sid).unwrap_or(sid));
                    println!(
                        "  [{:?}] {} | 流={:?} 帧={:?} | {}",
                        h.kind,
                        futilewire_core::sanitize_terminal_inline(&h.source),
                        stream_ord,
                        h.frame_number,
                        futilewire_core::sanitize_terminal_inline(&h.matched)
                    );
                }
            }
        }
        Commands::Storyline {
            file,
            format,
            with_m4,
            redact,
            out,
        } => {
            let index = index_capture(&file, &ReassemblyConfig::default(), |_| {})
                .map_err(|e| e.to_string())?;
            let txns = extract_http_transactions(&index, 16 * 1024 * 1024);
            let artifacts = extract_artifacts(&index, &txns, 32 * 1024 * 1024);
            let clues = find_default_clues(&index, &txns, 300);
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
                file.display().to_string(),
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
                let ics = analyze_ics(&index).map_err(|e| format!("ICS 分析失败：{e}"))?;
                let iov = analyze_iov(&index, None).map_err(|e| format!("IoV 分析失败：{e}"))?;
                extend_storyline_with_ics_iov(&mut report, &index, Some(&ics), Some(&iov));
                (Some(ar), Some(lr))
            } else {
                (None, None)
            };
            if redact {
                let mut r = Redactor::new();
                redact_storyline_report(
                    &mut report,
                    &file,
                    auth_report.as_ref(),
                    lan_report.as_ref(),
                    &mut r,
                );
            }
            let rendered = if format == "json" {
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            } else {
                render_storyline_markdown(&report)
            };
            if let Some(out) = out {
                safe_write_new_file(&file, &out, format!("{rendered}\n").as_bytes())?;
                println!(
                    "已写入攻击线报告：{}",
                    futilewire_core::sanitize_terminal_inline(&out.display().to_string())
                );
            } else {
                println!(
                    "{}",
                    futilewire_core::sanitize_terminal_text(&rendered, true)
                );
            }
        }
        Commands::Decode {
            input,
            chain,
            auto,
            max_depth,
            max_ratio,
            max_step_bytes,
            json,
        } => {
            use std::io::Read as _;
            const MAX_DECODE_STDIN_BYTES: u64 = 64 * 1024 * 1024;
            let bytes = if let Some(text) = input {
                text.into_bytes()
            } else {
                let mut buf = Vec::new();
                std::io::stdin()
                    .take(MAX_DECODE_STDIN_BYTES + 1)
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("读取标准输入失败：{e}"))?;
                if (buf.len() as u64) > MAX_DECODE_STDIN_BYTES {
                    return Err(format!(
                        "标准输入超过上限 {} MB，已拒绝读取",
                        MAX_DECODE_STDIN_BYTES / (1024 * 1024)
                    ));
                }
                while matches!(buf.last(), Some(b'\r' | b'\n')) {
                    buf.pop();
                }
                buf
            };
            let mut limits = DecodeLimits::default();
            if let Some(d) = max_depth {
                limits.max_depth = d.clamp(1, 32);
            }
            if let Some(r) = max_ratio {
                limits.max_expansion_ratio = r.clamp(1, 10_000);
            }
            if let Some(s) = max_step_bytes {
                limits.max_step_bytes = s.clamp(1024, 64 * 1024 * 1024);
            }
            let res = if let Some(spec) = chain
                && !auto
            {
                let mut ops = Vec::new();
                for part in spec.split(',') {
                    if !part.trim().is_empty() {
                        ops.push(DecodeOp::from_cli_name(part).map_err(|e| e.to_string())?);
                    }
                }
                if ops.is_empty() {
                    return Err("参数错误：--chain 未包含任何有效解码算子".to_string());
                }
                run_decode_chain(&bytes, &ops, &limits).map_err(|e| e.to_string())?
            } else {
                auto_decode(&bytes, &limits)
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
            } else {
                for s in &res.steps {
                    println!(
                        "  [{}] {} ({} -> {} B)",
                        s.step_index, s.op, s.input_len, s.output_len
                    );
                }
                if let Some(reason) = &res.stopped_reason {
                    println!(
                        "提示：{}",
                        futilewire_core::sanitize_terminal_inline(reason)
                    );
                }
                println!(
                    "{}",
                    futilewire_core::sanitize_terminal_text(&res.final_text, true)
                );
            }
        }
        Commands::WebAudit { file, limit, json } => {
            let index = index_capture(&file, &ReassemblyConfig::default(), |_| {})
                .map_err(|e| e.to_string())?;
            let txns = extract_http_transactions(&index, 16 * 1024 * 1024);
            let mut findings = audit_http_transactions(&txns, limit.saturating_add(1));
            let truncated = findings.len() > limit;
            findings.truncate(limit);
            if json {
                #[derive(Serialize)]
                struct WebAuditCliOutput<'a> {
                    file: String,
                    limit: usize,
                    truncated: bool,
                    findings: &'a [futilewire_core::WebFinding],
                }
                let out = WebAuditCliOutput {
                    file: file.display().to_string(),
                    limit,
                    truncated,
                    findings: &findings,
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Web 告警：显示 {} 条（limit={}，truncated={}）：",
                    findings.len(),
                    limit,
                    truncated
                );
                if truncated {
                    println!(
                        "提示：Web 告警数量超过 --limit {limit}，仅显示前 {} 条。",
                        findings.len()
                    );
                }
                for f in &findings {
                    let ord = index
                        .proto_stream_ord_for(f.stream_id)
                        .unwrap_or(f.stream_id);
                    let chain: Vec<String> = f
                        .decode_chain
                        .iter()
                        .map(|s| futilewire_core::sanitize_terminal_inline(s))
                        .collect();
                    println!(
                        "  [{}] {} | 流 #{} 帧 {:?} | {} | {} | 链={:?} | {}",
                        f.severity.label(),
                        f.category.label(),
                        ord,
                        f.frame_number,
                        futilewire_core::sanitize_terminal_inline(&f.location),
                        futilewire_core::sanitize_terminal_inline(&f.rule),
                        chain,
                        futilewire_core::sanitize_terminal_inline(&f.decoded_excerpt)
                    );
                }
            }
        }
        Commands::Ctf {
            file,
            mode,
            full,
            out,
            index: export_index,
            json,
        } => {
            cmd_ctf(file, mode, full, out, export_index, json)?;
        }
        Commands::Webshell {
            file,
            keys,
            key_file,
            auto_keys,
            no_defaults,
            tunnels_only,
            limit,
            json,
        } => {
            if keys.len() > MAX_WEBSHELL_KEYS {
                eprintln!(
                    "警告：自定义密钥数量 ({}) 超过上限 {MAX_WEBSHELL_KEYS}，仅使用前 {MAX_WEBSHELL_KEYS} 个",
                    keys.len()
                );
            }
            let mut extra_keys = Vec::new();
            let mut key_file_count = 0usize;
            if let Some(ref kf) = key_file {
                let loaded = load_webshell_key_file(kf).map_err(|e| e.to_string())?;
                key_file_count = loaded.len();
                extra_keys.extend(loaded);
            }
            let index = index_capture(&file, &ReassemblyConfig::default(), |_| {})
                .map_err(|e| e.to_string())?;
            let txns = extract_http_transactions(&index, 16 * 1024 * 1024);
            let mut auto_keys_count = 0usize;
            if auto_keys && !tunnels_only {
                let artifacts = extract_artifacts(&index, &txns, 32 * 1024 * 1024);
                let auto_extracted = extract_candidate_keys_from_artifacts(&artifacts);
                auto_keys_count = auto_extracted.len();
                extra_keys.extend(auto_extracted);
            }
            if key_file_count > 0 || auto_keys_count > 0 {
                eprintln!(
                    "已加载额外候选密钥：字典 {key_file_count} 条，上传包提取 {auto_keys_count} 条"
                );
            }
            let mut webshells = if tunnels_only {
                Vec::new()
            } else {
                let cfg = WebshellKeyConfig {
                    keys,
                    try_defaults: !no_defaults,
                    try_xor_fallback: true,
                };
                analyze_webshells_with_extra_keys(&txns, &cfg, &extra_keys, None)
            };
            let mut tunnels = analyze_proxy_tunnels(&index, &txns);
            let webshells_total = webshells.len();
            let tunnels_total = tunnels.len();
            let core_webshells_capped = webshells_total >= MAX_WEBSHELL_FINDINGS;
            let core_tunnels_capped = tunnels_total >= MAX_TUNNEL_FINDINGS;
            let core_streams_capped = index.streams.len() > MAX_TUNNEL_STREAMS;
            let truncated = webshells_total > limit || tunnels_total > limit;
            webshells.truncate(limit);
            tunnels.truncate(limit);
            if core_webshells_capped {
                eprintln!(
                    "提示：Webshell 命中达到核心上限阈值 {MAX_WEBSHELL_FINDINGS}（可能存在后续未扫描事务）"
                );
            }
            if core_tunnels_capped {
                eprintln!(
                    "提示：代理隧道命中达到核心上限阈值 {MAX_TUNNEL_FINDINGS}（可能存在后续未扫描记录）"
                );
            }
            if core_streams_capped {
                eprintln!(
                    "警告：总流数 ({}) 超过隧道扫描上限 {MAX_TUNNEL_STREAMS}，仅扫描前 {MAX_TUNNEL_STREAMS} 条流",
                    index.streams.len()
                );
            }
            if truncated {
                eprintln!(
                    "提示：按 --limit {limit} 截断输出（原始 Webshell={webshells_total}，隧道={tunnels_total}）"
                );
            }
            if json {
                let payload = serde_json::json!({
                    "webshells": webshells,
                    "tunnels": tunnels,
                    "webshells_total": webshells_total,
                    "tunnels_total": tunnels_total,
                    "truncated": truncated,
                    "core_webshells_capped": core_webshells_capped,
                    "core_tunnels_capped": core_tunnels_capped,
                    "core_streams_capped": core_streams_capped,
                    "key_file_count": key_file_count,
                    "auto_keys_count": auto_keys_count,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
                );
            } else {
                if !tunnels_only {
                    if webshells_total > webshells.len() {
                        println!(
                            "检测到 {webshells_total} 条 Webshell 记录（显示前 {} 条）：",
                            webshells.len()
                        );
                    } else {
                        println!("检测到 {} 条 Webshell 记录：", webshells.len());
                    }
                    for w in &webshells {
                        let key = w
                            .matched_key
                            .as_deref()
                            .map(futilewire_core::sanitize_terminal_inline)
                            .unwrap_or_else(|| "—".to_string());
                        println!(
                            "  [{} | {}] 流 #{} 帧 {:?} | {} {}{} | 加密={} 密钥={}",
                            w.confidence.label(),
                            futilewire_core::sanitize_terminal_inline(&w.variant),
                            w.stream_id,
                            w.frame_number,
                            futilewire_core::sanitize_terminal_inline(&w.method),
                            futilewire_core::sanitize_terminal_inline(&w.host),
                            futilewire_core::sanitize_terminal_inline(&w.path),
                            futilewire_core::sanitize_terminal_inline(&w.cipher),
                            key
                        );
                        if !w.indicators.is_empty() {
                            let indicators: Vec<String> = w
                                .indicators
                                .iter()
                                .map(|s| futilewire_core::sanitize_terminal_inline(s))
                                .collect();
                            println!("      证据：{}", indicators.join("；"));
                        }
                        if let Some(ref dr) = w.decrypted_request {
                            let s: String = dr.chars().take(180).collect();
                            println!(
                                "      解密请求：{}",
                                futilewire_core::sanitize_terminal_inline(&s)
                            );
                        }
                        if let Some(ref ds) = w.decrypted_response {
                            let s: String = ds.chars().take(180).collect();
                            println!(
                                "      解密响应：{}",
                                futilewire_core::sanitize_terminal_inline(&s)
                            );
                        }
                    }
                }
                if tunnels_total > tunnels.len() {
                    println!(
                        "检测到 {tunnels_total} 条代理隧道记录（显示前 {} 条）：",
                        tunnels.len()
                    );
                } else {
                    println!("检测到 {} 条代理隧道记录：", tunnels.len());
                }
                for tn in &tunnels {
                    println!(
                        "  [{} | {}] 流 #{} 帧 {:?} | {}",
                        tn.confidence.label(),
                        tn.kind.label(),
                        tn.stream_id,
                        tn.frame_number,
                        futilewire_core::sanitize_terminal_inline(&tn.endpoint)
                    );
                    if !tn.indicators.is_empty() {
                        let indicators: Vec<String> = tn
                            .indicators
                            .iter()
                            .map(|s| futilewire_core::sanitize_terminal_inline(s))
                            .collect();
                        println!("      证据：{}", indicators.join("；"));
                    }
                }
            }
        }
        Commands::Intel {
            file,
            beacons_only,
            limit,
            json,
        } => {
            let index = index_capture(&file, &ReassemblyConfig::default(), |_| {})
                .map_err(|e| e.to_string())?;
            let txns = extract_http_transactions(&index, 16 * 1024 * 1024);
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
            let mut intel = analyze_intel(
                &index,
                &txns,
                &web_findings,
                &webshell_findings,
                &tunnel_findings,
                &sql_blinds,
                &dns_coverts,
                &icmp_coverts,
            );
            let mut truncated = intel.beacons.len() > limit || intel.beacons_truncated;
            intel.beacons.truncate(limit);
            if !beacons_only {
                truncated |= intel.endpoints.len() > limit
                    || intel.endpoints_truncated
                    || intel.scans.len() > limit
                    || intel.scans_truncated
                    || intel.long_conns.len() > limit
                    || intel.long_conns_truncated
                    || intel.rare_snis.len() > limit
                    || intel.rare_snis_truncated
                    || intel.port_mismatches.len() > limit
                    || intel.port_mismatches_truncated;
                intel.endpoints.truncate(limit);
                intel.scans.truncate(limit);
                intel.long_conns.truncate(limit);
                intel.rare_snis.truncate(limit);
                intel.port_mismatches.truncate(limit);
            } else {
                intel.endpoints.clear();
                intel.total_endpoints = 0;
                intel.endpoints_truncated = false;
                intel.scans.clear();
                intel.total_scans = 0;
                intel.scans_truncated = false;
                intel.long_conns.clear();
                intel.total_long_conns = 0;
                intel.long_conns_truncated = false;
                intel.rare_snis.clear();
                intel.total_rare_snis = 0;
                intel.rare_snis_truncated = false;
                intel.port_mismatches.clear();
                intel.total_port_mismatches = 0;
                intel.port_mismatches_truncated = false;
            }
            if json {
                #[derive(Serialize)]
                struct IntelCliOutput<'a> {
                    limit: usize,
                    beacons_only: bool,
                    truncated: bool,
                    #[serde(flatten)]
                    report: &'a IntelReport,
                }
                let out = IntelCliOutput {
                    limit,
                    beacons_only,
                    truncated,
                    report: &intel,
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
                );
            } else {
                for note in intel.degradation_notes() {
                    println!("提示：{}", futilewire_core::sanitize_terminal_inline(&note));
                }
                if !beacons_only {
                    println!(
                        "高风险端点 ({}/{})：",
                        intel.endpoints.len(),
                        intel.total_endpoints
                    );
                    for ep in &intel.endpoints {
                        let reasons: Vec<String> = ep
                            .reasons
                            .iter()
                            .map(|r| futilewire_core::sanitize_terminal_inline(r))
                            .collect();
                        println!(
                            "  [{} | {:>3}] {} | ↑{} ↓{} ({:.1}x) | 告警={} | {}",
                            ep.risk_level.label(),
                            ep.risk_score,
                            futilewire_core::sanitize_terminal_inline(&ep.ip),
                            ep.bytes_sent,
                            ep.bytes_recv,
                            ep.upload_download_ratio,
                            ep.alerts.total(),
                            reasons.join("；")
                        );
                    }
                }
                println!(
                    "心跳周期候选 ({}/{})：",
                    intel.beacons.len(),
                    intel.total_beacons
                );
                for b in &intel.beacons {
                    println!(
                        "  [{} | {:.2}] {} -> {}:{} ({}) | {} | 间隔={:.2}s 抖动={:.3} 样本={} ({}){}",
                        b.severity.label(),
                        b.score,
                        futilewire_core::sanitize_terminal_inline(&b.src_ip),
                        futilewire_core::sanitize_terminal_inline(&b.dst_ip),
                        b.dst_port,
                        futilewire_core::sanitize_terminal_inline(&b.proto),
                        b.bucket.label(),
                        b.median_interval_ms / 1000.0,
                        b.jitter_ratio,
                        b.sample_count,
                        futilewire_core::sanitize_terminal_inline(&b.source),
                        b.note
                            .as_deref()
                            .map(|n| format!(" | {}", futilewire_core::sanitize_terminal_inline(n)))
                            .unwrap_or_default()
                    );
                }
                if !beacons_only {
                    println!(
                        "扫描 ({}/{}) 长连接 ({}/{}) 稀有SNI ({}/{}) 端口错配 ({}/{})",
                        intel.scans.len(),
                        intel.total_scans,
                        intel.long_conns.len(),
                        intel.total_long_conns,
                        intel.rare_snis.len(),
                        intel.total_rare_snis,
                        intel.port_mismatches.len(),
                        intel.total_port_mismatches
                    );
                    for sc in &intel.scans {
                        println!(
                            "  [扫描 | {}] {} {} -> {} ({} 项, 包 #{})",
                            sc.severity.label(),
                            futilewire_core::sanitize_terminal_inline(&sc.kind),
                            futilewire_core::sanitize_terminal_inline(&sc.src_ip),
                            futilewire_core::sanitize_terminal_inline(&sc.target),
                            sc.distinct_count,
                            sc.first_frame
                        );
                    }
                    for pm in &intel.port_mismatches {
                        println!(
                            "  [错配 | {}] {} ({}, 包 #{})",
                            futilewire_core::sanitize_terminal_inline(&pm.detected_proto),
                            futilewire_core::sanitize_terminal_inline(&pm.endpoint),
                            futilewire_core::sanitize_terminal_inline(&pm.reason),
                            pm.first_frame
                        );
                    }
                    for lc in &intel.long_conns {
                        println!(
                            "  [长连接] {:.1}s {} ({}, {} B, {} 包, 包 #{})",
                            lc.duration_ms as f64 / 1000.0,
                            futilewire_core::sanitize_terminal_inline(&lc.endpoint),
                            futilewire_core::sanitize_terminal_inline(&lc.proto),
                            lc.total_bytes,
                            lc.packet_count,
                            lc.first_frame
                        );
                    }
                    for s in &intel.rare_snis {
                        println!(
                            "  [稀有SNI] {} ({} 次) {} -> {}:{} | {} (包 #{})",
                            futilewire_core::sanitize_terminal_inline(&s.sni),
                            s.count,
                            futilewire_core::sanitize_terminal_inline(&s.src_ip),
                            futilewire_core::sanitize_terminal_inline(&s.dst_ip),
                            s.dst_port,
                            futilewire_core::sanitize_terminal_inline(&s.reason),
                            s.frame_number
                        );
                    }
                }
            }
        }
        Commands::Wireless {
            file,
            mode,
            export_hc22000,
            extract_obex,
            preserve_name,
            wpa_pwds,
            decrypted_out,
            tshark_enrich,
            json,
        } => {
            cmd_wireless(
                custom_tshark,
                file,
                mode,
                export_hc22000,
                extract_obex,
                preserve_name,
                wpa_pwds,
                decrypted_out,
                tshark_enrich,
                json,
            )?;
        }
        Commands::Tls {
            file,
            keylog,
            tshark_decrypt,
            follow_stream,
            limit,
            json,
        } => {
            if follow_stream.is_some() && !tshark_decrypt && keylog.is_none() {
                return Err(
                    "参数冲突：--follow-stream 需要配合 --tshark-decrypt 或 --keylog 使用"
                        .to_string(),
                );
            }
            let index = index_capture(&file, &ReassemblyConfig::default(), |_| {})
                .map_err(|e| e.to_string())?;
            let mut summary: TlsSummary = analyze_tls_summary(&index);
            let mut warnings: Vec<String> = Vec::new();
            let mut decrypt_report: Option<TlsDecryptReport> = None;

            let should_invoke_tshark = keylog.is_some()
                || (tshark_decrypt && (summary.tls_dsb_count > 0 || follow_stream.is_some()));

            if should_invoke_tshark {
                let bridge = TsharkBridge::detect(custom_tshark.as_deref());
                let rep = bridge
                    .decrypt_tls_summary(
                        &file,
                        keylog.as_deref(),
                        summary.pcapng_dsb_count,
                        summary.tls_dsb_count,
                        follow_stream,
                        limit,
                    )
                    .map_err(|e| e.to_string())?;
                warnings.extend(rep.warnings.iter().cloned());
                decrypt_report = Some(rep);
            } else if tshark_decrypt {
                warnings.push(
                    "未检测到 PCAPNG TLS DSB（TLSK）且未提供 --keylog，已跳过 tshark 解密回灌。"
                        .to_string(),
                );
            }

            let ja3_total = summary.ja3_top.len();
            let ja3s_total = summary.ja3s_top.len();
            let sni_total = summary.sni_top.len();
            let alpn_total = summary.alpn_top.len();
            let version_total = summary.version_top.len();
            let display_truncated = summary.truncated
                || ja3_total > limit
                || ja3s_total > limit
                || sni_total > limit
                || alpn_total > limit
                || version_total > limit;
            summary.ja3_top.truncate(limit);
            summary.ja3s_top.truncate(limit);
            summary.sni_top.truncate(limit);
            summary.alpn_top.truncate(limit);
            summary.version_top.truncate(limit);

            if json {
                #[derive(Serialize)]
                struct TlsCliOutput<'a> {
                    file: String,
                    limit: usize,
                    truncated: bool,
                    ja3_total: usize,
                    ja3s_total: usize,
                    sni_total: usize,
                    alpn_total: usize,
                    version_total: usize,
                    summary: &'a TlsSummary,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    tshark_decrypt: Option<&'a TlsDecryptReport>,
                    warnings: &'a [String],
                }
                let out = TlsCliOutput {
                    file: file.display().to_string(),
                    limit,
                    truncated: display_truncated,
                    ja3_total,
                    ja3s_total,
                    sni_total,
                    alpn_total,
                    version_total,
                    summary: &summary,
                    tshark_decrypt: decrypt_report.as_ref(),
                    warnings: &warnings,
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "TLS 汇总：TLS包={} | ClientHello={} | ServerHello={} | PCAPNG DSB={} (TLSK={})",
                    summary.tls_packets,
                    summary.client_hello_count,
                    summary.server_hello_count,
                    summary.pcapng_dsb_count,
                    summary.tls_dsb_count
                );
                if display_truncated {
                    println!("提示：部分统计结果已按上限或 --limit {limit} 截断。");
                }
                println!("JA3 指纹（显示 {}/{ja3_total}）：", summary.ja3_top.len());
                for row in &summary.ja3_top {
                    let sni = row
                        .sample_sni
                        .as_deref()
                        .map(futilewire_core::sanitize_terminal_inline)
                        .unwrap_or_default();
                    println!(
                        "  {} | 次数={} | 首帧=#{} | SNI={}",
                        futilewire_core::sanitize_terminal_inline(&row.value),
                        row.count,
                        row.first_frame,
                        if sni.is_empty() { "—" } else { &sni }
                    );
                }
                println!(
                    "JA3S 指纹（显示 {}/{ja3s_total}）：",
                    summary.ja3s_top.len()
                );
                for row in &summary.ja3s_top {
                    println!(
                        "  {} | 次数={} | 首帧=#{}",
                        futilewire_core::sanitize_terminal_inline(&row.value),
                        row.count,
                        row.first_frame
                    );
                }
                if !summary.sni_top.is_empty() {
                    println!("SNI（显示 {}/{sni_total}）：", summary.sni_top.len());
                    for row in &summary.sni_top {
                        println!(
                            "  {} | 次数={} | 首帧=#{}",
                            futilewire_core::sanitize_terminal_inline(&row.value),
                            row.count,
                            row.first_frame
                        );
                    }
                }
                if !summary.alpn_top.is_empty() {
                    println!("ALPN（显示 {}/{alpn_total}）：", summary.alpn_top.len());
                    for row in &summary.alpn_top {
                        println!(
                            "  {} | 次数={}",
                            futilewire_core::sanitize_terminal_inline(&row.value),
                            row.count
                        );
                    }
                }
                for n in &summary.notes {
                    println!("  [说明] {}", futilewire_core::sanitize_terminal_inline(n));
                }
                if let Some(ref rep) = decrypt_report {
                    println!(
                        "tshark 解密回灌：可用={} | 版本={} | keylog={} | DSB={} | TLS元数据={} | 解密HTTP={}",
                        rep.tshark_available,
                        futilewire_core::sanitize_terminal_inline(
                            rep.tshark_version.as_deref().unwrap_or("—")
                        ),
                        rep.used_keylog,
                        rep.detected_dsb,
                        rep.tls_metadata.len(),
                        rep.decrypted_http_rows.len()
                    );
                    if rep.metadata_truncated || rep.http_truncated || rep.preview_truncated {
                        println!("  [提示] tshark 解密输出已触发条数或字节上限截断。");
                    }
                    for row in &rep.decrypted_http_rows {
                        println!("{}", format_decrypted_http_row_line(row));
                    }
                    if let Some(ref preview) = rep.stream_preview {
                        println!("--- TLS 流明文预览 ---");
                        println!("{}", futilewire_core::sanitize_terminal_text(preview, true));
                    }
                }
                for w in &warnings {
                    println!("  [警告] {}", futilewire_core::sanitize_terminal_inline(w));
                }
            }
        }
        Commands::ExportPcap {
            file,
            out,
            filter,
            frames,
            limit,
            json,
        } => {
            ensure_output_outside_capture_tree(&file, &out)?;
            let index = index_capture(&file, &ReassemblyConfig::default(), |_| {})
                .map_err(|e| e.to_string())?;
            let report = if let Some(ref spec) = frames {
                let ranges = parse_frame_ranges(spec).map_err(|e| e.to_string())?;
                export_subpcap_by_ranges(&index, &file, &ranges, &out, limit, None)
                    .map_err(|e| e.to_string())?
            } else if let Some(ref expr) = filter {
                match filter_packets(&index, expr) {
                    Ok(idxs) => export_subpcap_by_indices(&index, &file, &idxs, &out, limit, None)
                        .map_err(|e| e.to_string())?,
                    Err(FilterError::NeedsTshark(field)) => {
                        let bridge = TsharkBridge::detect(custom_tshark.as_deref());
                        if !bridge.is_available() {
                            return Err(format!(
                                "字段 `{field}` 需要本机 tshark 支持，但{}",
                                bridge.summary_line()
                            ));
                        }
                        let idxs: Vec<u32> = bridge
                            .filter_frame_numbers(&file, expr)
                            .map_err(|e| e.to_string())?
                            .into_iter()
                            .filter_map(|f| f.checked_sub(1))
                            .filter(|&idx| (idx as usize) < index.packets.len())
                            .collect();
                        export_subpcap_by_indices(&index, &file, &idxs, &out, limit, None)
                            .map_err(|e| e.to_string())?
                    }
                    Err(e) => return Err(e.to_string()),
                }
            } else {
                export_subpcap_all(&index, &file, &out, limit, None).map_err(|e| e.to_string())?
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "已导出子抓包：{}（格式={:?}，写入 {} 包，跳过 {} 包{}）",
                    futilewire_core::sanitize_terminal_inline(
                        &report.output_path.display().to_string()
                    ),
                    report.source_format,
                    report.written_packets,
                    report.skipped_packets,
                    if report.dsb_omitted {
                        "，已剔除 DSB 密钥块"
                    } else {
                        ""
                    }
                );
            }
        }
        Commands::Evidence {
            file,
            out,
            filter,
            redact,
            redact_config,
            json,
        } => {
            if futilewire_core::extract::try_is_inside_capture_tree(&file, &out)
                .map_err(|e| format!("无法校验输出目录边界（安全拒绝）：{e}"))?
            {
                return Err(
                    "证据包目录不能位于原抓包文件所在目录或其子目录内（禁止向抓包目录树写入文件）"
                        .to_string(),
                );
            }
            let loaded_redaction_cfg = if let Some(ref cfg_path) = redact_config {
                Some(load_redaction_config_file(cfg_path).map_err(|e| e.to_string())?)
            } else {
                None
            };
            let effective_redact = redact || loaded_redaction_cfg.is_some();
            let index = index_capture(&file, &ReassemblyConfig::default(), |_| {})
                .map_err(|e| e.to_string())?;
            let diagnostics: Vec<String> = Vec::new();
            let matched_frames: Option<std::collections::HashSet<u32>> =
                if let Some(ref expr) = filter {
                    match filter_packets(&index, expr) {
                        Ok(idxs) => Some(idxs.into_iter().map(|i| i.saturating_add(1)).collect()),
                        Err(FilterError::NeedsTshark(field)) => {
                            let bridge = TsharkBridge::detect(custom_tshark.as_deref());
                            if !bridge.is_available() {
                                return Err(format!(
                                    "字段 `{field}` 需要本机 tshark 支持，但{}",
                                    bridge.summary_line()
                                ));
                            }
                            let frames = bridge
                                .filter_frame_numbers(&file, expr)
                                .map_err(|e| e.to_string())?
                                .into_iter()
                                .filter(|&frame| frame != 0 && frame <= index.packets.len() as u32)
                                .collect();
                            Some(frames)
                        }
                        Err(e) => return Err(e.to_string()),
                    }
                } else {
                    None
                };
            let matched_packets = matched_frames.as_ref().map(std::collections::HashSet::len);
            if filter.is_some() {
                eprintln!(
                    "[提示] --filter 已按派生作用域 derived_matched_frames_and_streams 过滤证据包告警/攻击线/Artifact/端点（matched_packets={}）。",
                    matched_packets.unwrap_or(0)
                );
            }
            let txns = extract_http_transactions(&index, 16 * 1024 * 1024);
            let artifacts = extract_artifacts(&index, &txns, 32 * 1024 * 1024);
            let clues = find_default_clues(&index, &txns, 300);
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
            let tls_summary = analyze_tls_summary(&index);
            let auth_report = analyze_auth_lateral(&index, &txns, None);
            let lan_report = analyze_lan_anomalies(&index, None);
            let mut storyline = build_storyline(
                file.display().to_string(),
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
            extend_storyline_with_m4(&mut storyline, &auth_report, &lan_report);
            let input = EvidenceInput {
                capture_path: &file,
                index: &index,
                filter_expr: filter.as_deref(),
                matched_packets,
                matched_frames: matched_frames.as_ref(),
                storyline: &storyline,
                intel: &intel,
                web_findings: &web_findings,
                webshell_findings: &webshell_findings,
                tunnel_findings: &tunnel_findings,
                artifacts: &artifacts,
                tls_summary: &tls_summary,
                auth_lateral: Some(&auth_report),
                lan_anomaly: Some(&lan_report),
                diagnostics: &diagnostics,
            };
            let opts = EvidenceBundleOptions {
                redact: effective_redact,
                redaction_config: loaded_redaction_cfg,
                ..EvidenceBundleOptions::default()
            };
            let report = export_evidence_bundle(&input, &out, &opts).map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "已生成离线证据包：{}（{} 个文件，脱敏={}，替换 {} 处）",
                    futilewire_core::sanitize_terminal_inline(
                        &report.out_dir.display().to_string()
                    ),
                    report.files.len(),
                    report.redacted,
                    report.redaction_count
                );
                for f in &report.files {
                    println!("  - {}", futilewire_core::sanitize_terminal_inline(f));
                }
            }
        }
        Commands::Auth {
            file,
            tshark_enrich,
            limit,
            json,
        } => {
            let index = index_capture(&file, &ReassemblyConfig::default(), |_| {})
                .map_err(|e| e.to_string())?;
            let txns = extract_http_transactions(&index, 16 * 1024 * 1024);
            let mut report: AuthLateralReport = analyze_auth_lateral(&index, &txns, None);
            let display_truncated = report.events_truncated
                || report.groups_truncated
                || report.lateral_truncated
                || report.events.len() > limit
                || report.groups.len() > limit
                || report.lateral_hints.len() > limit;
            report.events.truncate(limit);
            report.groups.truncate(limit);
            report.lateral_hints.truncate(limit);

            let enrich_report: Option<LateralEnrichReport> = if tshark_enrich {
                let bridge = TsharkBridge::detect(custom_tshark.as_deref());
                Some(bridge.enrich_lateral_metadata(&file, limit, None)?)
            } else {
                None
            };
            let display_truncated =
                display_truncated || enrich_report.as_ref().is_some_and(|r| r.truncated);

            if json {
                #[derive(Serialize)]
                struct AuthCliOutput<'a> {
                    file: String,
                    limit: usize,
                    truncated: bool,
                    report: &'a AuthLateralReport,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    tshark_enrich: Option<&'a LateralEnrichReport>,
                }
                let out = AuthCliOutput {
                    file: file.display().to_string(),
                    limit,
                    truncated: display_truncated,
                    report: &report,
                    tshark_enrich: enrich_report.as_ref(),
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
                );
            } else {
                let brute = report
                    .groups
                    .iter()
                    .filter(|g| g.is_bruteforce || g.compromised_suspected)
                    .count();
                println!(
                    "认证分析：事件={} | 聚合组={}（爆破/疑失陷 {}） | 横向线索={}",
                    report.total_events,
                    report.total_groups,
                    brute,
                    report.lateral_hints.len()
                );
                for g in &report.groups {
                    let flag = if g.compromised_suspected {
                        " [疑失陷]"
                    } else if g.is_bruteforce {
                        " [爆破]"
                    } else {
                        ""
                    };
                    println!(
                        "  [{}] {} -> {}:{} user={} | 尝试={} 失败={} 成功={}{flag}",
                        futilewire_core::sanitize_terminal_inline(&g.protocol),
                        futilewire_core::sanitize_terminal_inline(&g.src_ip),
                        futilewire_core::sanitize_terminal_inline(&g.dst_ip),
                        g.dst_port,
                        futilewire_core::sanitize_terminal_inline(&g.username),
                        g.attempts,
                        g.failures,
                        g.successes
                    );
                }
                for h in &report.lateral_hints {
                    println!(
                        "  [横向] {} -> {} 台内网主机 端口={:?}",
                        futilewire_core::sanitize_terminal_inline(&h.src_ip),
                        h.distinct_target_count,
                        h.ports
                    );
                }
                if let Some(ref er) = enrich_report {
                    println!(
                        "  [tshark] 可用={} NTLM={} Kerberos={} SMB2={} HTTP2/QUIC={}",
                        er.tshark_available,
                        er.ntlm_rows.len(),
                        er.kerberos_rows.len(),
                        er.smb2_rows.len(),
                        er.http2_quic_rows.len()
                    );
                    for w in &er.warnings {
                        println!("  [警告] {}", futilewire_core::sanitize_terminal_inline(w));
                    }
                }
                for n in &report.notes {
                    println!("  [说明] {}", futilewire_core::sanitize_terminal_inline(n));
                }
            }
        }
        Commands::Lan { file, limit, json } => {
            let index = index_capture(&file, &ReassemblyConfig::default(), |_| {})
                .map_err(|e| e.to_string())?;
            let mut report: LanAnomalyReport = analyze_lan_anomalies(&index, None);
            let display_truncated = report.truncated
                || report.arp_truncated
                || report.dhcp_truncated
                || report.dhcpv6_truncated
                || report.icmp_truncated
                || report.icmpv6_truncated
                || report.arp_anomalies.len() > limit
                || report.dhcp_servers.len() > limit
                || report.dhcpv6_servers.len() > limit
                || report.icmp_redirects.len() > limit
                || report.icmpv6_redirects.len() > limit;
            report.arp_anomalies.truncate(limit);
            report.dhcp_servers.truncate(limit);
            report.dhcpv6_servers.truncate(limit);
            report.icmp_redirects.truncate(limit);
            report.icmpv6_redirects.truncate(limit);

            if json {
                #[derive(Serialize)]
                struct LanCliOutput<'a> {
                    file: String,
                    limit: usize,
                    truncated: bool,
                    report: &'a LanAnomalyReport,
                }
                let out = LanCliOutput {
                    file: file.display().to_string(),
                    limit,
                    truncated: display_truncated,
                    report: &report,
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
                );
            } else {
                if display_truncated {
                    println!("提示：LAN 异常结果已按上限或 --limit {limit} 截断。");
                }
                println!(
                    "内网 L2–L3 异常：ARP异常={}（跟踪IP {}） | DHCP服务器={}（伪造预警={}） | DHCPv6服务器={}（伪造预警={}） | ICMP重定向={} | ICMPv6重定向={}",
                    report.arp_spoof_count,
                    report.arp_ips_tracked,
                    report.dhcp_servers.len(),
                    report.rogue_dhcp_suspected,
                    report.dhcpv6_servers.len(),
                    report.rogue_dhcpv6_suspected,
                    report.icmp_redirects.len(),
                    report.icmpv6_redirects.len()
                );
                for a in &report.arp_anomalies {
                    println!(
                        "  [ARP] {}{} MAC=[{}] 变更={} 无故={} 帧=#{}-#{}",
                        futilewire_core::sanitize_terminal_inline(&a.ip),
                        if a.is_gateway_hint { " (网关)" } else { "" },
                        futilewire_core::sanitize_terminal_inline(&a.macs.join(", ")),
                        a.mac_changes,
                        a.gratuitous_count,
                        a.first_frame,
                        a.last_frame
                    );
                }
                for d in &report.dhcp_servers {
                    println!(
                        "  [DHCP] {} ({}) OFFER={} ACK={} 网关=[{}]",
                        futilewire_core::sanitize_terminal_inline(&d.server_ip),
                        futilewire_core::sanitize_terminal_inline(&d.server_mac),
                        d.offer_count,
                        d.ack_count,
                        futilewire_core::sanitize_terminal_inline(&d.router_ips.join(", "))
                    );
                }
                for d in &report.dhcpv6_servers {
                    let duid = futilewire_core::sanitize_terminal_inline(
                        d.server_duid_hex.as_deref().unwrap_or("—"),
                    );
                    println!(
                        "  [DHCPv6] {} ({}) DUID={} ADVERTISE={} REPLY={} 帧=#{}-#{}",
                        futilewire_core::sanitize_terminal_inline(&d.server_ip),
                        futilewire_core::sanitize_terminal_inline(&d.server_mac),
                        duid,
                        d.advertise_count,
                        d.reply_count,
                        d.first_frame,
                        d.last_frame
                    );
                }
                for r in &report.icmp_redirects {
                    println!(
                        "  [ICMP Redirect] code={} {} -> {} 网关={} 内层={} 次数={}",
                        r.code,
                        futilewire_core::sanitize_terminal_inline(&r.src_ip),
                        futilewire_core::sanitize_terminal_inline(&r.dst_ip),
                        futilewire_core::sanitize_terminal_inline(&r.gateway_ip),
                        futilewire_core::sanitize_terminal_inline(
                            r.inner_dst_ip.as_deref().unwrap_or("—")
                        ),
                        r.count
                    );
                }
                for r in &report.icmpv6_redirects {
                    println!(
                        "  [ICMPv6 Redirect] {} -> {} 目标={} 重定向到={} 次数={} 帧=#{}-#{}",
                        futilewire_core::sanitize_terminal_inline(&r.src_ip),
                        futilewire_core::sanitize_terminal_inline(&r.dst_ip),
                        futilewire_core::sanitize_terminal_inline(&r.target_ip),
                        futilewire_core::sanitize_terminal_inline(&r.redirect_dst_ip),
                        r.count,
                        r.first_frame,
                        r.last_frame
                    );
                }
                for n in &report.notes {
                    println!("  [说明] {}", futilewire_core::sanitize_terminal_inline(n));
                }
            }
        }
        Commands::Ics {
            file,
            limit,
            out,
            json,
        } => {
            cmd_ics(&file, limit, out.as_deref(), json)?;
        }
        Commands::Iov {
            file,
            dbc,
            limit,
            out,
            json,
        } => {
            cmd_iov(&file, dbc.as_deref(), limit, out.as_deref(), json)?;
        }
        Commands::Websocket { file, limit, json } => {
            cmd_websocket(&file, limit, json)?;
        }
        Commands::Mail { file, limit, json } => {
            cmd_mail(&file, limit, json)?;
        }
        Commands::Dns { file, limit, json } => {
            cmd_dns(&file, limit, json)?;
        }
        Commands::DiffPcap {
            baseline,
            target,
            limit,
            json,
        } => {
            cmd_diff_pcap(&baseline, &target, limit, json)?;
        }
        Commands::MergePcap {
            files,
            out,
            offsets,
            json,
        } => {
            cmd_merge_pcap(&files, &out, &offsets, json)?;
        }
        Commands::Ioc {
            file,
            rules,
            limit,
            json,
        } => {
            cmd_ioc(&file, &rules, limit, json)?;
        }
        Commands::Handoff {
            file,
            out,
            rules,
            redact,
            json,
        } => {
            cmd_handoff(&file, &out, &rules, redact, json)?;
        }
        Commands::TriageDir {
            dir,
            recursive,
            max_files,
            timeout_per_file,
            rules,
            format,
            out,
        } => {
            cmd_triage_dir(
                &dir,
                recursive,
                max_files,
                timeout_per_file,
                &rules,
                &format,
                out.as_deref(),
            )?;
        }
        Commands::Mcp => {
            mcp::run_mcp_stdio()?;
        }
    }

    Ok(())
}

#[inline(never)]
fn cmd_ioc(file: &Path, rule_paths: &[PathBuf], limit: usize, json: bool) -> Result<(), String> {
    let rules = futilewire_core::load_ioc_rule_files(rule_paths).map_err(|e| e.to_string())?;
    let index =
        index_capture(file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
    let txns = extract_http_transactions(&index, 16 * 1024 * 1024);
    let artifacts = extract_artifacts(&index, &txns, 32 * 1024 * 1024);
    let tls_summary = analyze_tls_summary(&index);
    let dns_deep = analyze_dns_deep(&index, &txns);
    let mut report = futilewire_core::match_ioc_rules_cancellable(
        &rules,
        &index,
        &txns,
        &artifacts,
        &tls_summary,
        Some(&dns_deep),
        None,
    );
    let display_truncated = report.truncated || report.matches.len() > limit;
    report.matches.truncate(limit);
    report.truncated = display_truncated;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!(
        "离线规则与 IOC 匹配（接口 A）：加载规则文件 {} 个（IOC {} / EVE {} / Sigma {}） | 总命中 {} 条（显示 {} 条）{}",
        report.loaded_files.len(),
        report.total_ioc_entries,
        report.total_eve_alerts,
        report.total_sigma_rules,
        report.total_matches,
        report.matches.len(),
        if report.truncated { " [已截断]" } else { "" }
    );
    if !report.matched_endpoints.is_empty() {
        println!(
            "  关联端点 ({})：{}",
            report.matched_endpoints.len(),
            report
                .matched_endpoints
                .iter()
                .take(20)
                .map(|s| futilewire_core::sanitize_terminal_inline(s))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if !report.matched_artifact_sha256s.is_empty() {
        println!(
            "  关联提取产物 SHA-256 ({})：{}",
            report.matched_artifact_sha256s.len(),
            report
                .matched_artifact_sha256s
                .iter()
                .take(10)
                .map(|s| &s[..s.len().min(16)])
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    for m in &report.matches {
        let loc = match (m.frame_number, m.stream_id) {
            (Some(f), Some(s)) => format!("帧 #{f} / 流 #{s}"),
            (Some(f), None) => format!("帧 #{f}"),
            (None, Some(s)) => format!("流 #{s}"),
            (None, None) => "-".to_string(),
        };
        println!(
            "  [{} | {} | {}] {} ({loc}) | {}",
            m.severity.label(),
            m.kind.label(),
            m.target.label(),
            futilewire_core::sanitize_terminal_inline(&m.title),
            futilewire_core::sanitize_terminal_inline(&m.detail)
        );
    }
    for w in &report.warnings {
        println!("  [警告] {}", futilewire_core::sanitize_terminal_inline(w));
    }
    Ok(())
}

#[inline(never)]
fn cmd_handoff(
    file: &Path,
    out_dir: &Path,
    rule_paths: &[PathBuf],
    redact: bool,
    json: bool,
) -> Result<(), String> {
    if futilewire_core::extract::try_is_inside_capture_tree(file, out_dir)
        .map_err(|e| format!("无法校验交接目录边界（安全拒绝）：{e}"))?
    {
        return Err(
            "交接包目录不能位于原抓包文件所在目录或其子目录内（禁止向抓包目录树写入文件）"
                .to_string(),
        );
    }
    let ioc_rules = if rule_paths.is_empty() {
        None
    } else {
        Some(futilewire_core::load_ioc_rule_files(rule_paths).map_err(|e| e.to_string())?)
    };
    let index =
        index_capture(file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
    let txns = extract_http_transactions(&index, 16 * 1024 * 1024);
    let artifacts = extract_artifacts(&index, &txns, 32 * 1024 * 1024);
    let clues = find_default_clues(&index, &txns, 300);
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
    let mut storyline = build_storyline(
        file.display().to_string(),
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
    let ioc_report = if let Some(ref rules) = ioc_rules {
        let tls_summary = analyze_tls_summary(&index);
        let dns_deep = analyze_dns_deep(&index, &txns);
        let rep = futilewire_core::match_ioc_rules_cancellable(
            rules,
            &index,
            &txns,
            &artifacts,
            &tls_summary,
            Some(&dns_deep),
            None,
        );
        futilewire_core::extend_storyline_with_ioc(&mut storyline, &rep);
        Some(rep)
    } else {
        None
    };

    let input = futilewire_core::HandoffInput {
        capture_path: file,
        index: &index,
        artifacts: &artifacts,
        storyline: Some(&storyline),
        ioc_report: ioc_report.as_ref(),
        quarantine_dir: None,
        redact,
        generated_at: None,
    };
    let report = futilewire_core::export_handoff_bundle_cancellable(&input, out_dir, None)
        .map_err(|e| e.to_string())?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "已导出受控交接包（接口 B）：{}（文件 {} 个，导出产物 {} 个，跳过 {} 个{}）",
            futilewire_core::sanitize_terminal_inline(&report.out_dir.display().to_string()),
            report.files.len(),
            report.exported_artifacts,
            report.skipped_artifacts,
            if report.redacted {
                format!("，已脱敏 {} 处", report.redaction_count)
            } else {
                String::new()
            }
        );
        println!(
            "  清单：{}",
            futilewire_core::sanitize_terminal_inline(&report.manifest_path.display().to_string())
        );
        println!(
            "  校验：{}",
            futilewire_core::sanitize_terminal_inline(
                &report.sha256sums_path.display().to_string()
            )
        );
        for w in &report.warnings {
            println!("  [警告] {}", futilewire_core::sanitize_terminal_inline(w));
        }
    }
    Ok(())
}

#[inline(never)]
fn cmd_triage_dir(
    dir: &Path,
    recursive: bool,
    max_files: usize,
    timeout_per_file: u64,
    rule_paths: &[PathBuf],
    format: &str,
    out: Option<&Path>,
) -> Result<(), String> {
    if let Some(out_path) = out {
        futilewire_core::validate_triage_dir_output_path(dir, out_path)
            .map_err(|e| e.to_string())?;
    }
    let ioc_rules = if rule_paths.is_empty() {
        None
    } else {
        Some(futilewire_core::load_ioc_rule_files(rule_paths).map_err(|e| e.to_string())?)
    };
    let opts = futilewire_core::TriageDirOptions {
        recursive,
        max_files,
        timeout_per_file_secs: timeout_per_file,
    };
    let report =
        futilewire_core::triage_directory_cancellable(dir, &opts, ioc_rules.as_ref(), None)
            .map_err(|e| e.to_string())?;
    let rendered = match format {
        "json" => serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?,
        "md" => futilewire_core::render_triage_dir_markdown(&report),
        _ => futilewire_core::render_triage_dir_text(&report),
    };
    if let Some(out_path) = out {
        futilewire_core::write_triage_dir_output(dir, out_path, format!("{rendered}\n").as_bytes())
            .map_err(|e| e.to_string())?;
        println!(
            "已写入批量分诊报告：{}",
            futilewire_core::sanitize_terminal_inline(&out_path.display().to_string())
        );
    } else {
        println!(
            "{}",
            futilewire_core::sanitize_terminal_text(&rendered, true)
        );
    }
    Ok(())
}

#[inline(never)]
fn cmd_diff_pcap(baseline: &Path, target: &Path, limit: usize, json: bool) -> Result<(), String> {
    let report = futilewire_core::diff_captures_cancellable(
        baseline,
        target,
        &ReassemblyConfig::default(),
        limit,
        None,
    )
    .map_err(|e| e.to_string())?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!(
        "双抓包基线对比：\n  基线：{}\n  目标：{}",
        futilewire_core::sanitize_terminal_inline(&report.baseline.path),
        futilewire_core::sanitize_terminal_inline(&report.target.path)
    );
    println!(
        "  包数：{} -> {} ({:+}) | 字节：{} -> {} ({:+}) | 流：{} -> {} ({:+}) | 时长(ms)：{} -> {} ({:+})",
        report.baseline.packet_count,
        report.target.packet_count,
        report.delta.packets_delta,
        report.baseline.total_wire_bytes,
        report.target.total_wire_bytes,
        report.delta.bytes_delta,
        report.baseline.stream_count,
        report.target.stream_count,
        report.delta.streams_delta,
        report.baseline.duration_ms,
        report.target.duration_ms,
        report.delta.duration_ms_delta,
    );
    println!(
        "  协议增量：TCP {:+} | UDP {:+} | ICMP {:+} | ARP {:+} | HTTP {:+} | DNS {:+} | TLS {:+}",
        report.delta.tcp_delta,
        report.delta.udp_delta,
        report.delta.icmp_delta,
        report.delta.arp_delta,
        report.delta.http_delta,
        report.delta.dns_delta,
        report.delta.tls_delta,
    );
    println!(
        "  端点：新增 {} / 消失 {}（展示 {}/{}）",
        report.endpoints.total_added,
        report.endpoints.total_removed,
        report.endpoints.added.len(),
        report.endpoints.removed.len()
    );
    for e in report.endpoints.added.iter().take(20) {
        println!(
            "    + {} ({} 包 / {} B)",
            futilewire_core::sanitize_terminal_inline(&e.ip),
            e.packets,
            e.bytes
        );
    }
    println!(
        "  域名/SNI/Host：新增 {} / 消失 {}",
        report.domains.total_added, report.domains.total_removed
    );
    for d in report.domains.added.iter().take(20) {
        println!(
            "    + {} ({} 次)",
            futilewire_core::sanitize_terminal_inline(&d.value),
            d.count
        );
    }
    println!(
        "  JA3 新增 {} / 消失 {} | JA3S 新增 {} / 消失 {}",
        report.ja3.total_added,
        report.ja3.total_removed,
        report.ja3s.total_added,
        report.ja3s.total_removed
    );
    println!(
        "  端口：新增 {} / 消失 {}",
        report.ports.total_added, report.ports.total_removed
    );
    for p in report.ports.added.iter().take(20) {
        println!(
            "    + {}/{} ({} 流 / {} B)",
            futilewire_core::sanitize_terminal_inline(&p.proto),
            p.port,
            p.stream_count,
            p.bytes
        );
    }
    println!("  告警增量：");
    for a in &report.alert_deltas {
        println!(
            "    {:<14} {} -> {} ({:+})",
            futilewire_core::sanitize_terminal_inline(&a.category),
            a.baseline_count,
            a.target_count,
            a.delta
        );
    }
    if !report.new_high_alerts.is_empty() {
        println!("  新增高危告警（{} 条）：", report.new_high_alerts.len());
        for na in report.new_high_alerts.iter().take(30) {
            println!(
                "    [{} | {}] {}",
                na.category,
                na.severity,
                futilewire_core::sanitize_terminal_inline(&na.summary)
            );
        }
    }
    for note in &report.notes {
        println!(
            "  提示：{}",
            futilewire_core::sanitize_terminal_inline(note)
        );
    }
    Ok(())
}

#[inline(never)]
fn cmd_merge_pcap(
    files: &[PathBuf],
    out: &Path,
    offset_specs: &[String],
    json: bool,
) -> Result<(), String> {
    let mut parsed_offsets = Vec::with_capacity(offset_specs.len());
    for spec in offset_specs {
        let off =
            futilewire_core::parse_merge_offset(spec, files.len()).map_err(|e| e.to_string())?;
        parsed_offsets.push(off);
    }
    let report = futilewire_core::merge_captures_cancellable(files, out, &parsed_offsets, None)
        .map_err(|e| e.to_string())?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!(
        "多包流式合并完成：{}\n  写入 {} 包 | 跳过 {} 包（其中无时间戳 SPB {} 包）| 剔除 DSB {} 个 | 时钟钳制 {} 次 | 接口 {} 个\n  大小 {} B | SHA-256 {}",
        futilewire_core::sanitize_terminal_inline(&report.output_path),
        report.total_packets_written,
        report.total_packets_skipped,
        report.total_skipped_untimestamped_spb,
        report.total_dsb_stripped,
        report.total_clamped_timestamps,
        report.interface_count,
        report.output_bytes,
        report.output_sha256,
    );
    for note in &report.notes {
        println!(
            "  [提示] {}",
            futilewire_core::sanitize_terminal_inline(note)
        );
    }
    for inp in &report.inputs {
        println!(
            "  [{}] {} ({}, offset={:+}ms): 写入 {} / 跳过 {} / DSB 剔除 {}",
            inp.index,
            futilewire_core::sanitize_terminal_inline(&inp.path),
            inp.format,
            inp.offset_ms,
            inp.packets_written,
            inp.packets_skipped,
            inp.dsb_stripped
        );
    }
    Ok(())
}

#[inline(never)]
fn cmd_triage(file: &Path, noise_rules: Option<&Path>, json: bool) -> Result<(), String> {
    let index =
        index_capture(file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
    let noise_summary = if let Some(rules_path) = noise_rules {
        let wl = load_noise_whitelist_file(rules_path).map_err(|e| e.to_string())?;
        let txns = extract_http_transactions(&index, 16 * 1024 * 1024);
        let web_findings = audit_http_transactions(&txns, 2000);
        let ws_findings = analyze_webshells(&txns, &WebshellKeyConfig::default());
        let artifacts = extract_artifacts(&index, &txns, 16 * 1024 * 1024);
        let tls_summary = if !wl.ja3.is_empty() || !wl.domains.is_empty() || !wl.cidrs.is_empty() {
            Some(analyze_tls_summary(&index))
        } else {
            None
        };
        let (tunnel_findings, intel_report) = if tls_summary.is_some() {
            let tunnels = analyze_proxy_tunnels(&index, &txns);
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
                &ws_findings,
                &tunnels,
                &sql_blinds,
                &dns_coverts,
                &icmp_coverts,
            );
            (tunnels, Some(intel))
        } else {
            (Vec::new(), None)
        };
        let ja3_alerts = futilewire_core::Ja3AlertContext::from_reports(
            &web_findings,
            &ws_findings,
            &tunnel_findings,
            intel_report.as_ref(),
        );

        let mut high_alerts_by_stream_path: std::collections::HashMap<(u32, String), String> =
            std::collections::HashMap::new();
        for f in &web_findings {
            if matches!(
                f.severity,
                futilewire_core::web_audit::Severity::High
                    | futilewire_core::web_audit::Severity::Critical
            ) {
                high_alerts_by_stream_path
                    .entry((f.stream_id, f.path.clone()))
                    .or_insert_with(|| format!("{}: {}", f.category.label(), f.rule));
            }
        }
        for f in &ws_findings {
            high_alerts_by_stream_path
                .entry((f.stream_id, f.path.clone()))
                .or_insert_with(|| format!("Webshell ({})", f.family.label()));
        }

        let mut polyglot_streams: std::collections::HashSet<u32> = std::collections::HashSet::new();
        let mut spoof_streams: std::collections::HashSet<u32> = std::collections::HashSet::new();
        for a in &artifacts {
            if a.risks.iter().any(|r| {
                matches!(
                    r,
                    futilewire_core::ArtifactRisk::PolyglotTail
                        | futilewire_core::ArtifactRisk::EmbeddedMagic
                )
            }) {
                polyglot_streams.insert(a.stream_id);
            }
            if a.risks
                .iter()
                .any(|r| matches!(r, futilewire_core::ArtifactRisk::ExtMismatch))
            {
                spoof_streams.insert(a.stream_id);
            }
        }

        let mut suppressed = 0usize;
        let mut exempt = 0usize;
        let mut exempt_samples = Vec::new();
        for tx in &txns {
            let (src_ip, dst_ip) = index
                .streams
                .get(tx.stream_id as usize)
                .map(|s| (Some(s.src_ip), Some(s.dst_ip)))
                .unwrap_or((None, None));
            let mut ips = Vec::with_capacity(2);
            if let Some(ip) = src_ip {
                ips.push(ip);
            }
            if let Some(ip) = dst_ip {
                ips.push(ip);
            }
            let high_alert = high_alerts_by_stream_path
                .get(&(tx.stream_id, tx.path.clone()))
                .map(|s| s.as_str());
            let mut signals = futilewire_core::NoiseSafetySignals::from_http_txn(tx, high_alert);
            if polyglot_streams.contains(&tx.stream_id) {
                signals.polyglot_or_trailing = true;
            }
            if !signals.spoof_exempt && spoof_streams.contains(&tx.stream_id) {
                signals.spoof_exempt = true;
                signals.spoof_reason = Some("提取产物存在魔数/扩展名不匹配".to_string());
            }
            let domain = (!tx.host.is_empty()).then_some(tx.host.as_str());
            let path = (!tx.path.is_empty()).then_some(tx.path.as_str());
            match wl.evaluate(domain, &ips, path, None, &signals) {
                futilewire_core::NoiseDecision::Suppress { .. } => suppressed += 1,
                futilewire_core::NoiseDecision::Exempt {
                    matched_rule,
                    reason,
                } => {
                    exempt += 1;
                    if exempt_samples.len() < 10 {
                        exempt_samples.push(format!(
                            "{} {} ({matched_rule}: {reason})",
                            futilewire_core::sanitize_terminal_inline(&tx.host),
                            futilewire_core::sanitize_terminal_inline(&tx.path),
                        ));
                    }
                }
                futilewire_core::NoiseDecision::Keep => {}
            }
        }

        let mut ja3_total = 0usize;
        let mut ja3_suppressed = 0usize;
        let mut ja3_exempt = 0usize;
        if let Some(ref ts) = tls_summary {
            ja3_total = ts.ja3_top.len();
            for entry in &ts.ja3_top {
                match ja3_alerts.evaluate_tls_entry(&wl, entry) {
                    futilewire_core::NoiseDecision::Suppress { .. } => ja3_suppressed += 1,
                    futilewire_core::NoiseDecision::Exempt {
                        matched_rule,
                        reason,
                    } => {
                        ja3_exempt += 1;
                        if exempt_samples.len() < 10 {
                            exempt_samples.push(format!(
                                "JA3 {} ({matched_rule}: {reason})",
                                futilewire_core::sanitize_terminal_inline(&entry.value)
                            ));
                        }
                    }
                    futilewire_core::NoiseDecision::Keep => {}
                }
            }
        }

        Some(TriageNoiseSummary {
            rule_count: wl.rule_count(),
            http_total: txns.len(),
            http_suppressed: suppressed,
            http_exempt: exempt,
            ja3_total,
            ja3_suppressed,
            ja3_exempt,
            exempt_samples,
        })
    } else {
        None
    };
    if json {
        let report = TriageReport {
            file: file.display().to_string(),
            format: format!("{:?}", index.format),
            stats: index.stats.clone(),
            stream_count: index.streams.len(),
            meta_entries: index.meta.len(),
            packet_record_bytes: std::mem::size_of::<futilewire_core::PacketRecord>(),
            tshark_summary: "按需探测（执行 env 查看）".to_string(),
            noise_summary,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "文件：{}",
            futilewire_core::sanitize_terminal_inline(&file.display().to_string())
        );
        println!(
            "格式：{:?} | 大小：{} 字节",
            index.format, index.stats.file_size
        );
        println!(
            "包数：{} | 流数：{} | 稀疏元数据：{} | 单包索引：{} 字节",
            index.stats.packet_count,
            index.streams.len(),
            index.meta.len(),
            std::mem::size_of::<futilewire_core::PacketRecord>()
        );
        println!(
            "时长：{} ms | 畸形：{} | 截断：{} | 分片丢弃：{} | 分片缓存丢弃：{} | 非流端点溢出：{} | DSB：{}",
            index.stats.duration_ms,
            index.stats.malformed_count,
            index.stats.truncated_count,
            index.stats.fragment_drops,
            index.stats.frag_cache_dropped,
            index.stats.non_stream_endpoints_dropped,
            index.stats.dsb_count
        );
        println!(
            "无线特征：802.11={} | Bluetooth={}",
            index.stats.has_wireless, index.stats.has_bluetooth
        );
        if let Some(ns) = noise_summary {
            println!(
                "降噪白名单：规则 {} 条 | HTTP 总计 {} | 已折叠 {} | 安全豁免 {} | JA3 总计 {} | JA3 已折叠 {} | JA3 豁免 {}",
                ns.rule_count,
                ns.http_total,
                ns.http_suppressed,
                ns.http_exempt,
                ns.ja3_total,
                ns.ja3_suppressed,
                ns.ja3_exempt
            );
            for s in &ns.exempt_samples {
                println!("  [豁免] {}", futilewire_core::sanitize_terminal_inline(s));
            }
        }
        println!("引擎：纯 Rust 内核（tshark 按需调用，可用 `env` 检查）");
    }
    Ok(())
}

#[inline(never)]
fn cmd_ics(file: &Path, limit: usize, out: Option<&Path>, json: bool) -> Result<(), String> {
    let index =
        index_capture(file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
    let mut report = analyze_ics(&index).map_err(|e| e.to_string())?;
    if report.events.len() > limit {
        report.events_truncated = true;
    }
    if report.anomalies.len() > limit {
        report.anomalies_truncated = true;
    }
    if report.devices.len() > limit {
        report.devices_truncated = true;
    }
    let display_truncated = report.events_truncated
        || report.anomalies_truncated
        || report.devices_truncated
        || report.scan_truncated;
    report.events.truncate(limit);
    report.anomalies.truncate(limit);
    report.devices.truncate(limit);

    let content = if json {
        #[derive(Serialize)]
        struct IcsCliOutput<'a> {
            file: String,
            limit: usize,
            truncated: bool,
            #[serde(flatten)]
            report: &'a futilewire_core::IcsReport,
        }
        let out_struct = IcsCliOutput {
            file: file.display().to_string(),
            limit,
            truncated: display_truncated,
            report: &report,
        };
        serde_json::to_string_pretty(&out_struct).map_err(|e| e.to_string())?
    } else {
        use std::fmt::Write as _;
        let mut text = String::new();
        let _ = writeln!(
            text,
            "工控/OT 协议分析：事件={} | 异常={} | 设备={} | 截断={}",
            report.total_events,
            report.total_anomalies,
            report.devices.len(),
            display_truncated
        );
        text.push_str("协议统计：\n");
        if report.protocol_summaries.is_empty() {
            text.push_str("  （未发现工控协议流量）\n");
        }
        for s in &report.protocol_summaries {
            let _ = writeln!(
                text,
                "  {} ({}): 事件={} 写/控制={} 异常={}",
                s.protocol.label(),
                s.protocol.short_name(),
                s.event_count,
                s.write_or_control_count,
                s.anomaly_count
            );
        }
        let _ = writeln!(text, "设备列表 ({}):", report.devices.len());
        for d in &report.devices {
            let protos: Vec<&str> = d.protocols.iter().map(|p| p.short_name()).collect();
            let ports: Vec<String> = d.ports.iter().map(u16::to_string).collect();
            let _ = writeln!(
                text,
                "  {} | 角色={} | 协议=[{}] | 端口=[{}] | 事件={} 写/控制={} 异常={}",
                futilewire_core::sanitize_terminal_inline(&d.ip),
                futilewire_core::sanitize_terminal_inline(&d.role),
                protos.join(","),
                ports.join(","),
                d.event_count,
                d.write_or_control_count,
                d.anomaly_count
            );
        }
        let _ = writeln!(
            text,
            "高危异常与 ATT&CK for ICS ({}/{}):",
            report.anomalies.len(),
            report.total_anomalies
        );
        for a in &report.anomalies {
            let _ = writeln!(
                text,
                "  [{}] {} | {} | 规则={} | {} -> {}:{} | 帧=#{} 次数={} | ATT&CK for ICS: {} ({})",
                a.severity.label(),
                a.protocol.label(),
                futilewire_core::sanitize_terminal_inline(&a.title),
                a.rule_id,
                futilewire_core::sanitize_terminal_inline(&a.src_ip),
                futilewire_core::sanitize_terminal_inline(&a.dst_ip),
                a.dst_port,
                a.frame_number,
                a.count,
                a.attack_technique,
                a.attack_tactic
            );
        }
        let _ = writeln!(text, "事件明细 ({}):", report.events.len());
        for e in &report.events {
            let fc = e
                .function_code
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string());
            let _ = writeln!(
                text,
                "  #{} [{}] {}:{} -> {}:{} | 操作={} FC={} 单元/地址={} 写/控制={} | {}",
                e.frame_number,
                e.protocol.label(),
                futilewire_core::sanitize_terminal_inline(&e.src_ip),
                e.src_port,
                futilewire_core::sanitize_terminal_inline(&e.dst_ip),
                e.dst_port,
                futilewire_core::sanitize_terminal_inline(&e.operation),
                fc,
                futilewire_core::sanitize_terminal_inline(e.unit_or_addr.as_deref().unwrap_or("-")),
                e.is_control_or_write,
                futilewire_core::sanitize_terminal_inline(&e.detail)
            );
        }
        for n in &report.notes {
            let _ = writeln!(
                text,
                "  [说明] {}",
                futilewire_core::sanitize_terminal_inline(n)
            );
        }
        text
    };

    if let Some(out_path) = out {
        safe_write_new_file(file, out_path, content.as_bytes())?;
        println!(
            "已写入工控分析报告：{}",
            futilewire_core::sanitize_terminal_inline(&out_path.display().to_string())
        );
    } else {
        println!(
            "{}",
            futilewire_core::sanitize_terminal_text(&content, true)
        );
    }
    Ok(())
}

#[inline(never)]
fn cmd_iov(
    file: &Path,
    dbc: Option<&Path>,
    limit: usize,
    out: Option<&Path>,
    json: bool,
) -> Result<(), String> {
    let dbc_db = match dbc {
        Some(dbc_path) => Some(load_dbc_file(dbc_path).map_err(|e| e.to_string())?),
        None => None,
    };
    let index =
        index_capture(file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
    let mut report = analyze_iov(&index, dbc_db.as_ref()).map_err(|e| e.to_string())?;
    if report.events.len() > limit {
        report.events_truncated = true;
    }
    if report.anomalies.len() > limit {
        report.anomalies_truncated = true;
    }
    if report.can_ids.len() > limit {
        report.can_ids_truncated = true;
    }
    if report.dbc_series.len() > limit {
        report.dbc_series_truncated = true;
    }
    let display_truncated = report.events_truncated
        || report.anomalies_truncated
        || report.can_ids_truncated
        || report.dbc_series_truncated
        || report.scan_truncated;
    report.events.truncate(limit);
    report.anomalies.truncate(limit);
    report.can_ids.truncate(limit);
    report.dbc_series.truncate(limit);

    let content = if json {
        #[derive(Serialize)]
        struct IovCliOutput<'a> {
            file: String,
            #[serde(skip_serializing_if = "Option::is_none")]
            dbc_path: Option<String>,
            limit: usize,
            truncated: bool,
            #[serde(flatten)]
            report: &'a futilewire_core::IovReport,
        }
        let out_struct = IovCliOutput {
            file: file.display().to_string(),
            dbc_path: dbc.map(|p| p.display().to_string()),
            limit,
            truncated: display_truncated,
            report: &report,
        };
        serde_json::to_string_pretty(&out_struct).map_err(|e| e.to_string())?
    } else {
        use std::fmt::Write as _;
        let mut text = String::new();
        let _ = writeln!(
            text,
            "车联网/IoV 分析：CAN帧={} | CAN-FD帧={} | 事件={} | 异常={} | CAN ID={} | DBC={}（消息 {} / 信号 {}） | 截断={}",
            report.total_can_frames,
            report.total_can_fd_frames,
            report.total_events,
            report.total_anomalies,
            report.can_ids.len(),
            report.dbc_loaded,
            report.dbc_message_count,
            report.dbc_signal_count,
            display_truncated
        );
        text.push_str("协议分布：\n");
        if report.protocol_summaries.is_empty() {
            text.push_str("  （未发现车联网协议流量）\n");
        }
        for s in &report.protocol_summaries {
            let _ = writeln!(
                text,
                "  {} ({}): 事件={} 敏感={} 异常={}",
                s.protocol.label(),
                s.protocol.short_name(),
                s.event_count,
                s.sensitive_count,
                s.anomaly_count
            );
        }
        let _ = writeln!(text, "CAN ID 周期表 ({}):", report.can_ids.len());
        for c in &report.can_ids {
            let median = c
                .median_interval_ms
                .map(|v| format!("{v:.2}ms"))
                .unwrap_or_else(|| "-".to_string());
            let _ = writeln!(
                text,
                "  0x{:X} ext={} fd={} | 帧数={} DLC={}..{} 中位间隔={} | 首帧=#{} 尾帧=#{} DBC={}",
                c.can_id,
                c.is_extended,
                c.is_fd,
                c.frame_count,
                c.min_dlc,
                c.max_dlc,
                median,
                c.first_frame,
                c.last_frame,
                futilewire_core::sanitize_terminal_inline(c.dbc_message.as_deref().unwrap_or("-"))
            );
        }
        if report.dbc_loaded {
            let _ = writeln!(text, "DBC 信号波形摘要 ({}):", report.dbc_series.len());
            for s in &report.dbc_series {
                let _ = writeln!(
                    text,
                    "  0x{:X} ext={} {}::{} | 单位={} | 样本={} 点={} | 范围=[{:.3}, {:.3}] 最新={:.3}{}",
                    s.can_id,
                    s.is_extended,
                    futilewire_core::sanitize_terminal_inline(&s.message_name),
                    futilewire_core::sanitize_terminal_inline(&s.signal_name),
                    futilewire_core::sanitize_terminal_inline(&s.unit),
                    s.sample_count,
                    s.points.len(),
                    s.min_value,
                    s.max_value,
                    s.last_value,
                    if s.truncated { " [截断]" } else { "" }
                );
            }
        }
        let _ = writeln!(
            text,
            "高危异常与 ATT&CK for ICS ({}/{}):",
            report.anomalies.len(),
            report.total_anomalies
        );
        for a in &report.anomalies {
            let _ = writeln!(
                text,
                "  [{}] {} | {} | 规则={} | {} -> {} | 帧=#{} 次数={} | ATT&CK for ICS: {} ({})",
                a.severity.label(),
                a.protocol.label(),
                futilewire_core::sanitize_terminal_inline(&a.title),
                a.rule_id,
                futilewire_core::sanitize_terminal_inline(&a.source),
                futilewire_core::sanitize_terminal_inline(&a.target),
                a.frame_number,
                a.count,
                a.attack_technique,
                a.attack_tactic
            );
        }
        let _ = writeln!(text, "事件明细 ({}):", report.events.len());
        for e in &report.events {
            let _ = writeln!(
                text,
                "  #{} [{}] {} -> {} | 操作={} 服务/上下文={:?} 敏感={} | {}",
                e.frame_number,
                e.protocol.label(),
                futilewire_core::sanitize_terminal_inline(&e.source),
                futilewire_core::sanitize_terminal_inline(&e.target),
                futilewire_core::sanitize_terminal_inline(&e.operation),
                e.service_or_pgn,
                e.is_sensitive,
                futilewire_core::sanitize_terminal_inline(&e.detail)
            );
        }
        for n in &report.notes {
            let _ = writeln!(
                text,
                "  [说明] {}",
                futilewire_core::sanitize_terminal_inline(n)
            );
        }
        text
    };

    if let Some(out_path) = out {
        safe_write_new_file(file, out_path, content.as_bytes())?;
        println!(
            "已写入车联网分析报告：{}",
            futilewire_core::sanitize_terminal_inline(&out_path.display().to_string())
        );
    } else {
        println!(
            "{}",
            futilewire_core::sanitize_terminal_text(&content, true)
        );
    }
    Ok(())
}

#[inline(never)]
fn cmd_websocket(file: &Path, limit: usize, json: bool) -> Result<(), String> {
    let index =
        index_capture(file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
    let mut report = analyze_websocket(&index);
    if limit > 0 {
        for s in &mut report.sessions {
            if s.messages.len() > limit {
                s.messages.truncate(limit);
                s.truncated = true;
                report.truncated = true;
            }
        }
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "WebSocket 会话：{} | 总消息：{} | 总字节：{} | 畸形帧：{} | 截断：{}",
            report.sessions.len(),
            report.total_messages,
            report.total_bytes,
            report.malformed_frames,
            report.truncated
        );
        for s in &report.sessions {
            println!(
                "  [stream={}] {}:{} -> {}:{} | host={} uri={} | #{}..#{} | 消息={} 畸形={}{}",
                s.stream_id,
                futilewire_core::sanitize_terminal_inline(&s.src_ip),
                s.src_port,
                futilewire_core::sanitize_terminal_inline(&s.dst_ip),
                s.dst_port,
                futilewire_core::sanitize_terminal_inline(&s.host),
                futilewire_core::sanitize_terminal_inline(&s.uri),
                s.first_frame,
                s.last_frame,
                s.message_count,
                s.malformed_frames,
                if s.truncated { " [截断]" } else { "" }
            );
            for m in &s.messages {
                let preview = m.text_preview.as_deref().unwrap_or(&m.hex_preview);
                let safe_prev = futilewire_core::sanitize_terminal_inline(preview);
                let cut = if safe_prev.len() > 120 {
                    let mut end = 120;
                    while end > 0 && !safe_prev.is_char_boundary(end) {
                        end -= 1;
                    }
                    format!("{}...", &safe_prev[..end])
                } else {
                    safe_prev
                };
                println!(
                    "    #{} {} {} len={} frag={} mask={} | {}",
                    m.index,
                    m.direction.label(),
                    m.opcode.label(),
                    m.payload_len,
                    m.fragment_count,
                    m.masked,
                    cut
                );
            }
        }
        for n in &report.notes {
            println!("  [说明] {}", futilewire_core::sanitize_terminal_inline(n));
        }
    }
    Ok(())
}

#[inline(never)]
fn cmd_mail(file: &Path, limit: usize, json: bool) -> Result<(), String> {
    let index =
        index_capture(file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
    let mut report = analyze_mail(&index);
    if limit > 0 && report.messages.len() > limit {
        report.messages.truncate(limit);
        report.truncated = true;
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "邮件数：{} | 已处理字节：{} | 截断：{}",
            report.messages.len(),
            report.total_bytes_processed,
            report.truncated
        );
        for (i, m) in report.messages.iter().enumerate() {
            println!(
                "  [{}] {} | {} ({}分) | stream={} #{}..#{} | From={} | Subject={}",
                i + 1,
                m.protocol,
                m.risk_level,
                m.risk_score,
                m.stream_id,
                m.first_frame,
                m.last_frame,
                futilewire_core::sanitize_terminal_inline(m.from_addr.as_deref().unwrap_or("—")),
                futilewire_core::sanitize_terminal_inline(&m.subject)
            );
            println!(
                "      Auth: spf={} dkim={} dmarc={} | 跳数={} | URL={} | 附件={}",
                futilewire_core::sanitize_terminal_inline(m.auth.spf.as_deref().unwrap_or("—")),
                futilewire_core::sanitize_terminal_inline(m.auth.dkim.as_deref().unwrap_or("—")),
                futilewire_core::sanitize_terminal_inline(m.auth.dmarc.as_deref().unwrap_or("—")),
                m.received_hops.len(),
                m.urls.len(),
                m.attachments.len()
            );
            for r in &m.risk_reasons {
                println!(
                    "      [风险] {}",
                    futilewire_core::sanitize_terminal_inline(r)
                );
            }
            for a in &m.attachments {
                println!(
                    "      [附件] {} ({}, {} B, sha256={}){}",
                    futilewire_core::sanitize_terminal_inline(&a.filename),
                    futilewire_core::sanitize_terminal_inline(&a.content_type),
                    a.decoded_size,
                    &a.sha256[..a.sha256.len().min(16)],
                    if a.double_extension {
                        " [双扩展名高危]"
                    } else if a.risky {
                        " [高危扩展名]"
                    } else {
                        ""
                    }
                );
            }
        }
        for n in &report.notes {
            println!("  [说明] {}", futilewire_core::sanitize_terminal_inline(n));
        }
    }
    Ok(())
}

#[inline(never)]
fn cmd_dns(file: &Path, limit: usize, json: bool) -> Result<(), String> {
    let index =
        index_capture(file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
    let txns = extract_http_transactions(&index, 16 * 1024 * 1024);
    let mut report = analyze_dns_deep(&index, &txns);
    if limit > 0 {
        if report.nxdomain_bursts.len() > limit {
            report.nxdomain_bursts.truncate(limit);
            report.nx_truncated = true;
            report.truncated = true;
        }
        if report.dga_candidates.len() > limit {
            report.dga_candidates.truncate(limit);
            report.domains_truncated = true;
            report.truncated = true;
        }
        if report.doh_dot_endpoints.len() > limit {
            report.doh_dot_endpoints.truncate(limit);
            report.doh_truncated = true;
            report.truncated = true;
        }
        if report.fast_flux_domains.len() > limit {
            report.fast_flux_domains.truncate(limit);
            report.domains_truncated = true;
            report.truncated = true;
        }
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "DNS 包：{} | 查询：{} | 响应：{} | NXDOMAIN：{} | 截断：{}",
            report.total_dns_packets,
            report.total_queries,
            report.total_responses,
            report.total_nxdomain,
            report.truncated
        );
        println!("  NXDOMAIN 爆破 ({})：", report.nxdomain_bursts.len());
        for b in &report.nxdomain_bursts {
            println!(
                "    {} -> {} | #{}..#{} | {}",
                futilewire_core::sanitize_terminal_inline(&b.src_ip),
                futilewire_core::sanitize_terminal_inline(&b.parent_domain),
                b.first_frame,
                b.last_frame,
                futilewire_core::sanitize_terminal_inline(&b.reason)
            );
        }
        println!("  DGA 初筛 ({})：", report.dga_candidates.len());
        for d in &report.dga_candidates {
            println!(
                "    {} (分={:.2}, 熵={:.2}) | #{} | {}",
                futilewire_core::sanitize_terminal_inline(&d.domain),
                d.score,
                d.entropy,
                d.first_frame,
                futilewire_core::sanitize_terminal_inline(&d.reason)
            );
        }
        println!("  DoH/DoT 端点 ({})：", report.doh_dot_endpoints.len());
        for e in &report.doh_dot_endpoints {
            println!(
                "    [{}] {} -> {}:{} | {} | 命中={} #{}..#{}",
                e.kind,
                futilewire_core::sanitize_terminal_inline(&e.src_ip),
                futilewire_core::sanitize_terminal_inline(&e.dst_ip),
                e.dst_port,
                futilewire_core::sanitize_terminal_inline(&e.indicator),
                e.hit_count,
                e.first_frame,
                e.last_frame
            );
        }
        println!("  Fast-Flux 抖动 ({})：", report.fast_flux_domains.len());
        for f in &report.fast_flux_domains {
            println!(
                "    {} | TTL={}..{}s | IPs={} 子网={} | #{}..#{} | {}",
                futilewire_core::sanitize_terminal_inline(&f.domain),
                f.min_ttl,
                f.max_ttl,
                f.distinct_ip_count,
                f.distinct_subnet_count,
                f.first_frame,
                f.last_frame,
                futilewire_core::sanitize_terminal_inline(&f.reason)
            );
        }
        for n in &report.notes {
            println!("  [说明] {}", futilewire_core::sanitize_terminal_inline(n));
        }
    }
    Ok(())
}

#[inline(never)]
fn cmd_ctf(
    file: PathBuf,
    mode: String,
    full: bool,
    out: Option<PathBuf>,
    export_index: usize,
    json: bool,
) -> Result<(), String> {
    if matches!(mode.as_str(), "sqli" | "usb") && (full || out.is_some()) {
        return Err(format!(
            "参数错误：模式 '{mode}' 不支持 --full 或 -o/--out（仅 icmp/dns 支持）"
        ));
    }
    if matches!(mode.as_str(), "icmp" | "dns") && full && out.is_some() {
        return Err("参数错误：--full 与 -o/--out 不能同时使用".to_string());
    }
    if export_index != 0 && out.is_none() {
        return Err("参数错误：--index 仅在与 -o/--out 搭配导出时使用".to_string());
    }
    let bytes_to_hex = |data: &[u8]| -> String {
        let mut s = String::with_capacity(data.len() * 2);
        for b in data {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
        }
        s
    };
    let format_full_body = |data: &[u8]| -> String {
        if let Ok(s) = std::str::from_utf8(data) {
            let printable = s
                .chars()
                .filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
                .count();
            let total = s.chars().count();
            if total == 0 || printable * 20 >= total * 17 {
                return futilewire_core::sanitize_terminal_text(s, true);
            }
        }
        format!("[hex] {}", bytes_to_hex(data))
    };

    let index =
        index_capture(&file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
    match mode.as_str() {
        "sqli" => {
            let txns = extract_http_transactions(&index, 16 * 1024 * 1024);
            let res = analyze_sql_blind(&index, &txns);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
            } else {
                println!("检测到 {} 组 SQL 盲注序列：", res.len());
                for r in res {
                    println!(
                        "  [{}] {} {} {} | 探针={} | {} | 还原={}",
                        futilewire_core::sanitize_terminal_inline(&r.kind),
                        futilewire_core::sanitize_terminal_inline(&r.method),
                        futilewire_core::sanitize_terminal_inline(&r.host),
                        futilewire_core::sanitize_terminal_inline(&r.path),
                        r.probe_count,
                        futilewire_core::sanitize_terminal_inline(&r.true_baseline),
                        futilewire_core::sanitize_terminal_inline(&r.recovered)
                    );
                }
            }
        }
        "icmp" => {
            let res = analyze_icmp_covert(&index);
            if let Some(out_path) = out {
                let Some(target) = res.get(export_index) else {
                    return Err(format!(
                        "未找到索引为 {export_index} 的 ICMP 隐蔽信道候选（共 {} 条）",
                        res.len()
                    ));
                };
                safe_write_new_file(&file, &out_path, &target.decoded_bytes)?;
                if target.payload_truncated {
                    eprintln!(
                        "警告：该候选载荷因预算限制已截断（写出 {} 字节）",
                        target.decoded_bytes.len()
                    );
                }
                if json {
                    let summary = serde_json::json!({
                        "mode": "icmp",
                        "index": export_index,
                        "candidate_mode": target.mode,
                        "bytes": target.decoded_bytes.len(),
                        "payload_truncated": target.payload_truncated,
                        "exported_path": out_path.display().to_string(),
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "已导出 ICMP 载荷（索引={export_index}，模式={}，{} 字节）到 {}",
                        futilewire_core::sanitize_terminal_inline(&target.mode),
                        target.decoded_bytes.len(),
                        futilewire_core::sanitize_terminal_inline(&out_path.display().to_string())
                    );
                }
                return Ok(());
            }
            if json {
                if full {
                    let mut vals = Vec::with_capacity(res.len());
                    for r in &res {
                        let mut v = serde_json::to_value(r).map_err(|e| e.to_string())?;
                        if let Some(obj) = v.as_object_mut() {
                            obj.insert(
                                "payload_hex".to_string(),
                                serde_json::Value::String(bytes_to_hex(&r.decoded_bytes)),
                            );
                        }
                        vals.push(v);
                    }
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&vals).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                    );
                }
            } else {
                println!("ICMP 隐蔽信道候选 {} 条：", res.len());
                for (i, r) in res.iter().enumerate() {
                    let trunc_tag = if r.payload_truncated {
                        " [已截断]"
                    } else {
                        ""
                    };
                    let body = if full {
                        format_full_body(&r.decoded_bytes)
                    } else {
                        futilewire_core::sanitize_terminal_inline(&r.decoded_preview)
                    };
                    let detected_mime = r
                        .detected_mime
                        .as_deref()
                        .map(futilewire_core::sanitize_terminal_inline);
                    println!(
                        "  #{i} [{}] 包={} 编码={} {} B MIME={:?}{trunc_tag} | {}",
                        futilewire_core::sanitize_terminal_inline(&r.mode),
                        r.packet_count,
                        futilewire_core::sanitize_terminal_inline(&r.encoding_guess),
                        r.raw_len,
                        detected_mime,
                        body
                    );
                    if !r.alt_candidates.is_empty() {
                        let alt: Vec<String> = r
                            .alt_candidates
                            .iter()
                            .map(|s| futilewire_core::sanitize_terminal_inline(s))
                            .collect();
                        println!("      备选解码：{}", alt.join(" | "));
                    }
                }
            }
        }
        "dns" => {
            let res = analyze_dns_covert(&index);
            if let Some(out_path) = out {
                let Some(target) = res.get(export_index) else {
                    return Err(format!(
                        "未找到索引为 {export_index} 的 DNS 隐蔽信道候选（共 {} 条）",
                        res.len()
                    ));
                };
                safe_write_new_file(&file, &out_path, &target.raw_bytes)?;
                if target.payload_truncated {
                    eprintln!(
                        "警告：该候选载荷因预算限制已截断（写出 {} 字节）",
                        target.raw_bytes.len()
                    );
                }
                if json {
                    let summary = serde_json::json!({
                        "mode": "dns",
                        "index": export_index,
                        "base_domain": target.base_domain,
                        "bytes": target.raw_bytes.len(),
                        "payload_truncated": target.payload_truncated,
                        "exported_path": out_path.display().to_string(),
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "已导出 DNS 拼接载荷（索引={export_index}，域名={}，{} 字节）到 {}",
                        futilewire_core::sanitize_terminal_inline(&target.base_domain),
                        target.raw_bytes.len(),
                        futilewire_core::sanitize_terminal_inline(&out_path.display().to_string())
                    );
                }
                return Ok(());
            }
            if json {
                if full {
                    let mut vals = Vec::with_capacity(res.len());
                    for r in &res {
                        let mut v = serde_json::to_value(r).map_err(|e| e.to_string())?;
                        if let Some(obj) = v.as_object_mut() {
                            obj.insert(
                                "payload_hex".to_string(),
                                serde_json::Value::String(bytes_to_hex(&r.raw_bytes)),
                            );
                        }
                        vals.push(v);
                    }
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&vals).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                    );
                }
            } else {
                println!("DNS 隐蔽信道候选 {} 条：", res.len());
                for (i, r) in res.iter().enumerate() {
                    let trunc_tag = if r.payload_truncated {
                        " [已截断]"
                    } else {
                        ""
                    };
                    let body = if full {
                        format_full_body(&r.raw_bytes)
                    } else {
                        futilewire_core::sanitize_terminal_inline(&r.decoded_preview)
                    };
                    println!(
                        "  #{i} [{}] 查询={} 唯一={} 熵={:.2} 编码={}{trunc_tag} | {}",
                        futilewire_core::sanitize_terminal_inline(&r.base_domain),
                        r.query_count,
                        r.unique_labels,
                        r.avg_entropy,
                        futilewire_core::sanitize_terminal_inline(&r.encoding_guess),
                        body
                    );
                    if !r.alt_candidates.is_empty() {
                        let alt: Vec<String> = r
                            .alt_candidates
                            .iter()
                            .map(|s| futilewire_core::sanitize_terminal_inline(s))
                            .collect();
                        println!("      备选解码：{}", alt.join(" | "));
                    }
                }
            }
        }
        "usb" => {
            let res = analyze_usb_hid(&index);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "USB HID 报告：总={} 键盘={} 鼠标点={}",
                    res.hid_packet_count,
                    res.keyboard_raw_reports,
                    res.mouse_points.len()
                );
                if res.endpoints_truncated {
                    eprintln!("警告：USB HID 端点数达到上限，部分新端点未登记");
                }
                if !res.keyboard_text.is_empty() {
                    println!(
                        "键盘文本：{}",
                        futilewire_core::sanitize_terminal_text(&res.keyboard_text, true)
                    );
                }
                if !res.mouse_points.is_empty() {
                    println!(
                        "鼠标范围：X=[{}, {}] Y=[{}, {}]（鼠标端点 {} 个）",
                        res.mouse_min_x,
                        res.mouse_max_x,
                        res.mouse_min_y,
                        res.mouse_max_y,
                        res.mouse_endpoints.len()
                    );
                }
            }
        }
        _ => unreachable!(),
    }

    Ok(())
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn cmd_wireless(
    custom_tshark: Option<PathBuf>,
    file: PathBuf,
    mode: String,
    export_hc22000: Option<PathBuf>,
    extract_obex: Option<PathBuf>,
    preserve_name: bool,
    wpa_pwds: Vec<String>,
    decrypted_out: Option<PathBuf>,
    tshark_enrich: bool,
    json: bool,
) -> Result<(), String> {
    if mode == "bt" && export_hc22000.is_some() {
        return Err("参数冲突：--export-hc22000 不能与 --mode bt 同时使用".to_string());
    }
    if mode == "wifi" && extract_obex.is_some() {
        return Err("参数冲突：--extract-obex 不能与 --mode wifi 同时使用".to_string());
    }
    if mode == "bt" && !wpa_pwds.is_empty() {
        return Err("参数冲突：--wpa-pwd 不能与 --mode bt 同时使用".to_string());
    }
    if mode == "wifi" && tshark_enrich {
        return Err("参数冲突：--tshark-enrich 不能与 --mode wifi 同时使用".to_string());
    }
    if wpa_pwds.iter().any(|p| p.trim().is_empty()) {
        return Err("参数错误：--wpa-pwd 不能为空或纯空白".to_string());
    }
    if decrypted_out.is_some() && wpa_pwds.is_empty() {
        return Err("参数冲突：--decrypted-out 需要配合 --wpa-pwd 使用".to_string());
    }
    if preserve_name && extract_obex.is_none() {
        return Err("参数冲突：--preserve-name 需要配合 --extract-obex 使用".to_string());
    }
    if let Some(ref out_hc) = export_hc22000 {
        ensure_output_outside_capture_tree(&file, out_hc)?;
    }
    if let Some(ref out_dir) = extract_obex {
        ensure_output_outside_capture_tree(&file, out_dir)?;
    }
    if let Some(ref dec_out) = decrypted_out {
        ensure_output_outside_capture_tree(&file, dec_out)?;
        ensure_existing_ancestors_are_real_dirs(dec_out)?;
        reject_existing_output_file(dec_out)?;
    }

    struct TempFileGuard(Option<PathBuf>);
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            if let Some(p) = self.0.take() {
                let _ = std::fs::remove_file(&p);
                if let Some(dir) = p.parent() {
                    let _ = std::fs::remove_dir(dir);
                }
            }
        }
    }

    let mut active_file = file.clone();
    let mut decrypted_path: Option<PathBuf> = None;
    let mut _temp_decrypt_guard = TempFileGuard(None);

    if !wpa_pwds.is_empty() {
        let bridge = TsharkBridge::detect(custom_tshark.as_deref());
        if !bridge.is_available() {
            return Err(format!(
                "wpa-pwd 解密回灌需要本机可用 tshark：{}",
                bridge.summary_line()
            ));
        }
        let is_ephemeral_temp = decrypted_out.is_none();
        let target = if let Some(ref p) = decrypted_out {
            ensure_output_outside_capture_tree(&file, p)?;
            ensure_existing_ancestors_are_real_dirs(p)?;
            reject_existing_output_file(p)?;
            if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent).map_err(|e| format!("创建目录失败：{e}"))?;
                ensure_existing_ancestors_are_real_dirs(p)?;
                ensure_output_outside_capture_tree(&file, p)?;
            }
            let tmp = create_sibling_temp_path(p)?;
            if let Err(err) = bridge.decrypt_wifi_to_pcap(&file, &tmp, &wpa_pwds) {
                let _ = std::fs::remove_file(&tmp);
                return Err(err.to_string());
            }
            let commit_res = (|| -> Result<(), String> {
                ensure_existing_ancestors_are_real_dirs(p)?;
                ensure_output_outside_capture_tree(&file, p)?;
                reject_existing_output_file(p)?;
                commit_temp_file_exclusive(&tmp, p)
            })();
            if let Err(err) = commit_res {
                let _ = std::fs::remove_file(&tmp);
                return Err(err);
            }
            p.clone()
        } else {
            static CLI_DECRYPT_SEQ: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(0);
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let seq = CLI_DECRYPT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "futilewire_wdec_{}_{}_{}",
                std::process::id(),
                ts,
                seq
            ));
            if ensure_output_outside_capture_tree(&file, &dir).is_err() {
                return Err(
                            "安全拒绝：当前系统临时目录位于抓包文件所在目录树内（例如抓包直接位于临时目录或用户家目录根），请显式指定 --decrypted-out <抓包目录树外路径>"
                                .to_string(),
                        );
            }
            {
                #[cfg_attr(not(unix), allow(unused_mut))]
                let mut db = std::fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt as _;
                    db.mode(0o700);
                }
                db.create(&dir)
                    .map_err(|e| format!("创建临时目录失败：{e}"))?;
            }
            dir.join("decrypted.pcap")
        };
        if is_ephemeral_temp {
            ensure_output_outside_capture_tree(&file, &target)?;
            let dec_res = bridge
                .decrypt_wifi_to_pcap(&file, &target, &wpa_pwds)
                .map_err(|e| e.to_string());
            if let Err(err) = dec_res {
                if let Some(dir) = target.parent() {
                    let _ = std::fs::remove_dir(dir);
                }
                return Err(err);
            }
            // Arm cleanup guard ONLY after this invocation successfully created the file (DS3-02).
            _temp_decrypt_guard.0 = Some(target.clone());
        }
        decrypted_path = Some(target.clone());
        active_file = target;
    }

    let index = index_capture(&active_file, &ReassemblyConfig::default(), |_| {})
        .map_err(|e| e.to_string())?;

    let run_wifi = mode == "wifi" || mode == "all";
    let run_bt = mode == "bt" || mode == "all";

    let wifi: Option<WifiReport> = if run_wifi {
        Some(analyze_wifi(&index).map_err(|e| e.to_string())?)
    } else {
        None
    };

    let mut bt: Option<BtReport> = if run_bt {
        Some(analyze_bluetooth(&index).map_err(|e| e.to_string())?)
    } else {
        None
    };

    if tshark_enrich && let Some(ref mut bt_rep) = bt {
        const TSHARK_BT_LIMIT: usize = 2000;
        let bridge = TsharkBridge::detect(custom_tshark.as_deref());
        if bridge.is_available() {
            let mut useful_rows = 0usize;
            let mut att_missing = false;
            let mut obex_missing = false;
            let (att_rows, att_trunc) =
                match bridge.extract_bt_att_rows_bounded(&active_file, TSHARK_BT_LIMIT) {
                    Ok((rows, trunc)) => {
                        useful_rows += rows.len();
                        (rows.len(), trunc)
                    }
                    Err(TsharkError::FieldMissing(_)) => {
                        att_missing = true;
                        bt_rep
                            .notes
                            .push("tshark 缺少 btatt 字段，跳过 ATT 交叉计数".to_string());
                        (0, false)
                    }
                    Err(e) => {
                        bt_rep
                            .notes
                            .push(format!("tshark ATT 交叉计数已跳过（{e}）"));
                        (0, false)
                    }
                };
            let (obex_rows, obex_trunc) =
                match bridge.extract_bt_obex_rows_bounded(&active_file, TSHARK_BT_LIMIT) {
                    Ok((rows, trunc)) => {
                        useful_rows += rows.len();
                        (rows.len(), trunc)
                    }
                    Err(TsharkError::FieldMissing(_)) => {
                        obex_missing = true;
                        bt_rep
                            .notes
                            .push("tshark 缺少 obex 字段，跳过 OBEX 交叉计数".to_string());
                        (0, false)
                    }
                    Err(e) => {
                        bt_rep
                            .notes
                            .push(format!("tshark OBEX 交叉计数已跳过（{e}）"));
                        (0, false)
                    }
                };
            if att_missing && obex_missing {
                bt_rep
                    .notes
                    .push("tshark 缺少全部蓝牙交叉统计字段，未完成交叉计数".to_string());
            } else {
                let trunc_hint = if att_trunc || obex_trunc {
                    format!("（已达 {TSHARK_BT_LIMIT} 行上限，结果可能截断）")
                } else {
                    String::new()
                };
                if useful_rows > 0 {
                    bt_rep.tshark_enriched = true;
                }
                bt_rep.notes.push(format!(
                    "tshark 交叉计数：ATT 行 {att_rows} 条，OBEX 行 {obex_rows} 条{trunc_hint}"
                ));
            }
        } else {
            bt_rep
                .notes
                .push(format!("跳过 tshark 交叉计数：{}", bridge.summary_line()));
        }
    }

    let mut exported_hc_path: Option<String> = None;
    let mut exported_hc_lines = 0usize;
    if let (Some(out_hc), Some(w)) = (export_hc22000.as_ref(), wifi.as_ref()) {
        let rendered = render_hc22000(w);
        if rendered.is_empty() {
            eprintln!(
                "提示：未提取到有效 PMKID 或 EAPOL 握手，跳过写入空文件 {}",
                futilewire_core::sanitize_terminal_inline(&out_hc.display().to_string())
            );
        } else {
            safe_write_new_file(&file, out_hc, rendered.as_bytes())?;
            exported_hc_lines = w.hc22000_entries.len();
            exported_hc_path = Some(out_hc.display().to_string());
        }
    }

    let mut exported_obex_paths: Vec<String> = Vec::new();
    if let (Some(out_dir), Some(b)) = (extract_obex.as_ref(), bt.as_ref()) {
        ensure_output_outside_capture_tree(&file, out_dir)?;
        if b.obex_files.is_empty() {
            eprintln!(
                "提示：未提取到可导出的蓝牙 OBEX 文件，跳过创建目录 {}",
                futilewire_core::sanitize_terminal_inline(&out_dir.display().to_string())
            );
        } else {
            std::fs::create_dir_all(out_dir).map_err(|e| format!("创建 OBEX 导出目录失败：{e}"))?;
            ensure_output_outside_capture_tree(&file, out_dir)?;
            for obex in &b.obex_files {
                if preserve_name && futilewire_core::is_dangerous_extension(&obex.artifact.filename)
                {
                    eprintln!(
                        "警告：已按 --preserve-name 保留潜在危险后缀文件 {}",
                        futilewire_core::sanitize_terminal_inline(&obex.artifact.filename)
                    );
                }
                let path = futilewire_core::export_artifact_checked(
                    &obex.artifact,
                    out_dir,
                    Some(&file),
                    preserve_name,
                )
                .map_err(|e| e.to_string())?;
                exported_obex_paths.push(path.display().to_string());
            }
        }
    }

    drop(_temp_decrypt_guard);

    if json {
        #[derive(Serialize)]
        struct WirelessCliOutput {
            file: String,
            mode: String,
            decrypted_pcap: Option<String>,
            exported_hc22000: Option<String>,
            exported_hc22000_lines: usize,
            exported_obex: Vec<String>,
            wifi: Option<WifiReport>,
            bluetooth: Option<BtReport>,
        }
        let out = WirelessCliOutput {
            file: file.display().to_string(),
            mode,
            decrypted_pcap: decrypted_path
                .filter(|_| decrypted_out.is_some())
                .map(|p| p.display().to_string()),
            exported_hc22000: exported_hc_path,
            exported_hc22000_lines: exported_hc_lines,
            exported_obex: exported_obex_paths,
            wifi,
            bluetooth: bt,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "文件：{}",
            futilewire_core::sanitize_terminal_inline(&file.display().to_string())
        );
        if decrypted_out.is_some()
            && let Some(p) = &decrypted_path
        {
            println!(
                "已保存解密回灌抓包：{}",
                futilewire_core::sanitize_terminal_inline(&p.display().to_string())
            );
        }
        if let Some(ref w) = wifi {
            println!(
                "\n[WiFi 802.11] 总包 {} | 管理 {} | 控制 {} | 数据 {} | EAPOL {} | 加密数据 {} | FCS剥离 {}",
                w.total_wifi_packets,
                w.mgmt_packets,
                w.ctrl_packets,
                w.data_packets,
                w.eapol_packets,
                w.protected_data_packets,
                w.fcs_stripped_packets
            );
            println!(
                "  AP {} | 客户端 {} | 伪AP预警 {} | Deauth/Disassoc {} | .hc22000 {} 行",
                w.aps.len(),
                w.clients.len(),
                w.rogue_aps.len(),
                w.total_deauth_frames,
                w.hc22000_entries.len()
            );
            let mut wifi_flags: Vec<&str> = Vec::new();
            if w.aps_truncated {
                wifi_flags.push("AP列表");
            }
            if w.clients_truncated {
                wifi_flags.push("客户端列表");
            }
            if w.deauth_truncated {
                wifi_flags.push("Deauth事件");
            }
            if w.hc22000_truncated {
                wifi_flags.push("hc22000握手");
            }
            if !wifi_flags.is_empty() {
                println!("  [截断] 已达上限：{}", wifi_flags.join("、"));
            }
            if w.cancelled {
                println!("  [提示] WiFi 分析已取消，结果可能不完整");
            }
            if w.read_errors > 0 {
                println!("  [错误] WiFi 读包失败 {} 次", w.read_errors);
            }
            if w.aps.len() > 30 {
                println!("  （AP 列表仅显示前 30 / 共 {} 条）", w.aps.len());
            }
            for ap in w.aps.iter().take(30) {
                let safe_ssid = futilewire_core::sanitize_terminal_inline(&ap.ssid);
                let ssid = if safe_ssid.is_empty() {
                    "<隐藏>".to_string()
                } else if ap.hidden {
                    format!("{safe_ssid} [隐藏反推]")
                } else {
                    safe_ssid
                };
                println!(
                    "  [AP] {} SSID={ssid} ch={} enc={:?} beacon={} cli={} deauth={}",
                    futilewire_core::sanitize_terminal_inline(&ap.bssid),
                    ap.channel
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    ap.encryption,
                    ap.beacon_count,
                    ap.client_count,
                    ap.deauth_count + ap.disassoc_count
                );
            }
            for r in &w.rogue_aps {
                let bssids: Vec<String> = r
                    .bssids
                    .iter()
                    .map(|s| futilewire_core::sanitize_terminal_inline(s))
                    .collect();
                println!(
                    "  [伪AP | {}] SSID={} BSSIDs={} ({})",
                    r.severity,
                    futilewire_core::sanitize_terminal_inline(&r.ssid),
                    bssids.join(", "),
                    futilewire_core::sanitize_terminal_inline(&r.detail)
                );
            }
            if let Some(out_hc) = &exported_hc_path {
                println!(
                    "  已导出 .hc22000：{} ({exported_hc_lines} 行)",
                    futilewire_core::sanitize_terminal_inline(out_hc)
                );
            }
        }
        if let Some(ref b) = bt {
            println!(
                "\n[蓝牙 / BLE] 总包 {} | Cmd {} | Event {} | ACL {} | SCO {} | L2CAP {} | ATT {} | RFCOMM {} | OBEX {} | HID {}",
                b.total_bt_packets,
                b.hci_cmd_packets,
                b.hci_event_packets,
                b.hci_acl_packets,
                b.hci_sco_packets,
                b.l2cap_packets,
                b.att_packets,
                b.rfcomm_packets,
                b.obex_packets,
                b.hid_packets
            );
            println!(
                "  设备 {} | 广播 {} | ATT Handle {} | RFCOMM 流 {} | OBEX 文件 {} | HID 报告 {}",
                b.devices.len(),
                b.adv_reports.len(),
                b.att_handles.len(),
                b.rfcomm_channels.len(),
                b.obex_files.len(),
                b.hid_reports.len()
            );
            let mut bt_flags: Vec<&str> = Vec::new();
            if b.devices_truncated {
                bt_flags.push("设备");
            }
            if b.adv_truncated {
                bt_flags.push("广播");
            }
            if b.att_truncated {
                bt_flags.push("ATT句柄");
            }
            if b.rfcomm_truncated {
                bt_flags.push("RFCOMM");
            }
            if b.obex_truncated {
                bt_flags.push("OBEX");
            }
            if b.hid_truncated {
                bt_flags.push("HID");
            }
            if !bt_flags.is_empty() {
                println!("  [截断] 已达上限：{}", bt_flags.join("、"));
            }
            if b.cancelled {
                println!("  [提示] 蓝牙分析已取消，结果可能不完整");
            }
            if b.read_errors > 0 {
                println!("  [错误] 蓝牙读包失败 {} 次", b.read_errors);
            }
            if b.devices.len() > 20 {
                println!("  （设备列表仅显示前 20 / 共 {} 条）", b.devices.len());
            }
            for d in b.devices.iter().take(20) {
                let name = d
                    .name
                    .as_deref()
                    .map(futilewire_core::sanitize_terminal_inline)
                    .unwrap_or_else(|| "-".to_string());
                println!(
                    "  [设备] {} {name} ({}) adv={} rssi={}",
                    futilewire_core::sanitize_terminal_inline(&d.address),
                    if d.is_ble { "BLE" } else { "Classic" },
                    d.adv_count,
                    d.rssi_last
                        .map(|r| format!("{r}dBm"))
                        .unwrap_or_else(|| "-".to_string())
                );
            }
            if b.att_handles.len() > 20 {
                println!("  （ATT 列表仅显示前 20 / 共 {} 条）", b.att_handles.len());
            }
            for h in b.att_handles.iter().take(20) {
                let preview = if h.ascii_preview.is_empty() {
                    h.sample_hex.clone()
                } else {
                    futilewire_core::sanitize_terminal_inline(&h.ascii_preview)
                };
                println!(
                    "  [ATT] conn=0x{:04x} handle=0x{:04x} r/w={}/{} n/i={}/{} {}B | {preview}",
                    h.conn_handle,
                    h.att_handle,
                    h.read_count,
                    h.write_count,
                    h.notify_count,
                    h.indicate_count,
                    h.total_bytes,
                );
            }
            for f in &b.obex_files {
                println!(
                    "  [OBEX] {} ({} B, {}, sha256={}...)",
                    futilewire_core::sanitize_terminal_inline(&f.artifact.filename),
                    f.artifact.size,
                    futilewire_core::sanitize_terminal_inline(&f.artifact.detected_mime),
                    &f.artifact.sha256[..f.artifact.sha256.len().min(16)]
                );
            }
            if !exported_obex_paths.is_empty() {
                println!("  已导出 OBEX 文件 {} 个", exported_obex_paths.len());
            }
            for n in &b.notes {
                println!("  [说明] {}", futilewire_core::sanitize_terminal_inline(n));
            }
        }
    }

    Ok(())
}
fn format_decrypted_http_row_line(row: &futilewire_tshark::TlsDecryptedHttpRow) -> String {
    format!(
        "  [{}] #{} stream={} {} -> {} | {} {}{} | 状态={} 类型={}",
        futilewire_core::sanitize_terminal_inline(&row.proto),
        row.frame_number,
        futilewire_core::sanitize_terminal_inline(&row.stream),
        futilewire_core::sanitize_terminal_inline(&row.src),
        futilewire_core::sanitize_terminal_inline(&row.dst),
        futilewire_core::sanitize_terminal_inline(&row.method),
        futilewire_core::sanitize_terminal_inline(&row.host),
        futilewire_core::sanitize_terminal_inline(&row.uri),
        futilewire_core::sanitize_terminal_inline(&row.status),
        futilewire_core::sanitize_terminal_inline(&row.content_type),
    )
}

fn main() -> ExitCode {
    // Windows defaults the main thread stack to 1 MiB, which debug builds of the
    // full CLI dispatch table can exceed. Match Linux's 8 MiB default stack.
    let result = match std::thread::Builder::new()
        .name("futilewire-cli-main".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(run)
    {
        Ok(handle) => match handle.join() {
            Ok(res) => res,
            Err(payload) => {
                let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                    (*s).to_string()
                } else if let Some(s) = payload.downcast_ref::<String>() {
                    s.clone()
                } else {
                    "未知 panic 载荷".to_string()
                };
                eprintln!(
                    "错误：CLI 主执行线程发生内部 panic：{}",
                    futilewire_core::sanitize_terminal_text(&msg, true)
                );
                return ExitCode::from(101);
            }
        },
        Err(err) => {
            eprintln!(
                "警告：无法创建 8 MiB 执行线程（{}），回退到当前线程运行",
                futilewire_core::sanitize_terminal_text(&err.to_string(), true)
            );
            run()
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!(
                "错误：{}",
                futilewire_core::sanitize_terminal_text(&msg, true)
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        commit_temp_file_exclusive, format_decrypted_http_row_line, reject_existing_output_file,
    };
    use futilewire_tshark::TlsDecryptedHttpRow;

    #[test]
    fn exclusive_temp_commit_refuses_overwrite_and_reject_existing_works() {
        let dir = std::env::temp_dir().join(format!(
            "futilewire_cli_commit_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("out.pcap");
        std::fs::write(&dest, b"existing-evidence").unwrap();
        assert!(reject_existing_output_file(&dest).is_err());
        let tmp = dir.join("tmp.pcap");
        std::fs::write(&tmp, b"new-data").unwrap();
        let err = commit_temp_file_exclusive(&tmp, &dest).expect_err("must refuse overwrite");
        assert!(err.contains("已存在"), "err={err}");
        assert_eq!(std::fs::read(&dest).unwrap(), b"existing-evidence");
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&dest);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn tls_decrypted_http_line_uses_stream_label_and_sanitizes_fields() {
        let row = TlsDecryptedHttpRow {
            frame_number: 42,
            proto: "http\x1b[31m".to_string(),
            src: "10.0.0.1\n".to_string(),
            dst: "10.0.0.2\r".to_string(),
            stream: "7\x1b]0;title\x07".to_string(),
            method: "GET".to_string(),
            host: "example.test".to_string(),
            uri: "/secret".to_string(),
            status: "200".to_string(),
            content_type: "text/plain".to_string(),
        };
        let line = format_decrypted_http_row_line(&row);
        assert!(line.contains("stream="), "line={line}");
        assert!(line.contains("10.0.0.1"), "line={line}");
        assert!(line.contains("-> 10.0.0.2"), "line={line}");
        assert!(
            !line.contains("10.0.0.1:7") && !line.contains("10.0.0.2:7"),
            "must not print stream ID in port slots: {line}"
        );
        assert!(!line.contains('\x1b'), "must sanitize ANSI escapes: {line}");
        assert!(
            !line.contains('\n') && !line.contains('\r'),
            "must sanitize control chars: {line}"
        );
    }
}
