use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod cmd_core;
mod cmd_ops;
mod cmd_proto;
mod mcp;

use clap::{Parser, Subcommand};
use futilewire_core::{
    ExtractedArtifact, IntelReport, WebshellKeyConfig, analyze_dns_covert, analyze_icmp_covert,
    analyze_intel, analyze_proxy_tunnels, analyze_sql_blind, analyze_webshells,
    audit_http_transactions, extract_artifacts, extract_http_transactions, find_default_clues,
};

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

pub(crate) fn ensure_output_outside_capture_tree(file: &Path, out: &Path) -> Result<(), String> {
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

pub(crate) fn ensure_existing_ancestors_are_real_dirs(out: &Path) -> Result<(), String> {
    futilewire_core::fs_safe::validate_ancestors_no_symlink(out, "输出路径")
        .map_err(|e| e.to_string())
}

/// Fast-fail validation for a new output file before running expensive analysis/rendering.
pub(crate) fn validate_new_output_file_target(capture: &Path, out: &Path) -> Result<(), String> {
    ensure_output_outside_capture_tree(capture, out)?;
    ensure_existing_ancestors_are_real_dirs(out)?;
    reject_existing_output_file(out)?;
    Ok(())
}

/// Fast-fail validation for a brand-new output directory before running analysis/rendering.
pub(crate) fn validate_new_output_dir_target(capture: &Path, out: &Path) -> Result<(), String> {
    if out.as_os_str().is_empty() {
        return Err("输出目录不能为空".to_string());
    }
    ensure_output_outside_capture_tree(capture, out)?;
    ensure_existing_ancestors_are_real_dirs(out)?;
    match std::fs::symlink_metadata(out) {
        Ok(meta) => {
            if futilewire_core::fs_safe::is_symlink_or_reparse(&meta) || !meta.file_type().is_dir()
            {
                Err(format!(
                    "安全拒绝：目标路径是符号链接、重解析点或非目录 {}",
                    out.display()
                ))
            } else {
                Err(format!(
                    "安全拒绝：目标目录已存在（请指定新目录，防止覆盖证据）{}",
                    out.display()
                ))
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("无法校验输出目录 {}：{err}", out.display())),
    }
}

/// Write bytes exclusively to a new file outside the capture directory tree,
/// refusing symlinks/reparse points, directories, and existing regular/hard-linked files.
pub(crate) fn safe_write_new_file(capture: &Path, out: &Path, bytes: &[u8]) -> Result<(), String> {
    ensure_output_outside_capture_tree(capture, out)?;
    ensure_existing_ancestors_are_real_dirs(out)?;
    if let Ok(meta) = std::fs::symlink_metadata(out) {
        if futilewire_core::fs_safe::is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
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
    // Post-create containment & ancestor verification to defend against parent-dir TOCTOU.
    if let Err(err) = ensure_existing_ancestors_are_real_dirs(out)
        .and_then(|_| ensure_output_outside_capture_tree(capture, out))
    {
        let _ = futilewire_core::fs_safe::remove_file_if_same_identity(out, f);
        return Err(err);
    }
    use std::io::Write as _;
    if let Err(e) = f.write_all(bytes).and_then(|_| f.flush()) {
        let _ = futilewire_core::fs_safe::remove_file_if_same_identity(out, f);
        return Err(format!("写入文件失败 {}：{e}", out.display()));
    }
    Ok(())
}

pub(crate) fn reject_existing_output_file(out: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(out) {
        Ok(meta) => {
            if futilewire_core::fs_safe::is_symlink_or_reparse(&meta) || !meta.file_type().is_file()
            {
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

pub(crate) fn create_sibling_temp_path(dest: &Path) -> Result<PathBuf, String> {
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

pub(crate) fn commit_temp_file_exclusive(tmp: &Path, dest: &Path) -> Result<(), String> {
    futilewire_core::fs_safe::commit_temp_file_no_overwrite(tmp, dest).map_err(|err| {
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "安全拒绝：目标文件已存在（请指定新路径，防止覆盖证据）{}",
                dest.display()
            )
        } else {
            format!("提交输出文件失败 {}：{err}", dest.display())
        }
    })
}

const DEFAULT_DECODED_CLUE_REGEX: &str = r"(?i)(?:flag|ctf)\{[^}\r\n]{1,256}\}";

pub(crate) const HTTP_TXN_BODY_BUDGET_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const ARTIFACT_BUDGET_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const TRIAGE_ARTIFACT_BUDGET_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const DEFAULT_WEB_FINDINGS_LIMIT: usize = 500;

pub(crate) fn mask_decode_step_label(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    let masked = match lower.find("xorkey") {
        Some(pos) => {
            let marker_len = if lower[pos..].starts_with("xorkey:") {
                "xorkey:".len()
            } else {
                "xorkey".len()
            };
            let value_start = pos + marker_len;
            let value = &raw[value_start..];
            let len = value.chars().count();
            format!("{}***(len={len})", &raw[..value_start])
        }
        None => raw.to_string(),
    };
    futilewire_core::sanitize_terminal_inline(&masked)
}

pub(crate) fn decode_chain_parse_error(part: &str, err: &str) -> String {
    let trimmed = part.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("xor:") || lower.starts_with("xorkey") {
        "解码链 XOR 参数无效（密钥已遮罩）".to_string()
    } else {
        futilewire_core::sanitize_terminal_inline(err)
    }
}

#[derive(Default)]
pub(crate) struct CoreAnalysis {
    pub(crate) txns: Vec<futilewire_core::HttpTransaction>,
    pub(crate) artifacts: Vec<ExtractedArtifact>,
    pub(crate) web_findings: Vec<futilewire_core::WebFinding>,
    pub(crate) webshell_findings: Vec<futilewire_core::WebshellFinding>,
    pub(crate) tunnel_findings: Vec<futilewire_core::TunnelFinding>,
    pub(crate) sql_blinds: Vec<futilewire_core::SqlBlindResult>,
    pub(crate) dns_coverts: Vec<futilewire_core::DnsCovertChannel>,
    pub(crate) icmp_coverts: Vec<futilewire_core::IcmpCovertResult>,
    pub(crate) intel: IntelReport,
}

pub(crate) fn analyze_core_pipeline(
    index: &futilewire_core::CaptureIndex,
    txns: Vec<futilewire_core::HttpTransaction>,
    artifact_budget: Option<usize>,
    web_findings_limit: usize,
    compute_intel: bool,
) -> CoreAnalysis {
    let artifacts = match artifact_budget {
        Some(budget) => extract_artifacts(index, &txns, budget),
        None => Vec::new(),
    };
    let web_findings = if txns.is_empty() {
        Vec::new()
    } else {
        audit_http_transactions(&txns, web_findings_limit)
    };
    let webshell_findings = if txns.is_empty() {
        Vec::new()
    } else {
        analyze_webshells(&txns, &WebshellKeyConfig::default())
    };
    let (tunnel_findings, sql_blinds, dns_coverts, icmp_coverts, intel) = if compute_intel {
        let tunnel_findings = analyze_proxy_tunnels(index, &txns);
        let sql_blinds = if txns.is_empty() {
            Vec::new()
        } else {
            analyze_sql_blind(index, &txns)
        };
        let dns_coverts = analyze_dns_covert(index);
        let icmp_coverts = analyze_icmp_covert(index);
        let intel = analyze_intel(
            index,
            &txns,
            &web_findings,
            &webshell_findings,
            &tunnel_findings,
            &sql_blinds,
            &dns_coverts,
            &icmp_coverts,
        );
        (
            tunnel_findings,
            sql_blinds,
            dns_coverts,
            icmp_coverts,
            intel,
        )
    } else {
        (
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            IntelReport::default(),
        )
    };
    CoreAnalysis {
        txns,
        artifacts,
        web_findings,
        webshell_findings,
        tunnel_findings,
        sql_blinds,
        dns_coverts,
        icmp_coverts,
        intel,
    }
}

pub(crate) fn analyze_core_capture(
    index: &futilewire_core::CaptureIndex,
    artifact_budget: Option<usize>,
    web_findings_limit: usize,
    compute_intel: bool,
) -> CoreAnalysis {
    let txns = extract_http_transactions(index, HTTP_TXN_BODY_BUDGET_BYTES);
    analyze_core_pipeline(
        index,
        txns,
        artifact_budget,
        web_findings_limit,
        compute_intel,
    )
}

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
            cmd_core::cmd_env(custom_tshark.as_deref(), json)?;
        }
        Commands::Triage {
            file,
            noise_rules,
            json,
        } => {
            cmd_core::cmd_triage(&file, noise_rules.as_deref(), json)?;
        }
        Commands::Filter {
            file,
            expr,
            limit,
            json,
        } => {
            cmd_core::cmd_filter(custom_tshark.as_deref(), file, expr, limit, json)?;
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
            cmd_core::cmd_extract(
                file,
                out,
                carve_polyglot,
                preserve_name,
                yara,
                yara_rules,
                json,
            )?;
        }
        Commands::Search {
            file,
            regex,
            decoded,
            limit,
            json,
        } => {
            cmd_core::cmd_search(file, regex, decoded, limit, json)?;
        }
        Commands::Storyline {
            file,
            format,
            with_m4,
            redact,
            out,
        } => {
            cmd_core::cmd_storyline(file, format, with_m4, redact, out)?;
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
            cmd_core::cmd_decode(
                input,
                chain,
                auto,
                max_depth,
                max_ratio,
                max_step_bytes,
                json,
            )?;
        }
        Commands::WebAudit { file, limit, json } => {
            cmd_core::cmd_web_audit(file, limit, json)?;
        }
        Commands::Ctf {
            file,
            mode,
            full,
            out,
            index: export_index,
            json,
        } => {
            cmd_core::cmd_ctf(file, mode, full, out, export_index, json)?;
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
            cmd_core::cmd_webshell(
                file,
                keys,
                key_file,
                auto_keys,
                no_defaults,
                tunnels_only,
                limit,
                json,
            )?;
        }
        Commands::Intel {
            file,
            beacons_only,
            limit,
            json,
        } => {
            cmd_core::cmd_intel(file, beacons_only, limit, json)?;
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
            cmd_proto::cmd_wireless(
                custom_tshark.as_deref(),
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
            cmd_proto::cmd_tls(
                custom_tshark.as_deref(),
                file,
                keylog,
                tshark_decrypt,
                follow_stream,
                limit,
                json,
            )?;
        }
        Commands::ExportPcap {
            file,
            out,
            filter,
            frames,
            limit,
            json,
        } => {
            cmd_ops::cmd_export_pcap(
                custom_tshark.as_deref(),
                file,
                out,
                filter,
                frames,
                limit,
                json,
            )?;
        }
        Commands::Evidence {
            file,
            out,
            filter,
            redact,
            redact_config,
            json,
        } => {
            cmd_ops::cmd_evidence(
                custom_tshark.as_deref(),
                file,
                out,
                filter,
                redact,
                redact_config,
                json,
            )?;
        }
        Commands::Auth {
            file,
            tshark_enrich,
            limit,
            json,
        } => {
            cmd_proto::cmd_auth(custom_tshark.as_deref(), file, tshark_enrich, limit, json)?;
        }
        Commands::Lan { file, limit, json } => {
            cmd_proto::cmd_lan(file, limit, json)?;
        }
        Commands::Ics {
            file,
            limit,
            out,
            json,
        } => {
            cmd_proto::cmd_ics(&file, limit, out.as_deref(), json)?;
        }
        Commands::Iov {
            file,
            dbc,
            limit,
            out,
            json,
        } => {
            cmd_proto::cmd_iov(&file, dbc.as_deref(), limit, out.as_deref(), json)?;
        }
        Commands::Websocket { file, limit, json } => {
            cmd_proto::cmd_websocket(&file, limit, json)?;
        }
        Commands::Mail { file, limit, json } => {
            cmd_proto::cmd_mail(&file, limit, json)?;
        }
        Commands::Dns { file, limit, json } => {
            cmd_proto::cmd_dns(&file, limit, json)?;
        }
        Commands::DiffPcap {
            baseline,
            target,
            limit,
            json,
        } => {
            cmd_ops::cmd_diff_pcap(&baseline, &target, limit, json)?;
        }
        Commands::MergePcap {
            files,
            out,
            offsets,
            json,
        } => {
            cmd_ops::cmd_merge_pcap(&files, &out, &offsets, json)?;
        }
        Commands::Ioc {
            file,
            rules,
            limit,
            json,
        } => {
            cmd_proto::cmd_ioc(&file, &rules, limit, json)?;
        }
        Commands::Handoff {
            file,
            out,
            rules,
            redact,
            json,
        } => {
            cmd_ops::cmd_handoff(&file, &out, &rules, redact, json)?;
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
            cmd_ops::cmd_triage_dir(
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

pub(crate) fn format_decrypted_http_row_line(
    row: &futilewire_tshark::TlsDecryptedHttpRow,
) -> String {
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
