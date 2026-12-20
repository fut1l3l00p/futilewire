use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use futilewire_core::{
    CaptureStats, FilterError, ReassemblyConfig, carve_polyglot_children, export_artifact,
    extract_artifacts, extract_http_transactions, filter_packets, find_default_clues,
    index_capture, search_clues,
};
use futilewire_tshark::TsharkBridge;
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
        /// 最多返回命中条数
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// 以 JSON 格式输出
        #[arg(long)]
        json: bool,
    },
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
}

#[derive(Serialize)]
struct FilterReport {
    engine: String,
    expr: String,
    match_count: usize,
    sample_frames: Vec<u32>,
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
        Commands::Triage { file, json } => {
            let index = index_capture(&file, &ReassemblyConfig::default(), |_| {})
                .map_err(|e| e.to_string())?;
            if json {
                let report = TriageReport {
                    file: file.display().to_string(),
                    format: format!("{:?}", index.format),
                    stats: index.stats.clone(),
                    stream_count: index.streams.len(),
                    meta_entries: index.meta.len(),
                    packet_record_bytes: std::mem::size_of::<futilewire_core::PacketRecord>(),
                    tshark_summary: "按需探测（执行 env 查看）".to_string(),
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!("文件：{}", file.display());
                println!("格式：{:?} | 大小：{} 字节", index.format, index.stats.file_size);
                println!(
                    "包数：{} | 流数：{} | 稀疏元数据：{} | 单包索引：{} 字节",
                    index.stats.packet_count,
                    index.streams.len(),
                    index.meta.len(),
                    std::mem::size_of::<futilewire_core::PacketRecord>()
                );
                println!(
                    "时长：{} ms | 畸形：{} | 截断：{} | 分片丢弃：{} | DSB：{}",
                    index.stats.duration_ms,
                    index.stats.malformed_count,
                    index.stats.truncated_count,
                    index.stats.fragment_drops,
                    index.stats.dsb_count
                );
                println!(
                    "无线特征：802.11={} | Bluetooth={}",
                    index.stats.has_wireless, index.stats.has_bluetooth
                );
                println!("引擎：纯 Rust 内核（tshark 按需调用，可用 `env` 检查）");
            }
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
                        index.packet_protocol_label(idx),
                        src,
                        dst,
                        index.packet_summary(idx)
                    );
                }
            }
        }
        Commands::Extract {
            file,
            out,
            carve_polyglot,
            preserve_name,
            json,
        } => {
            if let Some(parent) = file.parent() {
                let cap_dir = if parent.as_os_str().is_empty() {
                    std::path::Path::new(".")
                } else {
                    parent
                };
                if let (Ok(a), Ok(b)) = (std::fs::canonicalize(cap_dir), std::fs::canonicalize(&out))
                    && a == b
                {
                    return Err("导出目录不能与原抓包文件位于同一目录".to_string());
                }
            }

            let index = index_capture(&file, &ReassemblyConfig::default(), |_| {})
                .map_err(|e| e.to_string())?;
            let txns = extract_http_transactions(&index, 16 * 1024 * 1024);
            let mut artifacts = extract_artifacts(&index, &txns, 64 * 1024 * 1024);
            if carve_polyglot {
                let mut carved = Vec::new();
                for a in &artifacts {
                    carved.extend(carve_polyglot_children(a));
                }
                let base_id = artifacts.iter().map(|a| a.id).max().unwrap_or(0) + 1;
                for (i, mut c) in carved.into_iter().enumerate() {
                    c.id = base_id + i;
                    artifacts.push(c);
                }
            }

            let mut exported_paths = Vec::new();
            for a in &artifacts {
                if preserve_name
                    && futilewire_core::extract::is_dangerous_extension(&a.filename)
                {
                    eprintln!(
                        "警告：保留的文件名带有危险后缀，请勿直接执行：{}",
                        a.filename
                    );
                }
                let path =
                    export_artifact(a, &out, preserve_name).map_err(|e| e.to_string())?;
                exported_paths.push(path);
            }

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&artifacts).map_err(|e| e.to_string())?
                );
            } else {
                println!("共提取并导出 {} 个文件至 {}：", artifacts.len(), out.display());
                for (a, p) in artifacts.iter().zip(exported_paths.iter()) {
                    println!(
                        "  [#{:<2}] {:?} | 流 #{} | {} 字节{} | {} | 风险: {:?} -> {}",
                        a.id,
                        a.source,
                        a.stream_id,
                        a.size,
                        if a.truncated { " [截断]" } else { "" },
                        if a.detected_mime.is_empty() {
                            "unknown"
                        } else {
                            &a.detected_mime
                        },
                        a.risks,
                        p.file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default()
                    );
                }
            }
        }
        Commands::Search {
            file,
            regex,
            limit,
            json,
        } => {
            let index = index_capture(&file, &ReassemblyConfig::default(), |_| {})
                .map_err(|e| e.to_string())?;
            let txns = extract_http_transactions(&index, 16 * 1024 * 1024);
            let hits = match regex {
                Some(pat) => search_clues(&index, &txns, &pat, limit).map_err(|e| e.to_string())?,
                None => find_default_clues(&index, &txns, limit),
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&hits).map_err(|e| e.to_string())?
                );
            } else {
                println!("命中 {} 条线索：", hits.len());
                for h in hits {
                    println!(
                        "  [{:?}] {} | 流={:?} 包={:?} | {}",
                        h.kind, h.source, h.stream_id, h.frame_number, h.matched
                    );
                }
            }
        }
    }

    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("错误：{msg}");
            ExitCode::FAILURE
        }
    }
}
