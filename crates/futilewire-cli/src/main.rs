use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use futilewire_core::{
    CaptureStats, ClueHit, FilterError, ReassemblyConfig, carve_polyglot_children_with_base_id,
    export_artifact, extract_artifacts, extract_http_transactions, filter_packets,
    find_default_clues, index_capture, search_clues,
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
    /// 导出预览版攻击线摘要报告（总览与默认线索；完整因果攻击线规划于 M3）
    Storyline {
        /// PCAP / PCAPNG / btsnoop 路径
        file: PathBuf,
        /// 报告格式：md 或 json
        #[arg(long, default_value = "md", value_parser = ["md", "json"])]
        format: String,
        /// 将报告写入指定文件（默认输出到标准输出）
        #[arg(short, long)]
        out: Option<PathBuf>,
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

#[derive(Serialize)]
struct StorylineReport {
    file: String,
    format: String,
    stats: CaptureStats,
    stream_count: usize,
    meta_entries: usize,
    http_transaction_count: usize,
    clue_count: usize,
    clues: Vec<ClueHit>,
}

fn normalize_components(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(component.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolve an output path (which may not exist yet) to an absolute,
/// symlink-resolved form for containment checks.
fn resolve_target_path(path: &Path) -> Result<PathBuf, String> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| format!("无法获取当前目录：{err}"))?
            .join(path)
    };
    let mut existing = abs.clone();
    let mut suffix = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        suffix.push(name.to_os_string());
        if !existing.pop() {
            break;
        }
    }
    let mut base = if existing.exists() {
        std::fs::canonicalize(&existing).unwrap_or(existing)
    } else {
        existing
    };
    for part in suffix.iter().rev() {
        base.push(part);
    }
    Ok(normalize_components(&base))
}

fn capture_directory(file: &Path) -> Result<PathBuf, String> {
    let parent = file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::canonicalize(parent)
        .map_err(|err| format!("无法解析抓包文件所在目录 {}：{err}", parent.display()))
}

fn ensure_output_outside_capture_tree(file: &Path, out: &Path) -> Result<(), String> {
    let cap_dir = capture_directory(file)?;
    let out_target = resolve_target_path(out)?;
    if out_target.starts_with(&cap_dir) {
        return Err(
            "导出目录不能位于原抓包文件所在目录或其子目录内（禁止向抓包目录树写入文件）"
                .to_string(),
        );
    }
    Ok(())
}

fn markdown_escape(text: &str) -> String {
    text.replace('|', "\\|").replace(['\r', '\n'], " ")
}

fn render_storyline_markdown(report: &StorylineReport) -> String {
    let mut out = String::new();
    out.push_str("# futilewire 攻击线报告（预览摘要）\n\n");
    out.push_str("> 注：当前版本仅汇总总览统计与默认线索；完整因果时序攻击线规划于 M3。\n\n");
    out.push_str(&format!("- 文件：{}\n", report.file));
    out.push_str(&format!("- 格式：{}\n", report.format));
    out.push_str(&format!(
        "- 包数：{} | 时长：{} ms | 流数：{} | 稀疏元数据：{}\n",
        report.stats.packet_count,
        report.stats.duration_ms,
        report.stream_count,
        report.meta_entries
    ));
    out.push_str(&format!(
        "- 畸形：{} | 截断：{} | 分片丢弃：{} | HTTP 事务：{} | 线索：{}\n",
        report.stats.malformed_count,
        report.stats.truncated_count,
        report.stats.fragment_drops,
        report.http_transaction_count,
        report.clue_count
    ));
    out.push_str("\n## 关键线索\n\n");
    if report.clues.is_empty() {
        out.push_str("未发现默认线索。\n");
    } else {
        out.push_str("| 类型 | 来源 | 流 | 帧 | 命中 | 上下文 |\n");
        out.push_str("|---|---|---|---|---|---|\n");
        for clue in &report.clues {
            let stream = clue
                .stream_id
                .map(|id| id.to_string())
                .unwrap_or_else(|| "-".to_string());
            let frame = clue
                .frame_number
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".to_string());
            out.push_str(&format!(
                "| {:?} | {} | {} | {} | {} | {} |\n",
                clue.kind,
                markdown_escape(&clue.source),
                stream,
                frame,
                markdown_escape(&clue.matched),
                markdown_escape(&clue.snippet)
            ));
        }
    }
    out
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
            ensure_output_outside_capture_tree(&file, &out)?;

            let index = index_capture(&file, &ReassemblyConfig::default(), |_| {})
                .map_err(|e| e.to_string())?;
            let txns = extract_http_transactions(&index, 16 * 1024 * 1024);
            let mut artifacts = extract_artifacts(&index, &txns, 64 * 1024 * 1024);
            if carve_polyglot {
                let mut next_base = artifacts.iter().map(|a| a.id).max().unwrap_or(0) + 1;
                let mut carved = Vec::new();
                for a in &artifacts {
                    let children = carve_polyglot_children_with_base_id(a, next_base);
                    next_base = next_base.saturating_add(children.len());
                    carved.extend(children);
                }
                artifacts.extend(carved);
            }

            let mut exported_paths: Vec<Option<PathBuf>> = Vec::new();
            let mut skipped_empty = 0usize;
            for a in &artifacts {
                if a.truncated && a.data.is_empty() {
                    skipped_empty += 1;
                    eprintln!(
                        "警告：工件 #{} ({}) 因内存预算未保留正文内容，已跳过导出",
                        a.id, a.filename
                    );
                    exported_paths.push(None);
                    continue;
                }
                if preserve_name && futilewire_core::extract::is_dangerous_extension(&a.filename) {
                    eprintln!(
                        "警告：保留的文件名带有危险后缀，请勿直接执行：{}",
                        a.filename
                    );
                }
                let path = export_artifact(a, &out, preserve_name).map_err(|e| e.to_string())?;
                exported_paths.push(Some(path));
            }

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&artifacts).map_err(|e| e.to_string())?
                );
            } else {
                let ok_count = exported_paths.iter().filter(|p| p.is_some()).count();
                println!(
                    "共提取 {} 个文件，导出 {ok_count} 个至 {}{}：",
                    artifacts.len(),
                    out.display(),
                    if skipped_empty > 0 {
                        format!("（跳过 {skipped_empty} 个预算未保留正文的空制品）")
                    } else {
                        String::new()
                    }
                );
                for (a, p) in artifacts.iter().zip(exported_paths.iter()) {
                    let ord = index
                        .proto_stream_ord_for(a.stream_id)
                        .unwrap_or(a.stream_id);
                    let dest_str = match p {
                        Some(path) => path
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                        None => "[跳过：预算未保留正文]".to_string(),
                    };
                    println!(
                        "  [#{:<2}] {:?} | 流 #{} | {} 字节{} | {} | 风险: {:?} -> {}",
                        a.id,
                        a.source,
                        ord,
                        a.size,
                        if a.truncated { " [截断]" } else { "" },
                        if a.detected_mime.is_empty() {
                            "unknown"
                        } else {
                            &a.detected_mime
                        },
                        a.risks,
                        dest_str
                    );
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
                (None, true) => {
                    let mut base = find_default_clues(&index, &txns, limit);
                    if base.len() < limit {
                        let rem = limit - base.len();
                        if let Ok(extra) = futilewire_core::search::search_clues_decoded(
                            &index,
                            &txns,
                            r"(?i)(flag|ctf)\{[^}\r\n]{1,200}\}",
                            rem,
                        ) {
                            for h in extra {
                                if !base.iter().any(|b| b.matched == h.matched) {
                                    base.push(h);
                                }
                            }
                        }
                    }
                    base
                }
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
                        h.kind, h.source, stream_ord, h.frame_number, h.matched
                    );
                }
            }
        }
        Commands::Storyline { file, format, out } => {
            let index = index_capture(&file, &ReassemblyConfig::default(), |_| {})
                .map_err(|e| e.to_string())?;
            let txns = extract_http_transactions(&index, 16 * 1024 * 1024);
            let clues = find_default_clues(&index, &txns, 500);
            let report = StorylineReport {
                file: file.display().to_string(),
                format: format!("{:?}", index.format),
                stats: index.stats.clone(),
                stream_count: index.streams.len(),
                meta_entries: index.meta.len(),
                http_transaction_count: txns.len(),
                clue_count: clues.len(),
                clues,
            };
            let rendered = if format == "json" {
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            } else {
                render_storyline_markdown(&report)
            };
            if let Some(out) = out {
                let target_dir = out
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| std::path::Path::new("."));
                ensure_output_outside_capture_tree(&file, target_dir)?;
                std::fs::write(&out, format!("{rendered}\n"))
                    .map_err(|e| format!("写入报告失败 {}：{e}", out.display()))?;
                println!("已写入攻击线报告：{}", out.display());
            } else {
                println!("{rendered}");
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
