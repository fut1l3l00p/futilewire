use std::path::{Path, PathBuf};

use futilewire_core::{
    CaptureStats, DEFAULT_YARA_RULES, DecodeLimits, DecodeOp, ExtractedArtifact, FilterError,
    IntelReport, MAX_TUNNEL_FINDINGS, MAX_TUNNEL_STREAMS, MAX_WEBSHELL_FINDINGS, MAX_WEBSHELL_KEYS,
    ReassemblyConfig, Redactor, WebshellKeyConfig, YaraMatch, analyze_auth_lateral,
    analyze_dns_covert, analyze_icmp_covert, analyze_ics, analyze_intel, analyze_iov,
    analyze_lan_anomalies, analyze_proxy_tunnels, analyze_sql_blind, analyze_tls_summary,
    analyze_usb_hid, analyze_webshells_with_extra_keys, audit_http_transactions, auto_decode,
    build_storyline, compile_yara_rules, export_artifact_checked, extend_storyline_with_ics_iov,
    extend_storyline_with_m4, extract_artifacts, extract_candidate_keys_from_artifacts,
    extract_http_transactions, filter_packets, find_default_clues, index_capture, is_yara_enabled,
    load_noise_whitelist_file, load_webshell_key_file, load_yara_rules_file,
    redact_storyline_report, render_storyline_markdown, run_decode_chain, scan_bytes_with_compiled,
    search_clues,
};
use futilewire_tshark::TsharkBridge;
use serde::Serialize;

use crate::{
    ARTIFACT_BUDGET_BYTES, DEFAULT_WEB_FINDINGS_LIMIT, HTTP_TXN_BODY_BUDGET_BYTES,
    TRIAGE_ARTIFACT_BUDGET_BYTES, analyze_core_capture, analyze_core_pipeline,
    decode_chain_parse_error, ensure_output_outside_capture_tree, mask_decode_step_label,
    safe_write_new_file, search_default_clues_with_decoded, validate_new_output_file_target,
};

#[derive(Serialize)]
struct EnvReport {
    tshark_summary: String,
    tshark_available: bool,
    field_mappings: Vec<(String, Option<String>)>,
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

pub(crate) fn cmd_env(custom_tshark: Option<&Path>, json: bool) -> Result<(), String> {
    let bridge = TsharkBridge::detect(custom_tshark);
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
    Ok(())
}

pub(crate) fn cmd_filter(
    custom_tshark: Option<&Path>,
    file: PathBuf,
    expr: String,
    limit: usize,
    json: bool,
) -> Result<(), String> {
    let index =
        index_capture(&file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;

    let (engine, frames): (&str, Vec<u32>) = match filter_packets(&index, &expr) {
        Ok(idxs) => ("rust-core", idxs.into_iter().map(|i| i + 1).collect()),
        Err(FilterError::NeedsTshark(field)) => {
            let bridge = TsharkBridge::detect(custom_tshark);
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
    Ok(())
}

pub(crate) fn cmd_extract(
    file: PathBuf,
    out: PathBuf,
    carve_polyglot: bool,
    preserve_name: bool,
    yara: bool,
    yara_rules: Option<PathBuf>,
    json: bool,
) -> Result<(), String> {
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

    let index =
        index_capture(&file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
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
        let path = export_artifact_checked(a, &out, Some(&file), preserve_name)
            .map_err(|e| e.to_string())?;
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
    Ok(())
}

pub(crate) fn cmd_search(
    file: PathBuf,
    regex: Option<String>,
    decoded: bool,
    limit: usize,
    json: bool,
) -> Result<(), String> {
    let index =
        index_capture(&file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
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
    Ok(())
}

pub(crate) fn cmd_storyline(
    file: PathBuf,
    format: String,
    with_m4: bool,
    redact: bool,
    out: Option<PathBuf>,
) -> Result<(), String> {
    if let Some(ref out_path) = out {
        validate_new_output_file_target(&file, out_path)?;
    }
    let index =
        index_capture(&file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
    let analysis = analyze_core_capture(
        &index,
        Some(ARTIFACT_BUDGET_BYTES),
        DEFAULT_WEB_FINDINGS_LIMIT,
        true,
    );
    let clues = find_default_clues(&index, &analysis.txns, 300);
    let mut report = build_storyline(
        file.display().to_string(),
        &index,
        &analysis.intel,
        &analysis.web_findings,
        &analysis.webshell_findings,
        &analysis.tunnel_findings,
        &analysis.sql_blinds,
        &analysis.dns_coverts,
        &analysis.icmp_coverts,
        &analysis.artifacts,
        &clues,
    );
    let (auth_report, lan_report) = if with_m4 {
        let ar = analyze_auth_lateral(&index, &analysis.txns, None);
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
    Ok(())
}

pub(crate) fn cmd_decode(
    input: Option<String>,
    chain: Option<String>,
    auto: bool,
    max_depth: Option<usize>,
    max_ratio: Option<usize>,
    max_step_bytes: Option<usize>,
    json: bool,
) -> Result<(), String> {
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
    let mut res = if let Some(spec) = chain
        && !auto
    {
        let mut ops = Vec::new();
        for part in spec.split(',') {
            if !part.trim().is_empty() {
                let op = DecodeOp::from_cli_name(part)
                    .map_err(|e| decode_chain_parse_error(part, &e.to_string()))?;
                ops.push(op);
            }
        }
        if ops.is_empty() {
            return Err("参数错误：--chain 未包含任何有效解码算子".to_string());
        }
        run_decode_chain(&bytes, &ops, &limits).map_err(|e| e.to_string())?
    } else {
        auto_decode(&bytes, &limits)
    };
    for step in &mut res.steps {
        step.op = mask_decode_step_label(&step.op);
    }
    if let Some(reason) = res.stopped_reason.as_mut() {
        *reason = mask_decode_step_label(reason);
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
        );
    } else {
        for s in &res.steps {
            println!(
                "  [{}] {} ({} -> {} B)",
                s.step_index,
                futilewire_core::sanitize_terminal_inline(&s.op),
                s.input_len,
                s.output_len
            );
        }
        if let Some(reason) = &res.stopped_reason {
            println!("提示：{reason}");
        }
        println!(
            "{}",
            futilewire_core::sanitize_terminal_text(&res.final_text, true)
        );
    }
    Ok(())
}

pub(crate) fn cmd_web_audit(file: PathBuf, limit: usize, json: bool) -> Result<(), String> {
    let index =
        index_capture(&file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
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
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_webshell(
    file: PathBuf,
    keys: Vec<String>,
    key_file: Option<PathBuf>,
    auto_keys: bool,
    no_defaults: bool,
    tunnels_only: bool,
    limit: usize,
    json: bool,
) -> Result<(), String> {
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
    let index =
        index_capture(&file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
    let txns = extract_http_transactions(&index, 16 * 1024 * 1024);
    let mut auto_keys_count = 0usize;
    if auto_keys && !tunnels_only {
        let artifacts = extract_artifacts(&index, &txns, 32 * 1024 * 1024);
        let auto_extracted = extract_candidate_keys_from_artifacts(&artifacts);
        auto_keys_count = auto_extracted.len();
        extra_keys.extend(auto_extracted);
    }
    if key_file_count > 0 || auto_keys_count > 0 {
        eprintln!("已加载额外候选密钥：字典 {key_file_count} 条，上传包提取 {auto_keys_count} 条");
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
    Ok(())
}

pub(crate) fn cmd_intel(
    file: PathBuf,
    beacons_only: bool,
    limit: usize,
    json: bool,
) -> Result<(), String> {
    let index =
        index_capture(&file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
    let mut intel = if beacons_only {
        analyze_intel(&index, &[], &[], &[], &[], &[], &[], &[])
    } else {
        let analysis = analyze_core_capture(&index, None, DEFAULT_WEB_FINDINGS_LIMIT, true);
        analysis.intel
    };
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
    Ok(())
}

#[inline(never)]
pub(crate) fn cmd_triage(
    file: &Path,
    noise_rules: Option<&Path>,
    json: bool,
) -> Result<(), String> {
    let index =
        index_capture(file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
    let noise_summary = if let Some(rules_path) = noise_rules {
        let wl = load_noise_whitelist_file(rules_path).map_err(|e| e.to_string())?;
        let txns = extract_http_transactions(&index, HTTP_TXN_BODY_BUDGET_BYTES);
        let http_total = txns.len();

        // Fast pre-check: only HTTP transactions that match a whitelist rule need
        // safety-exemption signals (expensive web/webshell/artifact/intel analysis).
        let mut matched_txns = Vec::new();
        for (idx, tx) in txns.iter().enumerate() {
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
            let domain = (!tx.host.is_empty()).then_some(tx.host.as_str());
            let path = (!tx.path.is_empty()).then_some(tx.path.as_str());
            if wl.first_match(domain, &ips, path, None).is_some() {
                matched_txns.push(idx);
            }
        }

        let need_http_signals = !matched_txns.is_empty();
        let need_tls_rule_eval =
            !wl.ja3.is_empty() || !wl.domains.is_empty() || !wl.cidrs.is_empty();
        let tls_summary = if need_tls_rule_eval {
            Some(analyze_tls_summary(&index))
        } else {
            None
        };
        let need_tls_signals = tls_summary
            .as_ref()
            .is_some_and(|ts| !ts.ja3_top.is_empty());

        // Shared core pipeline runs only when a rule matched or JA3 evaluation needs alerts.
        // Safety signals are never truncated by a display cap (usize::MAX).
        let analysis = if need_http_signals || need_tls_signals {
            Some(analyze_core_pipeline(
                &index,
                txns,
                need_http_signals.then_some(TRIAGE_ARTIFACT_BUDGET_BYTES),
                usize::MAX,
                need_tls_signals,
            ))
        } else {
            None
        };

        let mut suppressed = 0usize;
        let mut exempt = 0usize;
        let mut exempt_samples = Vec::new();
        if need_http_signals && let Some(ref analysis) = analysis {
            let mut high_alerts_by_stream_path: std::collections::HashMap<(u32, String), String> =
                std::collections::HashMap::new();
            for f in &analysis.web_findings {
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
            for f in &analysis.webshell_findings {
                high_alerts_by_stream_path
                    .entry((f.stream_id, f.path.clone()))
                    .or_insert_with(|| format!("Webshell ({})", f.family.label()));
            }

            let mut polyglot_streams: std::collections::HashSet<u32> =
                std::collections::HashSet::new();
            let mut spoof_streams: std::collections::HashSet<u32> =
                std::collections::HashSet::new();
            for a in &analysis.artifacts {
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

            for &idx in &matched_txns {
                let tx = &analysis.txns[idx];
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
                let mut signals =
                    futilewire_core::NoiseSafetySignals::from_http_txn(tx, high_alert);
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
        }

        let mut ja3_total = 0usize;
        let mut ja3_suppressed = 0usize;
        let mut ja3_exempt = 0usize;
        if let Some(ref ts) = tls_summary {
            ja3_total = ts.ja3_top.len();
            if let Some(ref analysis) = analysis {
                let ja3_alerts = futilewire_core::Ja3AlertContext::from_reports(
                    &analysis.web_findings,
                    &analysis.webshell_findings,
                    &analysis.tunnel_findings,
                    Some(&analysis.intel),
                );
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
        }

        Some(TriageNoiseSummary {
            rule_count: wl.rule_count(),
            http_total,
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
pub(crate) fn cmd_ctf(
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
    if let Some(ref out_path) = out {
        validate_new_output_file_target(file.as_path(), out_path)?;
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
        _ => {
            return Err(format!(
                "参数错误：未知 CTF 模式 '{}'",
                futilewire_core::sanitize_terminal_inline(mode.as_str())
            ));
        }
    }

    Ok(())
}
