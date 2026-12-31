use std::path::{Path, PathBuf};

use futilewire_core::{
    EvidenceBundleOptions, EvidenceInput, FilterError, ReassemblyConfig, analyze_auth_lateral,
    analyze_dns_deep, analyze_lan_anomalies, analyze_tls_summary, build_storyline,
    export_evidence_bundle, export_subpcap_all, export_subpcap_by_indices,
    export_subpcap_by_ranges, extend_storyline_with_m4, filter_packets, find_default_clues,
    index_capture, load_redaction_config_file, parse_frame_ranges,
};
use futilewire_tshark::TsharkBridge;

use crate::{
    ARTIFACT_BUDGET_BYTES, DEFAULT_WEB_FINDINGS_LIMIT, analyze_core_capture,
    validate_new_output_dir_target, validate_new_output_file_target,
};

pub(crate) fn cmd_export_pcap(
    custom_tshark: Option<&Path>,
    file: PathBuf,
    out: PathBuf,
    filter: Option<String>,
    frames: Option<String>,
    limit: Option<usize>,
    json: bool,
) -> Result<(), String> {
    validate_new_output_file_target(&file, &out)?;
    let index =
        index_capture(&file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
    let report = if let Some(ref spec) = frames {
        let ranges = parse_frame_ranges(spec).map_err(|e| e.to_string())?;
        export_subpcap_by_ranges(&index, &file, &ranges, &out, limit, None)
            .map_err(|e| e.to_string())?
    } else if let Some(ref expr) = filter {
        match filter_packets(&index, expr) {
            Ok(idxs) => export_subpcap_by_indices(&index, &file, &idxs, &out, limit, None)
                .map_err(|e| e.to_string())?,
            Err(FilterError::NeedsTshark(field)) => {
                let bridge = TsharkBridge::detect(custom_tshark);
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
            futilewire_core::sanitize_terminal_inline(&report.output_path.display().to_string()),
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
    Ok(())
}

pub(crate) fn cmd_evidence(
    custom_tshark: Option<&Path>,
    file: PathBuf,
    out: PathBuf,
    filter: Option<String>,
    redact: bool,
    redact_config: Option<PathBuf>,
    json: bool,
) -> Result<(), String> {
    validate_new_output_dir_target(&file, &out)?;
    let loaded_redaction_cfg = if let Some(ref cfg_path) = redact_config {
        Some(load_redaction_config_file(cfg_path).map_err(|e| e.to_string())?)
    } else {
        None
    };
    let effective_redact = redact || loaded_redaction_cfg.is_some();
    let index =
        index_capture(&file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
    let diagnostics: Vec<String> = Vec::new();
    let matched_frames: Option<std::collections::HashSet<u32>> = if let Some(ref expr) = filter {
        match filter_packets(&index, expr) {
            Ok(idxs) => Some(idxs.into_iter().map(|i| i.saturating_add(1)).collect()),
            Err(FilterError::NeedsTshark(field)) => {
                let bridge = TsharkBridge::detect(custom_tshark);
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
    let analysis = analyze_core_capture(
        &index,
        Some(ARTIFACT_BUDGET_BYTES),
        DEFAULT_WEB_FINDINGS_LIMIT,
        true,
    );
    let clues = find_default_clues(&index, &analysis.txns, 300);
    let tls_summary = analyze_tls_summary(&index);
    let auth_report = analyze_auth_lateral(&index, &analysis.txns, None);
    let lan_report = analyze_lan_anomalies(&index, None);
    let mut storyline = build_storyline(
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
    extend_storyline_with_m4(&mut storyline, &auth_report, &lan_report);
    let input = EvidenceInput {
        capture_path: &file,
        index: &index,
        filter_expr: filter.as_deref(),
        matched_packets,
        matched_frames: matched_frames.as_ref(),
        storyline: &storyline,
        intel: &analysis.intel,
        web_findings: &analysis.web_findings,
        webshell_findings: &analysis.webshell_findings,
        tunnel_findings: &analysis.tunnel_findings,
        artifacts: &analysis.artifacts,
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
            futilewire_core::sanitize_terminal_inline(&report.out_dir.display().to_string()),
            report.files.len(),
            report.redacted,
            report.redaction_count
        );
        for f in &report.files {
            println!("  - {}", futilewire_core::sanitize_terminal_inline(f));
        }
    }
    Ok(())
}

#[inline(never)]
pub(crate) fn cmd_handoff(
    file: &Path,
    out_dir: &Path,
    rule_paths: &[PathBuf],
    redact: bool,
    json: bool,
) -> Result<(), String> {
    validate_new_output_dir_target(file, out_dir)?;
    let ioc_rules = if rule_paths.is_empty() {
        None
    } else {
        Some(futilewire_core::load_ioc_rule_files(rule_paths).map_err(|e| e.to_string())?)
    };
    let index =
        index_capture(file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
    let analysis = analyze_core_capture(
        &index,
        Some(ARTIFACT_BUDGET_BYTES),
        DEFAULT_WEB_FINDINGS_LIMIT,
        true,
    );
    let clues = find_default_clues(&index, &analysis.txns, 300);
    let mut storyline = build_storyline(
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
    let ioc_report = if let Some(ref rules) = ioc_rules {
        let tls_summary = analyze_tls_summary(&index);
        let dns_deep = analyze_dns_deep(&index, &analysis.txns);
        let rep = futilewire_core::match_ioc_rules_cancellable(
            rules,
            &index,
            &analysis.txns,
            &analysis.artifacts,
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
        artifacts: &analysis.artifacts,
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
pub(crate) fn cmd_triage_dir(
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
pub(crate) fn cmd_diff_pcap(
    baseline: &Path,
    target: &Path,
    limit: usize,
    json: bool,
) -> Result<(), String> {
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
pub(crate) fn cmd_merge_pcap(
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
