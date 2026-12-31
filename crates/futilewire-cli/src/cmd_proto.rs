use std::path::{Path, PathBuf};

use futilewire_core::{
    AuthLateralReport, BtReport, LanAnomalyReport, ReassemblyConfig, TlsSummary, WifiReport,
    analyze_auth_lateral, analyze_bluetooth, analyze_dns_deep, analyze_ics, analyze_iov,
    analyze_lan_anomalies, analyze_mail, analyze_tls_summary, analyze_websocket, analyze_wifi,
    extract_artifacts, extract_http_transactions, index_capture, load_dbc_file, render_hc22000,
};
use futilewire_tshark::{LateralEnrichReport, TlsDecryptReport, TsharkBridge, TsharkError};
use serde::Serialize;

use crate::{
    commit_temp_file_exclusive, create_sibling_temp_path, ensure_existing_ancestors_are_real_dirs,
    ensure_output_outside_capture_tree, format_decrypted_http_row_line,
    reject_existing_output_file, safe_write_new_file, validate_new_output_file_target,
};

pub(crate) fn cmd_tls(
    custom_tshark: Option<&Path>,
    file: PathBuf,
    keylog: Option<PathBuf>,
    tshark_decrypt: bool,
    follow_stream: Option<u32>,
    limit: usize,
    json: bool,
) -> Result<(), String> {
    if follow_stream.is_some() && !tshark_decrypt && keylog.is_none() {
        return Err(
            "参数冲突：--follow-stream 需要配合 --tshark-decrypt 或 --keylog 使用".to_string(),
        );
    }
    let index =
        index_capture(&file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
    let mut summary: TlsSummary = analyze_tls_summary(&index);
    let mut warnings: Vec<String> = Vec::new();
    let mut decrypt_report: Option<TlsDecryptReport> = None;

    let should_invoke_tshark = keylog.is_some()
        || (tshark_decrypt && (summary.tls_dsb_count > 0 || follow_stream.is_some()));

    if should_invoke_tshark {
        let bridge = TsharkBridge::detect(custom_tshark);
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
    Ok(())
}

pub(crate) fn cmd_auth(
    custom_tshark: Option<&Path>,
    file: PathBuf,
    tshark_enrich: bool,
    limit: usize,
    json: bool,
) -> Result<(), String> {
    let index =
        index_capture(&file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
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
        let bridge = TsharkBridge::detect(custom_tshark);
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
    Ok(())
}

pub(crate) fn cmd_lan(file: PathBuf, limit: usize, json: bool) -> Result<(), String> {
    let index =
        index_capture(&file, &ReassemblyConfig::default(), |_| {}).map_err(|e| e.to_string())?;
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
                futilewire_core::sanitize_terminal_inline(r.inner_dst_ip.as_deref().unwrap_or("—")),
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
    Ok(())
}

#[inline(never)]
pub(crate) fn cmd_ioc(
    file: &Path,
    rule_paths: &[PathBuf],
    limit: usize,
    json: bool,
) -> Result<(), String> {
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
pub(crate) fn cmd_ics(
    file: &Path,
    limit: usize,
    out: Option<&Path>,
    json: bool,
) -> Result<(), String> {
    if let Some(out_path) = out {
        validate_new_output_file_target(file, out_path)?;
    }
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
pub(crate) fn cmd_iov(
    file: &Path,
    dbc: Option<&Path>,
    limit: usize,
    out: Option<&Path>,
    json: bool,
) -> Result<(), String> {
    if let Some(out_path) = out {
        validate_new_output_file_target(file, out_path)?;
    }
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
pub(crate) fn cmd_websocket(file: &Path, limit: usize, json: bool) -> Result<(), String> {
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
pub(crate) fn cmd_mail(file: &Path, limit: usize, json: bool) -> Result<(), String> {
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
pub(crate) fn cmd_dns(file: &Path, limit: usize, json: bool) -> Result<(), String> {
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
#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_wireless(
    custom_tshark: Option<&Path>,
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
        let bridge = TsharkBridge::detect(custom_tshark);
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
                let _ = std::fs::remove_file(&target);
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
        // Reuse one bridge instance so ATT/OBEX bounded extractors share its combined
        // single-pass cache (at most one tshark capture scan for both enrichments).
        let bridge = TsharkBridge::detect(custom_tshark);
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
