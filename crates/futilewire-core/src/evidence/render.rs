use crate::model::sanitize_terminal_inline;

use super::snapshot::BundleReportJson;
use super::{csv_field, escape_html};

fn md_escape(raw: &str) -> String {
    let sanitized = sanitize_terminal_inline(raw);
    let mut out = String::with_capacity(sanitized.len() + 8);
    for ch in sanitized.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '<' => out.push_str("\\<"),
            '>' => out.push_str("\\>"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            '`' => out.push_str("\\`"),
            '*' => out.push_str("\\*"),
            '_' => out.push_str("\\_"),
            '~' => out.push_str("\\~"),
            _ => out.push(ch),
        }
    }
    out
}

fn md_cell(raw: &str) -> String {
    md_escape(raw)
}

// ---------------------------------------------------------------------------
// Renderers (HTML / CSV / Markdown)
// ---------------------------------------------------------------------------

pub(super) fn render_alerts_csv(report: &BundleReportJson) -> String {
    let mut out = String::from(
        "source,stream_id,frame_number,severity,category,title,location,detail,attack_mappings\n",
    );
    for a in &report.alerts {
        let frame = a.frame_number.map(|v| v.to_string()).unwrap_or_default();
        let tags = a.attack_tags.join("; ");
        let cols = [
            csv_field(&a.source),
            csv_field(&a.stream_id.to_string()),
            csv_field(&frame),
            csv_field(&a.severity),
            csv_field(&a.category),
            csv_field(&a.title),
            csv_field(&a.location),
            csv_field(&a.detail),
            csv_field(&tags),
        ];
        out.push_str(&cols.join(","));
        out.push('\n');
    }
    out
}

pub(super) fn render_storyline_csv(report: &BundleReportJson) -> String {
    let mut out = String::from(
        "id,stage,severity,title,detail,src_ip,dst_ip,stream_id,frame_number,ts_rel_ms,source_module,attack_tactics,attack_techniques\n",
    );
    for ev in &report.storyline {
        let src = ev.src_ip.as_deref().unwrap_or("");
        let dst = ev.dst_ip.as_deref().unwrap_or("");
        let sid = ev.stream_id.map(|v| v.to_string()).unwrap_or_default();
        let frm = ev.frame_number.map(|v| v.to_string()).unwrap_or_default();
        let ts = ev.ts_rel_ms.map(|v| v.to_string()).unwrap_or_default();
        let tactics = ev
            .attack_mappings
            .iter()
            .map(|m| m.tactic_id.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        let techs = ev
            .attack_mappings
            .iter()
            .map(|m| m.technique_id.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        let cols = [
            csv_field(&ev.id.to_string()),
            csv_field(&ev.stage),
            csv_field(&ev.severity),
            csv_field(&ev.title),
            csv_field(&ev.detail),
            csv_field(src),
            csv_field(dst),
            csv_field(&sid),
            csv_field(&frm),
            csv_field(&ts),
            csv_field(&ev.source_module),
            csv_field(&tactics),
            csv_field(&techs),
        ];
        out.push_str(&cols.join(","));
        out.push('\n');
    }
    out
}

pub(super) fn render_markdown(report: &BundleReportJson) -> String {
    let mut out = String::new();
    out.push_str("# futilewire 离线证据包报告\n\n");
    out.push_str(&format!(
        "- 证据包版本：`{}`\n",
        md_cell(&report.bundle_version)
    ));
    out.push_str(&format!(
        "- 工具版本：`{}`\n",
        md_cell(&report.tool_version)
    ));
    out.push_str(&format!(
        "- 生成时间：`{}`\n",
        md_cell(&report.generated_at)
    ));
    out.push_str(&format!(
        "- 脱敏模式：`{}`\n",
        if report.redacted {
            "已启用 (--redact)"
        } else {
            "未启用"
        }
    ));
    out.push_str(&format!(
        "- 抓包文件：`{}`\n",
        md_cell(&report.capture_file)
    ));
    out.push_str(&format!(
        "- 容器格式：`{}`\n",
        md_cell(&report.capture_format)
    ));
    out.push_str(&format!("- 数据包数：{}\n", report.stats.packet_count));
    if let Some(ref f) = report.filter_expr {
        let hit = match report.matched_packets {
            Some(n) => format!("命中 {n} 包"),
            None => "未统计".to_string(),
        };
        let scope = report
            .filter_scope
            .as_deref()
            .map(|sc| format!("，作用域：`{}`", md_cell(sc)))
            .unwrap_or_default();
        out.push_str(&format!("- 过滤表达式：`{}`（{hit}{scope}）\n", md_cell(f)));
    } else if let Some(sc) = report.filter_scope.as_deref() {
        let hit = match report.matched_packets {
            Some(n) => format!("命中 {n} 包"),
            None => "未统计".to_string(),
        };
        out.push_str(&format!("- 过滤作用域：`{}`（{hit}）\n", md_cell(sc)));
    }
    out.push_str(&format!("- 摘要：{}\n\n", md_cell(&report.summary)));

    if !report.top_endpoints.is_empty() {
        out.push_str("## 高风险端点\n\n");
        out.push_str(
            "| IP | 风险分 | 等级 | 发送/接收 (B) | 告警 | 依据 |\n|---|---|---|---|---|---|\n",
        );
        for e in &report.top_endpoints {
            let reason = if e.reasons.is_empty() {
                "-".to_string()
            } else {
                e.reasons.join("；")
            };
            out.push_str(&format!(
                "| `{}` | {} | {} | {}/{} | {} | {} |\n",
                md_cell(&e.ip),
                e.risk_score,
                md_cell(&e.risk_level),
                e.bytes_sent,
                e.bytes_recv,
                e.alerts_total,
                md_cell(&reason)
            ));
        }
        out.push('\n');
    }

    out.push_str(&format!("## 攻击线事件 ({})\n\n", report.storyline.len()));
    if report.storyline.is_empty() {
        out.push_str("无显著攻击线事件。\n\n");
    } else {
        out.push_str(
            "| # | 阶段 | 严重度 | ATT&CK | 标题 | 帧/流 | 详情 |\n|---|---|---|---|---|---|---|\n",
        );
        for ev in &report.storyline {
            let attack = ev
                .attack_mappings
                .iter()
                .map(|m| format!("{}/{}", m.tactic_id, m.technique_id))
                .collect::<Vec<_>>()
                .join(", ");
            let loc = format!(
                "F={}/S={}",
                ev.frame_number
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                ev.stream_id
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".to_string())
            );
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} |\n",
                ev.id,
                md_cell(&ev.stage),
                md_cell(&ev.severity),
                md_cell(if attack.is_empty() { "-" } else { &attack }),
                md_cell(&ev.title),
                loc,
                md_cell(&ev.detail)
            ));
        }
        out.push('\n');
    }

    out.push_str(&format!("## 告警明细 ({})\n\n", report.alerts.len()));
    if report.alerts.is_empty() {
        out.push_str("无 Web / Webshell / 隧道告警。\n\n");
    } else {
        out.push_str(
            "| 来源 | 严重度 | 类别 | ATT&CK | 标题 | 详情 |\n|---|---|---|---|---|---|\n",
        );
        for a in &report.alerts {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                md_cell(&a.source),
                md_cell(&a.severity),
                md_cell(&a.category),
                md_cell(&a.attack_tags.join(", ")),
                md_cell(&a.title),
                md_cell(&a.detail)
            ));
        }
        out.push('\n');
    }

    out.push_str("## TLS / JA3 摘要\n\n");
    out.push_str(&format!(
        "- TLS 包数：{} | ClientHello：{} | ServerHello：{} | DSB：{}\n",
        report.tls_summary.tls_packets,
        report.tls_summary.client_hello_count,
        report.tls_summary.server_hello_count,
        report.tls_summary.pcapng_dsb_count
    ));
    if !report.tls_summary.ja3_top.is_empty() {
        out.push_str("- JA3 TOP：\n");
        for j in report.tls_summary.ja3_top.iter().take(10) {
            out.push_str(&format!(
                "  - `{}`（{} 次，首帧 #{}）\n",
                md_cell(&j.value),
                j.count,
                j.first_frame
            ));
        }
    }
    out.push('\n');

    if let Some(ref al) = report.auth_lateral {
        out.push_str(&format!(
            "## 认证与横向移动（事件 {} 条，聚合组 {} 条，横向线索 {} 条）\n\n",
            al.total_events,
            al.groups.len(),
            al.lateral_hints.len()
        ));
        if !al.groups.is_empty() {
            out.push_str(
                "| 协议 | 源 -> 目标 | 用户 | 尝试/失败/成功 | 标志 |\n|---|---|---|---|---|\n",
            );
            for g in al.groups.iter().take(30) {
                let flags = match (g.compromised_suspected, g.is_bruteforce) {
                    (true, _) => "疑失陷",
                    (false, true) => "爆破",
                    _ => "-",
                };
                out.push_str(&format!(
                    "| {} | `{}` -> `{}:{}` | `{}` | {}/{}/{} | {} |\n",
                    md_cell(&g.protocol),
                    md_cell(&g.src_ip),
                    md_cell(&g.dst_ip),
                    g.dst_port,
                    md_cell(if g.username.is_empty() {
                        "-"
                    } else {
                        &g.username
                    }),
                    g.attempts,
                    g.failures,
                    g.successes,
                    flags
                ));
            }
            out.push('\n');
        }
        if !al.lateral_hints.is_empty() {
            out.push_str("| 源 IP | 目标数 | 端口 | 目标样本 | 帧范围 |\n|---|---|---|---|---|\n");
            for h in al.lateral_hints.iter().take(30) {
                let ports = h
                    .ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                let targets = h
                    .targets
                    .iter()
                    .take(5)
                    .map(|t| t.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push_str(&format!(
                    "| `{}` | {} | `{}` | `{}` | #{}-#{} |\n",
                    md_cell(&h.src_ip),
                    h.distinct_target_count,
                    md_cell(&ports),
                    md_cell(&targets),
                    h.first_frame,
                    h.last_frame
                ));
            }
            out.push('\n');
        }
    }

    if let Some(ref lan) = report.lan_anomaly
        && (lan.arp_spoof_count > 0
            || lan.rogue_dhcp_suspected
            || !lan.dhcp_servers.is_empty()
            || lan.rogue_dhcpv6_suspected
            || !lan.dhcpv6_servers.is_empty()
            || !lan.icmp_redirects.is_empty()
            || !lan.icmpv6_redirects.is_empty())
    {
        out.push_str(&format!(
            "## 内网 L2–L3 异常（ARP {}，DHCPv4 {}，DHCPv6 {}，ICMP Redirect {}，ICMPv6 Redirect {}）\n\n",
            lan.arp_spoof_count,
            lan.dhcp_servers.len(),
            lan.dhcpv6_servers.len(),
            lan.icmp_redirects.len(),
            lan.icmpv6_redirects.len()
        ));
        for a in lan.arp_anomalies.iter().take(20) {
            out.push_str(&format!(
                "- ARP `{}`{}：MAC `{}`（变更 {} / 无故 {}）\n",
                md_cell(&a.ip),
                if a.is_gateway_hint {
                    "（网关）"
                } else {
                    ""
                },
                md_cell(&a.macs.join(", ")),
                a.mac_changes,
                a.gratuitous_count
            ));
        }
        if lan.rogue_dhcp_suspected {
            out.push_str("- **伪造 DHCP 预警**：检测到多台 DHCPv4 服务器响应 OFFER/ACK\n");
        }
        if !lan.dhcp_servers.is_empty() {
            out.push_str(
                "\n| DHCP 服务器 IP | MAC | OFFER/ACK | 网关 | DNS | 首帧 |\n|---|---|---|---|---|---|\n",
            );
            for d in lan.dhcp_servers.iter().take(30) {
                let routers = if d.router_ips.is_empty() {
                    "-".to_string()
                } else {
                    d.router_ips.join(", ")
                };
                let dns = if d.dns_ips.is_empty() {
                    "-".to_string()
                } else {
                    d.dns_ips.join(", ")
                };
                out.push_str(&format!(
                    "| `{}` | `{}` | {}/{} | `{}` | `{}` | #{} |\n",
                    md_cell(&d.server_ip),
                    md_cell(&d.server_mac),
                    d.offer_count,
                    d.ack_count,
                    md_cell(&routers),
                    md_cell(&dns),
                    d.first_frame
                ));
            }
            out.push('\n');
        }
        for r in lan.icmp_redirects.iter().take(20) {
            out.push_str(&format!(
                "- ICMP Redirect (code={}) `{}` -> `{}` 网关 `{}`（{} 次）\n",
                r.code,
                md_cell(&r.src_ip),
                md_cell(&r.dst_ip),
                md_cell(&r.gateway_ip),
                r.count
            ));
        }
        if lan.rogue_dhcpv6_suspected {
            out.push_str("- **伪造 DHCPv6 预警**：检测到多台 DHCPv6 服务器响应 Advertise/Reply\n");
        }
        if !lan.dhcpv6_servers.is_empty() {
            out.push_str(
                "\n| DHCPv6 服务器 IP | MAC | DUID | Advertise/Reply | 首帧 |\n|---|---|---|---|---|\n",
            );
            for d in lan.dhcpv6_servers.iter().take(30) {
                let duid = d.server_duid_hex.as_deref().unwrap_or("-");
                out.push_str(&format!(
                    "| `{}` | `{}` | `{}` | {}/{} | #{} |\n",
                    md_cell(&d.server_ip),
                    md_cell(&d.server_mac),
                    md_cell(duid),
                    d.advertise_count,
                    d.reply_count,
                    d.first_frame
                ));
            }
            out.push('\n');
        }
        for r in lan.icmpv6_redirects.iter().take(20) {
            out.push_str(&format!(
                "- ICMPv6 Redirect `{}` -> `{}` 目标 `{}` 重定向目的 `{}`（{} 次，首帧 #{}）\n",
                md_cell(&r.src_ip),
                md_cell(&r.dst_ip),
                md_cell(&r.target_ip),
                md_cell(&r.redirect_dst_ip),
                r.count,
                r.first_frame
            ));
        }
        out.push('\n');
    }

    out.push_str(&format!(
        "## 提取产物元数据 ({}，不含原始载荷)\n\n",
        report.artifacts.len()
    ));
    if report.artifacts.is_empty() {
        out.push_str("无提取产物。\n\n");
    } else {
        out.push_str("| ID | 来源 | 文件名 | MIME | 字节 | SHA-256 |\n|---|---|---|---|---|---|\n");
        for a in &report.artifacts {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | `{}` |\n",
                a.id,
                md_cell(&a.source),
                md_cell(&a.filename),
                md_cell(&a.detected_mime),
                a.size,
                md_cell(&a.sha256)
            ));
        }
        out.push('\n');
    }

    if !report.diagnostics.is_empty() {
        out.push_str("## 诊断说明\n\n");
        for d in &report.diagnostics {
            out.push_str(&format!("- {}\n", md_cell(d)));
        }
    }

    out
}

pub(super) fn render_html(report: &BundleReportJson) -> String {
    let mut out = String::with_capacity(8192);
    out.push_str("<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n<meta charset=\"utf-8\">\n");
    out.push_str(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline';\">\n",
    );
    out.push_str("<title>futilewire 离线证据包报告</title>\n");
    out.push_str(
        "<style>\
body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;background:#f8fafc;color:#0f172a;margin:0;padding:24px;line-height:1.5}\
.wrap{max-width:1160px;margin:0 auto}\
h1{font-size:22px;margin:0 0 8px}\
h2{font-size:16px;margin:24px 0 8px;border-bottom:1px solid #cbd5e1;padding-bottom:4px}\
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;margin:14px 0}\
.card{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:12px 14px}\
.k{font-size:12px;color:#64748b}\
.v{font-size:14px;font-weight:600;word-break:break-all}\
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e2e8f0;font-size:13px}\
th,td{padding:7px 9px;border-bottom:1px solid #e2e8f0;text-align:left;vertical-align:top;word-break:break-word}\
th{background:#f1f5f9;font-weight:600}\
code{font-family:ui-monospace,Consolas,monospace;font-size:12px;background:#f1f5f9;padding:1px 4px;border-radius:4px}\
.badge{display:inline-block;font-size:11px;padding:1px 6px;border-radius:4px;background:#e0f2fe;color:#0369a1;margin:0 3px 2px 0}\
.warn{background:#fef3c7;color:#92400e}\
</style>\n</head>\n<body>\n<div class=\"wrap\">\n",
    );

    out.push_str("<h1>futilewire 离线证据包报告</h1>\n");
    out.push_str(&format!("<p>{}</p>\n", escape_html(&report.summary)));

    out.push_str("<div class=\"meta\">");
    for (k, v) in [
        ("证据包版本", report.bundle_version.as_str()),
        ("工具版本", report.tool_version.as_str()),
        ("生成时间", report.generated_at.as_str()),
        (
            "脱敏状态",
            if report.redacted {
                "已启用 (--redact)"
            } else {
                "未启用"
            },
        ),
        ("抓包文件", report.capture_file.as_str()),
        ("容器格式", report.capture_format.as_str()),
    ] {
        out.push_str(&format!(
            "<div class=\"card\"><div class=\"k\">{}</div><div class=\"v\">{}</div></div>",
            escape_html(k),
            escape_html(v)
        ));
    }
    out.push_str(&format!(
        "<div class=\"card\"><div class=\"k\">数据包 / 告警 / 事件</div><div class=\"v\">{} / {} / {}</div></div>",
        report.stats.packet_count,
        report.alerts.len(),
        report.storyline.len()
    ));
    if let Some(ref f) = report.filter_expr {
        let hit = match report.matched_packets {
            Some(n) => format!("命中 {n} 包"),
            None => "未统计".to_string(),
        };
        let scope = report
            .filter_scope
            .as_deref()
            .map(|sc| format!(" · 作用域：{}", escape_html(sc)))
            .unwrap_or_default();
        out.push_str(&format!(
            "<div class=\"card\"><div class=\"k\">过滤表达式</div><div class=\"v\"><code>{}</code>（{}{}）</div></div>",
            escape_html(f),
            escape_html(&hit),
            scope
        ));
    } else if let Some(sc) = report.filter_scope.as_deref() {
        let hit = match report.matched_packets {
            Some(n) => format!("命中 {n} 包"),
            None => "未统计".to_string(),
        };
        out.push_str(&format!(
            "<div class=\"card\"><div class=\"k\">过滤作用域</div><div class=\"v\"><code>{}</code>（{}）</div></div>",
            escape_html(sc),
            escape_html(&hit)
        ));
    }
    out.push_str("</div>\n");

    if !report.top_endpoints.is_empty() {
        out.push_str("<h2>高风险端点</h2>\n<table><thead><tr><th>IP</th><th>风险分</th><th>等级</th><th>发送/接收 (B)</th><th>告警</th><th>依据</th></tr></thead><tbody>\n");
        for e in &report.top_endpoints {
            out.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}/{}</td><td>{}</td><td>{}</td></tr>\n",
                escape_html(&e.ip),
                e.risk_score,
                escape_html(&e.risk_level),
                e.bytes_sent,
                e.bytes_recv,
                e.alerts_total,
                escape_html(&e.reasons.join("；"))
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str(&format!(
        "<h2>攻击线事件 ({})</h2>\n",
        report.storyline.len()
    ));
    if report.storyline.is_empty() {
        out.push_str("<p>无显著攻击线事件。</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>#</th><th>阶段</th><th>严重度</th><th>ATT&amp;CK</th><th>标题</th><th>帧/流</th><th>详情</th></tr></thead><tbody>\n");
        for ev in &report.storyline {
            let mut tags = String::new();
            for m in &ev.attack_mappings {
                tags.push_str(&format!(
                    "<span class=\"badge\">{} / {}</span>",
                    escape_html(&m.tactic_id),
                    escape_html(&m.technique_id)
                ));
            }
            let loc = format!(
                "F={}/S={}",
                ev.frame_number
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                ev.stream_id
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".to_string())
            );
            out.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                ev.id,
                escape_html(&ev.stage),
                escape_html(&ev.severity),
                tags,
                escape_html(&ev.title),
                escape_html(&loc),
                escape_html(&ev.detail)
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str(&format!("<h2>告警明细 ({})</h2>\n", report.alerts.len()));
    if report.alerts.is_empty() {
        out.push_str("<p>无 Web / Webshell / 隧道告警。</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>来源</th><th>严重度</th><th>类别</th><th>ATT&amp;CK</th><th>标题</th><th>详情</th></tr></thead><tbody>\n");
        for a in &report.alerts {
            out.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                escape_html(&a.source),
                escape_html(&a.severity),
                escape_html(&a.category),
                escape_html(&a.attack_tags.join(", ")),
                escape_html(&a.title),
                escape_html(&a.detail)
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str("<h2>TLS / JA3 摘要</h2>\n");
    out.push_str(&format!(
        "<p>TLS 包数：{} | ClientHello：{} | ServerHello：{} | PCAPNG DSB：{}</p>\n",
        report.tls_summary.tls_packets,
        report.tls_summary.client_hello_count,
        report.tls_summary.server_hello_count,
        report.tls_summary.pcapng_dsb_count
    ));
    if !report.tls_summary.ja3_top.is_empty() {
        out.push_str(
            "<table><thead><tr><th>JA3</th><th>计数</th><th>首帧</th></tr></thead><tbody>\n",
        );
        for j in report.tls_summary.ja3_top.iter().take(20) {
            out.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td>#{}</td></tr>\n",
                escape_html(&j.value),
                j.count,
                j.first_frame
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    if let Some(ref al) = report.auth_lateral {
        out.push_str(&format!(
            "<h2>认证与横向移动</h2>\n<p>认证事件：{} | 聚合组：{} | 横向移动线索：{}</p>\n",
            al.total_events,
            al.groups.len(),
            al.lateral_hints.len()
        ));
        if !al.groups.is_empty() {
            out.push_str("<table><thead><tr><th>协议</th><th>源</th><th>目标</th><th>用户</th><th>尝试/失败/成功</th><th>标志</th></tr></thead><tbody>\n");
            for g in al.groups.iter().take(30) {
                let flags = match (g.compromised_suspected, g.is_bruteforce) {
                    (true, _) => "疑失陷",
                    (false, true) => "爆破",
                    _ => "-",
                };
                out.push_str(&format!(
                    "<tr><td>{}</td><td><code>{}</code></td><td><code>{}:{}</code></td><td><code>{}</code></td><td>{}/{}/{}</td><td>{}</td></tr>\n",
                    escape_html(&g.protocol),
                    escape_html(&g.src_ip),
                    escape_html(&g.dst_ip),
                    g.dst_port,
                    escape_html(if g.username.is_empty() { "-" } else { &g.username }),
                    g.attempts,
                    g.failures,
                    g.successes,
                    flags
                ));
            }
            out.push_str("</tbody></table>\n");
        }
        if !al.lateral_hints.is_empty() {
            out.push_str("<table><thead><tr><th>源 IP</th><th>目标数</th><th>端口</th><th>目标样本</th><th>帧范围</th></tr></thead><tbody>\n");
            for h in al.lateral_hints.iter().take(30) {
                let ports = h
                    .ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                let targets = h
                    .targets
                    .iter()
                    .take(5)
                    .map(|t| t.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push_str(&format!(
                    "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td>#{}-#{}</td></tr>\n",
                    escape_html(&h.src_ip),
                    h.distinct_target_count,
                    escape_html(&ports),
                    escape_html(&targets),
                    h.first_frame,
                    h.last_frame
                ));
            }
            out.push_str("</tbody></table>\n");
        }
    }

    if let Some(ref lan) = report.lan_anomaly
        && (lan.arp_spoof_count > 0
            || lan.rogue_dhcp_suspected
            || !lan.dhcp_servers.is_empty()
            || lan.rogue_dhcpv6_suspected
            || !lan.dhcpv6_servers.is_empty()
            || !lan.icmp_redirects.is_empty()
            || !lan.icmpv6_redirects.is_empty())
    {
        out.push_str(&format!(
            "<h2>内网 L2–L3 异常</h2>\n<p>ARP 异常：{} | DHCPv4 服务器：{}（伪造预警={}） | DHCPv6 服务器：{}（伪造预警={}） | ICMP Redirect：{} | ICMPv6 Redirect：{}</p>\n",
            lan.arp_spoof_count,
            lan.dhcp_servers.len(),
            lan.rogue_dhcp_suspected,
            lan.dhcpv6_servers.len(),
            lan.rogue_dhcpv6_suspected,
            lan.icmp_redirects.len(),
            lan.icmpv6_redirects.len()
        ));
        if !lan.arp_anomalies.is_empty() {
            out.push_str("<table><thead><tr><th>IP</th><th>网关</th><th>MAC 列表</th><th>变更/无故</th></tr></thead><tbody>\n");
            for a in lan.arp_anomalies.iter().take(20) {
                out.push_str(&format!(
                    "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td>{}/{}</td></tr>\n",
                    escape_html(&a.ip),
                    if a.is_gateway_hint { "是" } else { "否" },
                    escape_html(&a.macs.join(", ")),
                    a.mac_changes,
                    a.gratuitous_count
                ));
            }
            out.push_str("</tbody></table>\n");
        }
        if !lan.dhcp_servers.is_empty() {
            out.push_str("<table><thead><tr><th>DHCP 服务器 IP</th><th>MAC</th><th>OFFER/ACK</th><th>网关</th><th>DNS</th><th>首帧</th></tr></thead><tbody>\n");
            for d in lan.dhcp_servers.iter().take(30) {
                let routers = if d.router_ips.is_empty() {
                    "-".to_string()
                } else {
                    d.router_ips.join(", ")
                };
                let dns = if d.dns_ips.is_empty() {
                    "-".to_string()
                } else {
                    d.dns_ips.join(", ")
                };
                out.push_str(&format!(
                    "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}/{}</td><td><code>{}</code></td><td><code>{}</code></td><td>#{}</td></tr>\n",
                    escape_html(&d.server_ip),
                    escape_html(&d.server_mac),
                    d.offer_count,
                    d.ack_count,
                    escape_html(&routers),
                    escape_html(&dns),
                    d.first_frame
                ));
            }
            out.push_str("</tbody></table>\n");
        }
        if !lan.icmp_redirects.is_empty() {
            out.push_str("<table><thead><tr><th>Code</th><th>源 IP</th><th>目标 IP</th><th>重定向网关</th><th>内层目标</th><th>次数</th></tr></thead><tbody>\n");
            for r in lan.icmp_redirects.iter().take(20) {
                out.push_str(&format!(
                    "<tr><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>\n",
                    r.code,
                    escape_html(&r.src_ip),
                    escape_html(&r.dst_ip),
                    escape_html(&r.gateway_ip),
                    escape_html(r.inner_dst_ip.as_deref().unwrap_or("-")),
                    r.count
                ));
            }
            out.push_str("</tbody></table>\n");
        }
        if !lan.dhcpv6_servers.is_empty() {
            out.push_str("<table><thead><tr><th>DHCPv6 服务器 IP</th><th>MAC</th><th>DUID</th><th>Advertise/Reply</th><th>首帧</th></tr></thead><tbody>\n");
            for d in lan.dhcpv6_servers.iter().take(30) {
                let duid = d.server_duid_hex.as_deref().unwrap_or("-");
                out.push_str(&format!(
                    "<tr><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td>{}/{}</td><td>#{}</td></tr>\n",
                    escape_html(&d.server_ip),
                    escape_html(&d.server_mac),
                    escape_html(duid),
                    d.advertise_count,
                    d.reply_count,
                    d.first_frame
                ));
            }
            out.push_str("</tbody></table>\n");
        }
        if !lan.icmpv6_redirects.is_empty() {
            out.push_str("<table><thead><tr><th>源 IPv6</th><th>目标 IPv6</th><th>目标路由 (Target)</th><th>重定向目的</th><th>次数</th><th>首帧</th></tr></thead><tbody>\n");
            for r in lan.icmpv6_redirects.iter().take(20) {
                out.push_str(&format!(
                    "<tr><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>#{}</td></tr>\n",
                    escape_html(&r.src_ip),
                    escape_html(&r.dst_ip),
                    escape_html(&r.target_ip),
                    escape_html(&r.redirect_dst_ip),
                    r.count,
                    r.first_frame
                ));
            }
            out.push_str("</tbody></table>\n");
        }
    }

    out.push_str(&format!(
        "<h2>提取产物元数据 ({})</h2>\n",
        report.artifacts.len()
    ));
    if report.artifacts.is_empty() {
        out.push_str("<p>无提取产物。</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>ID</th><th>来源</th><th>文件名</th><th>MIME</th><th>字节</th><th>SHA-256</th></tr></thead><tbody>\n");
        for a in &report.artifacts {
            out.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>\n",
                a.id,
                escape_html(&a.source),
                escape_html(&a.filename),
                escape_html(&a.detected_mime),
                a.size,
                escape_html(&a.sha256)
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    if !report.diagnostics.is_empty() {
        out.push_str("<h2>诊断说明</h2><ul>\n");
        for d in &report.diagnostics {
            out.push_str(&format!("<li>{}</li>\n", escape_html(d)));
        }
        out.push_str("</ul>\n");
    }

    out.push_str("</div>\n</body>\n</html>\n");
    out
}
