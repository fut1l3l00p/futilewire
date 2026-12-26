use egui::{Color32, CornerRadius, Frame, Margin, RichText, ScrollArea, Stroke, Ui};
use egui_extras::{Column, TableBuilder};
use futilewire_core::{AuthLateralReport, LanAnomalyReport, sanitize_terminal_inline};
use futilewire_tshark::{LateralEnrichReport, TsharkBridge, TsharkStatus};

use crate::theme::ThemeTokens;

pub enum LateralAction {
    ApplyFilter(String),
    JumpPacket(u32),
    Rescan,
    EnrichWithTshark,
}

#[derive(Default)]
pub struct LateralUiState {
    pub search: String,
    pub enriching: bool,
    pub status_msg: Option<(String, bool)>,
    pub enrich_report: Option<LateralEnrichReport>,
}

impl LateralUiState {
    pub fn reset_for_new_capture(&mut self) {
        self.search.clear();
        self.enriching = false;
        self.status_msg = None;
        self.enrich_report = None;
    }
}

fn card_frame(t: &ThemeTokens) -> Frame {
    Frame::new()
        .fill(t.bg_panel)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(12))
}

fn stat_pill(ui: &mut Ui, t: &ThemeTokens, label: &str, value: String, accent: Color32) {
    Frame::new()
        .fill(t.bg_elevated)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(label).size(11.0).color(t.text_muted));
                ui.label(RichText::new(value).size(15.0).strong().color(accent));
            });
        });
}

fn matches_any(needle: &str, fields: &[&str]) -> bool {
    if needle.is_empty() {
        return true;
    }
    fields
        .iter()
        .any(|f| f.to_ascii_lowercase().contains(needle))
}

fn ip_filter_expr(ip: &str) -> String {
    if ip.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_ipv6()) {
        format!("ipv6.addr == {ip}")
    } else {
        format!("ip.addr == {ip}")
    }
}

pub fn show_lateral_view(
    ui: &mut Ui,
    t: &ThemeTokens,
    auth: &AuthLateralReport,
    lan: &LanAnomalyReport,
    tshark: &TsharkBridge,
    scanning: bool,
    state: &mut LateralUiState,
) -> Option<LateralAction> {
    let mut action = None;
    let tshark_ok = matches!(tshark.status(), TsharkStatus::Available(_));
    let needle = state.search.trim().to_ascii_lowercase();

    let brute_groups = auth
        .groups
        .iter()
        .filter(|g| g.is_bruteforce || g.compromised_suspected)
        .count();

    ScrollArea::vertical()
        .id_salt("lateral_view_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            card_frame(t).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("认证爆破 / 横向移动与 L2–L3 内网异常")
                            .size(16.0)
                            .strong()
                            .color(t.text_primary),
                    );
                    ui.separator();
                    let badge = if tshark_ok {
                        ("tshark 元数据增强就绪", t.ok)
                    } else {
                        ("纯 Rust 模式（无 tshark）", t.text_muted)
                    };
                    ui.label(RichText::new(badge.0).size(11.5).color(badge.1));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(!scanning, egui::Button::new("重新扫描"))
                            .clicked()
                        {
                            action = Some(LateralAction::Rescan);
                        }
                        if ui
                            .add_enabled(
                                !scanning && !state.enriching,
                                egui::Button::new("tshark 增强"),
                            )
                            .on_hover_text(
                                "可选调用本机 tshark 提取 NTLM/Kerberos/SMB2-3/HTTP2-QUIC 元数据（绝不提取哈希或口令）",
                            )
                            .clicked()
                        {
                            action = Some(LateralAction::EnrichWithTshark);
                        }
                        if scanning || state.enriching {
                            ui.spinner();
                        }
                    });
                });

                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    stat_pill(ui, t, "认证事件", auth.total_events.to_string(), t.primary);
                    stat_pill(
                        ui,
                        t,
                        "爆破/疑失陷组",
                        brute_groups.to_string(),
                        if brute_groups > 0 { t.err } else { t.text_primary },
                    );
                    stat_pill(
                        ui,
                        t,
                        "横向线索",
                        auth.lateral_hints.len().to_string(),
                        if !auth.lateral_hints.is_empty() {
                            t.warn
                        } else {
                            t.text_primary
                        },
                    );
                    stat_pill(
                        ui,
                        t,
                        "ARP 异常",
                        lan.arp_spoof_count.to_string(),
                        if lan.arp_spoof_count > 0 {
                            t.err
                        } else {
                            t.text_primary
                        },
                    );
                    stat_pill(
                        ui,
                        t,
                        "DHCP 服务器",
                        lan.dhcp_servers.len().to_string(),
                        if lan.rogue_dhcp_suspected {
                            t.err
                        } else {
                            t.text_primary
                        },
                    );
                    stat_pill(
                        ui,
                        t,
                        "ICMP 重定向",
                        lan.icmp_redirects.len().to_string(),
                        if !lan.icmp_redirects.is_empty() {
                            t.warn
                        } else {
                            t.text_primary
                        },
                    );
                });

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("筛选：").size(12.0).color(t.text_secondary));
                    ui.add(
                        egui::TextEdit::singleline(&mut state.search)
                            .desired_width(240.0)
                            .hint_text("搜索 IP/用户名/协议/MAC/域…"),
                    );
                    ui.label(
                        RichText::new("隐私保护：仅展示脱敏用户名与安全 JWT Claims，永不存储密码/Token/哈希")
                            .size(11.0)
                            .color(t.text_muted),
                    );
                });

                for note in auth.notes.iter().chain(lan.notes.iter()) {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!("提示：{}", sanitize_terminal_inline(note)))
                            .size(11.5)
                            .color(t.warn),
                    );
                }
                if let Some((msg, is_err)) = &state.status_msg {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(sanitize_terminal_inline(msg))
                            .size(12.0)
                            .color(if *is_err { t.err } else { t.ok }),
                    );
                }
            });

            ui.add_space(8.0);

            // 1) Brute-force / compromised auth groups
            let groups: Vec<_> = auth
                .groups
                .iter()
                .filter(|g| {
                    matches_any(
                        &needle,
                        &[&g.src_ip, &g.dst_ip, &g.protocol, &g.username],
                    )
                })
                .take(200)
                .collect();
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "认证聚合与爆破检测（显示 {}/{}）",
                        groups.len(),
                        auth.groups.len()
                    ))
                    .size(13.5)
                    .strong()
                    .color(t.text_primary),
                );
                ui.add_space(4.0);
                if groups.is_empty() {
                    ui.label(RichText::new("未发现认证聚合记录。").color(t.text_muted));
                } else {
                    TableBuilder::new(ui)
                        .id_salt("lateral_auth_groups")
                        .striped(true)
                        .column(Column::initial(64.0))
                        .column(Column::initial(125.0).resizable(true))
                        .column(Column::initial(150.0).resizable(true))
                        .column(Column::initial(110.0).resizable(true))
                        .column(Column::initial(100.0))
                        .column(Column::initial(84.0))
                        .column(Column::remainder().at_least(70.0))
                        .header(20.0, |mut h| {
                            h.col(|ui| { ui.strong("协议"); });
                            h.col(|ui| { ui.strong("源 IP"); });
                            h.col(|ui| { ui.strong("目标"); });
                            h.col(|ui| { ui.strong("用户名"); });
                            h.col(|ui| { ui.strong("尝试/失败/成功"); });
                            h.col(|ui| { ui.strong("状态"); });
                            h.col(|ui| { ui.strong("首帧"); });
                        })
                        .body(|mut body| {
                            for g in groups {
                                body.row(20.0, |mut r| {
                                    r.col(|ui| { ui.label(&g.protocol); });
                                    r.col(|ui| {
                                        if ui.link(&g.src_ip).clicked() {
                                            action = Some(LateralAction::ApplyFilter(ip_filter_expr(&g.src_ip)));
                                        }
                                    });
                                    r.col(|ui| {
                                        if ui.link(format!("{}:{}", g.dst_ip, g.dst_port)).clicked() {
                                            action = Some(LateralAction::ApplyFilter(ip_filter_expr(&g.dst_ip)));
                                        }
                                    });
                                    r.col(|ui| {
                                        let u = if g.username.is_empty() {
                                            "—".to_string()
                                        } else {
                                            sanitize_terminal_inline(&g.username)
                                        };
                                        ui.label(u);
                                    });
                                    r.col(|ui| {
                                        ui.label(format!("{}/{}/{}", g.attempts, g.failures, g.successes));
                                    });
                                    r.col(|ui| {
                                        let (label, col) = if g.compromised_suspected {
                                            ("疑失陷", t.err)
                                        } else if g.is_bruteforce {
                                            ("爆破", t.warn)
                                        } else {
                                            ("正常", t.text_muted)
                                        };
                                        ui.label(RichText::new(label).color(col).strong());
                                    });
                                    r.col(|ui| {
                                        if ui.link(format!("#{}", g.first_frame)).clicked() {
                                            action = Some(LateralAction::JumpPacket(g.first_frame.saturating_sub(1)));
                                        }
                                    });
                                });
                            }
                        });
                }
            });

            ui.add_space(8.0);

            // 2) Lateral movement hints
            let hints: Vec<_> = auth
                .lateral_hints
                .iter()
                .filter(|h| {
                    matches_any(&needle, &[&h.src_ip])
                        || h.targets.iter().any(|ip| ip.to_ascii_lowercase().contains(&needle))
                })
                .take(100)
                .collect();
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "内网横向移动线索（显示 {}/{}）",
                        hints.len(),
                        auth.lateral_hints.len()
                    ))
                    .size(13.5)
                    .strong()
                    .color(t.text_primary),
                );
                ui.add_space(4.0);
                if hints.is_empty() {
                    ui.label(RichText::new("未发现同源跨 ≥3 台内网管理/数据库/SMB 主机访问。").color(t.text_muted));
                } else {
                    TableBuilder::new(ui)
                        .id_salt("lateral_hints_table")
                        .striped(true)
                        .column(Column::initial(130.0).resizable(true))
                        .column(Column::initial(64.0))
                        .column(Column::initial(150.0).resizable(true))
                        .column(Column::remainder().at_least(180.0))
                        .column(Column::initial(72.0))
                        .header(20.0, |mut h| {
                            h.col(|ui| { ui.strong("源 IP"); });
                            h.col(|ui| { ui.strong("目标数"); });
                            h.col(|ui| { ui.strong("涉及端口"); });
                            h.col(|ui| { ui.strong("目标主机"); });
                            h.col(|ui| { ui.strong("首帧"); });
                        })
                        .body(|mut body| {
                            for h in hints {
                                body.row(20.0, |mut r| {
                                    r.col(|ui| {
                                        if ui.link(&h.src_ip).clicked() {
                                            action = Some(LateralAction::ApplyFilter(ip_filter_expr(&h.src_ip)));
                                        }
                                    });
                                    r.col(|ui| { ui.label(h.distinct_target_count.to_string()); });
                                    r.col(|ui| {
                                        let p = h.ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
                                        ui.label(p);
                                    });
                                    r.col(|ui| {
                                        ui.label(h.targets.iter().take(8).cloned().collect::<Vec<_>>().join(", "));
                                    });
                                    r.col(|ui| {
                                        if ui.link(format!("#{}", h.first_frame)).clicked() {
                                            action = Some(LateralAction::JumpPacket(h.first_frame.saturating_sub(1)));
                                        }
                                    });
                                });
                            }
                        });
                }
            });

            ui.add_space(8.0);

            // 3) Auth event stream (capped 200)
            let ev_rows: Vec<_> = auth
                .events
                .iter()
                .filter(|e| {
                    matches_any(
                        &needle,
                        &[&e.protocol, &e.auth_scheme, &e.username, &e.src_ip, &e.dst_ip],
                    )
                })
                .take(200)
                .collect();
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "认证事件明细（显示 {}/{}，脱敏安全视图）",
                        ev_rows.len(),
                        auth.events.len()
                    ))
                    .size(13.5)
                    .strong()
                    .color(t.text_primary),
                );
                ui.add_space(4.0);
                if ev_rows.is_empty() {
                    ui.label(RichText::new("暂无认证事件。").color(t.text_muted));
                } else {
                    TableBuilder::new(ui)
                        .id_salt("lateral_auth_events")
                        .striped(true)
                        .column(Column::initial(56.0))
                        .column(Column::initial(62.0))
                        .column(Column::initial(92.0))
                        .column(Column::initial(110.0).resizable(true))
                        .column(Column::initial(54.0))
                        .column(Column::initial(160.0).resizable(true))
                        .column(Column::remainder().at_least(120.0))
                        .header(20.0, |mut h| {
                            h.col(|ui| { ui.strong("帧"); });
                            h.col(|ui| { ui.strong("协议"); });
                            h.col(|ui| { ui.strong("方式"); });
                            h.col(|ui| { ui.strong("用户"); });
                            h.col(|ui| { ui.strong("结果"); });
                            h.col(|ui| { ui.strong("源 -> 目标"); });
                            h.col(|ui| { ui.strong("安全 JWT Claims"); });
                        })
                        .body(|mut body| {
                            for e in ev_rows {
                                body.row(20.0, |mut r| {
                                    r.col(|ui| {
                                        if ui.link(format!("#{}", e.frame_number)).clicked() {
                                            action = Some(LateralAction::JumpPacket(e.frame_number.saturating_sub(1)));
                                        }
                                    });
                                    r.col(|ui| { ui.label(&e.protocol); });
                                    r.col(|ui| { ui.label(&e.auth_scheme); });
                                    r.col(|ui| {
                                        ui.label(if e.username.is_empty() {
                                            "—".to_string()
                                        } else {
                                            sanitize_terminal_inline(&e.username)
                                        });
                                    });
                                    r.col(|ui| { ui.label(e.outcome.label()); });
                                    r.col(|ui| { ui.label(format!("{} -> {}:{}", e.src_ip, e.dst_ip, e.dst_port)); });
                                    r.col(|ui| {
                                        let claims_txt = e
                                            .jwt_claims
                                            .as_ref()
                                            .map(|c| {
                                                format!(
                                                    "alg={} sub={} iss={} exp={}",
                                                    c.alg.as_deref().unwrap_or("-"),
                                                    c.sub.as_deref().unwrap_or("-"),
                                                    c.iss.as_deref().unwrap_or("-"),
                                                    c.exp.map(|v| v.to_string()).unwrap_or_else(|| "-".to_string())
                                                )
                                            })
                                            .unwrap_or_default();
                                        ui.label(RichText::new(sanitize_terminal_inline(&claims_txt)).size(11.0).color(t.text_muted));
                                    });
                                });
                            }
                        });
                }
            });

            // 4) Optional tshark enrich report
            if let Some(ref rep) = state.enrich_report {
                ui.add_space(8.0);
                card_frame(t).show(ui, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "tshark 增强元数据（NTLM={} | Kerberos={} | SMB2={} | HTTP2/QUIC={}）",
                            rep.ntlm_rows.len(),
                            rep.kerberos_rows.len(),
                            rep.smb2_rows.len(),
                            rep.http2_quic_rows.len()
                        ))
                        .size(13.5)
                        .strong()
                        .color(t.text_primary),
                    );
                    for w in &rep.warnings {
                        ui.label(
                            RichText::new(format!("警告：{}", sanitize_terminal_inline(w)))
                                .size(11.5)
                                .color(t.warn),
                        );
                    }
                    if !rep.ntlm_rows.is_empty() {
                        ui.add_space(4.0);
                        ui.label(RichText::new("NTLM 认证（仅用户名/域，不含哈希）").strong().size(12.0));
                        for row in rep.ntlm_rows.iter().take(50) {
                            ui.label(
                                RichText::new(format!(
                                    "#{} {} -> {} | {}\\{}",
                                    row.frame_number,
                                    sanitize_terminal_inline(&row.src),
                                    sanitize_terminal_inline(&row.dst),
                                    sanitize_terminal_inline(&row.domain),
                                    sanitize_terminal_inline(&row.username)
                                ))
                                .monospace()
                                .size(11.0),
                            );
                        }
                    }
                    if !rep.kerberos_rows.is_empty() {
                        ui.add_space(4.0);
                        ui.label(RichText::new("Kerberos 元数据").strong().size(12.0));
                        for row in rep.kerberos_rows.iter().take(50) {
                            ui.label(
                                RichText::new(format!(
                                    "#{} {} -> {} | {}@{} err={}",
                                    row.frame_number,
                                    sanitize_terminal_inline(&row.src),
                                    sanitize_terminal_inline(&row.dst),
                                    sanitize_terminal_inline(&row.cname),
                                    sanitize_terminal_inline(&row.realm),
                                    sanitize_terminal_inline(&row.error_code)
                                ))
                                .monospace()
                                .size(11.0),
                            );
                        }
                    }
                    if !rep.smb2_rows.is_empty() {
                        ui.add_space(4.0);
                        ui.label(RichText::new("SMB2/3 元数据").strong().size(12.0));
                        for row in rep.smb2_rows.iter().take(50) {
                            ui.label(
                                RichText::new(format!(
                                    "#{} {} -> {} | cmd={} tree={} file={} status={}",
                                    row.frame_number,
                                    sanitize_terminal_inline(&row.src),
                                    sanitize_terminal_inline(&row.dst),
                                    sanitize_terminal_inline(&row.cmd),
                                    sanitize_terminal_inline(&row.tree),
                                    sanitize_terminal_inline(&row.filename),
                                    sanitize_terminal_inline(&row.nt_status)
                                ))
                                .monospace()
                                .size(11.0),
                            );
                        }
                    }
                    if !rep.http2_quic_rows.is_empty() {
                        ui.add_space(4.0);
                        ui.label(RichText::new("HTTP/2 & QUIC 元数据").strong().size(12.0));
                        for row in rep.http2_quic_rows.iter().take(50) {
                            ui.label(
                                RichText::new(format!(
                                    "[{}] #{} {} -> {} | {} {}{} {}",
                                    sanitize_terminal_inline(&row.proto),
                                    row.frame_number,
                                    sanitize_terminal_inline(&row.src),
                                    sanitize_terminal_inline(&row.dst),
                                    sanitize_terminal_inline(&row.method_or_version),
                                    sanitize_terminal_inline(&row.host_or_sni),
                                    sanitize_terminal_inline(&row.path),
                                    sanitize_terminal_inline(&row.status)
                                ))
                                .monospace()
                                .size(11.0),
                            );
                        }
                    }
                });
            }

            ui.add_space(8.0);

            // 5) L2-L3 LAN anomalies
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new("L2–L3 内网异常（ARP 欺骗 / Rogue DHCP / ICMP Redirect）")
                        .size(13.5)
                        .strong()
                        .color(t.text_primary),
                );
                ui.add_space(4.0);

                ui.label(RichText::new(format!("ARP 异常（{}）", lan.arp_anomalies.len())).strong().size(12.0));
                if lan.arp_anomalies.is_empty() {
                    ui.label(RichText::new("未发现 ARP MAC 翻动或无故 ARP 洪泛。").color(t.text_muted));
                } else {
                    for a in lan.arp_anomalies.iter().take(100) {
                        if !matches_any(&needle, &[&a.ip])
                            && !a.macs.iter().any(|m| m.to_ascii_lowercase().contains(&needle))
                        {
                            continue;
                        }
                        let gw = if a.is_gateway_hint { " [网关]" } else { "" };
                        ui.label(
                            RichText::new(format!(
                                "#{}–#{} {}{} | MAC=[{}] | 变更={} 无故={}",
                                a.first_frame,
                                a.last_frame,
                                a.ip,
                                gw,
                                a.macs.join(", "),
                                a.mac_changes,
                                a.gratuitous_count
                            ))
                            .monospace()
                            .size(11.2)
                            .color(if a.is_gateway_hint { t.err } else { t.warn }),
                        );
                    }
                }

                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!(
                        "DHCPv4 服务器（{}，伪造预警={}）",
                        lan.dhcp_servers.len(),
                        if lan.rogue_dhcp_suspected { "是" } else { "否" }
                    ))
                    .strong()
                    .size(12.0),
                );
                if lan.dhcp_servers.is_empty() {
                    ui.label(RichText::new("未发现 DHCPv4 OFFER/ACK 响应。").color(t.text_muted));
                } else {
                    for d in &lan.dhcp_servers {
                        if !matches_any(&needle, &[&d.server_ip, &d.server_mac]) {
                            continue;
                        }
                        ui.label(
                            RichText::new(format!(
                                "#{} {} ({}) | OFFER={} ACK={} | Router=[{}] DNS=[{}]",
                                d.first_frame,
                                d.server_ip,
                                d.server_mac,
                                d.offer_count,
                                d.ack_count,
                                d.router_ips.join(", "),
                                d.dns_ips.join(", ")
                            ))
                            .monospace()
                            .size(11.2)
                            .color(if lan.rogue_dhcp_suspected { t.err } else { t.text_primary }),
                        );
                    }
                }

                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!("ICMP Redirect（{}）", lan.icmp_redirects.len()))
                        .strong()
                        .size(12.0),
                );
                if lan.icmp_redirects.is_empty() {
                    ui.label(RichText::new("未发现 ICMP Type 5 重定向。").color(t.text_muted));
                } else {
                    for r in lan.icmp_redirects.iter().take(100) {
                        if !matches_any(&needle, &[&r.src_ip, &r.dst_ip, &r.gateway_ip]) {
                            continue;
                        }
                        ui.label(
                            RichText::new(format!(
                                "#{} code={} {} -> {} | 网关={} 内层目标={} 次数={}",
                                r.first_frame,
                                r.code,
                                r.src_ip,
                                r.dst_ip,
                                r.gateway_ip,
                                r.inner_dst_ip.as_deref().unwrap_or("—"),
                                r.count
                            ))
                            .monospace()
                            .size(11.2)
                            .color(t.warn),
                        );
                    }
                }
            });
        });

    action
}
