use egui::{
    Color32, CornerRadius, Frame, Margin, Pos2, Rect, RichText, ScrollArea, Stroke, Ui, pos2, vec2,
};
use egui_extras::{Column, TableBuilder};
use futilewire_core::{
    BEACON_STREAM_MIN_SAMPLES, BeaconCandidate, CaptureIndex, CorrelationGraph, IntelReport,
    IocMatchReport, MAX_STORYLINE_CLUES, MAX_STORYLINE_TOP_LIST, MAX_TRACKED_SNIS, Severity,
    StorylineReport, StorylineStage, TimeWindow, TimelineHistogram, sanitize_terminal_inline,
};

use crate::graph_ui::{GraphAction, GraphUiState, show_graph_view};
use crate::overview::{
    TimelineBrushState, TimelineWidgetAction, paint_interactive_timeline, show_time_window_banner,
};
use crate::theme::ThemeTokens;

pub enum IntelAction {
    FollowStream(u32),
    JumpPacket(u32),
    FilterIp(String),
    ApplyFilterExpr(String),
    SetTimeWindow(TimeWindow),
    ClearTimeWindow,
    Rescan,
    ExportStorylineMd,
    ExportStorylineJson,
    ExportEvidenceBundle { redact: bool },
    ImportIocRules,
    ClearIocRules,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IntelSubTab {
    Endpoints,
    Beacons,
    Anomalies,
    Graph,
    IocMatches,
}

pub struct IntelUiState {
    pub sub_tab: IntelSubTab,
    pub endpoint_search: String,
    pub selected_beacon_idx: Option<usize>,
    pub stage_filter: Option<StorylineStage>,
    pub storyline_search: String,
    pub export_status: Option<(String, bool)>,
    pub evidence_redact: bool,
    pub evidence_exporting: bool,
}

impl Default for IntelUiState {
    fn default() -> Self {
        Self {
            sub_tab: IntelSubTab::Endpoints,
            endpoint_search: String::new(),
            selected_beacon_idx: Some(0),
            stage_filter: None,
            storyline_search: String::new(),
            export_status: None,
            evidence_redact: false,
            evidence_exporting: false,
        }
    }
}

impl IntelUiState {
    pub fn reset_for_new_capture(&mut self) {
        self.selected_beacon_idx = Some(0);
        self.stage_filter = None;
        self.storyline_search.clear();
        self.export_status = None;
        self.evidence_exporting = false;
    }
}

fn card_frame(t: &ThemeTokens) -> Frame {
    Frame::new()
        .fill(t.bg_panel)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(8))
        .shadow(t.shadow_card)
        .inner_margin(Margin::symmetric(12, 10))
}

fn sev_color(t: &ThemeTokens, s: Severity) -> Color32 {
    match s {
        Severity::Critical | Severity::High => t.err,
        Severity::Medium => t.warn,
        Severity::Low => t.primary,
    }
}

fn stage_color(t: &ThemeTokens, s: StorylineStage) -> Color32 {
    match s {
        StorylineStage::Recon => t.primary,
        StorylineStage::InitialAccess => t.warn,
        StorylineStage::Execution => t.err,
        StorylineStage::Persistence => t.err,
        StorylineStage::C2 => t.warn,
        StorylineStage::Exfiltration => t.err,
        StorylineStage::Clue => t.ok,
    }
}

fn format_stream_ord(cap: &CaptureIndex, stream_id: u32) -> u32 {
    cap.proto_stream_ord_for(stream_id).unwrap_or(stream_id)
}

fn fmt_bytes(b: u64) -> String {
    if b >= 1024 * 1024 {
        format!("{:.2} MB", b as f64 / (1024.0 * 1024.0))
    } else if b >= 1024 {
        format!("{:.1} KB", b as f64 / 1024.0)
    } else {
        format!("{b} B")
    }
}

#[allow(clippy::too_many_arguments)]
pub fn show_intel_view(
    ui: &mut Ui,
    t: &ThemeTokens,
    cap: &CaptureIndex,
    intel: &IntelReport,
    graph: &CorrelationGraph,
    graph_ui: &mut GraphUiState,
    ioc_report: Option<&IocMatchReport>,
    ioc_status: Option<&(String, bool)>,
    scanning: bool,
    state: &mut IntelUiState,
) -> Option<IntelAction> {
    let mut action = None;

    // Top KPI cards
    let high_eps = intel
        .endpoints
        .iter()
        .filter(|e| matches!(e.risk_level, Severity::High | Severity::Critical))
        .count();
    let total_beacons = intel.total_beacons.max(intel.beacons.len());
    let total_scans = intel.total_scans.max(intel.scans.len());
    let total_long_conns = intel.total_long_conns.max(intel.long_conns.len());
    let total_rare_snis = intel.total_rare_snis.max(intel.rare_snis.len());
    let total_port_mismatches = intel.total_port_mismatches.max(intel.port_mismatches.len());
    let anom_total = total_scans + total_long_conns + total_rare_snis + total_port_mismatches;

    ui.columns(4, |cols| {
        kpi_card(
            &mut cols[0],
            t,
            "高危/严重端点",
            &format!("{high_eps} / {}", intel.total_endpoints),
            if high_eps > 0 { t.err } else { t.text_primary },
        );
        kpi_card(
            &mut cols[1],
            t,
            "心跳周期候选",
            &if intel.beacons_truncated {
                format!("{}/{total_beacons}", intel.beacons.len())
            } else {
                format!("{total_beacons}")
            },
            if total_beacons == 0 {
                t.text_primary
            } else {
                t.warn
            },
        );
        kpi_card(
            &mut cols[2],
            t,
            "扫描与端口错配",
            &format!("{total_scans} / {total_port_mismatches}"),
            if total_scans == 0 && total_port_mismatches == 0 {
                t.text_primary
            } else {
                t.warn
            },
        );
        kpi_card(
            &mut cols[3],
            t,
            "长连接 / 稀有 SNI",
            &format!("{total_long_conns} / {total_rare_snis}"),
            t.primary,
        );
    });

    ui.add_space(8.0);

    card_frame(t).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(
                &mut state.sub_tab,
                IntelSubTab::Endpoints,
                format!(
                    "端点风险仪表盘 ({})",
                    intel.total_endpoints.max(intel.endpoints.len())
                ),
            );
            ui.selectable_value(
                &mut state.sub_tab,
                IntelSubTab::Beacons,
                format!("心跳周期与脉冲图 ({total_beacons})"),
            );
            ui.selectable_value(
                &mut state.sub_tab,
                IntelSubTab::Anomalies,
                format!("扫描 / 长连接 / SNI / 错配 ({anom_total})"),
            );
            ui.selectable_value(
                &mut state.sub_tab,
                IntelSubTab::Graph,
                format!("拓扑关联图 ({} / {})", graph.nodes.len(), graph.edges.len()),
            );
            let ioc_cnt = ioc_report.map(|r| r.total_matches).unwrap_or(0);
            ui.selectable_value(
                &mut state.sub_tab,
                IntelSubTab::IocMatches,
                format!("IOC / 规则命中 ({ioc_cnt})"),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if scanning {
                    ui.label(RichText::new("分析中...").small().color(t.warn));
                    ui.spinner();
                } else if ui.small_button("重新扫描").clicked() {
                    action = Some(IntelAction::Rescan);
                }
                if ioc_report.is_some() && ui.small_button("清除 IOC").clicked() {
                    action = Some(IntelAction::ClearIocRules);
                }
                if ui.small_button("导入 IOC / 规则 (接口 A)").clicked() {
                    action = Some(IntelAction::ImportIocRules);
                }
            });
        });
        if let Some((msg, is_err)) = ioc_status {
            ui.add_space(4.0);
            ui.label(
                RichText::new(msg)
                    .size(11.0)
                    .color(if *is_err { t.err } else { t.ok }),
            );
        }
    });

    ui.add_space(8.0);

    match state.sub_tab {
        IntelSubTab::Endpoints => {
            action = show_endpoints_subtab(ui, t, cap, intel, ioc_report, state).or(action);
        }
        IntelSubTab::Beacons => {
            action = show_beacons_subtab(ui, t, cap, intel, state).or(action);
        }
        IntelSubTab::Anomalies => {
            action = show_anomalies_subtab(ui, t, cap, intel).or(action);
        }
        IntelSubTab::Graph => {
            if let Some(gact) = show_graph_view(ui, t, cap, graph, graph_ui) {
                action = Some(match gact {
                    GraphAction::ApplyFilter(expr) => IntelAction::ApplyFilterExpr(expr),
                    GraphAction::FollowStream(sid) => IntelAction::FollowStream(sid),
                    GraphAction::JumpPacket(idx) => IntelAction::JumpPacket(idx),
                });
            }
        }
        IntelSubTab::IocMatches => {
            action = show_ioc_matches_subtab(ui, t, cap, ioc_report).or(action);
        }
    }

    action
}

fn kpi_card(ui: &mut Ui, t: &ThemeTokens, title: &str, value: &str, color: Color32) {
    card_frame(t).show(ui, |ui| {
        ui.label(RichText::new(title).size(11.0).color(t.text_muted));
        ui.add_space(2.0);
        ui.label(RichText::new(value).size(19.0).strong().color(color));
    });
}

fn show_endpoints_subtab(
    ui: &mut Ui,
    t: &ThemeTokens,
    cap: &CaptureIndex,
    intel: &IntelReport,
    ioc_report: Option<&IocMatchReport>,
    state: &mut IntelUiState,
) -> Option<IntelAction> {
    let mut action = None;
    card_frame(t).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("筛选 IP / 原因：")
                    .size(11.5)
                    .color(t.text_secondary),
            );
            ui.add(
                egui::TextEdit::singleline(&mut state.endpoint_search)
                    .desired_width(220.0)
                    .hint_text("如 10.0.0. 或 Webshell"),
            );
            if intel.endpoints_truncated {
                ui.label(
                    RichText::new(format!(
                        "仅展示前 {} / {} 个端点",
                        intel.endpoints.len(),
                        intel.total_endpoints
                    ))
                    .small()
                    .color(t.warn),
                );
            }
        });
        ui.add_space(6.0);
        let q = state.endpoint_search.trim().to_ascii_lowercase();
        let all_filtered: Vec<_> = intel
            .endpoints
            .iter()
            .filter(|e| {
                if q.is_empty() {
                    return true;
                }
                e.ip.to_ascii_lowercase().contains(&q)
                    || e.reasons
                        .iter()
                        .any(|r| r.to_ascii_lowercase().contains(&q))
            })
            .collect();
        let filtered_total = all_filtered.len();
        let filtered: Vec<_> = all_filtered.into_iter().take(200).collect();
        if filtered_total > filtered.len() {
            ui.label(
                RichText::new(format!(
                    "仅展示前 {} / {} 个匹配端点",
                    filtered.len(),
                    filtered_total
                ))
                .small()
                .color(t.warn),
            );
        }

        if filtered.is_empty() {
            ui.label(RichText::new("没有匹配的端点记录。").color(t.text_muted));
            return;
        }

        ScrollArea::horizontal()
            .id_salt("intel_ep_hscroll")
            .show(ui, |ui| {
                TableBuilder::new(ui)
                    .id_salt("intel_ep_table")
                    .striped(true)
                    .resizable(true)
                    .column(Column::initial(125.0).at_least(100.0))
                    .column(Column::initial(72.0))
                    .column(Column::initial(130.0))
                    .column(Column::initial(90.0))
                    .column(Column::initial(85.0))
                    .column(Column::initial(64.0))
                    .column(Column::remainder().at_least(220.0))
                    .column(Column::initial(130.0))
                    .header(22.0, |mut h| {
                        for title in [
                            "端点 IP",
                            "风险分",
                            "上行 / 下行 (比)",
                            "流 / 对端 / 端口",
                            "4xx+5xx 比例",
                            "告警数",
                            "风险依据",
                            "快捷跳转",
                        ] {
                            h.col(|ui| {
                                ui.label(
                                    RichText::new(title)
                                        .size(11.0)
                                        .strong()
                                        .color(t.text_secondary),
                                );
                            });
                        }
                    })
                    .body(|mut body| {
                        for ep in filtered {
                            let ioc_hit = ioc_report
                                .is_some_and(|r| r.matched_endpoints.iter().any(|ip| ip == &ep.ip));
                            body.row(26.0, |mut row| {
                                row.col(|ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(&ep.ip).monospace().size(11.2).color(
                                                if ioc_hit { t.err } else { t.text_primary },
                                            ),
                                        );
                                        if ioc_hit {
                                            Frame::new()
                                                .fill(Color32::from_rgba_unmultiplied(
                                                    t.err.r(),
                                                    t.err.g(),
                                                    t.err.b(),
                                                    32,
                                                ))
                                                .corner_radius(CornerRadius::same(3))
                                                .inner_margin(Margin::symmetric(4, 1))
                                                .show(ui, |ui| {
                                                    ui.label(
                                                        RichText::new("IOC")
                                                            .size(9.5)
                                                            .strong()
                                                            .color(t.err),
                                                    );
                                                });
                                        }
                                    });
                                });
                                row.col(|ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "{} ({})",
                                            ep.risk_score,
                                            ep.risk_level.label()
                                        ))
                                        .strong()
                                        .size(11.0)
                                        .color(sev_color(t, ep.risk_level)),
                                    );
                                });
                                row.col(|ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "{} / {} ({:.1}x)",
                                            fmt_bytes(ep.bytes_sent),
                                            fmt_bytes(ep.bytes_recv),
                                            ep.upload_download_ratio
                                        ))
                                        .monospace()
                                        .size(10.8),
                                    );
                                });
                                row.col(|ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "{} / {} / {}",
                                            ep.stream_count, ep.unique_peers, ep.unique_dst_ports
                                        ))
                                        .monospace()
                                        .size(10.8),
                                    );
                                });
                                row.col(|ui| {
                                    ui.label(
                                        RichText::new(if ep.http_total > 0 {
                                            format!(
                                                "{:.0}% ({}/{})",
                                                ep.err_rate * 100.0,
                                                ep.http_4xx + ep.http_5xx,
                                                ep.http_total
                                            )
                                        } else {
                                            "-".to_string()
                                        })
                                        .size(10.8),
                                    );
                                });
                                row.col(|ui| {
                                    let n = ep.alerts.total();
                                    ui.label(
                                        RichText::new(format!("{n}")).strong().color(if n > 0 {
                                            t.err
                                        } else {
                                            t.text_muted
                                        }),
                                    );
                                });
                                row.col(|ui| {
                                    let txt = if ep.reasons.is_empty() {
                                        "常规流量".to_string()
                                    } else {
                                        ep.reasons.join("；")
                                    };
                                    ui.label(RichText::new(txt).size(10.8).color(t.text_muted));
                                });
                                row.col(|ui| {
                                    ui.horizontal(|ui| {
                                        if ui.small_button("过滤 IP").clicked() {
                                            action = Some(IntelAction::FilterIp(ep.ip.clone()));
                                        }
                                        if let Some(sid) = ep.sample_stream_id
                                            && ui
                                                .small_button(format!(
                                                    "流 #{}",
                                                    format_stream_ord(cap, sid)
                                                ))
                                                .clicked()
                                        {
                                            action = Some(IntelAction::FollowStream(sid));
                                        }
                                    });
                                });
                            });
                        }
                    });
            });
    });
    action
}

fn show_beacons_subtab(
    ui: &mut Ui,
    t: &ThemeTokens,
    cap: &CaptureIndex,
    intel: &IntelReport,
    state: &mut IntelUiState,
) -> Option<IntelAction> {
    let beacons = &intel.beacons;
    let mut action = None;
    let notes = intel.beacon_degradation_notes();
    if !notes.is_empty() {
        ui.label(RichText::new(notes.join(" · ")).small().color(t.warn));
        ui.add_space(4.0);
    }
    if beacons.is_empty() {
        card_frame(t).show(ui, |ui| {
            ui.label(
                RichText::new(format!(
                    "未检出显著周期性心跳（需至少 {BEACON_STREAM_MIN_SAMPLES} 个样本、跨度 ≥5s 且相对抖动率 MADM/Median ≤ 0.35）。"
                ))
                .color(t.text_muted),
            );
        });
        return None;
    }

    let sel_idx = state
        .selected_beacon_idx
        .filter(|&i| i < beacons.len())
        .unwrap_or(0);
    state.selected_beacon_idx = Some(sel_idx);

    // Pulse scatter plot for selected beacon
    card_frame(t).show(ui, |ui| {
        let bc = &beacons[sel_idx];
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!(
                    "脉冲散点图：{} → {}:{} ({})",
                    bc.src_ip, bc.dst_ip, bc.dst_port, bc.proto
                ))
                .strong()
                .size(12.5)
                .color(t.text_primary),
            );
            ui.label(
                RichText::new(format!(
                    "分桶={} · 中位间隔={:.2}s · 相对抖动={:.3} · 评分={:.2} · 样本={}",
                    bc.bucket.label(),
                    bc.median_interval_ms / 1000.0,
                    bc.jitter_ratio,
                    bc.score,
                    bc.sample_count
                ))
                .monospace()
                .size(11.0)
                .color(t.text_secondary),
            );
        });
        ui.add_space(6.0);
        if let Some(ref note) = bc.note {
            ui.label(
                RichText::new(format!("提示：{note}"))
                    .small()
                    .color(t.text_muted),
            );
            ui.add_space(4.0);
        }
        paint_pulse_chart(ui, t, bc);
    });

    ui.add_space(8.0);

    card_frame(t).show(ui, |ui| {
        ScrollArea::vertical()
            .id_salt("intel_beacon_scroll")
            .show(ui, |ui| {
                for (idx, bc) in beacons.iter().enumerate() {
                    let selected = idx == sel_idx;
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .selectable_label(
                                selected,
                                RichText::new(format!(
                                    "[{} | {:.2}] {} → {}:{}",
                                    bc.severity.label(),
                                    bc.score,
                                    bc.src_ip,
                                    bc.dst_ip,
                                    bc.dst_port
                                ))
                                .strong()
                                .color(sev_color(t, bc.severity)),
                            )
                            .clicked()
                        {
                            state.selected_beacon_idx = Some(idx);
                        }
                        ui.label(
                            RichText::new(format!(
                                "{} · 间隔 {:.2}s · 抖动 {:.3} · 样本 {} · {}",
                                bc.bucket.label(),
                                bc.median_interval_ms / 1000.0,
                                bc.jitter_ratio,
                                bc.sample_count,
                                bc.source
                            ))
                            .monospace()
                            .size(10.8)
                            .color(t.text_secondary),
                        );
                        if ui
                            .small_button(format!(
                                "追踪流 #{}",
                                format_stream_ord(cap, bc.sample_stream_id)
                            ))
                            .clicked()
                        {
                            action = Some(IntelAction::FollowStream(bc.sample_stream_id));
                        }
                        if ui
                            .small_button(format!("跳至包 #{}", bc.first_frame))
                            .clicked()
                        {
                            action =
                                Some(IntelAction::JumpPacket(bc.first_frame.saturating_sub(1)));
                        }
                    });
                    ui.separator();
                }
            });
    });

    action
}

fn paint_pulse_chart(ui: &mut Ui, t: &ThemeTokens, bc: &BeaconCandidate) {
    let desired = vec2(ui.available_width().max(240.0), 120.0);
    let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(6), t.bg_elevated);
    painter.rect_stroke(
        rect,
        CornerRadius::same(6),
        Stroke::new(1.0, t.border),
        egui::StrokeKind::Inside,
    );

    if bc.pulses.is_empty() {
        return;
    }

    let pad_l = 12.0;
    let pad_r = 12.0;
    let pad_t = 12.0;
    let pad_b = 22.0;
    let plot = Rect::from_min_max(
        pos2(rect.left() + pad_l, rect.top() + pad_t),
        pos2(rect.right() - pad_r, rect.bottom() - pad_b),
    );
    let t_min = bc.pulses.first().map(|p| p.t_sec).unwrap_or(0.0);
    let t_max = bc
        .pulses
        .last()
        .map(|p| p.t_sec)
        .unwrap_or(t_min + 1.0)
        .max(t_min + 0.1);
    let max_b = bc.pulses.iter().map(|p| p.bytes).max().unwrap_or(1).max(1) as f32;

    // Baseline
    painter.line_segment(
        [
            pos2(plot.left(), plot.bottom()),
            pos2(plot.right(), plot.bottom()),
        ],
        Stroke::new(1.0, t.border),
    );

    let bar_color = sev_color(t, bc.severity);
    for p in &bc.pulses {
        let nx = ((p.t_sec - t_min) / (t_max - t_min)).clamp(0.0, 1.0);
        let ny = (p.bytes as f32 / max_b).clamp(0.08, 1.0);
        let x = plot.left() + nx * plot.width();
        let y_top = plot.bottom() - ny * plot.height();
        painter.line_segment(
            [pos2(x, plot.bottom()), pos2(x, y_top)],
            Stroke::new(1.5, bar_color.linear_multiply(0.55)),
        );
        painter.circle_filled(Pos2::new(x, y_top), 3.0, bar_color);
    }

    let font = egui::FontId::monospace(10.0);
    painter.text(
        pos2(plot.left(), rect.bottom() - 10.0),
        egui::Align2::LEFT_CENTER,
        format!("{t_min:.1}s"),
        font.clone(),
        t.text_muted,
    );
    painter.text(
        pos2(plot.right(), rect.bottom() - 10.0),
        egui::Align2::RIGHT_CENTER,
        format!("{t_max:.1}s (max {max_b:.0} B)"),
        font,
        t.text_muted,
    );
}

fn show_anomalies_subtab(
    ui: &mut Ui,
    t: &ThemeTokens,
    cap: &CaptureIndex,
    intel: &IntelReport,
) -> Option<IntelAction> {
    let mut action = None;
    ScrollArea::vertical()
        .id_salt("intel_anom_scroll")
        .show(ui, |ui| {
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(if intel.scans_truncated {
                        format!(
                            "端口/主机扫描 (展示 {} / 共 {})",
                            intel.scans.len(),
                            intel.total_scans
                        )
                    } else {
                        format!("端口/主机扫描 ({})", intel.scans.len())
                    })
                    .strong()
                    .size(12.5)
                    .color(t.text_primary),
                );
                if intel.scans.is_empty() {
                    ui.label(RichText::new("未检出显著扫描行为。").color(t.text_muted));
                } else {
                    for sc in &intel.scans {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!("[{}] {}", sc.severity.label(), sc.kind))
                                    .strong()
                                    .color(sev_color(t, sc.severity)),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{} → {} ({} 项)",
                                    sc.src_ip, sc.target, sc.distinct_count
                                ))
                                .monospace()
                                .size(11.0),
                            );
                            if ui
                                .small_button(format!(
                                    "流 #{}",
                                    format_stream_ord(cap, sc.sample_stream_id)
                                ))
                                .clicked()
                            {
                                action = Some(IntelAction::FollowStream(sc.sample_stream_id));
                            }
                            if ui.small_button(format!("包 #{}", sc.first_frame)).clicked() {
                                action =
                                    Some(IntelAction::JumpPacket(sc.first_frame.saturating_sub(1)));
                            }
                        });
                    }
                }
            });

            ui.add_space(8.0);

            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(
                        if intel.port_mismatches_truncated || intel.port_mismatches.len() > 100 {
                            format!(
                                "非标端口协议错配 (展示前 {} / 共 {})",
                                intel.port_mismatches.len().min(100),
                                intel.total_port_mismatches.max(intel.port_mismatches.len())
                            )
                        } else {
                            format!("非标端口协议错配 ({})", intel.port_mismatches.len())
                        },
                    )
                    .strong()
                    .size(12.5)
                    .color(t.text_primary),
                );
                if intel.port_mismatches.is_empty() {
                    ui.label(RichText::new("未检出非标端口协议错配。").color(t.text_muted));
                } else {
                    for pm in intel.port_mismatches.iter().take(100) {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!("[{}]", pm.detected_proto))
                                    .strong()
                                    .color(t.warn),
                            );
                            ui.label(
                                RichText::new(format!("{} · {}", pm.endpoint, pm.reason))
                                    .monospace()
                                    .size(11.0),
                            );
                            if ui
                                .small_button(format!(
                                    "流 #{}",
                                    format_stream_ord(cap, pm.stream_id)
                                ))
                                .clicked()
                            {
                                action = Some(IntelAction::FollowStream(pm.stream_id));
                            }
                        });
                    }
                }
            });

            ui.add_space(8.0);

            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(
                        if intel.long_conns_truncated || intel.long_conns.len() > 100 {
                            format!(
                                "长连接 (≥60s) (展示前 {} / 共 {})",
                                intel.long_conns.len().min(100),
                                intel.total_long_conns.max(intel.long_conns.len())
                            )
                        } else {
                            format!("长连接 (≥60s) ({})", intel.long_conns.len())
                        },
                    )
                    .strong()
                    .size(12.5)
                    .color(t.text_primary),
                );
                if intel.long_conns.is_empty() {
                    ui.label(RichText::new("未检出 ≥60s 的长连接。").color(t.text_muted));
                } else {
                    for lc in intel.long_conns.iter().take(100) {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!("{:.1}s", lc.duration_ms as f64 / 1000.0))
                                    .strong()
                                    .color(t.primary),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{} ({}) · {} · {} 包",
                                    lc.endpoint,
                                    lc.proto,
                                    fmt_bytes(lc.total_bytes),
                                    lc.packet_count
                                ))
                                .monospace()
                                .size(11.0),
                            );
                            if ui
                                .small_button(format!(
                                    "流 #{}",
                                    format_stream_ord(cap, lc.stream_id)
                                ))
                                .clicked()
                            {
                                action = Some(IntelAction::FollowStream(lc.stream_id));
                            }
                        });
                    }
                }
            });

            ui.add_space(8.0);

            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(
                        if intel.rare_snis_truncated || intel.rare_snis.len() > 100 {
                            format!(
                                "稀有 / 异常 SNI (展示前 {} / 共 {})",
                                intel.rare_snis.len().min(100),
                                intel.total_rare_snis.max(intel.rare_snis.len())
                            )
                        } else {
                            format!("稀有 / 异常 SNI ({})", intel.rare_snis.len())
                        },
                    )
                    .strong()
                    .size(12.5)
                    .color(t.text_primary),
                );
                if intel.sni_truncated {
                    ui.label(
                        RichText::new(format!(
                            "不同 SNI 达到 {MAX_TRACKED_SNIS} 上限，后续新 SNI 未纳入稀有度统计（先到先得）"
                        ))
                        .small()
                        .color(t.warn),
                    );
                }
                if intel.rare_snis.is_empty() {
                    ui.label(RichText::new("未检出稀有或可疑 SNI。").color(t.text_muted));
                } else {
                    for s in intel.rare_snis.iter().take(100) {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(&s.sni).monospace().strong().color(t.warn));
                            ui.label(
                                RichText::new(format!(
                                    "{} -> {}:{} · {} 次 · {}",
                                    s.src_ip, s.dst_ip, s.dst_port, s.count, s.reason
                                ))
                                .size(11.0)
                                .color(t.text_secondary),
                            );
                            if ui.small_button(format!("包 #{}", s.frame_number)).clicked() {
                                action =
                                    Some(IntelAction::JumpPacket(s.frame_number.saturating_sub(1)));
                            }
                        });
                    }
                }
            });
        });

    action
}

fn show_ioc_matches_subtab(
    ui: &mut Ui,
    t: &ThemeTokens,
    cap: &CaptureIndex,
    ioc_report: Option<&IocMatchReport>,
) -> Option<IntelAction> {
    let mut action = None;
    card_frame(t).show(ui, |ui| {
        let Some(rep) = ioc_report else {
            ui.label(
                RichText::new(
                    "尚未导入离线 IOC / Suricata EVE / Sigma 规则文件（接口 A）。点击右上角“导入 IOC / 规则 (接口 A)”即可进行只读交叉关联。",
                )
                .color(t.text_muted),
            );
            return;
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!(
                    "已加载文件 {} 个（IOC {} / EVE {} / Sigma {}）· 命中 {} / {} 条 · 关联端点 {} 个 · 关联产物 {} 个",
                    rep.loaded_files.len(),
                    rep.total_ioc_entries,
                    rep.total_eve_alerts,
                    rep.total_sigma_rules,
                    rep.matches.len(),
                    rep.total_matches,
                    rep.matched_endpoints.len(),
                    rep.matched_artifact_sha256s.len(),
                ))
                .size(11.2)
                .color(t.text_secondary),
            );
            if rep.truncated {
                ui.label(RichText::new("[已截断]").small().color(t.warn));
            }
        });
        ui.add_space(6.0);
        if rep.matches.is_empty() {
            ui.label(RichText::new("当前抓包未命中任何已导入的 IOC / 规则。").color(t.text_muted));
            return;
        }
        ScrollArea::horizontal()
            .id_salt("ioc_matches_hscroll")
            .show(ui, |ui| {
                TableBuilder::new(ui)
                    .id_salt("ioc_matches_table")
                    .striped(true)
                    .resizable(true)
                    .column(Column::initial(64.0))
                    .column(Column::initial(96.0))
                    .column(Column::initial(68.0))
                    .column(Column::initial(180.0))
                    .column(Column::remainder().at_least(220.0))
                    .column(Column::initial(150.0))
                    .header(22.0, |mut h| {
                        for col in ["等级", "来源类型", "命中对象", "规则/标题", "详情与主机上下文", "跳转"] {
                            h.col(|ui| {
                                ui.label(
                                    RichText::new(col)
                                        .size(11.0)
                                        .strong()
                                        .color(t.text_secondary),
                                );
                            });
                        }
                    })
                    .body(|mut body| {
                        for m in rep.matches.iter().take(300) {
                            body.row(26.0, |mut row| {
                                row.col(|ui| {
                                    ui.label(
                                        RichText::new(m.severity.label())
                                            .strong()
                                            .size(11.0)
                                            .color(sev_color(t, m.severity)),
                                    );
                                });
                                row.col(|ui| {
                                    ui.label(RichText::new(m.kind.label()).size(11.0));
                                });
                                row.col(|ui| {
                                    ui.label(RichText::new(m.target.label()).size(11.0));
                                });
                                row.col(|ui| {
                                    ui.label(
                                        RichText::new(sanitize_terminal_inline(&m.title))
                                            .size(11.0)
                                            .color(t.text_primary),
                                    );
                                });
                                row.col(|ui| {
                                    ui.label(
                                        RichText::new(sanitize_terminal_inline(&m.detail))
                                            .size(10.6)
                                            .color(t.text_secondary),
                                    );
                                });
                                row.col(|ui| {
                                    ui.horizontal(|ui| {
                                        if let Some(f) = m.frame_number
                                            && ui.small_button(format!("包#{f}")).clicked()
                                        {
                                            action = Some(IntelAction::JumpPacket(
                                                f.saturating_sub(1),
                                            ));
                                        }
                                        if let Some(sid) = m.stream_id
                                            && ui
                                                .small_button(format!(
                                                    "流#{}",
                                                    format_stream_ord(cap, sid)
                                                ))
                                                .clicked()
                                        {
                                            action = Some(IntelAction::FollowStream(sid));
                                        }
                                        if let Some(ref ip) = m.src_ip
                                            && ui.small_button("过滤").clicked()
                                        {
                                            action = Some(IntelAction::FilterIp(ip.clone()));
                                        }
                                    });
                                });
                            });
                        }
                    });
            });
    });
    action
}

#[allow(clippy::too_many_arguments)]
pub fn show_storyline_view(
    ui: &mut Ui,
    t: &ThemeTokens,
    cap: &CaptureIndex,
    storyline: &StorylineReport,
    histogram: &TimelineHistogram,
    active_window: Option<TimeWindow>,
    brush: &mut TimelineBrushState,
    ioc_loaded: bool,
    scanning: bool,
    state: &mut IntelUiState,
) -> Option<IntelAction> {
    let mut action = None;

    card_frame(t).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("离线攻击线 (Storyline)")
                    .strong()
                    .size(14.0)
                    .color(t.text_primary),
            );
            ui.label(
                RichText::new(&storyline.summary)
                    .size(11.5)
                    .color(t.text_secondary),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let busy = state.evidence_exporting;
                if ui
                    .add_enabled(!busy, egui::Button::new("导出证据包").small())
                    .on_hover_text("一键生成离线证据包（HTML/JSON/CSV/MD/SHA256SUMS.txt）")
                    .clicked()
                {
                    action = Some(IntelAction::ExportEvidenceBundle {
                        redact: state.evidence_redact,
                    });
                }
                ui.checkbox(&mut state.evidence_redact, "脱敏导出 (--redact)");
                if busy {
                    ui.spinner();
                }
                if ui.small_button("导出 JSON").clicked() {
                    action = Some(IntelAction::ExportStorylineJson);
                }
                if ui.small_button("导出 Markdown").clicked() {
                    action = Some(IntelAction::ExportStorylineMd);
                }
                if ioc_loaded && ui.small_button("清除 IOC").clicked() {
                    action = Some(IntelAction::ClearIocRules);
                }
                if ui.small_button("导入 IOC (A)").clicked() {
                    action = Some(IntelAction::ImportIocRules);
                }
                if scanning {
                    ui.spinner();
                } else if ui.small_button("重新生成").clicked() {
                    action = Some(IntelAction::Rescan);
                }
            });
        });
        if let Some((msg, is_err)) = &state.export_status {
            ui.label(
                RichText::new(msg)
                    .size(11.0)
                    .color(if *is_err { t.err } else { t.ok }),
            );
        }
        ui.add_space(6.0);
        if let Some(tw_act) = show_time_window_banner(ui, t, active_window, cap.base_ts_us) {
            action = Some(match tw_act {
                TimelineWidgetAction::SetWindow(w) => IntelAction::SetTimeWindow(w),
                TimelineWidgetAction::ClearWindow => IntelAction::ClearTimeWindow,
            });
        }
        if let Some(tw_act) = paint_interactive_timeline(
            ui,
            t,
            egui::Id::unique("storyline_timeline_brush"),
            histogram,
            cap.base_ts_us,
            active_window,
            brush,
            72.0,
        ) {
            action = Some(match tw_act {
                TimelineWidgetAction::SetWindow(w) => IntelAction::SetTimeWindow(w),
                TimelineWidgetAction::ClearWindow => IntelAction::ClearTimeWindow,
            });
        }
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(
                &mut state.stage_filter,
                None,
                if storyline.truncated {
                    format!(
                        "全部 ({}/{})",
                        storyline.events.len(),
                        storyline.total_events
                    )
                } else {
                    format!("全部 ({})", storyline.events.len())
                },
            );
            for &st in StorylineStage::all() {
                let cnt = storyline.events.iter().filter(|e| e.stage == st).count();
                if cnt > 0 {
                    ui.selectable_value(
                        &mut state.stage_filter,
                        Some(st),
                        format!("{} ({cnt})", st.label()),
                    );
                }
            }
            ui.add(
                egui::TextEdit::singleline(&mut state.storyline_search)
                    .desired_width(180.0)
                    .hint_text("搜索事件标题/IP/规则"),
            );
        });
    });

    ui.add_space(8.0);

    let q = state.storyline_search.trim().to_ascii_lowercase();
    let mut time_hidden = 0usize;
    let all_visible: Vec<_> = storyline
        .events
        .iter()
        .filter(|e| state.stage_filter.is_none_or(|f| e.stage == f))
        .filter(|e| {
            let Some(tw) = active_window else {
                return true;
            };
            let matches = if let Some(fno) = e.frame_number
                && let Some(idx) = fno.checked_sub(1).map(|v| v as usize)
                && idx < cap.packets.len()
                && cap.packet_has_timestamp(idx)
            {
                let abs_ts = cap.base_ts_us.saturating_add(cap.packets[idx].ts_rel_us);
                tw.contains(abs_ts)
            } else if let Some(ms) = e.ts_rel_ms {
                let start = cap.base_ts_us.saturating_add(ms.saturating_mul(1_000));
                let end = start.saturating_add(999);
                tw.overlaps(start, end)
            } else {
                false
            };
            if !matches {
                time_hidden += 1;
            }
            matches
        })
        .filter(|e| {
            q.is_empty()
                || e.title.to_ascii_lowercase().contains(&q)
                || e.detail.to_ascii_lowercase().contains(&q)
                || e.src_ip
                    .as_deref()
                    .is_some_and(|ip| ip.to_ascii_lowercase().contains(&q))
                || e.attack_mappings.iter().any(|m| {
                    m.tactic_id.to_ascii_lowercase().contains(&q)
                        || m.technique_id.to_ascii_lowercase().contains(&q)
                        || m.technique_name.to_ascii_lowercase().contains(&q)
                })
        })
        .collect();
    let visible_total = all_visible.len();
    let visible: Vec<_> = all_visible.into_iter().take(300).collect();
    let deg_notes = storyline.degradation_notes();
    if visible_total > visible.len()
        || time_hidden > 0
        || storyline.truncated
        || storyline.clues_truncated
        || storyline.top_lists_truncated
        || !deg_notes.is_empty()
    {
        let mut notes = Vec::new();
        if visible_total > visible.len() {
            notes.push(format!(
                "仅展示前 {} / {} 条匹配事件",
                visible.len(),
                visible_total
            ));
        }
        if time_hidden > 0 {
            notes.push(format!("时间窗已隐藏 {time_hidden} 条事件"));
        }
        if storyline.truncated {
            notes.push(format!(
                "报告已从 {} 条事件截断至 {} 条",
                storyline.total_events,
                storyline.events.len()
            ));
        }
        if storyline.clues_truncated {
            notes.push(format!(
                "线索共 {} 条，仅纳入前 {MAX_STORYLINE_CLUES} 条",
                storyline.total_clues
            ));
        }
        if storyline.top_lists_truncated {
            notes.push(format!(
                "端点/心跳/扫描概览仅展示 TOP {MAX_STORYLINE_TOP_LIST}"
            ));
        }
        notes.extend(deg_notes);
        ui.label(RichText::new(notes.join(" · ")).small().color(t.warn));
        ui.add_space(4.0);
    }

    ScrollArea::vertical()
        .id_salt("storyline_scroll")
        .show(ui, |ui| {
            if visible.is_empty() {
                card_frame(t).show(ui, |ui| {
                    ui.label(RichText::new("当前筛选条件下无攻击线事件。").color(t.text_muted));
                });
                return;
            }
            for ev in visible {
                let sc = stage_color(t, ev.stage);
                Frame::new()
                    .fill(t.bg_panel)
                    .stroke(Stroke::new(1.0, t.border))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!("#{}", ev.id))
                                    .monospace()
                                    .size(11.0)
                                    .color(t.text_muted),
                            );
                            ui.label(
                                RichText::new(format!("[{}]", ev.stage.label()))
                                    .strong()
                                    .size(11.2)
                                    .color(sc),
                            );
                            ui.label(
                                RichText::new(format!("[{}]", ev.severity.label()))
                                    .strong()
                                    .size(11.0)
                                    .color(sev_color(t, ev.severity)),
                            );
                            for m in &ev.attack_mappings {
                                Frame::new()
                                    .fill(t.bg_elevated)
                                    .stroke(Stroke::new(1.0, t.border))
                                    .corner_radius(CornerRadius::same(4))
                                    .inner_margin(Margin::symmetric(5, 1))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "{} / {}",
                                                m.tactic_id, m.technique_id
                                            ))
                                            .monospace()
                                            .size(10.0)
                                            .color(t.primary),
                                        )
                                        .on_hover_text(
                                            format!(
                                                "{} — {} (置信度: {})\n依据: {}",
                                                m.tactic,
                                                m.technique_name,
                                                m.confidence,
                                                m.evidence
                                            ),
                                        );
                                    });
                            }
                            if ev.source_module.starts_with("ioc:") {
                                Frame::new()
                                    .fill(Color32::from_rgba_unmultiplied(
                                        t.err.r(),
                                        t.err.g(),
                                        t.err.b(),
                                        32,
                                    ))
                                    .corner_radius(CornerRadius::same(3))
                                    .inner_margin(Margin::symmetric(4, 1))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new("IOC 交叉命中")
                                                .size(9.8)
                                                .strong()
                                                .color(t.err),
                                        );
                                    });
                            }
                            ui.label(
                                RichText::new(&ev.title)
                                    .strong()
                                    .size(12.0)
                                    .color(t.text_primary),
                            );
                            if let Some(ms) = ev.ts_rel_ms {
                                ui.label(
                                    RichText::new(format!("+{:.2}s", ms as f64 / 1000.0))
                                        .monospace()
                                        .size(10.5)
                                        .color(t.text_muted),
                                );
                            }
                            if let Some(sid) = ev.stream_id
                                && ui
                                    .small_button(format!(
                                        "追踪流 #{}",
                                        format_stream_ord(cap, sid)
                                    ))
                                    .clicked()
                            {
                                action = Some(IntelAction::FollowStream(sid));
                            }
                            if let Some(f) = ev.frame_number
                                && ui.small_button(format!("跳至包 #{f}")).clicked()
                            {
                                action = Some(IntelAction::JumpPacket(f.saturating_sub(1)));
                            }
                            if let Some(ref ip) = ev.src_ip
                                && ui.small_button(format!("过滤 {ip}")).clicked()
                            {
                                action = Some(IntelAction::FilterIp(ip.clone()));
                            }
                        });
                        if !ev.detail.is_empty() {
                            ui.label(
                                RichText::new(format!(
                                    "{}  (来源: {})",
                                    ev.detail, ev.source_module
                                ))
                                .size(10.8)
                                .color(t.text_secondary),
                            );
                        }
                    });
                ui.add_space(4.0);
            }
        });

    action
}
