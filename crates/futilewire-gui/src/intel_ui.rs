use std::collections::HashSet;

use egui::{
    Color32, CornerRadius, Frame, Margin, Pos2, Rect, RichText, ScrollArea, Stroke, Ui, pos2, vec2,
};
use egui_extras::{Column, TableBuilder};
use futilewire_core::{
    BEACON_STREAM_MIN_SAMPLES, BeaconCandidate, CaptureIndex, CorrelationGraph, EndpointRisk,
    IntelReport, IocMatchReport, MAX_STORYLINE_CLUES, MAX_STORYLINE_TOP_LIST, MAX_TRACKED_SNIS,
    Severity, StorylineEvent, StorylineReport, StorylineStage, TimeWindow, TimelineHistogram,
    sanitize_terminal_inline,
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

const MAX_ENDPOINT_RENDER_ROWS: usize = 200;
const MAX_IOC_RENDER_ROWS: usize = 300;
const MAX_STORYLINE_RENDER_ROWS: usize = 300;
const MAX_BEACON_RENDER_ROWS: usize = 100;
const MAX_PULSE_RENDER_POINTS: usize = 64;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fp_init() -> u64 {
    FNV_OFFSET_BASIS
}

fn fp_bytes(hash: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *hash ^= b as u64;
        *hash = hash.wrapping_mul(FNV_PRIME);
    }
}

fn fp_u64(hash: &mut u64, value: u64) {
    fp_bytes(hash, &value.to_le_bytes());
}

fn fp_str(hash: &mut u64, value: &str) {
    fp_u64(hash, value.len() as u64);
    fp_bytes(hash, value.as_bytes());
}

fn stage_index(stage: StorylineStage) -> usize {
    match stage {
        StorylineStage::Recon => 0,
        StorylineStage::InitialAccess => 1,
        StorylineStage::Execution => 2,
        StorylineStage::Persistence => 3,
        StorylineStage::C2 => 4,
        StorylineStage::Exfiltration => 5,
        StorylineStage::Clue => 6,
    }
}

fn endpoint_filter_fingerprint(endpoints: &[EndpointRisk]) -> u64 {
    let mut hash = fp_init();
    fp_u64(&mut hash, endpoints.len() as u64);
    for ep in endpoints {
        fp_str(&mut hash, &ep.ip);
        fp_u64(&mut hash, ep.reasons.len() as u64);
        for reason in &ep.reasons {
            fp_str(&mut hash, reason);
        }
    }
    hash
}

fn ioc_endpoints_fingerprint(report: &IocMatchReport) -> u64 {
    let mut hash = fp_init();
    fp_u64(&mut hash, report.matched_endpoints.len() as u64);
    for ep in &report.matched_endpoints {
        fp_str(&mut hash, ep);
    }
    hash
}

fn ioc_matches_fingerprint(report: &IocMatchReport) -> u64 {
    let mut hash = fp_init();
    fp_u64(&mut hash, report.matches.len() as u64);
    for m in report.matches.iter().take(MAX_IOC_RENDER_ROWS) {
        fp_str(&mut hash, &m.title);
        fp_str(&mut hash, &m.detail);
    }
    hash
}

fn storyline_events_fingerprint(events: &[StorylineEvent]) -> u64 {
    let mut hash = fp_init();
    fp_u64(&mut hash, events.len() as u64);
    for e in events {
        fp_u64(&mut hash, e.id as u64);
        fp_u64(&mut hash, stage_index(e.stage) as u64);
        fp_str(&mut hash, &e.title);
        fp_str(&mut hash, &e.detail);
        fp_str(&mut hash, &e.source_module);
        if let Some(ref ip) = e.src_ip {
            fp_str(&mut hash, ip);
        } else {
            fp_u64(&mut hash, u64::MAX);
        }
        fp_u64(&mut hash, e.attack_mappings.len() as u64);
        for m in &e.attack_mappings {
            fp_str(&mut hash, &m.tactic);
            fp_str(&mut hash, &m.tactic_id);
            fp_str(&mut hash, &m.technique_id);
            fp_str(&mut hash, &m.technique_name);
            fp_str(&mut hash, &m.confidence);
            fp_str(&mut hash, &m.evidence);
        }
    }
    hash
}

struct CleanedEndpoint {
    ip: String,
    reasons: String,
}

struct CleanedIocRow {
    title: String,
    detail: String,
}

struct CleanedStorylineEvent {
    title: String,
    detail: String,
    source_module: String,
    src_ip_display: Option<String>,
    attack_labels: Vec<String>,
    attack_hovers: Vec<String>,
}

fn clean_storyline_event(ev: &StorylineEvent) -> CleanedStorylineEvent {
    let mut attack_labels = Vec::with_capacity(ev.attack_mappings.len());
    let mut attack_hovers = Vec::with_capacity(ev.attack_mappings.len());
    for m in &ev.attack_mappings {
        attack_labels.push(sanitize_terminal_inline(&format!(
            "{} / {}",
            m.tactic_id, m.technique_id
        )));
        attack_hovers.push(format!(
            "{} — {} (置信度: {})\n依据: {}",
            sanitize_terminal_inline(&m.tactic),
            sanitize_terminal_inline(&m.technique_name),
            sanitize_terminal_inline(&m.confidence),
            sanitize_terminal_inline(&m.evidence),
        ));
    }
    CleanedStorylineEvent {
        title: sanitize_terminal_inline(&ev.title),
        detail: sanitize_terminal_inline(&ev.detail),
        source_module: sanitize_terminal_inline(&ev.source_module),
        src_ip_display: ev.src_ip.as_deref().map(sanitize_terminal_inline),
        attack_labels,
        attack_hovers,
    }
}

#[derive(PartialEq, Eq)]
struct EndpointFilterKey {
    content_fingerprint: u64,
    query: String,
}

#[derive(PartialEq, Eq)]
struct StorylineFilterKey {
    events_fingerprint: u64,
    events_len: usize,
    stage: Option<StorylineStage>,
    window: Option<TimeWindow>,
    search: String,
    base_ts_us: i64,
    packets_len: usize,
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
    stage_counts_key: Option<(u64, usize, usize)>,
    stage_counts: [usize; 7],
    storyline_filter_key: Option<StorylineFilterKey>,
    storyline_filter_indices: Vec<usize>,
    storyline_time_hidden: usize,
    storyline_clean_key: Option<u64>,
    storyline_clean_events: Vec<Option<CleanedStorylineEvent>>,
    endpoint_filter_key: Option<EndpointFilterKey>,
    endpoint_filter_indices: Vec<usize>,
    endpoint_clean_key: Option<u64>,
    endpoint_clean_rows: Vec<CleanedEndpoint>,
    endpoint_ioc_set_key: Option<u64>,
    endpoint_ioc_set: HashSet<String>,
    ioc_clean_key: Option<u64>,
    ioc_clean_rows: Vec<CleanedIocRow>,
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
            stage_counts_key: None,
            stage_counts: [0; 7],
            storyline_filter_key: None,
            storyline_filter_indices: Vec::new(),
            storyline_time_hidden: 0,
            storyline_clean_key: None,
            storyline_clean_events: Vec::new(),
            endpoint_filter_key: None,
            endpoint_filter_indices: Vec::new(),
            endpoint_clean_key: None,
            endpoint_clean_rows: Vec::new(),
            endpoint_ioc_set_key: None,
            endpoint_ioc_set: HashSet::new(),
            ioc_clean_key: None,
            ioc_clean_rows: Vec::new(),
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
        self.stage_counts_key = None;
        self.stage_counts = [0; 7];
        self.storyline_filter_key = None;
        self.storyline_filter_indices.clear();
        self.storyline_time_hidden = 0;
        self.storyline_clean_key = None;
        self.storyline_clean_events.clear();
        self.endpoint_filter_key = None;
        self.endpoint_filter_indices.clear();
        self.endpoint_clean_key = None;
        self.endpoint_clean_rows.clear();
        self.endpoint_ioc_set_key = None;
        self.endpoint_ioc_set.clear();
        self.ioc_clean_key = None;
        self.ioc_clean_rows.clear();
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
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let value = b as f64;
    if value >= GB {
        format!("{:.2} GB", value / GB)
    } else if value >= MB {
        format!("{:.2} MB", value / MB)
    } else if value >= KB {
        format!("{:.1} KB", value / KB)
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
    let endpoint_total = intel.total_endpoints.max(intel.endpoints.len());
    let endpoint_kpi_title = if intel.endpoints_truncated {
        "高危/严重端点（已截断）"
    } else {
        "高危/严重端点"
    };
    let endpoint_kpi_value = if intel.endpoints_truncated {
        format!("≥ {high_eps} / {endpoint_total}")
    } else {
        format!("{high_eps} / {endpoint_total}")
    };

    ui.columns(4, |cols| {
        kpi_card(
            &mut cols[0],
            t,
            endpoint_kpi_title,
            &endpoint_kpi_value,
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
                RichText::new(sanitize_terminal_inline(msg))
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
            action = show_ioc_matches_subtab(ui, t, cap, ioc_report, state).or(action);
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
                        intel.total_endpoints.max(intel.endpoints.len())
                    ))
                    .small()
                    .color(t.warn),
                );
            }
        });
    });

    let endpoint_fp = endpoint_filter_fingerprint(&intel.endpoints);
    let query_trimmed = state.endpoint_search.trim();
    let filter_cache_hit = state.endpoint_filter_key.as_ref().is_some_and(|key| {
        key.content_fingerprint == endpoint_fp && key.query.as_str() == query_trimmed
    });
    if !filter_cache_hit {
        let q = query_trimmed.to_ascii_lowercase();
        let indices: Vec<usize> = intel
            .endpoints
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                if q.is_empty() {
                    return true;
                }
                e.ip.to_ascii_lowercase().contains(&q)
                    || e.reasons
                        .iter()
                        .any(|r| r.to_ascii_lowercase().contains(&q))
            })
            .map(|(idx, _)| idx)
            .collect();
        state.endpoint_filter_indices = indices;
        state.endpoint_filter_key = Some(EndpointFilterKey {
            content_fingerprint: endpoint_fp,
            query: query_trimmed.to_string(),
        });
    }

    if state.endpoint_clean_key != Some(endpoint_fp)
        || state.endpoint_clean_rows.len() != intel.endpoints.len()
    {
        state.endpoint_clean_key = Some(endpoint_fp);
        state.endpoint_clean_rows = intel
            .endpoints
            .iter()
            .map(|e| CleanedEndpoint {
                ip: sanitize_terminal_inline(&e.ip),
                reasons: if e.reasons.is_empty() {
                    "常规流量".to_string()
                } else {
                    sanitize_terminal_inline(&e.reasons.join("；"))
                },
            })
            .collect();
    }

    let ioc_set_fp = ioc_report.map(ioc_endpoints_fingerprint);
    if state.endpoint_ioc_set_key != ioc_set_fp {
        state.endpoint_ioc_set_key = ioc_set_fp;
        state.endpoint_ioc_set = ioc_report
            .map(|r| {
                r.matched_endpoints
                    .iter()
                    .cloned()
                    .collect::<HashSet<String>>()
            })
            .unwrap_or_default();
    }

    let filtered_total = state.endpoint_filter_indices.len();
    let shown = filtered_total.min(MAX_ENDPOINT_RENDER_ROWS);
    let filtered = &state.endpoint_filter_indices;
    let clean_rows = &state.endpoint_clean_rows;
    let ioc_set = &state.endpoint_ioc_set;

    if filtered_total > shown {
        ui.label(
            RichText::new(format!("仅展示前 {shown} / {filtered_total} 个匹配端点"))
                .small()
                .color(t.warn),
        );
    }
    if filtered_total == 0 {
        ui.label(RichText::new("没有匹配的端点记录。").color(t.text_muted));
        return action;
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
                    for &ep_idx in filtered.iter().take(shown) {
                        let ep = &intel.endpoints[ep_idx];
                        let cleaned = &clean_rows[ep_idx];
                        let ioc_hit = ioc_set.contains(ep.ip.as_str());
                        body.row(26.0, |mut row| {
                            row.col(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(&cleaned.ip)
                                            .monospace()
                                            .size(11.2)
                                            .color(if ioc_hit { t.err } else { t.text_primary }),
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
                                ui.label(RichText::new(format!("{n}")).strong().color(if n > 0 {
                                    t.err
                                } else {
                                    t.text_muted
                                }));
                            });
                            row.col(|ui| {
                                ui.label(
                                    RichText::new(&cleaned.reasons)
                                        .size(10.8)
                                        .color(t.text_muted),
                                );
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
        ui.label(
            RichText::new(sanitize_terminal_inline(&notes.join(" · ")))
                .small()
                .color(t.warn),
        );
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
                RichText::new(sanitize_terminal_inline(&format!(
                    "脉冲散点图：{} → {}:{} ({})",
                    bc.src_ip, bc.dst_ip, bc.dst_port, bc.proto
                )))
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
                RichText::new(sanitize_terminal_inline(&format!("提示：{note}")))
                    .small()
                    .color(t.text_muted),
            );
            ui.add_space(4.0);
        }
        paint_pulse_chart(ui, t, bc);
    });

    ui.add_space(8.0);

    card_frame(t).show(ui, |ui| {
        if beacons.len() > MAX_BEACON_RENDER_ROWS {
            ui.label(
                RichText::new(format!(
                    "仅展示前 {MAX_BEACON_RENDER_ROWS} / {} 条心跳候选，完整结果请使用 CLI。",
                    beacons.len()
                ))
                .small()
                .color(t.warn),
            );
            ui.add_space(4.0);
        }
        ScrollArea::vertical()
            .id_salt("intel_beacon_scroll")
            .max_height(320.0)
            .show(ui, |ui| {
                for (idx, bc) in beacons.iter().take(MAX_BEACON_RENDER_ROWS).enumerate() {
                    let selected = idx == sel_idx;
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .selectable_label(
                                selected,
                                RichText::new(sanitize_terminal_inline(&format!(
                                    "[{} | {:.2}] {} → {}:{}",
                                    bc.severity.label(),
                                    bc.score,
                                    bc.src_ip,
                                    bc.dst_ip,
                                    bc.dst_port
                                )))
                                .strong()
                                .color(sev_color(t, bc.severity)),
                            )
                            .clicked()
                        {
                            state.selected_beacon_idx = Some(idx);
                        }
                        ui.label(
                            RichText::new(sanitize_terminal_inline(&format!(
                                "{} · 间隔 {:.2}s · 抖动 {:.3} · 样本 {} · {}",
                                bc.bucket.label(),
                                bc.median_interval_ms / 1000.0,
                                bc.jitter_ratio,
                                bc.sample_count,
                                bc.source
                            )))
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
    let sample_count = bc.pulses.len().min(MAX_PULSE_RENDER_POINTS);
    for sample_idx in 0..sample_count {
        let pulse_idx = if sample_count <= 1 {
            0
        } else {
            sample_idx * (bc.pulses.len() - 1) / (sample_count - 1)
        };
        let p = &bc.pulses[pulse_idx];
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
    if bc.pulses.len() > sample_count {
        painter.text(
            pos2(plot.left() + 2.0, plot.top() + 2.0),
            egui::Align2::LEFT_TOP,
            format!("抽样渲染 {sample_count} / {} 脉冲", bc.pulses.len()),
            egui::FontId::proportional(9.5),
            t.warn,
        );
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
                                RichText::new(sanitize_terminal_inline(&format!(
                                    "[{}] {}",
                                    sc.severity.label(),
                                    sc.kind
                                )))
                                .strong()
                                .color(sev_color(t, sc.severity)),
                            );
                            ui.label(
                                RichText::new(sanitize_terminal_inline(&format!(
                                    "{} → {} ({} 项)",
                                    sc.src_ip, sc.target, sc.distinct_count
                                )))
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
                                RichText::new(sanitize_terminal_inline(&format!(
                                    "[{}]",
                                    pm.detected_proto
                                )))
                                .strong()
                                .color(t.warn),
                            );
                            ui.label(
                                RichText::new(sanitize_terminal_inline(&format!(
                                    "{} · {}",
                                    pm.endpoint, pm.reason
                                )))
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
                                RichText::new(sanitize_terminal_inline(&format!(
                                    "{} ({}) · {} · {} 包",
                                    lc.endpoint,
                                    lc.proto,
                                    fmt_bytes(lc.total_bytes),
                                    lc.packet_count
                                )))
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
                            ui.label(
                                RichText::new(sanitize_terminal_inline(&s.sni))
                                    .monospace()
                                    .strong()
                                    .color(t.warn),
                            );
                            ui.label(
                                RichText::new(sanitize_terminal_inline(&format!(
                                    "{} -> {}:{} · {} 次 · {}",
                                    s.src_ip, s.dst_ip, s.dst_port, s.count, s.reason
                                )))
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
    state: &mut IntelUiState,
) -> Option<IntelAction> {
    let mut action = None;
    let Some(rep) = ioc_report else {
        card_frame(t).show(ui, |ui| {
            ui.label(
                RichText::new(
                    "尚未导入离线 IOC / Suricata EVE / Sigma 规则文件（接口 A）。点击右上角“导入 IOC / 规则 (接口 A)”即可进行只读交叉关联。",
                )
                .color(t.text_muted),
            );
        });
        return None;
    };
    let ioc_fp = ioc_matches_fingerprint(rep);
    let capped_rows = rep.matches.len().min(MAX_IOC_RENDER_ROWS);
    if state.ioc_clean_key != Some(ioc_fp) || state.ioc_clean_rows.len() != capped_rows {
        state.ioc_clean_key = Some(ioc_fp);
        state.ioc_clean_rows = rep
            .matches
            .iter()
            .take(MAX_IOC_RENDER_ROWS)
            .map(|m| CleanedIocRow {
                title: sanitize_terminal_inline(&m.title),
                detail: sanitize_terminal_inline(&m.detail),
            })
            .collect();
    }
    let clean_rows = &state.ioc_clean_rows;
    card_frame(t).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!(
                    "已加载文件 {} 个（IOC {} / EVE {} / Sigma {}）· 命中 {} / {} 条 · 关联端点 {} 个 · 关联产物 {} 个",
                    rep.loaded_files.len(),
                    rep.total_ioc_entries,
                    rep.total_eve_alerts,
                    rep.total_sigma_rules,
                    rep.matches.len(),
                    rep.total_matches.max(rep.matches.len()),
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
        if rep.matches.len() > capped_rows {
            ui.label(
                RichText::new(format!(
                    "界面仅展示前 {capped_rows} / {} 条命中（累计命中 {} 条），完整结果请使用 CLI 或导出。",
                    rep.matches.len(),
                    rep.total_matches.max(rep.matches.len())
                ))
                .small()
                .color(t.warn),
            );
        }
        if rep.truncated {
            ui.label(
                RichText::new(format!(
                    "报告命中已截断：仅保留前 {} 条（累计命中 {} 条）。",
                    rep.matches.len(),
                    rep.total_matches.max(rep.matches.len())
                ))
                .small()
                .color(t.warn),
            );
        }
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
                        for (m_idx, m) in rep
                            .matches
                            .iter()
                            .take(MAX_IOC_RENDER_ROWS)
                            .enumerate()
                        {
                            let cleaned = &clean_rows[m_idx];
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
                                        RichText::new(&cleaned.title)
                                            .size(11.0)
                                            .color(t.text_primary),
                                    );
                                });
                                row.col(|ui| {
                                    ui.label(
                                        RichText::new(&cleaned.detail)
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

    let events_fingerprint = storyline_events_fingerprint(&storyline.events);
    let events_len = storyline.events.len();
    let stage_counts_key = (events_fingerprint, events_len, storyline.total_events);
    if state.stage_counts_key != Some(stage_counts_key) {
        state.stage_counts = [0; 7];
        for event in &storyline.events {
            let idx = stage_index(event.stage);
            state.stage_counts[idx] = state.stage_counts[idx].saturating_add(1);
        }
        state.stage_counts_key = Some(stage_counts_key);
    }

    card_frame(t).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("离线攻击线 (Storyline)")
                    .strong()
                    .size(14.0)
                    .color(t.text_primary),
            );
            ui.label(
                RichText::new(sanitize_terminal_inline(&storyline.summary))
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
                if ui
                    .add_enabled(!busy, egui::Button::new("导出 JSON").small())
                    .clicked()
                {
                    action = Some(IntelAction::ExportStorylineJson);
                }
                if ui
                    .add_enabled(!busy, egui::Button::new("导出 Markdown").small())
                    .clicked()
                {
                    action = Some(IntelAction::ExportStorylineMd);
                }
                if ioc_loaded
                    && ui
                        .add_enabled(!busy, egui::Button::new("清除 IOC").small())
                        .clicked()
                {
                    action = Some(IntelAction::ClearIocRules);
                }
                if ui
                    .add_enabled(!busy, egui::Button::new("导入 IOC (A)").small())
                    .clicked()
                {
                    action = Some(IntelAction::ImportIocRules);
                }
                if scanning {
                    ui.spinner();
                } else if ui
                    .add_enabled(!busy, egui::Button::new("重新生成").small())
                    .clicked()
                {
                    action = Some(IntelAction::Rescan);
                }
            });
        });
        if let Some((msg, is_err)) = &state.export_status {
            ui.label(
                RichText::new(futilewire_core::sanitize_terminal_inline(msg))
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
            for (stage_idx, &st) in StorylineStage::all().iter().enumerate() {
                let cnt = state.stage_counts[stage_idx];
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

    let stage_filter = state.stage_filter;
    let search_trimmed = state.storyline_search.trim();
    let filter_cache_hit = state.storyline_filter_key.as_ref().is_some_and(|key| {
        key.events_fingerprint == events_fingerprint
            && key.events_len == events_len
            && key.stage == stage_filter
            && key.window == active_window
            && key.search.as_str() == search_trimmed
            && key.base_ts_us == cap.base_ts_us
            && key.packets_len == cap.packets.len()
    });
    if !filter_cache_hit {
        let q = search_trimmed.to_ascii_lowercase();
        let mut time_hidden = 0usize;
        let mut indices = Vec::new();
        for (idx, e) in storyline.events.iter().enumerate() {
            if stage_filter.is_some_and(|f| e.stage != f) {
                continue;
            }
            if let Some(tw) = active_window {
                let matches = if let Some(fno) = e.frame_number
                    && let Some(pkt_idx) = fno.checked_sub(1).map(|v| v as usize)
                    && pkt_idx < cap.packets.len()
                    && cap.packet_has_timestamp(pkt_idx)
                {
                    let abs_ts = cap
                        .base_ts_us
                        .saturating_add(cap.packets[pkt_idx].ts_rel_us);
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
                    continue;
                }
            }
            let query_matches = q.is_empty()
                || e.title.to_ascii_lowercase().contains(&q)
                || e.detail.to_ascii_lowercase().contains(&q)
                || e.src_ip
                    .as_deref()
                    .is_some_and(|ip| ip.to_ascii_lowercase().contains(&q))
                || e.attack_mappings.iter().any(|m| {
                    m.tactic_id.to_ascii_lowercase().contains(&q)
                        || m.technique_id.to_ascii_lowercase().contains(&q)
                        || m.technique_name.to_ascii_lowercase().contains(&q)
                });
            if query_matches {
                indices.push(idx);
            }
        }
        state.storyline_time_hidden = time_hidden;
        state.storyline_filter_indices = indices;
        state.storyline_filter_key = Some(StorylineFilterKey {
            events_fingerprint,
            events_len,
            stage: stage_filter,
            window: active_window,
            search: search_trimmed.to_string(),
            base_ts_us: cap.base_ts_us,
            packets_len: cap.packets.len(),
        });
    }
    let visible_total = state.storyline_filter_indices.len();
    let visible_len = visible_total.min(MAX_STORYLINE_RENDER_ROWS);
    let time_hidden = state.storyline_time_hidden;
    let deg_notes = storyline.degradation_notes();
    if visible_total > visible_len
        || time_hidden > 0
        || storyline.truncated
        || storyline.clues_truncated
        || storyline.top_lists_truncated
        || !deg_notes.is_empty()
    {
        let mut notes = Vec::new();
        if visible_total > visible_len {
            notes.push(format!(
                "仅展示前 {} / {} 条匹配事件",
                visible_len, visible_total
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
        ui.label(
            RichText::new(sanitize_terminal_inline(&notes.join(" · ")))
                .small()
                .color(t.warn),
        );
        ui.add_space(4.0);
    }

    if state.storyline_clean_key != Some(events_fingerprint)
        || state.storyline_clean_events.len() != events_len
    {
        state.storyline_clean_key = Some(events_fingerprint);
        state.storyline_clean_events.clear();
        state
            .storyline_clean_events
            .resize_with(events_len, || None);
    }

    let filter_indices = &state.storyline_filter_indices;
    let clean_events = &mut state.storyline_clean_events;
    ScrollArea::vertical()
        .id_salt("storyline_scroll")
        .show(ui, |ui| {
            if visible_total == 0 {
                card_frame(t).show(ui, |ui| {
                    ui.label(RichText::new("当前筛选条件下无攻击线事件。").color(t.text_muted));
                });
                return;
            }
            for &ev_idx in filter_indices.iter().take(MAX_STORYLINE_RENDER_ROWS) {
                let ev = &storyline.events[ev_idx];
                let cleaned = clean_events[ev_idx].get_or_insert_with(|| clean_storyline_event(ev));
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
                            for (label, hover) in
                                cleaned.attack_labels.iter().zip(&cleaned.attack_hovers)
                            {
                                Frame::new()
                                    .fill(t.bg_elevated)
                                    .stroke(Stroke::new(1.0, t.border))
                                    .corner_radius(CornerRadius::same(4))
                                    .inner_margin(Margin::symmetric(5, 1))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(label)
                                                .monospace()
                                                .size(10.0)
                                                .color(t.primary),
                                        )
                                        .on_hover_ui(
                                            |ui| {
                                                ui.label(hover.as_str());
                                            },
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
                                RichText::new(&cleaned.title)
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
                            if let Some(ref ip) = ev.src_ip {
                                let label =
                                    cleaned.src_ip_display.as_deref().unwrap_or(ip.as_str());
                                if ui.small_button(format!("过滤 {label}")).clicked() {
                                    action = Some(IntelAction::FilterIp(ip.clone()));
                                }
                            }
                        });
                        if !ev.detail.is_empty() {
                            ui.label(
                                RichText::new(format!(
                                    "{}  (来源: {})",
                                    cleaned.detail, cleaned.source_module,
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
