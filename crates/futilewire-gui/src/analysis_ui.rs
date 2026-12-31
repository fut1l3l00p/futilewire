use egui::{
    Color32, CornerRadius, Frame, Margin, Pos2, RichText, ScrollArea, Stroke, Ui, pos2, vec2,
};
use egui_extras::{Column, TableBuilder};
use futilewire_core::{
    CaptureIndex, DnsCovertChannel, DnsDeepReport, IcmpCovertResult, MAX_TUNNEL_FINDINGS,
    MAX_WEBSHELL_FINDINGS, MAX_WEBSHELL_KEYS, MailReport, Severity, SqlBlindResult, TunnelFinding,
    UsbHidResult, WebFinding, WebVulnCategory, WebshellConfidence, WebshellFinding, WsReport,
    sanitize_terminal_inline, sanitize_terminal_text,
};

use crate::theme::ThemeTokens;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AnalysisSubTab {
    WebAudit,
    Webshell,
    WebSocket,
    Mail,
    DnsDeep,
    SqlBlind,
    Covert,
    UsbHid,
}

pub enum AnalysisAction {
    FollowStream(u32),
    JumpPacket(u32),
    Rescan,
    RescanWebshell {
        keys: Vec<String>,
        try_defaults: bool,
        extract_artifact_keys: bool,
    },
    PickWebshellKeyFile,
    ClearWebshellKeyFile,
    SendToDecode(String),
}

pub const MAX_USB_KBD_PREVIEW_BYTES: usize = 64 * 1024;
const MAX_MOUSE_DRAW_POINTS: usize = 4000;
const MAX_COVERT_RENDER_ROWS: usize = 200;
const MAX_DNS_DEEP_RENDER_ROWS: usize = 100;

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

fn text_preview_fingerprint(s: &str) -> u64 {
    let mut hash = fp_init();
    fp_u64(&mut hash, s.len() as u64);
    if s.len() <= 16 * 1024 {
        fp_bytes(&mut hash, s.as_bytes());
    } else {
        let head = &s.as_bytes()[..4096];
        let mid_start = s.len() / 2 - 2048;
        let mid = &s.as_bytes()[mid_start..mid_start + 4096];
        let tail = &s.as_bytes()[s.len() - 4096..];
        fp_bytes(&mut hash, head);
        fp_bytes(&mut hash, mid);
        fp_bytes(&mut hash, tail);
    }
    hash
}

fn web_findings_fingerprint(findings: &[WebFinding]) -> u64 {
    let mut hash = fp_init();
    fp_u64(&mut hash, findings.len() as u64);
    for f in findings {
        fp_u64(&mut hash, f.category as u64);
        fp_str(&mut hash, &f.rule);
        fp_str(&mut hash, &f.path);
        fp_str(&mut hash, &f.location);
        fp_str(&mut hash, &f.raw_excerpt);
        fp_str(&mut hash, &f.decoded_excerpt);
    }
    hash
}

fn dns_deep_fingerprint(report: &DnsDeepReport) -> u64 {
    let mut hash = fp_init();
    fp_u64(&mut hash, report.nxdomain_bursts.len() as u64);
    for b in &report.nxdomain_bursts {
        fp_str(&mut hash, &b.src_ip);
        fp_str(&mut hash, &b.parent_domain);
        fp_str(&mut hash, &b.reason);
    }
    fp_u64(&mut hash, report.dga_candidates.len() as u64);
    for d in &report.dga_candidates {
        fp_str(&mut hash, &d.domain);
        fp_str(&mut hash, &d.label);
        fp_str(&mut hash, &d.reason);
    }
    fp_u64(&mut hash, report.doh_dot_endpoints.len() as u64);
    for e in &report.doh_dot_endpoints {
        fp_str(&mut hash, &e.src_ip);
        fp_str(&mut hash, &e.dst_ip);
        fp_str(&mut hash, &e.indicator);
    }
    fp_u64(&mut hash, report.fast_flux_domains.len() as u64);
    for f in &report.fast_flux_domains {
        fp_str(&mut hash, &f.domain);
        fp_str(&mut hash, &f.reason);
        for ip in &f.sample_ips {
            fp_str(&mut hash, ip);
        }
    }
    hash
}

fn mouse_points_fingerprint(usb: &UsbHidResult) -> u64 {
    let mut hash = fp_init();
    let len = usb.mouse_points.len();
    fp_u64(&mut hash, len as u64);
    fp_u64(&mut hash, usb.mouse_endpoints.len() as u64);
    for ep in &usb.mouse_endpoints {
        fp_str(&mut hash, ep);
    }
    let samples = len.min(512);
    for k in 0..samples {
        let idx = if samples <= 1 {
            0
        } else {
            k * (len - 1) / (samples - 1)
        };
        let point = usb.mouse_points[idx];
        fp_u64(&mut hash, point.x as i64 as u64);
        fp_u64(&mut hash, point.y as i64 as u64);
        fp_bytes(&mut hash, &[point.buttons]);
        fp_u64(&mut hash, point.endpoint_idx as u64);
    }
    fp_u64(&mut hash, usb.mouse_min_x as i64 as u64);
    fp_u64(&mut hash, usb.mouse_max_x as i64 as u64);
    fp_u64(&mut hash, usb.mouse_min_y as i64 as u64);
    fp_u64(&mut hash, usb.mouse_max_y as i64 as u64);
    hash
}

#[derive(PartialEq, Eq)]
struct WebFilterCacheKey {
    content_fingerprint: u64,
    category: Option<WebVulnCategory>,
    query: String,
}

#[derive(PartialEq, Eq)]
struct DnsFilterCacheKey {
    content_fingerprint: u64,
    query: String,
}

pub struct AnalysisUiState {
    pub sub_tab: AnalysisSubTab,
    pub category_filter: Option<WebVulnCategory>,
    pub search_text: String,
    pub selected_finding_idx: Option<usize>,
    pub selected_ws_session_idx: Option<usize>,
    pub selected_ws_msg_idx: Option<usize>,
    pub selected_mail_idx: Option<usize>,
    pub mail_show_html: bool,
    pub dns_deep_filter: String,
    pub webshell_keys_input: String,
    pub webshell_no_defaults: bool,
    pub webshell_key_file: Option<std::path::PathBuf>,
    pub selected_webshell_idx: Option<usize>,
    pub mouse_zoom: f32,
    pub mouse_only_left_click: bool,
    pub mouse_endpoint_filter: Option<u16>,
    pub keyboard_preview: String,
    pub keyboard_preview_src_len: usize,
    pub keyboard_preview_fingerprint: Option<u64>,
    pub cached_mouse_paths: Vec<(u16, Vec<usize>)>,
    pub cached_mouse_bounds: (i32, i32, i32, i32),
    pub cached_mouse_drawn_points: usize,
    pub cached_mouse_total_points: usize,
    pub cached_mouse_src_len: usize,
    pub cached_mouse_fingerprint: Option<u64>,
    pub cached_mouse_ep_filter: Option<u16>,
    web_filter_cache_key: Option<WebFilterCacheKey>,
    web_filter_cache_indices: Vec<usize>,
    dns_filter_cache_key: Option<DnsFilterCacheKey>,
    dns_filter_nx_indices: Vec<usize>,
    dns_filter_dga_indices: Vec<usize>,
    dns_filter_doh_indices: Vec<usize>,
    dns_filter_flux_indices: Vec<usize>,
}

impl Default for AnalysisUiState {
    fn default() -> Self {
        Self {
            sub_tab: AnalysisSubTab::WebAudit,
            category_filter: None,
            search_text: String::new(),
            selected_finding_idx: None,
            selected_ws_session_idx: None,
            selected_ws_msg_idx: None,
            selected_mail_idx: None,
            mail_show_html: false,
            dns_deep_filter: String::new(),
            webshell_keys_input: String::new(),
            webshell_no_defaults: false,
            webshell_key_file: None,
            selected_webshell_idx: None,
            mouse_zoom: 1.0,
            mouse_only_left_click: false,
            mouse_endpoint_filter: None,
            keyboard_preview: String::new(),
            keyboard_preview_src_len: usize::MAX,
            keyboard_preview_fingerprint: None,
            cached_mouse_paths: Vec::new(),
            cached_mouse_bounds: (0, 1, 0, 1),
            cached_mouse_drawn_points: 0,
            cached_mouse_total_points: 0,
            cached_mouse_src_len: usize::MAX,
            cached_mouse_fingerprint: None,
            cached_mouse_ep_filter: None,
            web_filter_cache_key: None,
            web_filter_cache_indices: Vec::new(),
            dns_filter_cache_key: None,
            dns_filter_nx_indices: Vec::new(),
            dns_filter_dga_indices: Vec::new(),
            dns_filter_doh_indices: Vec::new(),
            dns_filter_flux_indices: Vec::new(),
        }
    }
}

impl AnalysisUiState {
    pub fn reset_for_new_capture(&mut self) {
        self.reset_caches();
        self.selected_finding_idx = None;
        self.selected_ws_session_idx = None;
        self.selected_ws_msg_idx = None;
        self.selected_mail_idx = None;
        self.selected_webshell_idx = None;
        self.webshell_key_file = None;
        self.webshell_keys_input.clear();
    }

    pub fn reset_caches(&mut self) {
        self.keyboard_preview.clear();
        self.keyboard_preview_src_len = usize::MAX;
        self.keyboard_preview_fingerprint = None;
        self.cached_mouse_paths.clear();
        self.cached_mouse_bounds = (0, 1, 0, 1);
        self.cached_mouse_drawn_points = 0;
        self.cached_mouse_total_points = 0;
        self.cached_mouse_src_len = usize::MAX;
        self.cached_mouse_fingerprint = None;
        self.mouse_endpoint_filter = None;
        self.cached_mouse_ep_filter = None;
        self.web_filter_cache_key = None;
        self.web_filter_cache_indices.clear();
        self.dns_filter_cache_key = None;
        self.dns_filter_nx_indices.clear();
        self.dns_filter_dga_indices.clear();
        self.dns_filter_doh_indices.clear();
        self.dns_filter_flux_indices.clear();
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

fn format_stream_ord(cap: &CaptureIndex, stream_id: u32) -> u32 {
    cap.proto_stream_ord_for(stream_id).unwrap_or(stream_id)
}

fn flush_mouse_polyline(
    painter: &egui::Painter,
    points: &mut Vec<Pos2>,
    color: Color32,
    stroke_w: f32,
) {
    if points.len() >= 2 {
        let pts = std::mem::take(points);
        painter.add(egui::Shape::Path(egui::epaint::PathShape::line(
            pts,
            Stroke::new(stroke_w, color),
        )));
    } else {
        points.clear();
    }
}

#[allow(clippy::too_many_arguments)]
pub fn show_analysis_view(
    ui: &mut Ui,
    t: &ThemeTokens,
    cap: &CaptureIndex,
    web_findings: &[WebFinding],
    webshell_findings: &[WebshellFinding],
    tunnel_findings: &[TunnelFinding],
    ws_report: &WsReport,
    mail_report: &MailReport,
    dns_deep_report: &DnsDeepReport,
    sql_blinds: &[SqlBlindResult],
    dns_coverts: &[DnsCovertChannel],
    icmp_coverts: &[IcmpCovertResult],
    usb_hid: &UsbHidResult,
    scanning: bool,
    webshell_rescanning: bool,
    webshell_status_msg: Option<&(String, bool)>,
    state: &mut AnalysisUiState,
) -> Option<AnalysisAction> {
    let mut action = None;

    card_frame(t).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(
                &mut state.sub_tab,
                AnalysisSubTab::WebAudit,
                format!("Web 攻击告警 ({})", web_findings.len()),
            );
            ui.selectable_value(
                &mut state.sub_tab,
                AnalysisSubTab::Webshell,
                format!(
                    "Webshell 与隧道 ({}/{})",
                    webshell_findings.len(),
                    tunnel_findings.len()
                ),
            );
            ui.selectable_value(
                &mut state.sub_tab,
                AnalysisSubTab::WebSocket,
                format!("WebSocket ({})", ws_report.sessions.len()),
            );
            ui.selectable_value(
                &mut state.sub_tab,
                AnalysisSubTab::Mail,
                format!("邮件钓鱼 ({})", mail_report.messages.len()),
            );
            ui.selectable_value(
                &mut state.sub_tab,
                AnalysisSubTab::DnsDeep,
                format!(
                    "深度 DNS ({})",
                    dns_deep_report.nxdomain_bursts.len()
                        + dns_deep_report.dga_candidates.len()
                        + dns_deep_report.doh_dot_endpoints.len()
                        + dns_deep_report.fast_flux_domains.len()
                ),
            );
            ui.selectable_value(
                &mut state.sub_tab,
                AnalysisSubTab::SqlBlind,
                format!("SQL 盲注 ({})", sql_blinds.len()),
            );
            ui.selectable_value(
                &mut state.sub_tab,
                AnalysisSubTab::Covert,
                format!("隐蔽信道 ({})", dns_coverts.len() + icmp_coverts.len()),
            );
            ui.selectable_value(
                &mut state.sub_tab,
                AnalysisSubTab::UsbHid,
                format!(
                    "USB 键鼠 ({}/{})",
                    usb_hid.keyboard_raw_reports,
                    usb_hid.mouse_points.len()
                ),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if scanning {
                    ui.label(RichText::new("检测中...").small().color(t.warn));
                    ui.spinner();
                } else if ui.small_button("重新检测").clicked() {
                    action = Some(AnalysisAction::Rescan);
                }
            });
        });
    });

    ui.add_space(8.0);

    match state.sub_tab {
        AnalysisSubTab::WebAudit => {
            action = show_web_audit_tab(ui, t, cap, web_findings, state).or(action);
        }
        AnalysisSubTab::Webshell => {
            action = show_webshell_tab(
                ui,
                t,
                cap,
                webshell_findings,
                tunnel_findings,
                webshell_rescanning,
                webshell_status_msg,
                state,
            )
            .or(action);
        }
        AnalysisSubTab::WebSocket => {
            action = show_websocket_tab(ui, t, cap, ws_report, state).or(action);
        }
        AnalysisSubTab::Mail => {
            action = show_mail_tab(ui, t, cap, mail_report, state).or(action);
        }
        AnalysisSubTab::DnsDeep => {
            action = show_dns_deep_tab(ui, t, cap, dns_deep_report, state).or(action);
        }
        AnalysisSubTab::SqlBlind => {
            action = show_sql_blind_tab(ui, t, sql_blinds).or(action);
        }
        AnalysisSubTab::Covert => {
            action = show_covert_tab(ui, t, dns_coverts, icmp_coverts).or(action);
        }
        AnalysisSubTab::UsbHid => {
            show_usb_hid_tab(ui, t, usb_hid, state);
        }
    }

    action
}

fn confidence_color(t: &ThemeTokens, c: WebshellConfidence) -> Color32 {
    match c {
        WebshellConfidence::Confirmed => t.err,
        WebshellConfidence::High => t.warn,
        WebshellConfidence::Medium => t.primary,
    }
}

#[allow(clippy::too_many_arguments)]
fn show_webshell_tab(
    ui: &mut Ui,
    t: &ThemeTokens,
    cap: &CaptureIndex,
    webshells: &[WebshellFinding],
    tunnels: &[TunnelFinding],
    rescanning: bool,
    status_msg: Option<&(String, bool)>,
    state: &mut AnalysisUiState,
) -> Option<AnalysisAction> {
    let mut action = None;

    card_frame(t).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("自定义密钥/密码：")
                    .size(11.5)
                    .color(t.text_secondary),
            );
            ui.add(
                egui::TextEdit::singleline(&mut state.webshell_keys_input)
                    .password(true)
                    .desired_width(260.0)
                    .hint_text("逗号分隔：密码 / 8或16B ASCII / 16或32-hex"),
            );
            ui.checkbox(&mut state.webshell_no_defaults, "仅自定义密钥");
            if ui
                .add_enabled(!rescanning, egui::Button::new("密钥字典...").small())
                .clicked()
            {
                action = Some(AnalysisAction::PickWebshellKeyFile);
            }
            if let Some(ref kf) = state.webshell_key_file {
                let name = kf
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("keyfile");
                ui.label(
                    RichText::new(sanitize_terminal_inline(&format!("字典: {name}")))
                        .size(10.8)
                        .color(t.primary),
                );
                if ui
                    .add_enabled(!rescanning, egui::Button::new("清除").small())
                    .clicked()
                {
                    action = Some(AnalysisAction::ClearWebshellKeyFile);
                }
            }
            if rescanning {
                ui.spinner();
                ui.label(RichText::new("解密中...").small().color(t.warn));
            } else {
                let parse_keys = |input: &str| -> Vec<String> {
                    input
                        .split([',', ';', ' '])
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                };
                if ui.small_button("重新解密").clicked() {
                    action = Some(AnalysisAction::RescanWebshell {
                        keys: parse_keys(&state.webshell_keys_input),
                        try_defaults: !state.webshell_no_defaults,
                        extract_artifact_keys: false,
                    });
                }
                if ui
                    .small_button("提取上传包候选密钥并重扫")
                    .on_hover_text("从已提取的小型文本/脚本上传包中自动提取有限候选密钥（≤256）并重新解密")
                    .clicked()
                {
                    action = Some(AnalysisAction::RescanWebshell {
                        keys: parse_keys(&state.webshell_keys_input),
                        try_defaults: !state.webshell_no_defaults,
                        extract_artifact_keys: true,
                    });
                }
            }
            if let Some((msg, is_err)) = status_msg {
                ui.label(
                    RichText::new(sanitize_terminal_inline(msg))
                        .size(10.8)
                        .color(if *is_err { t.err } else { t.ok }),
                );
            } else {
                ui.label(
                    RichText::new(format!(
                        "最多 {MAX_WEBSHELL_KEYS} 个密钥；默认尝试 rebeyond/pass/key 及 AES/SM4/DES/XOR-16"
                    ))
                    .size(10.8)
                    .color(t.text_muted),
                );
            }
        });
    });

    ui.add_space(8.0);

    ScrollArea::vertical()
        .id_salt("webshell_tab_scroll")
        .show(ui, |ui| {
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!("Webshell 识别与解密 ({})", webshells.len()))
                        .strong()
                        .size(13.0)
                        .color(t.text_primary),
                );
                if webshells.len() >= MAX_WEBSHELL_FINDINGS {
                    ui.label(
                        RichText::new(format!(
                            "提示：已达核心扫描上限 {MAX_WEBSHELL_FINDINGS} 条，后续事务未继续扫描。"
                        ))
                        .size(10.8)
                        .color(t.warn),
                    );
                }
                if webshells.len() > MAX_COVERT_RENDER_ROWS {
                    ui.label(
                        RichText::new(format!(
                            "界面仅渲染前 {MAX_COVERT_RENDER_ROWS} / {} 条，完整结果请使用 CLI `webshell`。",
                            webshells.len()
                        ))
                        .size(10.8)
                        .color(t.warn),
                    );
                }
                if webshells.is_empty() {
                    ui.label(
                        RichText::new("未发现菜刀/蚁剑/冰蝎/哥斯拉/魔改 Webshell 流量特征。")
                            .color(t.text_muted),
                    );
                } else {
                    for (idx, w) in webshells.iter().take(MAX_COVERT_RENDER_ROWS).enumerate() {
                        let selected = state.selected_webshell_idx == Some(idx);
                        let header_color = confidence_color(t, w.confidence);
                        ui.horizontal_wrapped(|ui| {
                            if ui
                                .selectable_label(
                                    selected,
                                    RichText::new(sanitize_terminal_inline(&format!(
                                        "[{}] {}",
                                        w.confidence.label(),
                                        w.variant
                                    )))
                                    .strong()
                                    .color(header_color),
                                )
                                .clicked()
                            {
                                state.selected_webshell_idx = if selected { None } else { Some(idx) };
                            }
                            ui.label(
                                RichText::new(sanitize_terminal_inline(&format!(
                                    "流 #{} · {} {}{} · 加密 {} · 熵 {:.2}/{:.2}",
                                    format_stream_ord(cap, w.stream_id),
                                    w.method,
                                    w.host,
                                    w.path,
                                    w.cipher,
                                    w.entropy_req,
                                    w.entropy_resp
                                )))
                                .monospace()
                                .size(11.0)
                                .color(t.text_secondary),
                            );
                            if w.truncated {
                                ui.label(RichText::new("截断").small().color(t.warn));
                            }
                            if let Some(ref k) = w.matched_key {
                                ui.label(
                                    RichText::new(sanitize_terminal_inline(&format!("密钥: {k}")))
                                        .monospace()
                                        .size(10.8)
                                        .color(t.ok),
                                );
                            }
                            if ui.small_button("追踪流").clicked() {
                                action = Some(AnalysisAction::FollowStream(w.stream_id));
                            }
                            if let Some(f) = w.frame_number
                                && ui.small_button(format!("跳至包 #{f}")).clicked()
                            {
                                action = Some(AnalysisAction::JumpPacket(f.saturating_sub(1)));
                            }
                            if ui.small_button("请求→解码台").clicked() {
                                let payload = w
                                    .decrypted_request
                                    .clone()
                                    .unwrap_or_else(|| w.request_preview.clone());
                                action = Some(AnalysisAction::SendToDecode(payload));
                            }
                            if (w.decrypted_response.is_some() || !w.response_preview.is_empty())
                                && ui.small_button("响应→解码台").clicked()
                            {
                                let payload = w
                                    .decrypted_response
                                    .clone()
                                    .unwrap_or_else(|| w.response_preview.clone());
                                action = Some(AnalysisAction::SendToDecode(payload));
                            }
                        });
                        if !w.indicators.is_empty() {
                            ui.label(
                                RichText::new(sanitize_terminal_inline(&format!(
                                    "证据：{}",
                                    w.indicators.join("；")
                                )))
                                .size(10.8)
                                .color(t.text_muted),
                            );
                        }
                        if selected || webshells.len() <= 8 {
                            if let Some(ref dr) = w.decrypted_request {
                                ui.label(
                                    RichText::new(sanitize_terminal_text(
                                        &format!("解密请求：{dr}"),
                                        true,
                                    ))
                                    .monospace()
                                    .size(10.8)
                                    .color(t.text_primary),
                                );
                            }
                            if let Some(ref ds) = w.decrypted_response {
                                ui.label(
                                    RichText::new(sanitize_terminal_text(
                                        &format!("解密响应：{ds}"),
                                        true,
                                    ))
                                    .monospace()
                                    .size(10.8)
                                    .color(t.ok),
                                );
                            }
                        }
                        ui.separator();
                    }
                }
            });

            ui.add_space(8.0);

            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!("代理隧道识别 ({})", tunnels.len()))
                        .strong()
                        .size(13.0)
                        .color(t.text_primary),
                );
                if tunnels.len() >= MAX_TUNNEL_FINDINGS {
                    ui.label(
                        RichText::new(format!(
                            "提示：代理隧道命中已达上限 {MAX_TUNNEL_FINDINGS} 条。"
                        ))
                        .size(10.8)
                        .color(t.warn),
                    );
                }
                if tunnels.len() > MAX_COVERT_RENDER_ROWS {
                    ui.label(
                        RichText::new(format!(
                            "界面仅渲染前 {MAX_COVERT_RENDER_ROWS} / {} 条。",
                            tunnels.len()
                        ))
                        .size(10.8)
                        .color(t.warn),
                    );
                }
                if tunnels.is_empty() {
                    ui.label(
                        RichText::new(
                            "未发现 suo5 / reGeorg / Neo-reGeorg / SOCKS / FRP / Chisel / CS 特征。",
                        )
                        .color(t.text_muted),
                    );
                } else {
                    for tn in tunnels.iter().take(MAX_COVERT_RENDER_ROWS) {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "[{}] {}",
                                    tn.confidence.label(),
                                    tn.kind.label()
                                ))
                                .strong()
                                .color(confidence_color(t, tn.confidence)),
                            );
                            ui.label(
                                RichText::new(sanitize_terminal_inline(&format!(
                                    "流 #{} · {}",
                                    format_stream_ord(cap, tn.stream_id),
                                    tn.endpoint
                                )))
                                .monospace()
                                .size(11.0)
                                .color(t.text_secondary),
                            );
                            if ui.small_button("追踪流").clicked() {
                                action = Some(AnalysisAction::FollowStream(tn.stream_id));
                            }
                            if let Some(f) = tn.frame_number
                                && ui.small_button(format!("跳至包 #{f}")).clicked()
                            {
                                action = Some(AnalysisAction::JumpPacket(f.saturating_sub(1)));
                            }
                        });
                        if !tn.indicators.is_empty() {
                            ui.label(
                                RichText::new(sanitize_terminal_inline(&format!(
                                    "证据：{}",
                                    tn.indicators.join("；")
                                )))
                                .size(10.8)
                                .color(t.text_muted),
                            );
                        }
                        ui.separator();
                    }
                }
            });
        });

    action
}

fn severity_color(t: &ThemeTokens, sev: Severity) -> Color32 {
    match sev {
        Severity::Critical | Severity::High => t.err,
        Severity::Medium => t.warn,
        Severity::Low => t.primary,
    }
}

fn show_web_audit_tab(
    ui: &mut Ui,
    t: &ThemeTokens,
    cap: &CaptureIndex,
    findings: &[WebFinding],
    state: &mut AnalysisUiState,
) -> Option<AnalysisAction> {
    let mut action = None;

    card_frame(t).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut state.category_filter, None, "全部");
            for cat in [
                WebVulnCategory::Sqli,
                WebVulnCategory::Rce,
                WebVulnCategory::Ssti,
                WebVulnCategory::Xss,
                WebVulnCategory::Ssrf,
                WebVulnCategory::Xxe,
                WebVulnCategory::Lfi,
                WebVulnCategory::FileUpload,
                WebVulnCategory::Deserialization,
                WebVulnCategory::InfoLeak,
            ] {
                ui.selectable_value(&mut state.category_filter, Some(cat), cat.label());
            }
            ui.separator();
            ui.add(
                egui::TextEdit::singleline(&mut state.search_text)
                    .hint_text("搜规则 / 路径 / 载荷...")
                    .desired_width(170.0),
            );
        });
    });

    ui.add_space(8.0);

    let findings_fp = web_findings_fingerprint(findings);
    let search_trimmed = state.search_text.trim();
    let category_filter = state.category_filter;
    let cache_hit = state.web_filter_cache_key.as_ref().is_some_and(|key| {
        key.content_fingerprint == findings_fp
            && key.category == category_filter
            && key.query.as_str() == search_trimmed
    });
    if !cache_hit {
        let q = search_trimmed.to_ascii_lowercase();
        let visible: Vec<usize> = findings
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                if let Some(cat) = category_filter
                    && f.category != cat
                {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                f.rule.to_ascii_lowercase().contains(&q)
                    || f.path.to_ascii_lowercase().contains(&q)
                    || f.location.to_ascii_lowercase().contains(&q)
                    || f.raw_excerpt.to_ascii_lowercase().contains(&q)
                    || f.decoded_excerpt.to_ascii_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect();
        state.web_filter_cache_key = Some(WebFilterCacheKey {
            content_fingerprint: findings_fp,
            category: category_filter,
            query: search_trimmed.to_string(),
        });
        state.web_filter_cache_indices = visible;
    }
    let visible = &state.web_filter_cache_indices;
    let mut next_selected = state.selected_finding_idx;

    card_frame(t).show(ui, |ui| {
        if visible.is_empty() {
            ui.label(RichText::new("当前筛选条件下无 Web 攻击告警。").color(t.text_muted));
            return;
        }
        TableBuilder::new(ui)
            .id_salt("web_audit_table")
            .striped(true)
            .resizable(true)
            .column(Column::initial(52.0).at_least(42.0))
            .column(Column::initial(110.0).at_least(86.0))
            .column(Column::initial(60.0).at_least(46.0))
            .column(Column::initial(110.0).at_least(75.0))
            .column(Column::initial(160.0).at_least(100.0))
            .column(Column::remainder().at_least(180.0))
            .header(24.0, |mut h| {
                for name in ["级别", "类别", "流", "位置", "规则", "剥壳明文"] {
                    h.col(|ui| {
                        ui.label(RichText::new(name).size(11.2).strong().color(t.text_muted));
                    });
                }
            })
            .body(|body| {
                body.rows(23.0, visible.len(), |mut row| {
                    let real_idx = visible[row.index()];
                    let f = &findings[real_idx];
                    row.set_selected(next_selected == Some(real_idx));
                    let mut clicked = false;
                    row.col(|ui| {
                        clicked |= ui
                            .add(
                                egui::Label::new(
                                    RichText::new(f.severity.label())
                                        .strong()
                                        .size(11.2)
                                        .color(severity_color(t, f.severity)),
                                )
                                .sense(egui::Sense::click()),
                            )
                            .clicked();
                    });
                    row.col(|ui| {
                        clicked |= ui
                            .add(
                                egui::Label::new(RichText::new(f.category.label()).size(11.2))
                                    .sense(egui::Sense::click()),
                            )
                            .clicked();
                    });
                    row.col(|ui| {
                        let ord = format_stream_ord(cap, f.stream_id);
                        if ui
                            .link(RichText::new(format!("#{ord}")).monospace().size(11.2))
                            .clicked()
                        {
                            action = Some(AnalysisAction::FollowStream(f.stream_id));
                        }
                    });
                    row.col(|ui| {
                        clicked |= ui
                            .add(
                                egui::Label::new(
                                    RichText::new(sanitize_terminal_inline(&f.location))
                                        .monospace()
                                        .size(10.8)
                                        .color(t.text_secondary),
                                )
                                .truncate()
                                .sense(egui::Sense::click()),
                            )
                            .clicked();
                    });
                    row.col(|ui| {
                        clicked |= ui
                            .add(
                                egui::Label::new(
                                    RichText::new(sanitize_terminal_inline(&f.rule)).size(11.2),
                                )
                                .truncate()
                                .sense(egui::Sense::click()),
                            )
                            .clicked();
                    });
                    row.col(|ui| {
                        clicked |= ui
                            .add(
                                egui::Label::new(
                                    RichText::new(sanitize_terminal_inline(&f.decoded_excerpt))
                                        .monospace()
                                        .size(10.8),
                                )
                                .truncate()
                                .sense(egui::Sense::click()),
                            )
                            .clicked();
                    });
                    if clicked {
                        next_selected = Some(real_idx);
                    }
                });
            });
    });
    state.selected_finding_idx = next_selected;

    if let Some(sel) = state.selected_finding_idx
        && let Some(f) = findings.get(sel)
    {
        ui.add_space(8.0);
        card_frame(t).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(sanitize_terminal_inline(&format!(
                        "{} · {}",
                        f.category.label(),
                        f.rule
                    )))
                    .strong()
                    .color(severity_color(t, f.severity)),
                );
                ui.label(
                    RichText::new(sanitize_terminal_inline(&format!(
                        "{} {} | 剥壳链：{}",
                        f.method,
                        f.path,
                        f.decode_chain.join(" → ")
                    )))
                    .size(11.2)
                    .color(t.text_secondary),
                );
                if let Some(fno) = f.frame_number
                    && ui.small_button(format!("跳至包 #{fno}")).clicked()
                {
                    action = Some(AnalysisAction::JumpPacket(fno.saturating_sub(1)));
                }
                if ui.small_button("追踪流").clicked() {
                    action = Some(AnalysisAction::FollowStream(f.stream_id));
                }
                if ui.small_button("送入解码台").clicked() {
                    action = Some(AnalysisAction::SendToDecode(f.raw_excerpt.clone()));
                }
            });
            ui.add_space(6.0);
            ui.columns(2, |cols| {
                cols[0].label(
                    RichText::new("原始形态")
                        .size(11.2)
                        .strong()
                        .color(t.text_muted),
                );
                cols[0].label(
                    RichText::new(sanitize_terminal_text(&f.raw_excerpt, true))
                        .monospace()
                        .size(11.0),
                );
                cols[1].label(
                    RichText::new("剥壳明文")
                        .size(11.2)
                        .strong()
                        .color(t.text_muted),
                );
                cols[1].label(
                    RichText::new(sanitize_terminal_text(&f.decoded_excerpt, true))
                        .monospace()
                        .size(11.0)
                        .color(t.primary),
                );
            });
        });
    }

    action
}

fn show_sql_blind_tab(
    ui: &mut Ui,
    t: &ThemeTokens,
    results: &[SqlBlindResult],
) -> Option<AnalysisAction> {
    let mut action = None;
    card_frame(t).show(ui, |ui| {
        if results.is_empty() {
            ui.label(RichText::new("未检测到 SQL 布尔/时间盲注探测序列。").color(t.text_muted));
            return;
        }
        ScrollArea::vertical().show(ui, |ui| {
            for r in results {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(sanitize_terminal_inline(&format!(
                            "[{}] {} {} {}",
                            r.kind.to_ascii_uppercase(),
                            r.method,
                            r.host,
                            r.path
                        )))
                        .strong()
                        .color(t.primary),
                    );
                    ui.label(
                        RichText::new(sanitize_terminal_inline(&format!(
                            "探针 {} 条 · 真值判定：{}",
                            r.probe_count, r.true_baseline
                        )))
                        .size(11.2)
                        .color(t.text_secondary),
                    );
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("还原结果：").strong().size(12.0));
                    ui.label(
                        RichText::new(if r.recovered.is_empty() {
                            "（空）".to_string()
                        } else {
                            sanitize_terminal_text(&r.recovered, true)
                        })
                        .monospace()
                        .strong()
                        .size(13.0)
                        .color(t.ok),
                    );
                    if ui.small_button("复制").clicked() {
                        ui.ctx().copy_text(r.recovered.clone());
                    }
                    if let Some(first_f) = r.positions.first().and_then(|p| p.frame_number)
                        && ui.small_button(format!("跳至包 #{first_f}")).clicked()
                    {
                        action = Some(AnalysisAction::JumpPacket(first_f.saturating_sub(1)));
                    }
                });
                ui.separator();
            }
        });
    });
    action
}

fn bytes_for_decode_workbench(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    if let Ok(s) = std::str::from_utf8(data)
        && s.chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
    {
        return s.to_string();
    }
    // Non-UTF-8 or binary bytes: send hex representation so Decode Workbench preserves every byte.
    let mut hex_out = String::with_capacity(data.len() * 2);
    for b in data {
        use std::fmt::Write as _;
        let _ = write!(hex_out, "{b:02x}");
    }
    hex_out
}

fn show_covert_tab(
    ui: &mut Ui,
    t: &ThemeTokens,
    dns: &[DnsCovertChannel],
    icmp: &[IcmpCovertResult],
) -> Option<AnalysisAction> {
    let mut action = None;
    ScrollArea::vertical()
        .id_salt("covert_tab_scroll")
        .show(ui, |ui| {
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!("ICMP 隐蔽信道候选 ({})", icmp.len()))
                        .strong()
                        .size(13.0)
                        .color(t.text_primary),
                );
                if icmp.is_empty() {
                    ui.label(RichText::new("未发现 ICMP 隐蔽信道特征。").color(t.text_muted));
                } else {
                    if icmp.len() > MAX_COVERT_RENDER_ROWS {
                        ui.label(
                            RichText::new(format!(
                                "共 {} 条，已显示前 {} 条",
                                icmp.len(),
                                MAX_COVERT_RENDER_ROWS
                            ))
                            .size(10.8)
                            .color(t.warn),
                        );
                    }
                    for r in icmp.iter().take(MAX_COVERT_RENDER_ROWS) {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(sanitize_terminal_inline(&r.mode))
                                    .monospace()
                                    .strong()
                                    .color(t.primary),
                            );
                            ui.label(
                                RichText::new(sanitize_terminal_inline(&format!(
                                    "包 {} · 编码 {} · {} B{}{}",
                                    r.packet_count,
                                    r.encoding_guess,
                                    r.raw_len,
                                    r.detected_mime
                                        .as_deref()
                                        .map(|m| format!(" · 魔数 {m}"))
                                        .unwrap_or_default(),
                                    if r.payload_truncated {
                                        " · [已截断]"
                                    } else {
                                        ""
                                    }
                                )))
                                .size(11.2)
                                .color(t.text_secondary),
                            );
                            if ui.small_button("送入解码台").clicked() {
                                action = Some(AnalysisAction::SendToDecode(
                                    bytes_for_decode_workbench(&r.decoded_bytes),
                                ));
                            }
                        });
                        ui.label(
                            RichText::new(sanitize_terminal_text(&r.decoded_preview, true))
                                .monospace()
                                .size(11.0),
                        );
                        if !r.alt_candidates.is_empty() {
                            ui.label(
                                RichText::new(sanitize_terminal_inline(&format!(
                                    "备选解码：{}",
                                    r.alt_candidates.join(" | ")
                                )))
                                .monospace()
                                .size(10.5)
                                .color(t.text_muted),
                            );
                        }
                        ui.separator();
                    }
                }
            });

            ui.add_space(8.0);

            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!("DNS 隐蔽信道候选 ({})", dns.len()))
                        .strong()
                        .size(13.0)
                        .color(t.text_primary),
                );
                if dns.is_empty() {
                    ui.label(
                        RichText::new("未发现高熵/长子域名 DNS 隐蔽信道特征。").color(t.text_muted),
                    );
                } else {
                    if dns.len() > MAX_COVERT_RENDER_ROWS {
                        ui.label(
                            RichText::new(format!(
                                "共 {} 条，已显示前 {} 条",
                                dns.len(),
                                MAX_COVERT_RENDER_ROWS
                            ))
                            .size(10.8)
                            .color(t.warn),
                        );
                    }
                    for r in dns.iter().take(MAX_COVERT_RENDER_ROWS) {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(sanitize_terminal_inline(&r.base_domain))
                                    .monospace()
                                    .strong()
                                    .color(t.primary),
                            );
                            ui.label(
                                RichText::new(sanitize_terminal_inline(&format!(
                                    "查询 {} · 唯一 {} · 熵 {:.2} · 编码 {}{}",
                                    r.query_count,
                                    r.unique_labels,
                                    r.avg_entropy,
                                    r.encoding_guess,
                                    if r.payload_truncated {
                                        " · [已截断]"
                                    } else {
                                        ""
                                    }
                                )))
                                .size(11.2)
                                .color(t.text_secondary),
                            );
                            if let Some(f) = r.first_frame
                                && ui.small_button(format!("跳至包 #{f}")).clicked()
                            {
                                action = Some(AnalysisAction::JumpPacket(f.saturating_sub(1)));
                            }
                            if ui.small_button("送入解码台").clicked() {
                                let payload = if !r.raw_bytes.is_empty() {
                                    bytes_for_decode_workbench(&r.raw_bytes)
                                } else {
                                    r.raw_concat.clone()
                                };
                                action = Some(AnalysisAction::SendToDecode(payload));
                            }
                        });
                        ui.label(
                            RichText::new(sanitize_terminal_text(&r.decoded_preview, true))
                                .monospace()
                                .size(11.0),
                        );
                        if !r.alt_candidates.is_empty() {
                            ui.label(
                                RichText::new(sanitize_terminal_inline(&format!(
                                    "备选解码：{}",
                                    r.alt_candidates.join(" | ")
                                )))
                                .monospace()
                                .size(10.5)
                                .color(t.text_muted),
                            );
                        }
                        ui.separator();
                    }
                }
            });
        });

    action
}

fn show_usb_hid_tab(ui: &mut Ui, t: &ThemeTokens, usb: &UsbHidResult, state: &mut AnalysisUiState) {
    card_frame(t).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "USB 键盘还原（HID 报告 {} 条）",
                    usb.keyboard_raw_reports
                ))
                .strong()
                .size(13.0)
                .color(t.text_primary),
            );
            if !usb.keyboard_text.is_empty() && ui.small_button("复制").clicked() {
                ui.ctx().copy_text(usb.keyboard_text.clone());
            }
        });
        if usb.keyboard_text.is_empty() {
            ui.label(RichText::new("未检测到 USB 键盘 HID 报告。").color(t.text_muted));
        } else {
            let keyboard_fp = text_preview_fingerprint(&usb.keyboard_text);
            if state.keyboard_preview_src_len != usb.keyboard_text.len()
                || state.keyboard_preview_fingerprint != Some(keyboard_fp)
            {
                state.keyboard_preview_src_len = usb.keyboard_text.len();
                state.keyboard_preview_fingerprint = Some(keyboard_fp);
                let s = &usb.keyboard_text;
                let (raw_prefix, was_truncated) = if s.len() <= MAX_USB_KBD_PREVIEW_BYTES {
                    (s.as_str(), false)
                } else {
                    let mut end = MAX_USB_KBD_PREVIEW_BYTES;
                    while end > 0 && !s.is_char_boundary(end) {
                        end -= 1;
                    }
                    (&s[..end], true)
                };
                let mut preview = sanitize_terminal_text(raw_prefix, true);
                if was_truncated {
                    preview.push_str(&format!(
                        "\n\n...（预览已截断至 {} KB，点击「复制」可获取完整 {} 字节）",
                        MAX_USB_KBD_PREVIEW_BYTES / 1024,
                        s.len()
                    ));
                }
                state.keyboard_preview = preview;
            }
            ScrollArea::vertical()
                .id_salt("usb_kbd_scroll")
                .max_height(130.0)
                .show(ui, |ui| {
                    ui.add(egui::Label::new(
                        RichText::new(&state.keyboard_preview)
                            .monospace()
                            .size(10.8),
                    ));
                });
        }
    });

    ui.add_space(8.0);

    card_frame(t).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("USB 鼠标轨迹画布（{} 点）", usb.mouse_points.len()))
                    .strong()
                    .size(13.0)
                    .color(t.text_primary),
            );
            if usb.mouse_endpoints.len() > 1 {
                let selected_label = state
                    .mouse_endpoint_filter
                    .and_then(|idx| usb.mouse_endpoints.get(idx as usize))
                    .map(|s| sanitize_terminal_inline(s.as_str()))
                    .unwrap_or_else(|| "全部端点".to_string());
                egui::ComboBox::from_id_salt("usb_mouse_ep_filter")
                    .selected_text(selected_label)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut state.mouse_endpoint_filter, None, "全部端点");
                        for (i, ep) in usb.mouse_endpoints.iter().enumerate() {
                            ui.selectable_value(
                                &mut state.mouse_endpoint_filter,
                                Some(i as u16),
                                sanitize_terminal_inline(ep),
                            );
                        }
                    });
            }
            if usb.endpoints_truncated {
                ui.label(RichText::new("[端点数已达上限]").size(10.8).color(t.warn));
            }
            ui.checkbox(&mut state.mouse_only_left_click, "仅绘制左键按下");
            ui.add(egui::Slider::new(&mut state.mouse_zoom, 0.25..=4.0).text("缩放"));
        });
        if usb.mouse_points.is_empty() {
            ui.label(RichText::new("未检测到 USB 鼠标 HID 报告。").color(t.text_muted));
            return;
        }
        // Reset filter if it points outside the current capture's mouse_endpoints.
        if state
            .mouse_endpoint_filter
            .is_some_and(|ep| (ep as usize) >= usb.mouse_endpoints.len())
        {
            state.mouse_endpoint_filter = None;
        }

        let mouse_fp = mouse_points_fingerprint(usb);
        if state.cached_mouse_src_len != usb.mouse_points.len()
            || state.cached_mouse_fingerprint != Some(mouse_fp)
            || state.cached_mouse_ep_filter != state.mouse_endpoint_filter
        {
            state.cached_mouse_src_len = usb.mouse_points.len();
            state.cached_mouse_fingerprint = Some(mouse_fp);
            state.cached_mouse_ep_filter = state.mouse_endpoint_filter;
            state.cached_mouse_paths.clear();

            // Group point indices per endpoint so interleaved multi-mouse reports draw continuous lines.
            let mut grouped: std::collections::BTreeMap<u16, Vec<usize>> =
                std::collections::BTreeMap::new();
            let mut min_x = i32::MAX;
            let mut max_x = i32::MIN;
            let mut min_y = i32::MAX;
            let mut max_y = i32::MIN;
            let mut total_filtered = 0usize;
            for (i, pt) in usb.mouse_points.iter().enumerate() {
                if state
                    .mouse_endpoint_filter
                    .is_some_and(|ep| pt.endpoint_idx != ep)
                {
                    continue;
                }
                min_x = min_x.min(pt.x);
                max_x = max_x.max(pt.x);
                min_y = min_y.min(pt.y);
                max_y = max_y.max(pt.y);
                grouped.entry(pt.endpoint_idx).or_default().push(i);
                total_filtered += 1;
            }
            state.cached_mouse_bounds = if total_filtered > 0 {
                (min_x, max_x, min_y, max_y)
            } else {
                (
                    usb.mouse_min_x,
                    usb.mouse_max_x,
                    usb.mouse_min_y,
                    usb.mouse_max_y,
                )
            };
            state.cached_mouse_total_points = total_filtered;
            let mut drawn = 0usize;
            let per_ep_budget = (MAX_MOUSE_DRAW_POINTS / grouped.len().max(1)).max(1);
            for (ep_idx, indices) in grouped {
                let remaining_global = MAX_MOUSE_DRAW_POINTS.saturating_sub(drawn);
                if remaining_global == 0 {
                    break;
                }
                let ep_cap = per_ep_budget.min(remaining_global);
                let path = if indices.len() <= ep_cap {
                    indices
                } else {
                    let stride = (indices.len() / ep_cap).max(2);
                    let mut dec = Vec::with_capacity(ep_cap);
                    let mut prev_btn = usb.mouse_points[indices[0]].buttons;
                    dec.push(indices[0]);
                    for (pos, &idx) in indices.iter().enumerate().skip(1) {
                        if dec.len() >= ep_cap {
                            break;
                        }
                        let pt = usb.mouse_points[idx];
                        if pos % stride == 0 || pt.buttons != prev_btn || pos + 1 == indices.len() {
                            dec.push(idx);
                        }
                        prev_btn = pt.buttons;
                    }
                    dec
                };
                drawn += path.len();
                state.cached_mouse_paths.push((ep_idx, path));
            }
            state.cached_mouse_drawn_points = drawn;
        }

        let canvas_size = vec2(ui.available_width().max(300.0), 300.0);
        let (rect, _resp) = ui.allocate_exact_size(canvas_size, egui::Sense::hover());
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 6.0, t.bg_elevated);
        painter.rect_stroke(
            rect,
            6.0,
            Stroke::new(1.0, t.border),
            egui::StrokeKind::Middle,
        );

        let (bmin_x, bmax_x, bmin_y, bmax_y) = state.cached_mouse_bounds;
        let w = (bmax_x - bmin_x).max(1) as f32;
        let h = (bmax_y - bmin_y).max(1) as f32;
        let pad = 20.0;
        let scale = ((rect.width() - pad * 2.0) / w).min((rect.height() - pad * 2.0) / h)
            * state.mouse_zoom;
        let cx = (bmin_x + bmax_x) as f32 * 0.5;
        let cy = (bmin_y + bmax_y) as f32 * 0.5;
        let to_screen = |x: i32, y: i32| -> Pos2 {
            pos2(
                rect.center().x + (x as f32 - cx) * scale,
                rect.center().y + (y as f32 - cy) * scale,
            )
        };

        if state.cached_mouse_drawn_points < state.cached_mouse_total_points {
            painter.text(
                rect.left_top() + vec2(8.0, 6.0),
                egui::Align2::LEFT_TOP,
                format!(
                    "已抽稀绘制 {} / {} 点（保留按键切换）",
                    state.cached_mouse_drawn_points, state.cached_mouse_total_points
                ),
                egui::FontId::proportional(10.5),
                t.text_muted,
            );
        }

        let ep_palette = [
            t.primary,
            Color32::from_rgb(0x2a, 0x9d, 0x8f),
            Color32::from_rgb(0xe9, 0xc4, 0x6a),
            Color32::from_rgb(0x8a, 0x6d, 0x3b),
        ];
        for (ep_idx, path) in &state.cached_mouse_paths {
            let base = ep_palette[(*ep_idx as usize) % ep_palette.len()];
            let move_color = Color32::from_rgba_unmultiplied(base.r(), base.g(), base.b(), 120);
            let style_for = |left_down: bool, right_down: bool| -> (Color32, f32) {
                let color = if left_down {
                    t.err
                } else if right_down {
                    t.warn
                } else {
                    move_color
                };
                (color, if left_down { 2.0 } else { 1.0 })
            };
            let mut polyline: Vec<Pos2> = Vec::new();
            let mut polyline_style: Option<(bool, bool)> = None;
            for win in path.windows(2) {
                let a = usb.mouse_points[win[0]];
                let b = usb.mouse_points[win[1]];
                let left_down = (b.buttons & 0x01) != 0;
                let right_down = (b.buttons & 0x02) != 0;
                if state.mouse_only_left_click && !left_down {
                    if let Some((prev_left, prev_right)) = polyline_style.take() {
                        let (color, stroke_w) = style_for(prev_left, prev_right);
                        flush_mouse_polyline(&painter, &mut polyline, color, stroke_w);
                    }
                    continue;
                }
                let style = (left_down, right_down);
                if polyline_style != Some(style) {
                    if let Some((prev_left, prev_right)) = polyline_style.take() {
                        let (color, stroke_w) = style_for(prev_left, prev_right);
                        flush_mouse_polyline(&painter, &mut polyline, color, stroke_w);
                    }
                    polyline_style = Some(style);
                    polyline.push(to_screen(a.x, a.y));
                }
                polyline.push(to_screen(b.x, b.y));
            }
            if let Some((left_down, right_down)) = polyline_style.take() {
                let (color, stroke_w) = style_for(left_down, right_down);
                flush_mouse_polyline(&painter, &mut polyline, color, stroke_w);
            }
        }
    });
}

fn show_websocket_tab(
    ui: &mut Ui,
    t: &ThemeTokens,
    cap: &CaptureIndex,
    report: &WsReport,
    state: &mut AnalysisUiState,
) -> Option<AnalysisAction> {
    let mut action = None;
    card_frame(t).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!(
                    "会话 {} | 总消息 {} | 总字节 {} B | 畸形帧 {}{}",
                    report.sessions.len(),
                    report.total_messages,
                    report.total_bytes,
                    report.malformed_frames,
                    if report.truncated {
                        " | [已截断]"
                    } else {
                        ""
                    }
                ))
                .size(11.5)
                .color(if report.malformed_frames > 0 || report.truncated {
                    t.warn
                } else {
                    t.text_secondary
                }),
            );
        });
        for n in &report.notes {
            ui.label(
                RichText::new(sanitize_terminal_inline(&format!("• {n}")))
                    .size(10.8)
                    .color(t.text_muted),
            );
        }
    });
    ui.add_space(6.0);

    if report.sessions.is_empty() {
        card_frame(t).show(ui, |ui| {
            ui.label(RichText::new("未检测到 HTTP 101 WebSocket 升级会话。").color(t.text_muted));
        });
        return None;
    }

    let sel_s = state
        .selected_ws_session_idx
        .filter(|&i| i < report.sessions.len())
        .unwrap_or(0);
    state.selected_ws_session_idx = Some(sel_s);

    card_frame(t).show(ui, |ui| {
        ui.label(RichText::new("WebSocket 会话").strong().size(12.0));
        ui.add_space(4.0);
        TableBuilder::new(ui)
            .id_salt("ws_sessions_table")
            .striped(true)
            .max_scroll_height(150.0)
            .column(Column::initial(66.0).at_least(54.0))
            .column(Column::initial(220.0).at_least(140.0))
            .column(Column::initial(180.0).at_least(100.0))
            .column(Column::initial(64.0).at_least(48.0))
            .column(Column::initial(56.0).at_least(44.0))
            .column(Column::remainder().at_least(120.0))
            .header(22.0, |mut h| {
                for name in ["流", "端点", "Host / URI", "消息", "畸形", "操作"] {
                    h.col(|ui| {
                        ui.label(RichText::new(name).size(11.0).strong().color(t.text_muted));
                    });
                }
            })
            .body(|body| {
                body.rows(22.0, report.sessions.len(), |mut row| {
                    let idx = row.index();
                    let s = &report.sessions[idx];
                    let selected = idx == sel_s;
                    row.set_selected(selected);
                    row.col(|ui| {
                        let ord = format_stream_ord(cap, s.stream_id);
                        if ui.selectable_label(selected, format!("#{ord}")).clicked() {
                            state.selected_ws_session_idx = Some(idx);
                            state.selected_ws_msg_idx = None;
                        }
                    });
                    row.col(|ui| {
                        ui.label(
                            RichText::new(sanitize_terminal_inline(&format!(
                                "{}:{} → {}:{}",
                                s.src_ip, s.src_port, s.dst_ip, s.dst_port
                            )))
                            .monospace()
                            .size(10.8),
                        );
                    });
                    row.col(|ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(sanitize_terminal_inline(&format!(
                                    "{}{}",
                                    s.host, s.uri
                                )))
                                .monospace()
                                .size(10.8),
                            )
                            .truncate(),
                        );
                    });
                    row.col(|ui| {
                        ui.label(
                            RichText::new(s.message_count.to_string())
                                .monospace()
                                .size(11.0),
                        );
                    });
                    row.col(|ui| {
                        let c = if s.malformed_frames > 0 {
                            t.err
                        } else {
                            t.text_muted
                        };
                        ui.label(
                            RichText::new(s.malformed_frames.to_string())
                                .color(c)
                                .size(11.0),
                        );
                    });
                    row.col(|ui| {
                        ui.horizontal(|ui| {
                            if ui.small_button("追踪流").clicked() {
                                action = Some(AnalysisAction::FollowStream(s.stream_id));
                            }
                            if s.first_frame > 0
                                && ui.small_button(format!("帧 #{}", s.first_frame)).clicked()
                            {
                                action = Some(AnalysisAction::JumpPacket(s.first_frame - 1));
                            }
                        });
                    });
                });
            });
    });

    ui.add_space(6.0);
    let session = &report.sessions[sel_s];
    card_frame(t).show(ui, |ui| {
        ui.label(
            RichText::new(sanitize_terminal_inline(&format!(
                "消息明细（共 {} 条，子协议：{}）",
                session.messages.len(),
                session.subprotocol.as_deref().unwrap_or("—")
            )))
            .strong()
            .size(12.0),
        );
        ui.add_space(4.0);
        if session.messages.is_empty() {
            ui.label(RichText::new("该会话暂无可解析的 WebSocket 帧。").color(t.text_muted));
            return;
        }
        let sel_m = state
            .selected_ws_msg_idx
            .filter(|&i| i < session.messages.len())
            .unwrap_or(0);
        TableBuilder::new(ui)
            .id_salt("ws_messages_table")
            .striped(true)
            .max_scroll_height(190.0)
            .column(Column::initial(42.0).at_least(36.0))
            .column(Column::initial(48.0).at_least(40.0))
            .column(Column::initial(84.0).at_least(70.0))
            .column(Column::initial(64.0).at_least(50.0))
            .column(Column::initial(48.0).at_least(40.0))
            .column(Column::initial(48.0).at_least(40.0))
            .column(Column::remainder().at_least(160.0))
            .header(22.0, |mut h| {
                for name in ["#", "方向", "类型", "长度", "分片", "掩码", "预览"] {
                    h.col(|ui| {
                        ui.label(RichText::new(name).size(11.0).strong().color(t.text_muted));
                    });
                }
            })
            .body(|body| {
                body.rows(22.0, session.messages.len(), |mut row| {
                    let midx = row.index();
                    let m = &session.messages[midx];
                    let selected = midx == sel_m;
                    row.set_selected(selected);
                    row.col(|ui| {
                        if ui.selectable_label(selected, m.index.to_string()).clicked() {
                            state.selected_ws_msg_idx = Some(midx);
                        }
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(m.direction.label()).size(10.8));
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(m.opcode.label()).size(10.8));
                    });
                    row.col(|ui| {
                        ui.label(
                            RichText::new(format!("{} B", m.payload_len))
                                .monospace()
                                .size(10.8),
                        );
                    });
                    row.col(|ui| {
                        ui.label(
                            RichText::new(m.fragment_count.to_string())
                                .monospace()
                                .size(10.8),
                        );
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(if m.masked { "是" } else { "否" }).size(10.8));
                    });
                    row.col(|ui| {
                        let prev = m.text_preview.as_deref().unwrap_or(&m.hex_preview);
                        ui.add(
                            egui::Label::new(
                                RichText::new(sanitize_terminal_inline(prev))
                                    .monospace()
                                    .size(10.8),
                            )
                            .truncate(),
                        );
                    });
                });
            });

        ui.add_space(6.0);
        let msg = &session.messages[sel_m];
        ui.horizontal(|ui| {
            if let Some(code) = msg.close_code {
                ui.label(
                    RichText::new(format!("Close Code: {code}"))
                        .size(11.0)
                        .color(t.warn),
                );
            }
            if let Some(ref txt) = msg.text_preview
                && ui.small_button("发送至解码台").clicked()
            {
                action = Some(AnalysisAction::SendToDecode(txt.clone()));
            }
        });
        ScrollArea::vertical()
            .id_salt("ws_msg_preview")
            .max_height(110.0)
            .show(ui, |ui| {
                if let Some(ref txt) = msg.text_preview {
                    ui.label(
                        RichText::new(sanitize_terminal_text(txt, true))
                            .monospace()
                            .size(11.0),
                    );
                } else {
                    ui.label(
                        RichText::new(sanitize_terminal_text(&msg.hex_preview, true))
                            .monospace()
                            .size(11.0),
                    );
                }
            });
    });

    action
}

fn show_mail_tab(
    ui: &mut Ui,
    t: &ThemeTokens,
    cap: &CaptureIndex,
    report: &MailReport,
    state: &mut AnalysisUiState,
) -> Option<AnalysisAction> {
    let mut action = None;
    card_frame(t).show(ui, |ui| {
        ui.label(
            RichText::new(format!(
                "邮件 {} 封 | 已处理 {} B{} | 严格零明文凭据存储 / 附件仅内存哈希",
                report.messages.len(),
                report.total_bytes_processed,
                if report.truncated {
                    " | [已截断]"
                } else {
                    ""
                }
            ))
            .size(11.5)
            .color(if report.truncated {
                t.warn
            } else {
                t.text_secondary
            }),
        );
    });
    ui.add_space(6.0);

    if report.messages.is_empty() {
        card_frame(t).show(ui, |ui| {
            ui.label(RichText::new("未在 SMTP/POP3/IMAP 流中提取到邮件实体。").color(t.text_muted));
        });
        return None;
    }

    let sel = state
        .selected_mail_idx
        .filter(|&i| i < report.messages.len())
        .unwrap_or(0);
    state.selected_mail_idx = Some(sel);

    card_frame(t).show(ui, |ui| {
        TableBuilder::new(ui)
            .id_salt("mail_list_table")
            .striped(true)
            .max_scroll_height(170.0)
            .column(Column::initial(80.0).at_least(68.0))
            .column(Column::initial(54.0).at_least(46.0))
            .column(Column::initial(180.0).at_least(120.0))
            .column(Column::initial(220.0).at_least(140.0))
            .column(Column::initial(120.0).at_least(90.0))
            .column(Column::remainder().at_least(110.0))
            .header(22.0, |mut h| {
                for name in ["风险", "协议", "发件人", "主题", "SPF/DKIM/DMARC", "操作"]
                {
                    h.col(|ui| {
                        ui.label(RichText::new(name).size(11.0).strong().color(t.text_muted));
                    });
                }
            })
            .body(|body| {
                body.rows(22.0, report.messages.len(), |mut row| {
                    let idx = row.index();
                    let m = &report.messages[idx];
                    let selected = idx == sel;
                    row.set_selected(selected);
                    row.col(|ui| {
                        let color = if m.risk_score >= 50 {
                            t.err
                        } else if m.risk_score >= 25 {
                            t.warn
                        } else {
                            t.ok
                        };
                        if ui
                            .selectable_label(
                                selected,
                                RichText::new(sanitize_terminal_inline(&format!(
                                    "{} {}",
                                    m.risk_level, m.risk_score
                                )))
                                .color(color)
                                .strong()
                                .size(11.0),
                            )
                            .clicked()
                        {
                            state.selected_mail_idx = Some(idx);
                        }
                    });
                    row.col(|ui| {
                        ui.label(
                            RichText::new(sanitize_terminal_inline(&m.protocol))
                                .monospace()
                                .size(10.8),
                        );
                    });
                    row.col(|ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(sanitize_terminal_inline(
                                    m.from_addr.as_deref().unwrap_or("—"),
                                ))
                                .size(10.8),
                            )
                            .truncate(),
                        );
                    });
                    row.col(|ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(sanitize_terminal_inline(&m.subject)).size(10.8),
                            )
                            .truncate(),
                        );
                    });
                    row.col(|ui| {
                        let auth_s = sanitize_terminal_inline(&format!(
                            "{}/{}/{}",
                            m.auth.spf.as_deref().unwrap_or("-"),
                            m.auth.dkim.as_deref().unwrap_or("-"),
                            m.auth.dmarc.as_deref().unwrap_or("-")
                        ));
                        ui.label(RichText::new(auth_s).monospace().size(10.5));
                    });
                    row.col(|ui| {
                        ui.horizontal(|ui| {
                            if ui.small_button("追踪流").clicked() {
                                action = Some(AnalysisAction::FollowStream(m.stream_id));
                            }
                            if m.first_frame > 0
                                && ui.small_button(format!("#{}", m.first_frame)).clicked()
                            {
                                action = Some(AnalysisAction::JumpPacket(m.first_frame - 1));
                            }
                        });
                    });
                });
            });
    });

    ui.add_space(6.0);
    let m = &report.messages[sel];
    let ord = format_stream_ord(cap, m.stream_id);
    card_frame(t).show(ui, |ui| {
        ScrollArea::vertical()
            .id_salt("mail_detail_scroll")
            .max_height(260.0)
            .show(ui, |ui| {
                ui.label(
                    RichText::new(sanitize_terminal_inline(&format!(
                        "流 #{ord} | From: {} <{}> | Reply-To: {} | Return-Path: {}",
                        m.from_display.as_deref().unwrap_or("—"),
                        m.from_addr.as_deref().unwrap_or("—"),
                        m.reply_to_addr.as_deref().unwrap_or("—"),
                        m.return_path_addr.as_deref().unwrap_or("—")
                    )))
                    .size(11.0),
                );
                if !m.risk_reasons.is_empty() {
                    ui.add_space(4.0);
                    for r in &m.risk_reasons {
                        ui.label(
                            RichText::new(sanitize_terminal_inline(&format!("⚠ {r}")))
                                .size(11.0)
                                .color(t.err),
                        );
                    }
                }
                if !m.received_hops.is_empty() {
                    ui.add_space(4.0);
                    ui.collapsing(
                        format!("Received 跳数链 ({})", m.received_hops.len()),
                        |ui| {
                            for hop in &m.received_hops {
                                ui.label(
                                    RichText::new(sanitize_terminal_inline(hop))
                                        .monospace()
                                        .size(10.4),
                                );
                            }
                        },
                    );
                }
                if !m.urls.is_empty() {
                    ui.add_space(4.0);
                    ui.collapsing(format!("提取 URL ({})", m.urls.len()), |ui| {
                        for u in &m.urls {
                            ui.label(
                                RichText::new(sanitize_terminal_inline(u))
                                    .monospace()
                                    .size(10.5)
                                    .color(t.primary),
                            );
                        }
                    });
                }
                if !m.attachments.is_empty() {
                    ui.add_space(4.0);
                    ui.label(RichText::new("附件摘要：").strong().size(11.2));
                    for a in &m.attachments {
                        let badge = if a.double_extension {
                            " [双扩展名高危]"
                        } else if a.risky {
                            " [高危扩展名]"
                        } else {
                            ""
                        };
                        let color = if a.risky || a.double_extension {
                            t.err
                        } else {
                            t.text_secondary
                        };
                        ui.label(
                            RichText::new(sanitize_terminal_inline(&format!(
                                "• {} ({}, {} B, sha256={}){badge}",
                                a.filename,
                                a.content_type,
                                a.decoded_size,
                                &a.sha256[..a.sha256.len().min(16)]
                            )))
                            .monospace()
                            .size(10.8)
                            .color(color),
                        );
                    }
                }
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut state.mail_show_html, false, "纯文本预览");
                    ui.selectable_value(&mut state.mail_show_html, true, "HTML 去标签预览");
                });
                let preview = if state.mail_show_html {
                    m.html_preview.as_deref().unwrap_or("（无 HTML 正文）")
                } else {
                    m.text_preview
                        .as_deref()
                        .or(m.html_preview.as_deref())
                        .unwrap_or("（无正文）")
                };
                ui.label(
                    RichText::new(sanitize_terminal_text(preview, true))
                        .monospace()
                        .size(10.8),
                );
            });
    });

    action
}

fn show_dns_deep_tab(
    ui: &mut Ui,
    t: &ThemeTokens,
    _cap: &CaptureIndex,
    report: &DnsDeepReport,
    state: &mut AnalysisUiState,
) -> Option<AnalysisAction> {
    let mut action = None;
    card_frame(t).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!(
                    "DNS 包 {} | 查询 {} | 响应 {} | NXDOMAIN {}{}",
                    report.total_dns_packets,
                    report.total_queries,
                    report.total_responses,
                    report.total_nxdomain,
                    if report.truncated {
                        " | [已截断]"
                    } else {
                        ""
                    }
                ))
                .size(11.5)
                .color(if report.truncated {
                    t.warn
                } else {
                    t.text_secondary
                }),
            );
            ui.add(
                egui::TextEdit::singleline(&mut state.dns_deep_filter)
                    .hint_text("过滤域名 / IP...")
                    .desired_width(180.0),
            );
        });
        for n in &report.notes {
            ui.label(
                RichText::new(sanitize_terminal_inline(&format!("• {n}")))
                    .size(10.8)
                    .color(t.text_muted),
            );
        }
    });
    ui.add_space(6.0);

    let dns_fp = dns_deep_fingerprint(report);
    let query_trimmed = state.dns_deep_filter.trim();
    let cache_hit = state.dns_filter_cache_key.as_ref().is_some_and(|key| {
        key.content_fingerprint == dns_fp && key.query.as_str() == query_trimmed
    });
    if !cache_hit {
        let needle = query_trimmed.to_ascii_lowercase();
        let match_field =
            |value: &str| needle.is_empty() || value.to_ascii_lowercase().contains(&needle);
        let nx_indices = report
            .nxdomain_bursts
            .iter()
            .enumerate()
            .filter(|(_, b)| match_field(&b.src_ip) || match_field(&b.parent_domain))
            .map(|(idx, _)| idx)
            .collect();
        let dga_indices = report
            .dga_candidates
            .iter()
            .enumerate()
            .filter(|(_, d)| match_field(&d.domain) || match_field(&d.label))
            .map(|(idx, _)| idx)
            .collect();
        let doh_indices = report
            .doh_dot_endpoints
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                match_field(&e.dst_ip) || match_field(&e.indicator) || match_field(&e.src_ip)
            })
            .map(|(idx, _)| idx)
            .collect();
        let flux_indices = report
            .fast_flux_domains
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                match_field(&f.domain)
                    || match_field(&f.reason)
                    || f.sample_ips.iter().any(|ip| match_field(ip))
            })
            .map(|(idx, _)| idx)
            .collect();
        state.dns_filter_nx_indices = nx_indices;
        state.dns_filter_dga_indices = dga_indices;
        state.dns_filter_doh_indices = doh_indices;
        state.dns_filter_flux_indices = flux_indices;
        state.dns_filter_cache_key = Some(DnsFilterCacheKey {
            content_fingerprint: dns_fp,
            query: query_trimmed.to_string(),
        });
    }

    ScrollArea::vertical()
        .id_salt("dns_deep_scroll")
        .show(ui, |ui| {
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!("NXDOMAIN 爆破 ({})", report.nxdomain_bursts.len()))
                        .strong()
                        .size(12.0),
                );
                let matched = state.dns_filter_nx_indices.len();
                let shown = matched.min(MAX_DNS_DEEP_RENDER_ROWS);
                if matched > shown {
                    ui.label(
                        RichText::new(format!("仅渲染前 {shown} / {matched} 条匹配 NXDOMAIN 记录"))
                            .size(10.8)
                            .color(t.warn),
                    );
                }
                for &idx in state.dns_filter_nx_indices.iter().take(shown) {
                    let b = &report.nxdomain_bursts[idx];
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(sanitize_terminal_inline(&format!(
                                "{} → {} | {}",
                                b.src_ip, b.parent_domain, b.reason
                            )))
                            .monospace()
                            .size(10.8)
                            .color(t.err),
                        );
                        if b.first_frame > 0
                            && ui.small_button(format!("帧 #{}", b.first_frame)).clicked()
                        {
                            action = Some(AnalysisAction::JumpPacket(b.first_frame - 1));
                        }
                    });
                }
                if report.nxdomain_bursts.is_empty() {
                    ui.label(RichText::new("未发现 NXDOMAIN 爆破。").color(t.text_muted));
                } else if matched == 0 {
                    ui.label(
                        RichText::new("当前筛选条件下无匹配 NXDOMAIN 记录。").color(t.text_muted),
                    );
                }
            });
            ui.add_space(6.0);

            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!("DGA 域名初筛 ({})", report.dga_candidates.len()))
                        .strong()
                        .size(12.0),
                );
                let matched = state.dns_filter_dga_indices.len();
                let shown = matched.min(MAX_DNS_DEEP_RENDER_ROWS);
                if matched > shown {
                    ui.label(
                        RichText::new(format!("仅渲染前 {shown} / {matched} 条匹配 DGA 候选"))
                            .size(10.8)
                            .color(t.warn),
                    );
                }
                for &idx in state.dns_filter_dga_indices.iter().take(shown) {
                    let d = &report.dga_candidates[idx];
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(sanitize_terminal_inline(&format!(
                                "{} (分={:.2}, 熵={:.2}) | {}",
                                d.domain, d.score, d.entropy, d.reason
                            )))
                            .monospace()
                            .size(10.8)
                            .color(t.warn),
                        );
                        if d.first_frame > 0
                            && ui.small_button(format!("帧 #{}", d.first_frame)).clicked()
                        {
                            action = Some(AnalysisAction::JumpPacket(d.first_frame - 1));
                        }
                    });
                }
                if report.dga_candidates.is_empty() {
                    ui.label(RichText::new("未发现疑似 DGA 域名。").color(t.text_muted));
                } else if matched == 0 {
                    ui.label(RichText::new("当前筛选条件下无匹配 DGA 候选。").color(t.text_muted));
                }
            });
            ui.add_space(6.0);

            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "DoH / DoT 端点 ({})",
                        report.doh_dot_endpoints.len()
                    ))
                    .strong()
                    .size(12.0),
                );
                let matched = state.dns_filter_doh_indices.len();
                let shown = matched.min(MAX_DNS_DEEP_RENDER_ROWS);
                if matched > shown {
                    ui.label(
                        RichText::new(format!(
                            "仅渲染前 {shown} / {matched} 条匹配 DoH / DoT 端点"
                        ))
                        .size(10.8)
                        .color(t.warn),
                    );
                }
                for &idx in state.dns_filter_doh_indices.iter().take(shown) {
                    let e = &report.doh_dot_endpoints[idx];
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(sanitize_terminal_inline(&format!(
                                "[{}] {} → {}:{} | {} (命中 {})",
                                e.kind, e.src_ip, e.dst_ip, e.dst_port, e.indicator, e.hit_count
                            )))
                            .monospace()
                            .size(10.8)
                            .color(t.primary),
                        );
                        if let Some(sid) = e.stream_id
                            && ui.small_button("追踪流").clicked()
                        {
                            action = Some(AnalysisAction::FollowStream(sid));
                        }
                        if e.first_frame > 0
                            && ui.small_button(format!("帧 #{}", e.first_frame)).clicked()
                        {
                            action = Some(AnalysisAction::JumpPacket(e.first_frame - 1));
                        }
                    });
                }
                if report.doh_dot_endpoints.is_empty() {
                    ui.label(RichText::new("未检测到 DoH / DoT 端点。").color(t.text_muted));
                } else if matched == 0 {
                    ui.label(
                        RichText::new("当前筛选条件下无匹配 DoH / DoT 端点。").color(t.text_muted),
                    );
                }
            });
            ui.add_space(6.0);

            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "Fast-Flux 多 IP 抖动 ({})",
                        report.fast_flux_domains.len()
                    ))
                    .strong()
                    .size(12.0),
                );
                let matched = state.dns_filter_flux_indices.len();
                let shown = matched.min(MAX_DNS_DEEP_RENDER_ROWS);
                if matched > shown {
                    ui.label(
                        RichText::new(format!(
                            "仅渲染前 {shown} / {matched} 条匹配 Fast-Flux 域名"
                        ))
                        .size(10.8)
                        .color(t.warn),
                    );
                }
                for &idx in state.dns_filter_flux_indices.iter().take(shown) {
                    let f = &report.fast_flux_domains[idx];
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(sanitize_terminal_inline(&format!(
                                "{} | {} | 示例: {}",
                                f.domain,
                                f.reason,
                                f.sample_ips.join(", ")
                            )))
                            .monospace()
                            .size(10.8)
                            .color(t.err),
                        );
                        if f.first_frame > 0
                            && ui.small_button(format!("帧 #{}", f.first_frame)).clicked()
                        {
                            action = Some(AnalysisAction::JumpPacket(f.first_frame - 1));
                        }
                    });
                }
                if report.fast_flux_domains.is_empty() {
                    ui.label(RichText::new("未发现 Fast-Flux 抖动域名。").color(t.text_muted));
                } else if matched == 0 {
                    ui.label(
                        RichText::new("当前筛选条件下无匹配 Fast-Flux 域名。").color(t.text_muted),
                    );
                }
            });
        });

    action
}
