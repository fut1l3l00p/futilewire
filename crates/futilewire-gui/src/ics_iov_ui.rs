use std::path::PathBuf;

use egui::{
    Align2, Color32, CornerRadius, FontId, Frame, Margin, Pos2, Rect, RichText, ScrollArea, Stroke,
    Ui, pos2, vec2,
};
use egui_extras::{Column, TableBuilder};
#[cfg(test)]
use futilewire_core::DbcSignalPoint;
use futilewire_core::{
    CanIdSummary, DbcSignalSeries, IcsAnomaly, IcsDevice, IcsEvent, IcsProtocol, IcsReport,
    IovAnomaly, IovEvent, IovProtocol, IovReport, Severity,
};

use crate::theme::ThemeTokens;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IcsIovSubTab {
    Ics,
    Iov,
}

pub enum IcsIovAction {
    JumpPacket(u32),
    FollowStream(u32),
    ApplyFilter(String),
    LoadDbc,
    ClearDbc,
    Rescan,
}

#[derive(Default)]
pub(crate) struct IcsFilterCache {
    valid: bool,
    search: String,
    proto_filter: Option<IcsProtocol>,
    fingerprint: u64,
    anomalies: Vec<usize>,
    devices: Vec<usize>,
    events: Vec<usize>,
}

impl IcsFilterCache {
    fn clear(&mut self) {
        self.valid = false;
        self.search.clear();
        self.proto_filter = None;
        self.fingerprint = 0;
        self.anomalies.clear();
        self.devices.clear();
        self.events.clear();
    }

    fn ensure(&mut self, search: &str, proto: Option<IcsProtocol>, report: &IcsReport) {
        let fingerprint = ics_report_fingerprint(report);
        if self.valid
            && self.search == search
            && self.proto_filter == proto
            && self.fingerprint == fingerprint
        {
            return;
        }
        let needle = search.trim().to_ascii_lowercase();
        self.anomalies.clear();
        self.anomalies.extend(
            report
                .anomalies
                .iter()
                .enumerate()
                .filter(|(_, a)| ics_anomaly_visible(a, &needle, proto))
                .map(|(idx, _)| idx),
        );
        self.devices.clear();
        self.devices.extend(
            report
                .devices
                .iter()
                .enumerate()
                .filter(|(_, d)| ics_device_visible(d, &needle, proto))
                .map(|(idx, _)| idx),
        );
        self.events.clear();
        self.events.extend(
            report
                .events
                .iter()
                .enumerate()
                .filter(|(_, e)| ics_event_visible(e, &needle, proto))
                .map(|(idx, _)| idx),
        );
        self.search.clear();
        self.search.push_str(search);
        self.proto_filter = proto;
        self.fingerprint = fingerprint;
        self.valid = true;
    }
}

#[derive(Default)]
pub(crate) struct IovFilterCache {
    valid: bool,
    search: String,
    proto_filter: Option<IovProtocol>,
    fingerprint: u64,
    anomalies: Vec<usize>,
    can_ids: Vec<usize>,
    dbc_series: Vec<usize>,
    events: Vec<usize>,
}

impl IovFilterCache {
    pub(crate) fn clear(&mut self) {
        self.valid = false;
        self.search.clear();
        self.proto_filter = None;
        self.fingerprint = 0;
        self.anomalies.clear();
        self.can_ids.clear();
        self.dbc_series.clear();
        self.events.clear();
    }

    fn ensure(&mut self, search: &str, proto: Option<IovProtocol>, report: &IovReport) {
        let fingerprint = iov_report_fingerprint(report);
        if self.valid
            && self.search == search
            && self.proto_filter == proto
            && self.fingerprint == fingerprint
        {
            return;
        }
        let needle = search.trim().to_ascii_lowercase();
        self.anomalies.clear();
        self.anomalies.extend(
            report
                .anomalies
                .iter()
                .enumerate()
                .filter(|(_, a)| iov_anomaly_visible(a, &needle, proto))
                .map(|(idx, _)| idx),
        );
        self.can_ids.clear();
        self.can_ids.extend(
            report
                .can_ids
                .iter()
                .enumerate()
                .filter(|(_, c)| iov_can_id_visible(c, &needle))
                .map(|(idx, _)| idx),
        );
        self.dbc_series.clear();
        self.dbc_series.extend(
            report
                .dbc_series
                .iter()
                .enumerate()
                .filter(|(_, s)| iov_dbc_series_visible(s, &needle))
                .map(|(idx, _)| idx),
        );
        self.events.clear();
        self.events.extend(
            report
                .events
                .iter()
                .enumerate()
                .filter(|(_, e)| iov_event_visible(e, &needle, proto))
                .map(|(idx, _)| idx),
        );
        self.search.clear();
        self.search.push_str(search);
        self.proto_filter = proto;
        self.fingerprint = fingerprint;
        self.valid = true;
    }
}

struct DbcSeriesLabel {
    list_text: String,
    title: String,
    unit_clean: String,
    trunc_note: Option<String>,
}

struct WavePoint {
    nx: f32,
    ny: f32,
    t_sec: f32,
    value: f64,
    frame_number: u32,
}

#[derive(Default)]
pub(crate) struct DbcWaveformCache {
    labels_valid: bool,
    labels_fingerprint: u64,
    labels: Vec<DbcSeriesLabel>,

    geom_valid: bool,
    geom_key: u64,
    points: Vec<WavePoint>,
    t_min: f32,
    t_max: f32,
    raw_min: f64,
    raw_max: f64,
    scale: f64,
    vmin: f64,
    vspan: f64,
}

impl DbcWaveformCache {
    pub(crate) fn clear(&mut self) {
        self.labels_valid = false;
        self.labels_fingerprint = 0;
        self.labels.clear();
        self.geom_valid = false;
        self.geom_key = 0;
        self.points.clear();
        self.t_min = 0.0;
        self.t_max = 0.0;
        self.raw_min = 0.0;
        self.raw_max = 0.0;
        self.scale = 1.0;
        self.vmin = 0.0;
        self.vspan = 1.0;
    }

    fn ensure_labels(&mut self, report: &IovReport, fingerprint: u64) {
        if self.labels_valid && self.labels_fingerprint == fingerprint {
            return;
        }
        self.labels.clear();
        self.labels.reserve(report.dbc_series.len());
        for s in &report.dbc_series {
            let unit_clean = clean(s.unit.trim());
            let unit_suffix = if unit_clean.is_empty() {
                String::new()
            } else {
                format!(" [{unit_clean}]")
            };
            let trunc_tag = if s.truncated {
                format!(" [前 {}/共 {}]", s.points.len(), s.sample_count)
            } else {
                String::new()
            };
            let message_name = clean(&s.message_name);
            let signal_name = clean(&s.signal_name);
            let list_text = format!(
                "0x{:X} · {}.{}{}{}\nmin {} / max {} / last {}",
                s.can_id,
                message_name,
                signal_name,
                unit_suffix,
                trunc_tag,
                fmt_signal_val(s.min_value),
                fmt_signal_val(s.max_value),
                fmt_signal_val(s.last_value)
            );
            let title = format!(
                "0x{:X} · {}.{}{}",
                s.can_id, message_name, signal_name, unit_suffix
            );
            let trunc_note = s.truncated.then(|| {
                format!(
                    "波形仅保留前 {} / 共 {} 个采样，后续采样已截断",
                    s.points.len(),
                    s.sample_count
                )
            });
            self.labels.push(DbcSeriesLabel {
                list_text,
                title,
                unit_clean,
                trunc_note,
            });
        }
        self.labels_fingerprint = fingerprint;
        self.labels_valid = true;
    }

    fn ensure_geometry(&mut self, selected_idx: usize, series: &DbcSignalSeries) {
        let key = dbc_series_geometry_key(selected_idx, series);
        if self.geom_valid && self.geom_key == key {
            return;
        }
        self.points.clear();
        let mut t_min = f32::INFINITY;
        let mut t_max = f32::NEG_INFINITY;
        let mut fallback_min = f64::INFINITY;
        let mut fallback_max = f64::NEG_INFINITY;
        for p in &series.points {
            if p.value.is_finite() && p.t_sec.is_finite() {
                t_min = t_min.min(p.t_sec);
                t_max = t_max.max(p.t_sec);
                fallback_min = fallback_min.min(p.value);
                fallback_max = fallback_max.max(p.value);
            }
        }
        if !t_min.is_finite() || !t_max.is_finite() {
            self.t_min = 0.0;
            self.t_max = 0.0;
        } else {
            self.t_min = t_min;
            self.t_max = t_max;
        }
        let (raw_min, raw_max) = if series.min_value.is_finite() && series.max_value.is_finite() {
            let (a, b) = (series.min_value, series.max_value);
            (a.min(b), a.max(b))
        } else {
            let a = if fallback_min.is_finite() {
                fallback_min
            } else {
                0.0
            };
            let b = if fallback_max.is_finite() {
                fallback_max
            } else {
                0.0
            };
            (a.min(b), a.max(b))
        };
        self.raw_min = raw_min;
        self.raw_max = raw_max;
        let (scale, vmin, vspan) = normalize_value_bounds(raw_min, raw_max);
        self.scale = scale;
        self.vmin = vmin;
        self.vspan = vspan;
        let t0 = self.t_min;
        let t1 = self.t_max;
        self.points.reserve(series.points.len());
        for p in &series.points {
            if !p.value.is_finite() || !p.t_sec.is_finite() {
                continue;
            }
            let nx = map_time_normalized(p.t_sec, t0, t1);
            let ny = map_value_normalized_scaled(p.value, scale, vmin, vspan);
            self.points.push(WavePoint {
                nx: if nx.is_finite() {
                    nx.clamp(0.0, 1.0)
                } else {
                    0.5
                },
                ny: if ny.is_finite() {
                    ny.clamp(0.0, 1.0)
                } else {
                    0.0
                },
                t_sec: p.t_sec,
                value: p.value,
                frame_number: p.frame_number,
            });
        }
        self.geom_key = key;
        self.geom_valid = true;
    }
}

pub struct IcsIovUiState {
    pub sub_tab: IcsIovSubTab,
    pub ics_search: String,
    pub ics_proto_filter: Option<IcsProtocol>,
    pub iov_search: String,
    pub iov_proto_filter: Option<IovProtocol>,
    pub selected_dbc_series: Option<usize>,
    pub dbc_path: Option<PathBuf>,
    pub dbc_loading: bool,
    pub status_msg: Option<(String, bool)>,
    pub(crate) ics_cache: IcsFilterCache,
    pub(crate) iov_cache: IovFilterCache,
    pub(crate) dbc_wave_cache: DbcWaveformCache,
}

impl Default for IcsIovUiState {
    fn default() -> Self {
        Self {
            sub_tab: IcsIovSubTab::Ics,
            ics_search: String::new(),
            ics_proto_filter: None,
            iov_search: String::new(),
            iov_proto_filter: None,
            selected_dbc_series: None,
            dbc_path: None,
            dbc_loading: false,
            status_msg: None,
            ics_cache: IcsFilterCache::default(),
            iov_cache: IovFilterCache::default(),
            dbc_wave_cache: DbcWaveformCache::default(),
        }
    }
}

impl IcsIovUiState {
    pub fn reset_for_new_capture(&mut self, has_ics: bool, has_iov: bool) {
        self.ics_search.clear();
        self.iov_search.clear();
        self.ics_proto_filter = None;
        self.iov_proto_filter = None;
        self.selected_dbc_series = None;
        self.dbc_path = None;
        self.dbc_loading = false;
        self.status_msg = None;
        self.ics_cache.clear();
        self.iov_cache.clear();
        self.dbc_wave_cache.clear();
        self.sub_tab = if has_iov && !has_ics {
            IcsIovSubTab::Iov
        } else {
            IcsIovSubTab::Ics
        };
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

fn severity_color(t: &ThemeTokens, sev: Severity) -> Color32 {
    match sev {
        Severity::Critical => t.err,
        Severity::High => {
            if t.is_dark {
                Color32::from_rgb(251, 146, 60)
            } else {
                Color32::from_rgb(234, 88, 12)
            }
        }
        Severity::Medium => t.warn,
        Severity::Low => t.text_muted,
    }
}

fn severity_label(t: &ThemeTokens, sev: Severity) -> RichText {
    RichText::new(sev.label())
        .size(12.0)
        .strong()
        .color(severity_color(t, sev))
}

fn toggle_badge(ui: &mut Ui, t: &ThemeTokens, label: &str, active: bool) -> bool {
    let button = egui::Button::new(RichText::new(label).size(11.5).color(if active {
        t.primary_text
    } else {
        t.text_secondary
    }))
    .fill(if active { t.primary } else { t.bg_elevated })
    .stroke(Stroke::new(1.0, if active { t.primary } else { t.border }))
    .corner_radius(CornerRadius::same(5));
    ui.add(button).clicked()
}

fn clean(text: &str) -> String {
    futilewire_core::sanitize_terminal_inline(text)
}

fn contains_ascii_ci(haystack: &str, needle_lower: &str) -> bool {
    let needle = needle_lower.as_bytes();
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

fn number_matches(value: &str, needle_lower: &str) -> bool {
    contains_ascii_ci(value, needle_lower)
}

fn ics_anomaly_visible(a: &IcsAnomaly, needle: &str, proto: Option<IcsProtocol>) -> bool {
    if let Some(pf) = proto
        && a.protocol != pf
    {
        return false;
    }
    if needle.is_empty() {
        return true;
    }
    contains_ascii_ci(&a.title, needle)
        || contains_ascii_ci(&a.rule_id, needle)
        || contains_ascii_ci(&a.detail, needle)
        || contains_ascii_ci(&a.src_ip, needle)
        || contains_ascii_ci(&a.dst_ip, needle)
        || contains_ascii_ci(&a.attack_tactic, needle)
        || contains_ascii_ci(&a.attack_technique, needle)
        || contains_ascii_ci(a.protocol.label(), needle)
        || contains_ascii_ci(a.severity.label(), needle)
        || number_matches(&a.dst_port.to_string(), needle)
        || number_matches(&a.frame_number.to_string(), needle)
}

fn iov_anomaly_visible(a: &IovAnomaly, needle: &str, proto: Option<IovProtocol>) -> bool {
    if let Some(pf) = proto
        && a.protocol != pf
    {
        return false;
    }
    if needle.is_empty() {
        return true;
    }
    contains_ascii_ci(&a.title, needle)
        || contains_ascii_ci(&a.rule_id, needle)
        || contains_ascii_ci(&a.detail, needle)
        || contains_ascii_ci(&a.source, needle)
        || contains_ascii_ci(&a.target, needle)
        || contains_ascii_ci(&a.attack_tactic, needle)
        || contains_ascii_ci(&a.attack_technique, needle)
        || contains_ascii_ci(a.protocol.label(), needle)
        || contains_ascii_ci(a.severity.label(), needle)
        || number_matches(&a.frame_number.to_string(), needle)
}

fn ics_device_visible(d: &IcsDevice, needle: &str, proto: Option<IcsProtocol>) -> bool {
    if let Some(pf) = proto
        && !d.protocols.contains(&pf)
    {
        return false;
    }
    if needle.is_empty() {
        return true;
    }
    contains_ascii_ci(&d.ip, needle)
        || contains_ascii_ci(&d.role, needle)
        || d.protocols.iter().any(|p| {
            contains_ascii_ci(p.label(), needle) || contains_ascii_ci(p.short_name(), needle)
        })
        || d.ports
            .iter()
            .any(|p| contains_ascii_ci(&p.to_string(), needle))
}

fn ics_event_visible(e: &IcsEvent, needle: &str, proto: Option<IcsProtocol>) -> bool {
    if let Some(pf) = proto
        && e.protocol != pf
    {
        return false;
    }
    if needle.is_empty() {
        return true;
    }
    contains_ascii_ci(&e.src_ip, needle)
        || contains_ascii_ci(&e.dst_ip, needle)
        || contains_ascii_ci(&e.operation, needle)
        || contains_ascii_ci(&e.detail, needle)
        || e.unit_or_addr
            .as_deref()
            .is_some_and(|u| contains_ascii_ci(u, needle))
        || contains_ascii_ci(e.protocol.label(), needle)
        || e.function_code.is_some_and(|fc| {
            contains_ascii_ci(&format!("0x{fc:02x}"), needle)
                || contains_ascii_ci(&fc.to_string(), needle)
        })
        || number_matches(&e.src_port.to_string(), needle)
        || number_matches(&e.dst_port.to_string(), needle)
        || number_matches(&e.frame_number.to_string(), needle)
        || (e.is_control_or_write && contains_ascii_ci("写/控", needle))
}

fn iov_can_id_visible(c: &CanIdSummary, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    contains_ascii_ci(&format!("0x{:x}", c.can_id), needle)
        || contains_ascii_ci(&c.can_id.to_string(), needle)
        || c.dbc_message
            .as_deref()
            .is_some_and(|m| contains_ascii_ci(m, needle))
        || (c.is_fd && contains_ascii_ci("fd", needle))
        || (c.is_extended
            && (contains_ascii_ci("扩展", needle) || contains_ascii_ci("ext", needle)))
}

fn iov_dbc_series_visible(s: &DbcSignalSeries, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    contains_ascii_ci(&format!("0x{:x}", s.can_id), needle)
        || contains_ascii_ci(&s.can_id.to_string(), needle)
        || contains_ascii_ci(&s.message_name, needle)
        || contains_ascii_ci(&s.signal_name, needle)
        || contains_ascii_ci(&s.unit, needle)
}

fn iov_event_visible(e: &IovEvent, needle: &str, proto: Option<IovProtocol>) -> bool {
    if let Some(pf) = proto
        && e.protocol != pf
    {
        return false;
    }
    if needle.is_empty() {
        return true;
    }
    contains_ascii_ci(e.protocol.label(), needle)
        || contains_ascii_ci(&e.source, needle)
        || contains_ascii_ci(&e.target, needle)
        || contains_ascii_ci(&e.operation, needle)
        || contains_ascii_ci(&e.detail, needle)
        || e.service_or_pgn.is_some_and(|v| {
            contains_ascii_ci(&format!("0x{v:x}"), needle)
                || contains_ascii_ci(&format!("{v:x}"), needle)
                || contains_ascii_ci(&v.to_string(), needle)
        })
        || number_matches(&e.frame_number.to_string(), needle)
        || (e.is_sensitive && contains_ascii_ci("敏感", needle))
}

fn dbc_series_geometry_key(selected_idx: usize, series: &DbcSignalSeries) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for value in [
        selected_idx as u64,
        std::ptr::from_ref(series) as usize as u64,
        series.points.len() as u64,
        series.sample_count,
        u64::from(series.can_id),
        u64::from(series.truncated),
        series.min_value.to_bits(),
        series.max_value.to_bits(),
        series.last_value.to_bits(),
    ] {
        mix_fingerprint(&mut h, value);
    }
    if let Some(first) = series.points.first() {
        mix_fingerprint(&mut h, u64::from(first.t_sec.to_bits()));
        mix_fingerprint(&mut h, first.value.to_bits());
        mix_fingerprint(&mut h, u64::from(first.frame_number));
    }
    if let Some(last) = series.points.last() {
        mix_fingerprint(&mut h, u64::from(last.t_sec.to_bits()));
        mix_fingerprint(&mut h, last.value.to_bits());
        mix_fingerprint(&mut h, u64::from(last.frame_number));
    }
    h
}

fn mix_fingerprint(hash: &mut u64, value: u64) {
    *hash ^= value;
    *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
}

fn ics_report_fingerprint(report: &IcsReport) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for value in [
        std::ptr::from_ref(report) as usize as u64,
        report.total_events,
        report.total_anomalies,
        u64::from(report.events_truncated),
        u64::from(report.anomalies_truncated),
        u64::from(report.devices_truncated),
        u64::from(report.scan_truncated),
        report.protocol_summaries.len() as u64,
        report.devices.len() as u64,
        report.events.len() as u64,
        report.anomalies.len() as u64,
        report.notes.len() as u64,
    ] {
        mix_fingerprint(&mut h, value);
    }
    h
}

fn iov_report_fingerprint(report: &IovReport) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for value in [
        std::ptr::from_ref(report) as usize as u64,
        report.total_can_frames,
        report.total_can_fd_frames,
        report.total_events,
        report.total_anomalies,
        u64::from(report.dbc_loaded),
        report.dbc_message_count as u64,
        report.dbc_signal_count as u64,
        u64::from(report.events_truncated),
        u64::from(report.anomalies_truncated),
        u64::from(report.can_ids_truncated),
        u64::from(report.dbc_series_truncated),
        u64::from(report.scan_truncated),
        report.protocol_summaries.len() as u64,
        report.can_ids.len() as u64,
        report.dbc_series.len() as u64,
        report.events.len() as u64,
        report.anomalies.len() as u64,
        report.notes.len() as u64,
    ] {
        mix_fingerprint(&mut h, value);
    }
    h
}

fn fmt_signal_val(v: f64) -> String {
    if !v.is_finite() {
        return format!("{v}");
    }
    let abs = v.abs();
    if abs >= 1e7 || (abs > 0.0 && abs < 1e-4) {
        format!("{v:.3e}")
    } else {
        format!("{v:.2}")
    }
}

pub fn show_ics_iov_view(
    ui: &mut Ui,
    t: &ThemeTokens,
    ics: &IcsReport,
    iov: &IovReport,
    scanning: bool,
    state: &mut IcsIovUiState,
) -> Option<IcsIovAction> {
    let mut action = None;

    card_frame(t).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("工控 / 车联网")
                    .size(16.0)
                    .strong()
                    .color(t.text_primary),
            );
            ui.separator();
            ui.selectable_value(
                &mut state.sub_tab,
                IcsIovSubTab::Ics,
                format!("工控 ICS/OT ({}/{})", ics.total_events, ics.total_anomalies),
            );
            ui.selectable_value(
                &mut state.sub_tab,
                IcsIovSubTab::Iov,
                format!(
                    "车联网 CAN/IoV ({} / {})",
                    iov.total_can_frames + iov.total_can_fd_frames,
                    iov.total_events
                ),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if scanning || state.dbc_loading {
                    ui.spinner();
                    ui.label(
                        RichText::new(if state.dbc_loading {
                            "DBC 重扫中..."
                        } else {
                            "后台分析中..."
                        })
                        .size(11.5)
                        .color(t.text_muted),
                    );
                }
            });
        });
    });

    ui.add_space(8.0);

    match state.sub_tab {
        IcsIovSubTab::Ics => {
            if let Some(a) = show_ics_subtab(ui, t, ics, scanning, state) {
                action = Some(a);
            }
        }
        IcsIovSubTab::Iov => {
            if let Some(a) = show_iov_subtab(ui, t, iov, scanning, state) {
                action = Some(a);
            }
        }
    }

    action
}

fn show_ics_subtab(
    ui: &mut Ui,
    t: &ThemeTokens,
    report: &IcsReport,
    scanning: bool,
    state: &mut IcsIovUiState,
) -> Option<IcsIovAction> {
    let mut action = None;

    // 报告切换后，若旧协议筛选不在新摘要中则自动清空，避免筛出空白结果。
    if let Some(pf) = state.ics_proto_filter
        && !report.protocol_summaries.iter().any(|s| s.protocol == pf)
    {
        state.ics_proto_filter = None;
    }

    ScrollArea::vertical()
        .id_salt("ics_iov_ics_scroll")
        .show(ui, |ui| {
            card_frame(t).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let write_total: u64 = report
                        .protocol_summaries
                        .iter()
                        .map(|s| s.write_or_control_count)
                        .sum();
                    let high_anoms = report
                        .anomalies
                        .iter()
                        .filter(|a| matches!(a.severity, Severity::High | Severity::Critical))
                        .count();
                    stat_pill(ui, t, "总事件数", report.total_events.to_string(), t.primary);
                    stat_pill(
                        ui,
                        t,
                        "写/控指令",
                        write_total.to_string(),
                        if write_total > 0 {
                            t.warn
                        } else {
                            t.text_muted
                        },
                    );
                    stat_pill(
                        ui,
                        t,
                        "高危异常",
                        high_anoms.to_string(),
                        if high_anoms > 0 { t.err } else { t.text_muted },
                    );
                    stat_pill(
                        ui,
                        t,
                        "设备数",
                        report.devices.len().to_string(),
                        t.text_primary,
                    );
                    for s in &report.protocol_summaries {
                        let active = state.ics_proto_filter == Some(s.protocol);
                        let label = format!("{} ({})", s.protocol.label(), s.event_count);
                        if toggle_badge(ui, t, &label, active) {
                            state.ics_proto_filter = if active { None } else { Some(s.protocol) };
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(
                                !scanning,
                                egui::Button::new(if scanning { "重扫中..." } else { "重扫" }),
                            )
                            .clicked()
                        {
                            action = Some(IcsIovAction::Rescan);
                        }
                        ui.add(
                            egui::TextEdit::singleline(&mut state.ics_search)
                                .hint_text("搜索设备 / 操作 / 详情 / 规则")
                                .desired_width(200.0),
                        );
                    });
                });
                if let Some((msg, is_err)) = &state.status_msg {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(clean(msg))
                            .size(12.0)
                            .color(if *is_err { t.err } else { t.ok }),
                    );
                }
                if report.events_truncated
                    || report.anomalies_truncated
                    || report.devices_truncated
                    || report.scan_truncated
                {
                    let mut parts = Vec::new();
                    if report.events_truncated {
                        parts.push("事件");
                    }
                    if report.anomalies_truncated {
                        parts.push("异常");
                    }
                    if report.devices_truncated {
                        parts.push("设备");
                    }
                    if report.scan_truncated {
                        parts.push("扫描字节");
                    }
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!(
                            "⚠ 工控分析结果已达上限截断：{}（请结合过滤与后续核查）",
                            parts.join("、")
                        ))
                        .size(11.5)
                        .color(t.warn),
                    );
                }
                for note in &report.notes {
                    ui.label(
                        RichText::new(format!("• {}", clean(note)))
                            .size(11.5)
                            .color(t.text_secondary),
                    );
                }
            });

            ui.add_space(8.0);
            let ics_search = &state.ics_search;
            let ics_proto = state.ics_proto_filter;
            let ics_cache = &mut state.ics_cache;
            ics_cache.ensure(ics_search, ics_proto, report);
            let anomaly_indices = &ics_cache.anomalies;
            let device_indices = &ics_cache.devices;
            let event_indices = &ics_cache.events;

            if report.total_anomalies > 0 || !report.anomalies.is_empty() {
                card_frame(t).show(ui, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "高危异常告警（展示 {} / 共 {}）",
                            anomaly_indices.len(),
                            report.total_anomalies
                        ))
                        .size(13.5)
                        .strong()
                        .color(if report.total_anomalies > 0 {
                            t.err
                        } else {
                            t.text_primary
                        }),
                    );
                    ui.add_space(4.0);
                    if anomaly_indices.is_empty() {
                        ui.label(
                            RichText::new("当前筛选条件下无匹配工控异常。")
                                .size(12.0)
                                .color(t.text_muted),
                        );
                    } else {
                        TableBuilder::new(ui)
                            .id_salt("ics_anomalies_table")
                            .striped(true)
                            .resizable(true)
                            .max_scroll_height(220.0)
                            .column(Column::initial(58.0))
                            .column(Column::initial(110.0))
                            .column(Column::initial(240.0).resizable(true))
                            .column(Column::initial(80.0))
                            .column(Column::initial(190.0).resizable(true))
                            .column(Column::initial(55.0))
                            .column(Column::remainder())
                            .header(22.0, |mut h| {
                                for title in [
                                    "严重度",
                                    "协议",
                                    "规则 / 标题",
                                    "ATT&CK",
                                    "源 → 目标:端口",
                                    "计数",
                                    "操作",
                                ] {
                                    h.col(|ui| {
                                        ui.strong(RichText::new(title).size(12.0));
                                    });
                                }
                            })
                            .body(|body| {
                                body.rows(22.0, anomaly_indices.len(), |mut row| {
                                    let a = &report.anomalies[anomaly_indices[row.index()]];
                                    row.col(|ui| {
                                        ui.label(severity_label(t, a.severity))
                                            .on_hover_text(format!(
                                                "{} | 规则 {}\n{}",
                                                clean(&a.attack_tactic),
                                                clean(&a.rule_id),
                                                clean(&a.detail)
                                            ));
                                    });
                                    row.col(|ui| {
                                        ui.label(RichText::new(a.protocol.label()).size(11.5));
                                    });
                                    row.col(|ui| {
                                        ui.label(
                                            RichText::new(clean(&a.title))
                                                .size(11.5)
                                                .color(t.text_primary),
                                        )
                                        .on_hover_text(clean(&a.detail));
                                    });
                                    row.col(|ui| {
                                        ui.monospace(clean(&a.attack_technique));
                                    });
                                    row.col(|ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "{} → {}:{}",
                                                clean(&a.src_ip),
                                                clean(&a.dst_ip),
                                                a.dst_port
                                            ))
                                            .size(11.5)
                                            .monospace(),
                                        );
                                    });
                                    row.col(|ui| {
                                        ui.label(a.count.to_string());
                                    });
                                    row.col(|ui| {
                                        ui.horizontal(|ui| {
                                            if ui
                                                .small_button(format!("跳帧 #{}", a.frame_number))
                                                .clicked()
                                            {
                                                action = Some(IcsIovAction::JumpPacket(
                                                    a.frame_number.saturating_sub(1),
                                                ));
                                            }
                                            if let Some(sid) = a.stream_id
                                                && ui.small_button("追踪流").clicked()
                                            {
                                                action = Some(IcsIovAction::FollowStream(sid));
                                            }
                                        });
                                    });
                                });
                            });
                    }
                });
                ui.add_space(8.0);
            }

            card_frame(t).show(ui, |ui| {
                let title = if report.devices_truncated {
                    format!(
                        "工控设备画像（展示 {}，仅保留前 {} 个设备，后续设备已截断）",
                        device_indices.len(),
                        report.devices.len()
                    )
                } else {
                    format!(
                        "工控设备画像（展示 {} / 共 {}）",
                        device_indices.len(),
                        report.devices.len()
                    )
                };
                ui.label(RichText::new(title).size(13.5).strong());
                ui.add_space(4.0);
                if device_indices.is_empty() {
                    ui.label(
                        RichText::new("当前筛选条件下无设备记录。")
                            .size(12.0)
                            .color(t.text_muted),
                    );
                } else {
                    TableBuilder::new(ui)
                        .id_salt("ics_devices_table")
                        .striped(true)
                        .resizable(true)
                        .max_scroll_height(200.0)
                        .column(Column::initial(130.0))
                        .column(Column::initial(95.0))
                        .column(Column::initial(175.0).resizable(true))
                        .column(Column::initial(105.0))
                        .column(Column::initial(65.0))
                        .column(Column::initial(65.0))
                        .column(Column::initial(65.0))
                        .column(Column::remainder())
                        .header(22.0, |mut h| {
                            for title in [
                                "IP",
                                "角色",
                                "涉及协议",
                                "端口",
                                "事件数",
                                "写/控数",
                                "异常数",
                                "操作",
                            ] {
                                h.col(|ui| {
                                    ui.strong(RichText::new(title).size(12.0));
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(22.0, device_indices.len(), |mut row| {
                                let d = &report.devices[device_indices[row.index()]];
                                row.col(|ui| {
                                    ui.monospace(clean(&d.ip));
                                });
                                row.col(|ui| {
                                    ui.label(RichText::new(clean(&d.role)).size(11.5));
                                });
                                row.col(|ui| {
                                    let protos: Vec<&str> =
                                        d.protocols.iter().map(|p| p.label()).collect();
                                    ui.label(RichText::new(protos.join(", ")).size(11.5));
                                });
                                row.col(|ui| {
                                    let ports: Vec<String> =
                                        d.ports.iter().map(u16::to_string).collect();
                                    ui.monospace(if ports.is_empty() {
                                        "-".to_string()
                                    } else {
                                        ports.join(", ")
                                    });
                                });
                                row.col(|ui| {
                                    ui.label(d.event_count.to_string());
                                });
                                row.col(|ui| {
                                    ui.label(
                                        RichText::new(d.write_or_control_count.to_string())
                                            .color(if d.write_or_control_count > 0 {
                                                t.warn
                                            } else {
                                                t.text_muted
                                            }),
                                    );
                                });
                                row.col(|ui| {
                                    ui.label(
                                        RichText::new(d.anomaly_count.to_string()).color(
                                            if d.anomaly_count > 0 {
                                                t.err
                                            } else {
                                                t.text_muted
                                            },
                                        ),
                                    );
                                });
                                row.col(|ui| {
                                    if ui.small_button("过滤 IP").clicked() {
                                        let field = match d.ip.parse::<std::net::IpAddr>() {
                                            Ok(std::net::IpAddr::V6(_)) => "ipv6.addr",
                                            _ => "ip.addr",
                                        };
                                        action = Some(IcsIovAction::ApplyFilter(format!(
                                            "{field} == {}",
                                            d.ip
                                        )));
                                    }
                                });
                            });
                        });
                }
            });

            ui.add_space(8.0);

            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "工控协议事件（展示 {} / 记录 {} / 总计 {}）",
                        event_indices.len(),
                        report.events.len(),
                        report.total_events
                    ))
                    .size(13.5)
                    .strong(),
                );
                ui.add_space(4.0);
                if event_indices.is_empty() {
                    ui.label(
                        RichText::new(if report.total_events == 0 {
                            "当前抓包未识别到工控/OT 协议流量（Modbus/S7comm/IEC-104/DNP3/EtherNet-IP/BACnet/OPC UA）。"
                        } else {
                            "当前筛选条件下无匹配工控事件。"
                        })
                        .size(12.0)
                        .color(t.text_muted),
                    );
                } else {
                    TableBuilder::new(ui)
                        .id_salt("ics_events_table")
                        .striped(true)
                        .resizable(true)
                        .max_scroll_height(360.0)
                        .column(Column::initial(78.0))
                        .column(Column::initial(115.0))
                        .column(Column::initial(205.0).resizable(true))
                        .column(Column::initial(125.0))
                        .column(Column::initial(72.0))
                        .column(Column::initial(90.0))
                        .column(Column::initial(60.0))
                        .column(Column::remainder())
                        .header(22.0, |mut h| {
                            for title in [
                                "帧号",
                                "协议",
                                "源 → 目标",
                                "操作",
                                "功能码",
                                "单元/地址",
                                "写/控",
                                "详情",
                            ] {
                                h.col(|ui| {
                                    ui.strong(RichText::new(title).size(12.0));
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(22.0, event_indices.len(), |mut row| {
                                let e = &report.events[event_indices[row.index()]];
                                row.col(|ui| {
                                    if ui.small_button(format!("#{}", e.frame_number)).clicked() {
                                        action = Some(IcsIovAction::JumpPacket(
                                            e.frame_number.saturating_sub(1),
                                        ));
                                    }
                                });
                                row.col(|ui| {
                                    ui.label(RichText::new(e.protocol.label()).size(11.5));
                                });
                                row.col(|ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "{}:{} → {}:{}",
                                            clean(&e.src_ip),
                                            e.src_port,
                                            clean(&e.dst_ip),
                                            e.dst_port
                                        ))
                                        .size(11.5)
                                        .monospace(),
                                    );
                                });
                                row.col(|ui| {
                                    ui.label(RichText::new(clean(&e.operation)).size(11.5));
                                });
                                row.col(|ui| {
                                    let fc = e
                                        .function_code
                                        .map(|v| format!("0x{v:02x}"))
                                        .unwrap_or_else(|| "-".to_string());
                                    ui.monospace(fc);
                                });
                                row.col(|ui| {
                                    let addr = e
                                        .unit_or_addr
                                        .as_deref()
                                        .map(clean)
                                        .unwrap_or_else(|| "-".to_string());
                                    ui.monospace(addr);
                                });
                                row.col(|ui| {
                                    if e.is_control_or_write {
                                        ui.label(
                                            RichText::new("写/控")
                                                .size(11.5)
                                                .strong()
                                                .color(t.warn),
                                        );
                                    } else {
                                        ui.label(RichText::new("-").color(t.text_muted));
                                    }
                                });
                                row.col(|ui| {
                                    ui.label(RichText::new(clean(&e.detail)).size(11.5))
                                        .on_hover_text(clean(&e.detail));
                                });
                            });
                        });
                }
            });
        });

    action
}

const IOV_FILTER_BADGES: [(IovProtocol, &str); 9] = [
    (IovProtocol::Can, "CAN"),
    (IovProtocol::CanFd, "CAN-FD"),
    (IovProtocol::IsoTp, "ISO-TP"),
    (IovProtocol::Uds, "UDS"),
    (IovProtocol::ObdIi, "OBD-II"),
    (IovProtocol::DoIp, "DoIP"),
    (IovProtocol::SomeIp, "SOME-IP"),
    (IovProtocol::SomeIpSd, "SOME/IP-SD"),
    (IovProtocol::J1939, "J1939"),
];

fn fmt_interval(value: Option<f64>) -> String {
    value
        .map(|v| format!("{v:.2}"))
        .unwrap_or_else(|| "-".to_string())
}

fn show_iov_subtab(
    ui: &mut Ui,
    t: &ThemeTokens,
    report: &IovReport,
    scanning: bool,
    state: &mut IcsIovUiState,
) -> Option<IcsIovAction> {
    let mut action = None;

    ScrollArea::vertical()
        .id_salt("ics_iov_iov_scroll")
        .show(ui, |ui| {
            card_frame(t).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let high_anoms = report
                        .anomalies
                        .iter()
                        .filter(|a| matches!(a.severity, Severity::High | Severity::Critical))
                        .count();
                    stat_pill(
                        ui,
                        t,
                        "CAN 帧数",
                        report.total_can_frames.to_string(),
                        t.primary,
                    );
                    stat_pill(
                        ui,
                        t,
                        "CAN-FD 帧数",
                        report.total_can_fd_frames.to_string(),
                        t.primary,
                    );
                    stat_pill(
                        ui,
                        t,
                        "协议事件数",
                        report.total_events.to_string(),
                        t.text_primary,
                    );
                    stat_pill(
                        ui,
                        t,
                        "高危异常数",
                        high_anoms.to_string(),
                        if high_anoms > 0 { t.err } else { t.text_muted },
                    );
                    stat_pill(
                        ui,
                        t,
                        "DBC 消息/信号",
                        format!("{} / {}", report.dbc_message_count, report.dbc_signal_count),
                        if report.dbc_loaded {
                            t.ok
                        } else {
                            t.text_muted
                        },
                    );
                });
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            !state.dbc_loading,
                            egui::Button::new(if state.dbc_loading {
                                "加载中..."
                            } else {
                                "加载 .dbc"
                            }),
                        )
                        .clicked()
                    {
                        action = Some(IcsIovAction::LoadDbc);
                    }
                    if let Some(path) = &state.dbc_path {
                        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("dbc");
                        ui.label(
                            RichText::new(format!("DBC: {}", clean(fname)))
                                .size(11.5)
                                .color(t.ok),
                        )
                        .on_hover_text(clean(&path.display().to_string()));
                        if ui
                            .add_enabled(!state.dbc_loading, egui::Button::new("清除 .dbc"))
                            .clicked()
                        {
                            action = Some(IcsIovAction::ClearDbc);
                        }
                    }
                    ui.separator();
                    for (proto, label) in IOV_FILTER_BADGES {
                        let active = state.iov_proto_filter == Some(proto);
                        if toggle_badge(ui, t, label, active) {
                            state.iov_proto_filter = if active { None } else { Some(proto) };
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(
                                !scanning && !state.dbc_loading,
                                egui::Button::new(if scanning { "重扫中..." } else { "重扫" }),
                            )
                            .clicked()
                        {
                            action = Some(IcsIovAction::Rescan);
                        }
                        ui.add(
                            egui::TextEdit::singleline(&mut state.iov_search)
                                .hint_text("搜索协议 / CAN ID / 详情")
                                .desired_width(190.0),
                        );
                    });
                });
                if let Some((msg, is_err)) = &state.status_msg {
                    ui.add_space(4.0);
                    ui.label(RichText::new(clean(msg)).size(12.0).color(if *is_err {
                        t.err
                    } else {
                        t.ok
                    }));
                }
                let mut trunc_parts = Vec::new();
                if report.events_truncated {
                    trunc_parts.push("事件");
                }
                if report.anomalies_truncated {
                    trunc_parts.push("异常");
                }
                if report.can_ids_truncated {
                    trunc_parts.push("CAN ID");
                }
                if report.dbc_series_truncated {
                    trunc_parts.push("DBC 波形");
                }
                if report.dbc_series.iter().any(|s| s.truncated) {
                    trunc_parts.push("DBC 单路采样");
                }
                if report.scan_truncated {
                    trunc_parts.push("扫描字节");
                }
                if !trunc_parts.is_empty() {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!(
                            "⚠ 车联网分析结果已达上限截断：{}（请结合过滤与后续核查）",
                            trunc_parts.join("、")
                        ))
                        .size(11.5)
                        .color(t.warn),
                    );
                }
                for note in &report.notes {
                    ui.label(
                        RichText::new(format!("• {}", clean(note)))
                            .size(11.5)
                            .color(t.text_secondary),
                    );
                }
            });

            let iov_search = &state.iov_search;
            let iov_proto = state.iov_proto_filter;
            let iov_cache = &mut state.iov_cache;
            iov_cache.ensure(iov_search, iov_proto, report);
            let anomaly_indices = &iov_cache.anomalies;
            let can_id_indices = &iov_cache.can_ids;
            let dbc_series_indices = &iov_cache.dbc_series;
            let event_indices = &iov_cache.events;

            if !report.dbc_series.is_empty() {
                ui.add_space(8.0);
                if let Some(a) = show_dbc_waveform_card(
                    ui,
                    t,
                    report,
                    dbc_series_indices,
                    &mut state.selected_dbc_series,
                    &mut state.dbc_wave_cache,
                ) {
                    action = Some(a);
                }
            } else if !report.dbc_loaded
                && (report.total_can_frames > 0 || report.total_can_fd_frames > 0)
            {
                ui.add_space(8.0);
                card_frame(t).show(ui, |ui| {
                    ui.label(
                        RichText::new("点击上方“加载 .dbc”可解码 CAN 信号物理值并渲染离线波形")
                            .size(12.0)
                            .color(t.text_muted),
                    );
                });
            } else if report.dbc_loaded {
                ui.add_space(8.0);
                card_frame(t).show(ui, |ui| {
                    ui.label(
                        RichText::new("已加载 DBC，但当前抓包未匹配到可解码的 CAN 信号采样。")
                            .size(12.0)
                            .color(t.text_muted),
                    );
                });
            }

            if report.total_anomalies > 0 || !report.anomalies.is_empty() {
                ui.add_space(8.0);
                card_frame(t).show(ui, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "车联网异常告警（展示 {} / 共 {}）",
                            anomaly_indices.len(),
                            report.total_anomalies
                        ))
                        .size(13.5)
                        .strong()
                        .color(if report.total_anomalies > 0 {
                            t.err
                        } else {
                            t.text_primary
                        }),
                    );
                    ui.add_space(4.0);
                    if anomaly_indices.is_empty() {
                        ui.label(
                            RichText::new("当前筛选条件下无匹配车联网异常。")
                                .size(12.0)
                                .color(t.text_muted),
                        );
                    } else {
                        TableBuilder::new(ui)
                            .id_salt("iov_anomalies_table")
                            .striped(true)
                            .resizable(true)
                            .max_scroll_height(220.0)
                            .column(Column::initial(58.0))
                            .column(Column::initial(120.0))
                            .column(Column::initial(240.0).resizable(true))
                            .column(Column::initial(80.0))
                            .column(Column::initial(190.0).resizable(true))
                            .column(Column::initial(55.0))
                            .column(Column::remainder())
                            .header(22.0, |mut h| {
                                for title in [
                                    "严重度",
                                    "协议",
                                    "规则 / 标题",
                                    "ATT&CK",
                                    "源 → 目标",
                                    "计数",
                                    "操作",
                                ] {
                                    h.col(|ui| {
                                        ui.strong(RichText::new(title).size(12.0));
                                    });
                                }
                            })
                            .body(|body| {
                                body.rows(22.0, anomaly_indices.len(), |mut row| {
                                    let a = &report.anomalies[anomaly_indices[row.index()]];
                                    row.col(|ui| {
                                        ui.label(severity_label(t, a.severity)).on_hover_text(
                                            format!(
                                                "{} | 规则 {}\n{}",
                                                clean(&a.attack_tactic),
                                                clean(&a.rule_id),
                                                clean(&a.detail)
                                            ),
                                        );
                                    });
                                    row.col(|ui| {
                                        ui.label(RichText::new(a.protocol.label()).size(11.5));
                                    });
                                    row.col(|ui| {
                                        ui.label(
                                            RichText::new(clean(&a.title))
                                                .size(11.5)
                                                .color(t.text_primary),
                                        )
                                        .on_hover_text(clean(&a.detail));
                                    });
                                    row.col(|ui| {
                                        ui.monospace(clean(&a.attack_technique));
                                    });
                                    row.col(|ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "{} → {}",
                                                clean(&a.source),
                                                clean(&a.target)
                                            ))
                                            .size(11.5)
                                            .monospace(),
                                        );
                                    });
                                    row.col(|ui| {
                                        ui.label(a.count.to_string());
                                    });
                                    row.col(|ui| {
                                        if ui
                                            .small_button(format!("跳帧 #{}", a.frame_number))
                                            .clicked()
                                        {
                                            action = Some(IcsIovAction::JumpPacket(
                                                a.frame_number.saturating_sub(1),
                                            ));
                                        }
                                    });
                                });
                            });
                    }
                });
            }

            ui.add_space(8.0);
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "CAN ID 周期与总线统计（展示 {} / 共 {}）",
                        can_id_indices.len(),
                        report.can_ids.len()
                    ))
                    .size(13.5)
                    .strong(),
                );
                ui.add_space(4.0);
                if can_id_indices.is_empty() {
                    ui.label(
                        RichText::new(if report.can_ids.is_empty() {
                            "未检测到 CAN / CAN-FD 帧。"
                        } else {
                            "当前筛选条件下无匹配 CAN ID。"
                        })
                        .size(12.0)
                        .color(t.text_muted),
                    );
                } else {
                    TableBuilder::new(ui)
                        .id_salt("iov_can_ids_table")
                        .striped(true)
                        .resizable(true)
                        .max_scroll_height(240.0)
                        .column(Column::initial(105.0))
                        .column(Column::initial(82.0))
                        .column(Column::initial(150.0).resizable(true))
                        .column(Column::initial(60.0))
                        .column(Column::initial(65.0))
                        .column(Column::initial(72.0))
                        .column(Column::initial(78.0))
                        .column(Column::initial(72.0))
                        .column(Column::remainder())
                        .header(22.0, |mut h| {
                            for title in [
                                "CAN ID",
                                "类型",
                                "DBC 消息名",
                                "帧数",
                                "DLC 范围",
                                "最小 (ms)",
                                "中位 (ms)",
                                "最大 (ms)",
                                "操作",
                            ] {
                                h.col(|ui| {
                                    ui.strong(RichText::new(title).size(12.0));
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(22.0, can_id_indices.len(), |mut row| {
                                let c = &report.can_ids[can_id_indices[row.index()]];
                                row.col(|ui| {
                                    ui.monospace(format!("0x{:X}", c.can_id));
                                });
                                row.col(|ui| {
                                    let base = if c.is_extended { "扩展" } else { "标准" };
                                    let label = if c.is_fd {
                                        format!("{base}/FD")
                                    } else {
                                        base.to_string()
                                    };
                                    ui.label(RichText::new(label).size(11.5).color(if c.is_fd {
                                        t.primary
                                    } else {
                                        t.text_secondary
                                    }));
                                });
                                row.col(|ui| {
                                    let msg = c
                                        .dbc_message
                                        .as_deref()
                                        .map(clean)
                                        .unwrap_or_else(|| "-".to_string());
                                    ui.label(RichText::new(msg).size(11.5));
                                });
                                row.col(|ui| {
                                    ui.label(c.frame_count.to_string());
                                });
                                row.col(|ui| {
                                    ui.monospace(format!("{}..{}", c.min_dlc, c.max_dlc));
                                });
                                row.col(|ui| {
                                    ui.monospace(fmt_interval(c.min_interval_ms));
                                });
                                row.col(|ui| {
                                    ui.monospace(fmt_interval(c.median_interval_ms));
                                });
                                row.col(|ui| {
                                    ui.monospace(fmt_interval(c.max_interval_ms));
                                });
                                row.col(|ui| {
                                    if ui.small_button("过滤 CAN ID").clicked() {
                                        action = Some(IcsIovAction::ApplyFilter(format!(
                                            "can.id == 0x{:x}",
                                            c.can_id
                                        )));
                                    }
                                });
                            });
                        });
                }
            });

            ui.add_space(8.0);
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "车联网协议事件（展示 {} / 记录 {} / 总计 {}）",
                        event_indices.len(),
                        report.events.len(),
                        report.total_events
                    ))
                    .size(13.5)
                    .strong(),
                );
                ui.add_space(4.0);
                if event_indices.is_empty() {
                    ui.label(
                        RichText::new(if report.total_events == 0 {
                            "当前抓包未识别到车联网协议事件（CAN/UDS/OBD-II/DoIP/SOME-IP/J1939）。"
                        } else {
                            "当前筛选条件下无匹配车联网事件。"
                        })
                        .size(12.0)
                        .color(t.text_muted),
                    );
                } else {
                    TableBuilder::new(ui)
                        .id_salt("iov_events_table")
                        .striped(true)
                        .resizable(true)
                        .max_scroll_height(360.0)
                        .column(Column::initial(78.0))
                        .column(Column::initial(125.0))
                        .column(Column::initial(195.0).resizable(true))
                        .column(Column::initial(125.0))
                        .column(Column::initial(80.0))
                        .column(Column::initial(58.0))
                        .column(Column::remainder())
                        .header(22.0, |mut h| {
                            for title in [
                                "帧号",
                                "协议",
                                "源 → 目标",
                                "操作",
                                "SID/PGN",
                                "敏感",
                                "详情",
                            ] {
                                h.col(|ui| {
                                    ui.strong(RichText::new(title).size(12.0));
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(22.0, event_indices.len(), |mut row| {
                                let e = &report.events[event_indices[row.index()]];
                                row.col(|ui| {
                                    if ui.small_button(format!("#{}", e.frame_number)).clicked() {
                                        action = Some(IcsIovAction::JumpPacket(
                                            e.frame_number.saturating_sub(1),
                                        ));
                                    }
                                });
                                row.col(|ui| {
                                    ui.label(RichText::new(e.protocol.label()).size(11.5));
                                });
                                row.col(|ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "{} → {}",
                                            clean(&e.source),
                                            clean(&e.target)
                                        ))
                                        .size(11.5)
                                        .monospace(),
                                    );
                                });
                                row.col(|ui| {
                                    ui.label(RichText::new(clean(&e.operation)).size(11.5));
                                });
                                row.col(|ui| {
                                    let sid = e
                                        .service_or_pgn
                                        .map(|v| format!("0x{v:x}"))
                                        .unwrap_or_else(|| "-".to_string());
                                    ui.monospace(sid);
                                });
                                row.col(|ui| {
                                    if e.is_sensitive {
                                        ui.label(
                                            RichText::new("敏感").size(11.5).strong().color(t.warn),
                                        );
                                    } else {
                                        ui.label(RichText::new("-").color(t.text_muted));
                                    }
                                });
                                row.col(|ui| {
                                    ui.label(RichText::new(clean(&e.detail)).size(11.5))
                                        .on_hover_text(clean(&e.detail));
                                });
                            });
                        });
                }
            });
        });

    action
}

fn show_dbc_waveform_card(
    ui: &mut Ui,
    t: &ThemeTokens,
    report: &IovReport,
    series_indices: &[usize],
    selected_dbc_series: &mut Option<usize>,
    cache: &mut DbcWaveformCache,
) -> Option<IcsIovAction> {
    let mut action = None;
    let series = &report.dbc_series;
    if series.is_empty() {
        return None;
    }
    cache.ensure_labels(report, iov_report_fingerprint(report));

    if series_indices.is_empty() {
        card_frame(t).show(ui, |ui| {
            ui.label(
                RichText::new(format!("离线 DBC 信号波形（共 {} 路信号）", series.len()))
                    .size(13.5)
                    .strong(),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new("当前筛选条件下无匹配 DBC 信号。")
                    .size(12.0)
                    .color(t.text_muted),
            );
        });
        return None;
    }

    let selected_idx = match *selected_dbc_series {
        Some(idx) if series_indices.binary_search(&idx).is_ok() => idx,
        _ => {
            let first = series_indices[0];
            *selected_dbc_series = Some(first);
            first
        }
    };

    card_frame(t).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!(
                    "离线 DBC 信号波形（展示 {} / 共 {} 路信号{}）",
                    series_indices.len(),
                    series.len(),
                    if report.dbc_series_truncated {
                        "，已达上限截断"
                    } else {
                        ""
                    }
                ))
                .size(13.5)
                .strong(),
            );
            ui.label(
                RichText::new("点击波形采样点可跳转对应帧")
                    .size(11.5)
                    .color(t.text_muted),
            );
        });
        ui.add_space(6.0);
        ui.horizontal_top(|ui| {
            let list_w = (ui.available_width() * 0.36).clamp(240.0, 340.0);
            ui.allocate_ui_with_layout(
                vec2(list_w, 212.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    const ROW_H: f32 = 34.0;
                    ScrollArea::vertical()
                        .id_salt("dbc_series_list_scroll")
                        .max_height(204.0)
                        .show_rows(ui, ROW_H, series_indices.len(), |ui, row_range| {
                            for row in row_range {
                                let idx = series_indices[row];
                                let selected = idx == selected_idx;
                                let label = cache
                                    .labels
                                    .get(idx)
                                    .map(|l| l.list_text.as_str())
                                    .unwrap_or("");
                                if ui
                                    .selectable_label(selected, RichText::new(label).size(10.8))
                                    .clicked()
                                {
                                    *selected_dbc_series = Some(idx);
                                }
                            }
                        });
                },
            );
            ui.separator();
            ui.vertical(|ui| {
                let cur = &series[selected_idx];
                if let Some(label) = cache.labels.get(selected_idx) {
                    ui.label(
                        RichText::new(&label.title)
                            .size(11.5)
                            .strong()
                            .color(t.text_primary),
                    );
                    if let Some(note) = &label.trunc_note {
                        ui.label(RichText::new(note).size(11.0).color(t.warn));
                    }
                } else {
                    ui.label(
                        RichText::new(format!(
                            "0x{:X} · {}.{}",
                            cur.can_id,
                            clean(&cur.message_name),
                            clean(&cur.signal_name)
                        ))
                        .size(11.5)
                        .strong()
                        .color(t.text_primary),
                    );
                }
                ui.add_space(2.0);
                let canvas_w = ui.available_width().max(240.0);
                if let Some(a) =
                    paint_dbc_waveform(ui, t, cur, selected_idx, &mut *cache, canvas_w, 190.0)
                {
                    action = Some(a);
                }
            });
        });
    });

    action
}

#[cfg(test)]
fn dbc_time_bounds(points: &[&DbcSignalPoint]) -> (f32, f32) {
    let mut t_min = f32::INFINITY;
    let mut t_max = f32::NEG_INFINITY;
    for p in points {
        if p.t_sec.is_finite() {
            t_min = t_min.min(p.t_sec);
            t_max = t_max.max(p.t_sec);
        }
    }
    if t_min.is_finite() && t_max.is_finite() {
        (t_min, t_max)
    } else {
        (0.0, 0.0)
    }
}

fn map_time_normalized(t_sec: f32, t_min: f32, t_max: f32) -> f32 {
    let span = t_max as f64 - t_min as f64;
    if !span.is_finite() || span.abs() < 1e-6 {
        return 0.5;
    }
    let nx = ((t_sec as f64 - t_min as f64) / span).clamp(0.0, 1.0);
    if nx.is_finite() { nx as f32 } else { 0.5 }
}

fn normalize_value_bounds(raw_min: f64, raw_max: f64) -> (f64, f64, f64) {
    let raw_scale = raw_min.abs().max(raw_max.abs());
    let scale = if raw_scale.is_finite() && raw_scale > 0.0 {
        raw_scale
    } else {
        1.0
    };
    let lo = if raw_min.is_finite() {
        raw_min / scale
    } else {
        0.0
    };
    let hi = if raw_max.is_finite() {
        raw_max / scale
    } else {
        0.0
    };
    let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
    let span = hi - lo;
    let (vmin, vmax) = if !span.is_finite() || span.abs() < 1e-9 {
        (lo - 1.0, hi + 1.0)
    } else {
        (lo - span * 0.08, hi + span * 0.08)
    };
    let vspan = {
        let s = vmax - vmin;
        if s.is_finite() && s > 0.0 { s } else { 1.0 }
    };
    (scale, vmin, vspan)
}

fn map_value_normalized_scaled(value: f64, scale: f64, vmin: f64, vspan: f64) -> f32 {
    let v = if value.is_finite() {
        value / scale
    } else {
        0.0
    };
    let ny = ((v - vmin) / vspan).clamp(0.0, 1.0);
    if ny.is_finite() { ny as f32 } else { 0.0 }
}

#[cfg(test)]
fn map_value_normalized(value: f64, raw_min: f64, raw_max: f64) -> f32 {
    let (scale, vmin, vspan) = normalize_value_bounds(raw_min, raw_max);
    map_value_normalized_scaled(value, scale, vmin, vspan)
}

fn paint_dbc_waveform(
    ui: &mut Ui,
    t: &ThemeTokens,
    series: &DbcSignalSeries,
    selected_idx: usize,
    cache: &mut DbcWaveformCache,
    width: f32,
    height: f32,
) -> Option<IcsIovAction> {
    let mut action = None;
    let desired = vec2(width.max(240.0), height.max(180.0));
    let (rect, response) = ui.allocate_exact_size(desired, egui::Sense::click());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(6), t.bg_elevated);
    painter.rect_stroke(
        rect,
        CornerRadius::same(6),
        Stroke::new(1.0, t.border),
        egui::StrokeKind::Inside,
    );

    cache.ensure_geometry(selected_idx, series);
    let points = &cache.points;
    if points.is_empty() {
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "无采样点",
            FontId::proportional(12.0),
            t.text_muted,
        );
        return None;
    }

    let pad_l = 56.0;
    let pad_r = 14.0;
    let pad_t = 14.0;
    let pad_b = 24.0;
    let plot = Rect::from_min_max(
        pos2(rect.left() + pad_l, rect.top() + pad_t),
        pos2(
            (rect.right() - pad_r).max(rect.left() + pad_l + 20.0),
            (rect.bottom() - pad_b).max(rect.top() + pad_t + 20.0),
        ),
    );

    let raw_min = cache.raw_min;
    let raw_max = cache.raw_max;
    let t_min = cache.t_min;
    let t_max = cache.t_max;
    let degenerate_t = (t_max as f64 - t_min as f64).abs() < 1e-6;

    // 4 faint horizontal grid lines.
    let grid_color = Color32::from_rgba_unmultiplied(t.border.r(), t.border.g(), t.border.b(), 150);
    for frac in [0.0_f32, 1.0 / 3.0, 2.0 / 3.0, 1.0] {
        let y = plot.bottom() - frac * plot.height();
        painter.line_segment(
            [pos2(plot.left(), y), pos2(plot.right(), y)],
            Stroke::new(1.0, grid_color),
        );
    }

    let font_small = FontId::monospace(10.0);
    let mid_value = f64::midpoint(raw_min, raw_max);
    painter.text(
        pos2(plot.left() - 6.0, plot.top()),
        Align2::RIGHT_TOP,
        fmt_signal_val(raw_max),
        font_small.clone(),
        t.text_muted,
    );
    painter.text(
        pos2(plot.left() - 6.0, plot.center().y),
        Align2::RIGHT_CENTER,
        fmt_signal_val(mid_value),
        font_small.clone(),
        t.text_muted,
    );
    painter.text(
        pos2(plot.left() - 6.0, plot.bottom()),
        Align2::RIGHT_BOTTOM,
        fmt_signal_val(raw_min),
        font_small.clone(),
        t.text_muted,
    );
    painter.text(
        pos2(plot.left(), rect.bottom() - 11.0),
        Align2::LEFT_CENTER,
        format!("{t_min:.2}s"),
        font_small.clone(),
        t.text_muted,
    );
    painter.text(
        pos2(plot.right(), rect.bottom() - 11.0),
        Align2::RIGHT_CENTER,
        format!("{t_max:.2}s"),
        font_small,
        t.text_muted,
    );

    let map_pt = |p: &WavePoint| -> Pos2 {
        let x = if degenerate_t {
            plot.center().x
        } else {
            plot.left() + p.nx.clamp(0.0, 1.0) * plot.width()
        };
        pos2(x, plot.bottom() - p.ny.clamp(0.0, 1.0) * plot.height())
    };

    if points.len() >= 2 {
        let mut prev: Option<Pos2> = None;
        for p in points {
            let sp = map_pt(p);
            if let Some(prev) = prev {
                painter.line_segment([prev, sp], Stroke::new(2.0, t.primary));
            }
            prev = Some(sp);
        }
    }
    for p in points {
        painter.circle_filled(map_pt(p), 2.4, t.primary);
    }

    let hover_pos = response.hover_pos();
    let mut nearest: Option<(usize, f32, Pos2)> = None;
    if let Some(pos) = hover_pos
        && plot.expand(6.0).contains(pos)
    {
        for (idx, p) in points.iter().enumerate() {
            let sp = map_pt(p);
            let dist = (sp - pos).length();
            if nearest.is_none_or(|(_, best, _)| dist < best) {
                nearest = Some((idx, dist, sp));
            }
        }
    }

    if let Some((idx, _, sp)) = nearest {
        let pt = &points[idx];
        painter.line_segment(
            [pos2(sp.x, plot.top()), pos2(sp.x, plot.bottom())],
            Stroke::new(1.0, t.primary.linear_multiply(0.75)),
        );
        painter.circle_filled(sp, 4.6, t.warn);

        let unit = cache
            .labels
            .get(selected_idx)
            .map(|l| l.unit_clean.as_str())
            .unwrap_or("");
        let line1 = format!("t = {:.3}s", pt.t_sec);
        let line2 = if unit.is_empty() {
            fmt_signal_val(pt.value)
        } else {
            format!("{} {}", fmt_signal_val(pt.value), unit)
        };
        let line3 = format!("帧 #{}", pt.frame_number);
        let lines = [line1, line2, line3];
        let bubble_w = 162.0_f32;
        let bubble_h = 56.0_f32;
        let bx = (sp.x + 10.0).clamp(
            rect.left() + 4.0,
            (rect.right() - bubble_w - 4.0).max(rect.left() + 4.0),
        );
        let by = (sp.y - bubble_h - 8.0).clamp(
            rect.top() + 4.0,
            (rect.bottom() - bubble_h - 4.0).max(rect.top() + 4.0),
        );
        let bubble_rect = Rect::from_min_size(pos2(bx, by), vec2(bubble_w, bubble_h));
        painter.rect_filled(bubble_rect, CornerRadius::same(4), t.bg_panel);
        painter.rect_stroke(
            bubble_rect,
            CornerRadius::same(4),
            Stroke::new(1.0, t.border_strong),
            egui::StrokeKind::Inside,
        );
        for (line_idx, line) in lines.iter().enumerate() {
            painter.text(
                pos2(
                    bubble_rect.left() + 7.0,
                    bubble_rect.top() + 5.0 + line_idx as f32 * 15.5,
                ),
                Align2::LEFT_TOP,
                line.as_str(),
                FontId::monospace(10.5),
                if line_idx == 1 {
                    t.primary
                } else {
                    t.text_primary
                },
            );
        }
    }

    if response.clicked()
        && let Some(pos) = response.interact_pointer_pos().or(hover_pos)
    {
        let clicked = points
            .iter()
            .enumerate()
            .map(|(idx, p)| (idx, (map_pt(p) - pos).length()))
            .min_by(|a, b| a.1.total_cmp(&b.1));
        if let Some((idx, dist)) = clicked
            && dist <= 36.0
        {
            action = Some(IcsIovAction::JumpPacket(
                points[idx].frame_number.saturating_sub(1),
            ));
        }
    }

    action
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_unit(v: f32) {
        assert!(v.is_finite(), "coordinate must be finite: {v}");
        assert!(
            (0.0..=1.0).contains(&v),
            "coordinate must stay within [0, 1]: {v}"
        );
    }

    #[test]
    fn waveform_negative_timestamp_mapping_is_linear_and_centers_degenerate() {
        let points = [
            DbcSignalPoint {
                t_sec: -5.0,
                value: 1.0,
                frame_number: 1,
            },
            DbcSignalPoint {
                t_sec: -3.0,
                value: 2.0,
                frame_number: 2,
            },
            DbcSignalPoint {
                t_sec: -1.0,
                value: 3.0,
                frame_number: 3,
            },
        ];
        let refs: Vec<&DbcSignalPoint> = points.iter().collect();
        let (t_min, t_max) = dbc_time_bounds(&refs);
        assert_eq!((t_min, t_max), (-5.0, -1.0));
        assert_eq!(map_time_normalized(-5.0, t_min, t_max), 0.0);
        assert_eq!(map_time_normalized(-3.0, t_min, t_max), 0.5);
        assert_eq!(map_time_normalized(-1.0, t_min, t_max), 1.0);
        assert_unit(map_time_normalized(-5.0, t_min, t_max));
        assert_unit(map_time_normalized(-3.0, t_min, t_max));
        assert_unit(map_time_normalized(-1.0, t_min, t_max));
        // Out-of-range timestamps remain clamped to the plot area.
        assert_unit(map_time_normalized(-9.0, t_min, t_max));
        assert_unit(map_time_normalized(4.0, t_min, t_max));

        // Single-point / identical timestamps center the point at 0.5.
        assert_eq!(map_time_normalized(-2.0, -2.0, -2.0), 0.5);
        let single = [DbcSignalPoint {
            t_sec: -7.5,
            value: 0.0,
            frame_number: 1,
        }];
        let single_refs = [&single[0]];
        let (sm, sx) = dbc_time_bounds(&single_refs);
        assert_eq!((sm, sx), (-7.5, -7.5));
        assert_eq!(map_time_normalized(-7.5, sm, sx), 0.5);
    }

    #[test]
    fn waveform_extreme_values_stay_finite_and_normalized() {
        let bounds = [
            (-1e308_f64, 1e308_f64),
            (f64::MAX, f64::MAX),
            (-f64::MAX, -f64::MAX),
            (-f64::MAX, f64::MAX),
            (-1e308_f64, 1e308_f64),
        ];
        for (raw_min, raw_max) in bounds {
            let (scale, vmin, vspan) = normalize_value_bounds(raw_min, raw_max);
            assert!(scale.is_finite() && scale > 0.0);
            assert!(vmin.is_finite());
            assert!(vspan.is_finite() && vspan > 0.0);
            for value in [raw_min, raw_max, 0.0, 1e308, -1e308, f64::MAX, -f64::MAX] {
                let ny = map_value_normalized(value, raw_min, raw_max);
                assert_unit(ny);
            }
        }
    }

    #[test]
    fn fmt_signal_val_keeps_extreme_and_tiny_values_compact() {
        let max_txt = fmt_signal_val(f64::MAX);
        assert!(
            max_txt.contains('e'),
            "expected scientific notation: {max_txt}"
        );
        assert!(max_txt.len() < 20, "label should stay compact: {max_txt}");

        let neg_txt = fmt_signal_val(-1e308);
        assert!(
            neg_txt.contains('e'),
            "expected scientific notation: {neg_txt}"
        );
        assert!(neg_txt.len() < 20, "label should stay compact: {neg_txt}");

        let tiny_txt = fmt_signal_val(1e-5);
        assert!(
            tiny_txt.contains('e'),
            "expected scientific notation: {tiny_txt}"
        );
        assert!(tiny_txt.len() < 20);

        assert_eq!(fmt_signal_val(0.0), "0.00");
        assert_eq!(fmt_signal_val(12.345), "12.35");
        assert_eq!(fmt_signal_val(f64::NAN), "NaN");
    }

    #[test]
    fn iov_filter_badges_cover_all_protocol_variants() {
        let variants = [
            IovProtocol::Can,
            IovProtocol::CanFd,
            IovProtocol::IsoTp,
            IovProtocol::Uds,
            IovProtocol::ObdIi,
            IovProtocol::DoIp,
            IovProtocol::SomeIp,
            IovProtocol::SomeIpSd,
            IovProtocol::J1939,
        ];
        assert_eq!(IOV_FILTER_BADGES.len(), variants.len());
        for v in variants {
            assert!(
                IOV_FILTER_BADGES.iter().any(|(p, _)| *p == v),
                "missing filter badge for {v:?}"
            );
        }
    }

    #[test]
    fn iov_filter_cache_respects_search_protocol_and_report_changes() {
        let mut report = IovReport::default();
        report.can_ids.push(CanIdSummary {
            can_id: 0x123,
            is_extended: false,
            is_fd: false,
            frame_count: 1,
            min_dlc: 8,
            max_dlc: 8,
            median_interval_ms: None,
            min_interval_ms: None,
            max_interval_ms: None,
            dbc_message: Some("EngineData".to_string()),
            first_frame: 1,
            last_frame: 1,
        });
        report.can_ids.push(CanIdSummary {
            can_id: 0x7df,
            is_extended: false,
            is_fd: true,
            frame_count: 1,
            min_dlc: 8,
            max_dlc: 8,
            median_interval_ms: None,
            min_interval_ms: None,
            max_interval_ms: None,
            dbc_message: None,
            first_frame: 2,
            last_frame: 2,
        });
        let make_event = |proto: IovProtocol, operation: &str| IovEvent {
            frame_number: 1,
            stream_id: None,
            ts_rel_us: 0,
            protocol: proto,
            source: "src".to_string(),
            target: "dst".to_string(),
            operation: operation.to_string(),
            service_or_pgn: None,
            detail: String::new(),
            is_sensitive: false,
        };
        report
            .events
            .push(make_event(IovProtocol::CanFd, "canfd-frame"));
        report.events.push(make_event(IovProtocol::Uds, "uds-read"));
        let mut cache = IovFilterCache::default();
        cache.ensure("", None, &report);
        assert_eq!(cache.can_ids.len(), 2);
        assert_eq!(cache.events.len(), 2);
        cache.ensure("engine", None, &report);
        assert_eq!(cache.can_ids, vec![0]);
        cache.ensure("fd", None, &report);
        assert_eq!(cache.can_ids, vec![1]);
        cache.ensure("", Some(IovProtocol::CanFd), &report);
        assert_eq!(cache.events, vec![0]);
        assert_eq!(cache.can_ids.len(), 2);
        // Report data change invalidates cached indices even with the same filter keys.
        report.can_ids.push(CanIdSummary {
            can_id: 0x456,
            is_extended: false,
            is_fd: false,
            frame_count: 1,
            min_dlc: 8,
            max_dlc: 8,
            median_interval_ms: None,
            min_interval_ms: None,
            max_interval_ms: None,
            dbc_message: None,
            first_frame: 3,
            last_frame: 3,
        });
        cache.ensure("", None, &report);
        assert_eq!(cache.can_ids.len(), 3);
        assert_eq!(cache.events.len(), 2);
        cache.clear();
        assert!(!cache.valid);
        assert!(cache.can_ids.is_empty());
    }

    #[test]
    fn iov_search_matches_displayed_hex_formats_and_caches_waveform_points() {
        let mut report = IovReport::default();
        report.events.push(IovEvent {
            frame_number: 3,
            stream_id: None,
            ts_rel_us: 0,
            protocol: IovProtocol::Uds,
            source: "0x7e0".to_string(),
            target: "0x7e8".to_string(),
            operation: "uds-read".to_string(),
            service_or_pgn: Some(0x29),
            detail: String::new(),
            is_sensitive: false,
        });
        report.dbc_series.push(DbcSignalSeries {
            can_id: 0x7df,
            is_extended: false,
            message_name: "EngineData".to_string(),
            signal_name: "RPM".to_string(),
            unit: "rpm".to_string(),
            min_value: 0.0,
            max_value: 100.0,
            last_value: 50.0,
            sample_count: 2,
            truncated: false,
            points: vec![
                DbcSignalPoint {
                    t_sec: 0.0,
                    value: 10.0,
                    frame_number: 1,
                },
                DbcSignalPoint {
                    t_sec: 2.0,
                    value: 90.0,
                    frame_number: 2,
                },
            ],
        });
        let mut cache = IovFilterCache::default();
        cache.ensure("0x29", None, &report);
        assert_eq!(cache.events, vec![0]);
        cache.ensure("0x7df", None, &report);
        assert_eq!(cache.dbc_series, vec![0]);
        cache.ensure("rpm", None, &report);
        assert_eq!(cache.dbc_series, vec![0]);
        cache.ensure("no-such-value", None, &report);
        assert!(cache.dbc_series.is_empty());

        let mut wave_cache = DbcWaveformCache::default();
        let series = &report.dbc_series[0];
        wave_cache.ensure_geometry(0, series);
        assert_eq!(wave_cache.points.len(), 2);
        assert!((wave_cache.points[0].nx - 0.0).abs() < 1e-6);
        assert!((wave_cache.points[1].nx - 1.0).abs() < 1e-6);
        let key = wave_cache.geom_key;
        wave_cache.ensure_geometry(0, series);
        assert_eq!(wave_cache.geom_key, key);
        wave_cache.clear();
        assert!(!wave_cache.geom_valid);
        assert!(wave_cache.points.is_empty());
    }
}
