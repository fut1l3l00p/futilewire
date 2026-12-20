use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

use crossbeam_channel::{Receiver, Sender, unbounded};
use egui::{Color32, RichText, ScrollArea, Ui};
use egui_extras::{Column, TableBuilder};
use futilewire_core::{
    CaptureIndex, FilterError, IndexProgress, NO_STREAM, PacketDetail, ReassemblyConfig,
    StreamPayload, filter_packets, index_capture, proto,
};
use futilewire_tshark::{TsharkBridge, TsharkStatus};

use crate::hex::show_hex_view;
use crate::theme::Palette;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Overview,
    Packets,
    Stream,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FilterEngine {
    None,
    RustCore,
    TsharkFallback,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamViewMode {
    Text,
    Hex,
}

enum WorkerEvent {
    IndexProgress(IndexProgress),
    IndexDone(Result<CaptureIndex, String>),
    TsharkFilterDone {
        expr: String,
        result: Result<Vec<u32>, String>,
    },
    TsharkTreeDone {
        frame: u32,
        result: Result<String, String>,
    },
    TsharkDetected(TsharkBridge),
}

pub struct FutilewireApp {
    tx: Sender<WorkerEvent>,
    rx: Receiver<WorkerEvent>,

    loaded_font: Option<String>,
    tshark: TsharkBridge,
    tshark_detecting: bool,
    show_tshark_window: bool,

    active_tab: ActiveTab,
    capture: Option<Arc<CaptureIndex>>,
    loading_path: Option<PathBuf>,
    load_progress: IndexProgress,
    error_banner: Option<String>,

    // Display filter state
    filter_input: String,
    applied_filter: String,
    filter_engine: FilterEngine,
    filter_error: Option<String>,
    filter_running: bool,
    visible_indices: Vec<u32>,

    // Selected packet & detail pane
    selected_frame_idx: Option<u32>,
    selected_detail: Option<PacketDetail>,
    detail_error: Option<String>,
    tshark_tree_frame: Option<u32>,
    tshark_tree_text: Option<String>,
    tshark_tree_loading: bool,

    // Stream follower state
    stream_id_input: String,
    active_stream: Option<StreamPayload>,
    stream_error: Option<String>,
    stream_mode: StreamViewMode,

    // Quick path stats cached when capture loads
    proto_counts: Vec<(&'static str, u64)>,
}

impl FutilewireApp {
    pub fn new(initial_file: Option<PathBuf>, loaded_font: Option<String>) -> Self {
        let (tx, rx) = unbounded();
        let mut app = Self {
            tx: tx.clone(),
            rx,
            loaded_font,
            tshark: TsharkBridge::undetected(),
            tshark_detecting: false,
            show_tshark_window: false,
            active_tab: ActiveTab::Overview,
            capture: None,
            loading_path: None,
            load_progress: IndexProgress::default(),
            error_banner: None,
            filter_input: String::new(),
            applied_filter: String::new(),
            filter_engine: FilterEngine::None,
            filter_error: None,
            filter_running: false,
            visible_indices: Vec::new(),
            selected_frame_idx: None,
            selected_detail: None,
            detail_error: None,
            tshark_tree_frame: None,
            tshark_tree_text: None,
            tshark_tree_loading: false,
            stream_id_input: String::new(),
            active_stream: None,
            stream_error: None,
            stream_mode: StreamViewMode::Text,
            proto_counts: Vec::new(),
        };

        app.redetect_tshark();
        if let Some(path) = initial_file {
            app.open_capture(path);
        }
        app
    }

    fn redetect_tshark(&mut self) {
        if self.tshark_detecting {
            return;
        }
        self.tshark_detecting = true;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let bridge = TsharkBridge::detect(None);
            let _ = tx.send(WorkerEvent::TsharkDetected(bridge));
        });
    }

    fn open_capture(&mut self, path: PathBuf) {
        self.error_banner = None;
        self.loading_path = Some(path.clone());
        self.load_progress = IndexProgress::default();
        self.selected_frame_idx = None;
        self.selected_detail = None;
        self.detail_error = None;
        self.tshark_tree_frame = None;
        self.tshark_tree_text = None;
        self.active_stream = None;
        self.stream_error = None;
        self.filter_error = None;
        self.applied_filter.clear();
        self.filter_engine = FilterEngine::None;

        let tx = self.tx.clone();
        thread::spawn(move || {
            let config = ReassemblyConfig::default();
            let mut last_emit = 0u64;
            let result = index_capture(&path, &config, |progress| {
                // Throttle UI progress events to keep worker hot loop fast
                if progress.packets_indexed.saturating_sub(last_emit) >= 2_000
                    || progress.bytes_read == progress.total_bytes
                {
                    last_emit = progress.packets_indexed;
                    let _ = tx.send(WorkerEvent::IndexProgress(progress));
                }
            })
            .map_err(|e| e.to_string());
            let _ = tx.send(WorkerEvent::IndexDone(result));
        });
    }

    fn compute_proto_counts(index: &CaptureIndex) -> Vec<(&'static str, u64)> {
        let mut counts = [
            ("HTTP", 0u64),
            ("TLS", 0u64),
            ("DNS", 0u64),
            ("FTP", 0u64),
            ("SMTP", 0u64),
            ("TCP", 0u64),
            ("UDP", 0u64),
            ("ICMP", 0u64),
            ("ARP", 0u64),
            ("802.11", 0u64),
            ("Bluetooth", 0u64),
        ];
        for rec in &index.packets {
            let f = rec.proto_flags;
            if f & proto::HTTP != 0 {
                counts[0].1 += 1;
            }
            if f & proto::TLS != 0 {
                counts[1].1 += 1;
            }
            if f & proto::DNS != 0 {
                counts[2].1 += 1;
            }
            if f & proto::FTP != 0 {
                counts[3].1 += 1;
            }
            if f & proto::SMTP != 0 {
                counts[4].1 += 1;
            }
            if f & proto::TCP != 0 {
                counts[5].1 += 1;
            }
            if f & proto::UDP != 0 {
                counts[6].1 += 1;
            }
            if f & proto::ICMP != 0 {
                counts[7].1 += 1;
            }
            if f & proto::ARP != 0 {
                counts[8].1 += 1;
            }
            if f & proto::WIRELESS_80211 != 0 {
                counts[9].1 += 1;
            }
            if f & proto::BLUETOOTH != 0 {
                counts[10].1 += 1;
            }
        }
        counts.into_iter().filter(|(_, c)| *c > 0).collect()
    }

    fn apply_filter(&mut self) {
        let Some(cap) = self.capture.clone() else {
            return;
        };
        let expr = self.filter_input.trim().to_string();
        self.filter_error = None;
        self.filter_running = false;

        if expr.is_empty() {
            self.visible_indices = (0..cap.packets.len() as u32).collect();
            self.applied_filter.clear();
            self.filter_engine = FilterEngine::None;
            return;
        }

        match filter_packets(&cap, &expr) {
            Ok(matched) => {
                self.visible_indices = matched;
                self.applied_filter = expr;
                self.filter_engine = FilterEngine::RustCore;
            }
            Err(FilterError::NeedsTshark(field)) => {
                if !self.tshark.is_available() {
                    self.filter_error = Some(format!(
                        "字段 `{field}` 需要本机 tshark 支持；{}",
                        self.tshark.summary_line()
                    ));
                    return;
                }
                self.filter_running = true;
                self.applied_filter = expr.clone();
                let bridge = self.tshark.clone();
                let path = cap.path.clone();
                let tx = self.tx.clone();
                thread::spawn(move || {
                    let result = bridge
                        .filter_frame_numbers(&path, &expr)
                        .map_err(|e| e.to_string());
                    let _ = tx.send(WorkerEvent::TsharkFilterDone { expr, result });
                });
            }
            Err(err) => {
                self.filter_error = Some(err.to_string());
            }
        }
    }

    fn select_packet(&mut self, pkt_idx: u32) {
        let Some(cap) = &self.capture else {
            return;
        };
        if self.selected_frame_idx == Some(pkt_idx) && self.selected_detail.is_some() {
            return;
        }
        self.selected_frame_idx = Some(pkt_idx);
        self.tshark_tree_frame = None;
        self.tshark_tree_text = None;
        self.tshark_tree_loading = false;

        match cap.read_packet_detail(pkt_idx as usize) {
            Ok(detail) => {
                self.selected_detail = Some(detail);
                self.detail_error = None;
            }
            Err(err) => {
                self.selected_detail = None;
                self.detail_error = Some(err.to_string());
            }
        }
    }

    fn request_tshark_tree(&mut self, frame_number: u32) {
        let Some(cap) = &self.capture else {
            return;
        };
        if !self.tshark.is_available() || self.tshark_tree_loading {
            return;
        }
        self.tshark_tree_loading = true;
        self.tshark_tree_frame = Some(frame_number);
        let bridge = self.tshark.clone();
        let path = cap.path.clone();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let result = bridge
                .packet_detail_tree(&path, frame_number)
                .map_err(|e| e.to_string());
            let _ = tx.send(WorkerEvent::TsharkTreeDone {
                frame: frame_number,
                result,
            });
        });
    }

    fn open_stream(&mut self, stream_id: u32) {
        let Some(cap) = &self.capture else {
            return;
        };
        self.stream_id_input = stream_id.to_string();
        self.active_tab = ActiveTab::Stream;
        match cap.follow_stream(stream_id, 4 * 1024 * 1024) {
            Ok(payload) => {
                self.active_stream = Some(payload);
                self.stream_error = None;
            }
            Err(err) => {
                self.active_stream = None;
                self.stream_error = Some(err.to_string());
            }
        }
    }

    fn drain_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                WorkerEvent::IndexProgress(p) => {
                    self.load_progress = p;
                    ctx.request_repaint();
                }
                WorkerEvent::IndexDone(result) => {
                    self.loading_path = None;
                    match result {
                        Ok(index) => {
                            self.proto_counts = Self::compute_proto_counts(&index);
                            self.visible_indices = (0..index.packets.len() as u32).collect();
                            let has_packets = !index.packets.is_empty();
                            self.capture = Some(Arc::new(index));
                            if has_packets {
                                self.select_packet(0);
                            }
                            self.active_tab = ActiveTab::Packets;
                        }
                        Err(msg) => {
                            self.error_banner = Some(format!("打开抓包失败：{msg}"));
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::TsharkFilterDone { expr, result } => {
                    self.filter_running = false;
                    if expr != self.applied_filter {
                        continue;
                    }
                    match result {
                        Ok(frames) => {
                            let max_len = self
                                .capture
                                .as_ref()
                                .map(|c| c.packets.len() as u32)
                                .unwrap_or(0);
                            self.visible_indices = frames
                                .into_iter()
                                .filter_map(|f| f.checked_sub(1))
                                .filter(|&idx| idx < max_len)
                                .collect();
                            self.filter_engine = FilterEngine::TsharkFallback;
                            self.filter_error = None;
                        }
                        Err(msg) => {
                            self.filter_error = Some(format!("tshark 过滤失败：{msg}"));
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::TsharkTreeDone { frame, result } => {
                    self.tshark_tree_loading = false;
                    if self.tshark_tree_frame == Some(frame) {
                        match result {
                            Ok(text) => self.tshark_tree_text = Some(text),
                            Err(msg) => {
                                self.tshark_tree_text = Some(format!("tshark -V 执行失败：{msg}"))
                            }
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerEvent::TsharkDetected(bridge) => {
                    self.tshark_detecting = false;
                    self.tshark = bridge;
                    ctx.request_repaint();
                }
            }
        }
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if let Some(file) = dropped.into_iter().next() {
            let path = file.path().to_path_buf();
            if path.is_file() {
                self.open_capture(path);
            }
        }
    }

    fn format_bytes(bytes: u64) -> String {
        const KB: f64 = 1024.0;
        const MB: f64 = 1024.0 * 1024.0;
        const GB: f64 = 1024.0 * 1024.0 * 1024.0;
        let b = bytes as f64;
        if b >= GB {
            format!("{:.2} GB", b / GB)
        } else if b >= MB {
            format!("{:.2} MB", b / MB)
        } else if b >= KB {
            format!("{:.1} KB", b / KB)
        } else {
            format!("{bytes} B")
        }
    }

    fn show_top_bar(&mut self, ui: &mut Ui) {
        egui::Panel::top("top_toolbar")
            .frame(
                egui::Frame::new()
                    .fill(Palette::BG_BASE)
                    .inner_margin(egui::Margin::symmetric(12, 8))
                    .stroke(egui::Stroke::new(1.0, Palette::BORDER)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("futilewire")
                            .strong()
                            .size(16.0)
                            .color(Palette::ACCENT),
                    );
                    ui.separator();

                    if ui.button("打开抓包...").clicked()
                        && let Some(path) = rfd::FileDialog::new()
                            .add_filter("抓包文件", &["pcap", "pcapng", "cap", "log", "btsnoop"])
                            .add_filter("所有文件", &["*"])
                            .pick_file()
                    {
                        self.open_capture(path);
                    }

                    if let Some(cap) = self.capture.clone()
                        && ui.button("重新索引").clicked()
                    {
                        self.open_capture(cap.path.clone());
                    }

                    ui.separator();
                    ui.selectable_value(&mut self.active_tab, ActiveTab::Overview, "总览与线索");
                    ui.selectable_value(&mut self.active_tab, ActiveTab::Packets, "包与会话");
                    ui.selectable_value(&mut self.active_tab, ActiveTab::Stream, "流追踪");

                    // Upcoming milestone placeholders (dimmed so layout reflects the 6-pillar design)
                    ui.add_enabled(false, egui::Button::new("端点/心跳 (M3)").frame(false));
                    ui.add_enabled(false, egui::Button::new("攻击线 (M3)").frame(false));
                    ui.add_enabled(false, egui::Button::new("解码 (M2)").frame(false));
                    ui.add_enabled(false, egui::Button::new("文件/无线").frame(false));

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (dot_color, label) = match self.tshark.status() {
                            TsharkStatus::Available(info) => (
                                Palette::OK,
                                format!(
                                    "tshark v{}.{}.{}",
                                    info.version.major, info.version.minor, info.version.patch
                                ),
                            ),
                            TsharkStatus::NotFound => (Palette::TEXT_DIM, "纯 Rust 模式".to_string()),
                            TsharkStatus::TooOld { .. } => {
                                (Palette::WARN, "tshark 版本过旧".to_string())
                            }
                            TsharkStatus::Error(_) => (Palette::ERR, "tshark 异常".to_string()),
                        };
                        if ui
                            .button(RichText::new(format!("● {label}")).color(dot_color).small())
                            .on_hover_text(self.tshark.summary_line())
                            .clicked()
                        {
                            self.show_tshark_window = !self.show_tshark_window;
                        }
                    });
                });

                if let Some(err) = self.error_banner.clone() {
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(err).color(Palette::ERR));
                        if ui.small_button("关闭").clicked() {
                            self.error_banner = None;
                        }
                    });
                }

                if let Some(path) = &self.loading_path {
                    ui.add_space(4.0);
                    let frac = if self.load_progress.total_bytes > 0 {
                        (self.load_progress.bytes_read as f32
                            / self.load_progress.total_bytes as f32)
                            .clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    let bar = egui::ProgressBar::new(frac).text(format!(
                        "正在建立流式索引：{} · 已扫描 {} 包 ({} / {})",
                        path.file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                        self.load_progress.packets_indexed,
                        Self::format_bytes(self.load_progress.bytes_read),
                        Self::format_bytes(self.load_progress.total_bytes),
                    ));
                    ui.add(bar);
                }
            });
    }

    fn show_status_bar(&self, ui: &mut Ui) {
        egui::Panel::bottom("status_bar")
            .frame(
                egui::Frame::new()
                    .fill(Palette::BG_BASE)
                    .inner_margin(egui::Margin::symmetric(12, 4))
                    .stroke(egui::Stroke::new(1.0, Palette::BORDER)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if let Some(cap) = &self.capture {
                        ui.label(
                            RichText::new(format!(
                                "{} · {:?} · {} · {} 包 · 索引 {} B/包 · 稀疏元数据 {}",
                                cap.path.display(),
                                cap.format,
                                Self::format_bytes(cap.stats.file_size),
                                cap.stats.packet_count,
                                std::mem::size_of::<futilewire_core::PacketRecord>(),
                                cap.meta.len()
                            ))
                            .small()
                            .color(Palette::TEXT_MUTED),
                        );
                    } else {
                        ui.label(
                            RichText::new("未打开抓包文件 · 支持拖拽 .pcap / .pcapng / btsnoop 到窗口")
                                .small()
                                .color(Palette::TEXT_DIM),
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let font_info = if self.loaded_font.is_some() {
                            "中文字体已加载"
                        } else {
                            "默认字体"
                        };
                        ui.label(
                            RichText::new(format!("{font_info} · M1a"))
                                .small()
                                .color(Palette::TEXT_DIM),
                        );
                    });
                });
            });
    }

    fn show_tshark_dialog(&mut self, ctx: &egui::Context) {
        if !self.show_tshark_window {
            return;
        }
        let mut open = self.show_tshark_window;
        egui::Window::new("tshark 增强引擎状态")
            .open(&mut open)
            .resizable(true)
            .default_width(540.0)
            .show(ctx, |ui| {
                ui.label(RichText::new(self.tshark.summary_line()).strong());
                ui.add_space(4.0);
                if ui
                    .add_enabled(!self.tshark_detecting, egui::Button::new("重新探测"))
                    .clicked()
                {
                    self.redetect_tshark();
                }
                ui.separator();
                ui.label(RichText::new("动态 -G fields 跨版本字段映射：").color(Palette::TEXT_MUTED));
                ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                    egui::Grid::new("tshark_fields_grid")
                        .striped(true)
                        .num_columns(2)
                        .show(ui, |ui| {
                            for (key, val) in self.tshark.resolved_mappings() {
                                ui.label(RichText::new(key).monospace().color(Palette::ACCENT));
                                match val {
                                    Some(field) => {
                                        ui.label(RichText::new(field).monospace().color(Palette::OK));
                                    }
                                    None => {
                                        ui.label(
                                            RichText::new("未提供（将自动回退）")
                                                .small()
                                                .color(Palette::TEXT_DIM),
                                        );
                                    }
                                }
                                ui.end_row();
                            }
                        });
                });
            });
        self.show_tshark_window = open;
    }

    fn show_empty_state(&mut self, ui: &mut Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(120.0);
            ui.label(
                RichText::new("futilewire")
                    .size(34.0)
                    .strong()
                    .color(Palette::ACCENT),
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new("面向 CTF 流量取证与蓝队应急响应的离线流量分析工作台")
                    .size(15.0)
                    .color(Palette::TEXT_MUTED),
            );
            ui.add_space(22.0);
            if ui
                .button(RichText::new("  选择 PCAP / PCAPNG / btsnoop 文件  ").size(14.0))
                .clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .add_filter("抓包文件", &["pcap", "pcapng", "cap", "log", "btsnoop"])
                    .add_filter("所有文件", &["*"])
                    .pick_file()
            {
                self.open_capture(path);
            }
            ui.add_space(10.0);
            ui.label(
                RichText::new("也可以直接把抓包文件拖入本窗口 · 原始文件全程只读打开")
                    .small()
                    .color(Palette::TEXT_DIM),
            );
        });
    }

    fn stat_card(ui: &mut Ui, title: &str, value: String, color: Color32) {
        egui::Frame::new()
            .fill(Palette::BG_ELEVATED)
            .stroke(egui::Stroke::new(1.0, Palette::BORDER))
            .corner_radius(egui::CornerRadius::same(6))
            .inner_margin(egui::Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_min_width(145.0);
                ui.label(RichText::new(title).small().color(Palette::TEXT_MUTED));
                ui.label(RichText::new(value).size(20.0).strong().color(color));
            });
    }

    fn show_overview(&mut self, ui: &mut Ui) {
        let Some(cap) = self.capture.clone() else {
            self.show_empty_state(ui);
            return;
        };

        ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                Self::stat_card(
                    ui,
                    "文件大小",
                    Self::format_bytes(cap.stats.file_size),
                    Palette::TEXT_PRIMARY,
                );
                Self::stat_card(
                    ui,
                    "总包数",
                    cap.stats.packet_count.to_string(),
                    Palette::ACCENT,
                );
                Self::stat_card(
                    ui,
                    "会话流数",
                    cap.streams.len().to_string(),
                    Palette::OK,
                );
                Self::stat_card(
                    ui,
                    "持续时长",
                    format!("{:.2} s", cap.stats.duration_ms as f64 / 1000.0),
                    Palette::TEXT_PRIMARY,
                );
                let anom = cap.stats.malformed_count
                    + cap.stats.truncated_count
                    + cap.stats.fragment_drops;
                Self::stat_card(
                    ui,
                    "畸形 / 截断 / 分片丢弃",
                    format!(
                        "{} / {} / {}",
                        cap.stats.malformed_count,
                        cap.stats.truncated_count,
                        cap.stats.fragment_drops
                    ),
                    if anom > 0 {
                        Palette::WARN
                    } else {
                        Palette::TEXT_MUTED
                    },
                );
                Self::stat_card(
                    ui,
                    "PCAPNG DSB 密钥块",
                    cap.stats.dsb_count.to_string(),
                    if cap.stats.dsb_count > 0 {
                        Palette::OK
                    } else {
                        Palette::TEXT_MUTED
                    },
                );
            });

            if cap.stats.has_wireless || cap.stats.has_bluetooth {
                ui.add_space(8.0);
                egui::Frame::new()
                    .fill(Color32::from_rgb(24, 46, 52))
                    .stroke(egui::Stroke::new(1.0, Palette::ACCENT))
                    .corner_radius(egui::CornerRadius::same(6))
                    .inner_margin(egui::Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(format!(
                                "检测到无线链路层特征：802.11={} · Bluetooth={}（完整无线分析面板将在 M4 点亮）",
                                cap.stats.has_wireless, cap.stats.has_bluetooth
                            ))
                            .color(Palette::TEXT_PRIMARY),
                        );
                    });
            }

            ui.add_space(12.0);
            ui.heading("协议分布");
            ui.add_space(4.0);
            let total = cap.stats.packet_count.max(1) as f32;
            for &(label, count) in &self.proto_counts {
                ui.horizontal(|ui| {
                    ui.set_width(520.0);
                    ui.label(
                        RichText::new(format!("{label:<10}"))
                            .monospace()
                            .color(Palette::proto_badge_color(label)),
                    );
                    let frac = (count as f32 / total).clamp(0.0, 1.0);
                    ui.add(
                        egui::ProgressBar::new(frac)
                            .desired_width(300.0)
                            .fill(Palette::proto_badge_color(label))
                            .text(format!("{count} ({:.1}%)", frac * 100.0)),
                    );
                });
            }

            ui.add_space(14.0);
            ui.heading("流量最大的会话（点击打开流追踪）");
            ui.add_space(4.0);
            let mut top_streams: Vec<_> = cap.streams.iter().collect();
            top_streams.sort_by_key(|s| std::cmp::Reverse(s.bytes_a2b + s.bytes_b2a));
            top_streams.truncate(20);

            let mut jump_stream = None;
            egui::Grid::new("overview_top_streams")
                .striped(true)
                .num_columns(6)
                .spacing([14.0, 5.0])
                .show(ui, |ui| {
                    for h in ["流 ID", "协议", "端点 A", "端点 B", "包数", "总字节"] {
                        ui.label(RichText::new(h).strong().color(Palette::TEXT_MUTED));
                    }
                    ui.end_row();
                    for s in top_streams {
                        if ui
                            .link(RichText::new(format!("#{}", s.id)).monospace())
                            .clicked()
                        {
                            jump_stream = Some(s.id);
                        }
                        let proto_label = s.app_proto.clone().unwrap_or_else(|| format!("{:?}", s.proto));
                        ui.label(
                            RichText::new(proto_label)
                                .monospace()
                                .color(Palette::proto_badge_color(s.app_proto.as_deref().unwrap_or(""))),
                        );
                        ui.label(RichText::new(format!("{}:{}", s.src_ip, s.src_port)).monospace());
                        ui.label(RichText::new(format!("{}:{}", s.dst_ip, s.dst_port)).monospace());
                        ui.label(s.packet_count.to_string());
                        ui.label(Self::format_bytes(s.bytes_a2b + s.bytes_b2a));
                        ui.end_row();
                    }
                });
            if let Some(id) = jump_stream {
                self.open_stream(id);
            }
        });
    }

    fn show_filter_bar(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("显示过滤").color(Palette::TEXT_MUTED));
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.filter_input)
                    .hint_text("例如：http || dns.qry.name contains \"flag\" || tcp.port == 80")
                    .desired_width((ui.available_width() - 260.0).max(240.0))
                    .font(egui::TextStyle::Monospace),
            );
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if ui.button("应用").clicked() || enter {
                self.apply_filter();
            }
            if ui.button("清空").clicked() {
                self.filter_input.clear();
                self.apply_filter();
            }

            if self.filter_running {
                ui.spinner();
                ui.label(RichText::new("tshark -Y 过滤中...").small().color(Palette::WARN));
            } else {
                let engine_text = match self.filter_engine {
                    FilterEngine::None => "全部",
                    FilterEngine::RustCore => "Rust 内核",
                    FilterEngine::TsharkFallback => "tshark 兜底",
                };
                ui.label(
                    RichText::new(format!(
                        "{} 包 · {}",
                        self.visible_indices.len(),
                        engine_text
                    ))
                    .small()
                    .color(match self.filter_engine {
                        FilterEngine::TsharkFallback => Palette::WARN,
                        FilterEngine::RustCore => Palette::OK,
                        FilterEngine::None => Palette::TEXT_MUTED,
                    }),
                );
            }
        });

        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("快捷：").small().color(Palette::TEXT_DIM));
            for preset in ["http", "dns", "tls", "tcp", "udp", "icmp", "ftp", "smtp"] {
                if ui.small_button(preset).clicked() {
                    self.filter_input = preset.to_string();
                    self.apply_filter();
                }
            }
            if let Some(err) = &self.filter_error {
                ui.label(RichText::new(err).small().color(Palette::ERR));
            }
        });
    }

    fn show_packets_view(&mut self, ui: &mut Ui) {
        let Some(cap) = self.capture.clone() else {
            self.show_empty_state(ui);
            return;
        };

        self.show_filter_bar(ui);
        ui.separator();

        let total_height = ui.available_height();
        let list_height = (total_height * 0.56).max(180.0);

        let mut clicked_pkt = None;
        let mut follow_stream_id = None;

        ui.allocate_ui(egui::vec2(ui.available_width(), list_height), |ui| {
            let row_count = self.visible_indices.len();
            TableBuilder::new(ui)
                .striped(false)
                .resizable(true)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::initial(64.0).at_least(48.0))
                .column(Column::initial(92.0).at_least(68.0))
                .column(Column::initial(175.0).at_least(100.0))
                .column(Column::initial(175.0).at_least(100.0))
                .column(Column::initial(78.0).at_least(56.0))
                .column(Column::initial(68.0).at_least(48.0))
                .column(Column::initial(58.0).at_least(44.0))
                .column(Column::remainder().at_least(160.0))
                .header(22.0, |mut header| {
                    for h in [
                        "编号",
                        "相对时间(s)",
                        "源地址",
                        "目的地址",
                        "协议",
                        "长度",
                        "流ID",
                        "摘要",
                    ] {
                        header.col(|ui| {
                            ui.strong(RichText::new(h).small().color(Palette::TEXT_MUTED));
                        });
                    }
                })
                .body(|body| {
                    body.rows(20.0, row_count, |mut row| {
                        let vis_row = row.index();
                        let pkt_idx = self.visible_indices[vis_row];
                        let rec = &cap.packets[pkt_idx as usize];
                        let proto_label = cap.packet_protocol_label(pkt_idx as usize);
                        let is_selected = self.selected_frame_idx == Some(pkt_idx);
                        row.set_selected(is_selected);

                        let (src, dst) = cap.packet_endpoints_fast(pkt_idx as usize);
                        let summary = cap.packet_summary(pkt_idx as usize);
                        let row_bg = if is_selected {
                            Some(Palette::BG_SELECTED)
                        } else {
                            Palette::proto_row_tint(proto_label)
                        };

                        let mut row_clicked = false;
                        let draw_cell = |ui: &mut Ui, text: RichText| -> egui::Response {
                            if let Some(bg) = row_bg {
                                ui.painter().rect_filled(ui.max_rect(), 0.0, bg);
                            }
                            ui.add(egui::Label::new(text).truncate().sense(egui::Sense::click()))
                        };

                        row.col(|ui| {
                            if draw_cell(
                                ui,
                                RichText::new((pkt_idx + 1).to_string())
                                    .monospace()
                                    .small()
                                    .color(Palette::TEXT_MUTED),
                            )
                            .clicked()
                            {
                                row_clicked = true;
                            }
                        });
                        row.col(|ui| {
                            if draw_cell(
                                ui,
                                RichText::new(format!("{:.6}", rec.ts_rel_us as f64 / 1_000_000.0))
                                    .monospace()
                                    .small(),
                            )
                            .clicked()
                            {
                                row_clicked = true;
                            }
                        });
                        row.col(|ui| {
                            if draw_cell(ui, RichText::new(src).monospace().small()).clicked() {
                                row_clicked = true;
                            }
                        });
                        row.col(|ui| {
                            if draw_cell(ui, RichText::new(dst).monospace().small()).clicked() {
                                row_clicked = true;
                            }
                        });
                        row.col(|ui| {
                            if draw_cell(
                                ui,
                                RichText::new(proto_label)
                                    .monospace()
                                    .strong()
                                    .small()
                                    .color(Palette::proto_badge_color(proto_label)),
                            )
                            .clicked()
                            {
                                row_clicked = true;
                            }
                        });
                        row.col(|ui| {
                            if draw_cell(
                                ui,
                                RichText::new(rec.origlen.to_string()).monospace().small(),
                            )
                            .clicked()
                            {
                                row_clicked = true;
                            }
                        });
                        row.col(|ui| {
                            let st = if rec.stream_id == NO_STREAM {
                                "—".to_string()
                            } else {
                                rec.stream_id.to_string()
                            };
                            let resp = draw_cell(ui, RichText::new(st).monospace().small());
                            if resp.double_clicked() && rec.stream_id != NO_STREAM {
                                follow_stream_id = Some(rec.stream_id);
                            } else if resp.clicked() {
                                row_clicked = true;
                            }
                        });
                        row.col(|ui| {
                            let resp = draw_cell(ui, RichText::new(summary).small());
                            if resp.double_clicked() && rec.stream_id != NO_STREAM {
                                follow_stream_id = Some(rec.stream_id);
                            } else if resp.clicked() {
                                row_clicked = true;
                            }
                        });

                        if row_clicked {
                            clicked_pkt = Some(pkt_idx);
                        }
                    });
                });
        });

        if let Some(pkt_idx) = clicked_pkt {
            self.select_packet(pkt_idx);
        }
        if let Some(sid) = follow_stream_id {
            self.open_stream(sid);
            return;
        }

        ui.separator();

        // Bottom split: Left = Protocol tree, Right = Hex/ASCII inspector
        let detail = self.selected_detail.clone();
        let bottom_height = ui.available_height().max(120.0);
        ui.columns(2, |cols| {
            cols[0].set_min_height(bottom_height);
            cols[1].set_min_height(bottom_height);

            // Left: Protocol layer tree + optional tshark -V button
            cols[0].horizontal(|ui| {
                ui.strong(RichText::new("协议层详情").color(Palette::TEXT_MUTED));
                if let Some(ref d) = detail {
                    if let Some(sid) = d.stream_id
                        && ui.small_button(format!("追踪流 #{sid}")).clicked()
                    {
                        self.open_stream(sid);
                    }
                    if self.tshark.is_available() {
                        if ui
                            .add_enabled(
                                !self.tshark_tree_loading,
                                egui::Button::new("tshark -V 展开").small(),
                            )
                            .clicked()
                        {
                            self.request_tshark_tree(d.frame_number);
                        }
                        if self.tshark_tree_loading {
                            ui.spinner();
                        }
                    }
                }
            });
            cols[0].separator();

            ScrollArea::both()
                .id_salt("packet_tree_scroll")
                .auto_shrink([false, false])
                .max_height((bottom_height - 28.0).max(80.0))
                .show(&mut cols[0], |ui| {
                    if let Some(err) = &self.detail_error {
                        ui.label(RichText::new(err).color(Palette::ERR));
                    } else if let Some(ref d) = detail {
                        for layer in &d.layers {
                            egui::CollapsingHeader::new(
                                RichText::new(&layer.name)
                                    .strong()
                                    .color(Palette::ACCENT),
                            )
                            .default_open(true)
                            .show(ui, |ui| {
                                for (k, v) in &layer.fields {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(format!("{k}:"))
                                                .monospace()
                                                .small()
                                                .color(Palette::TEXT_MUTED),
                                        );
                                        ui.label(RichText::new(v).monospace().small());
                                    });
                                }
                            });
                        }

                        if let Some(tree) = &self.tshark_tree_text {
                            ui.add_space(6.0);
                            egui::CollapsingHeader::new(
                                RichText::new("tshark -V 完整协议树")
                                    .strong()
                                    .color(Palette::OK),
                            )
                            .default_open(true)
                            .show(ui, |ui| {
                                let mut s = tree.as_str();
                                ui.add(
                                    egui::TextEdit::multiline(&mut s)
                                        .font(egui::TextStyle::Monospace)
                                        .desired_width(f32::INFINITY)
                                        .frame(egui::Frame::NONE),
                                );
                            });
                        }
                    } else {
                        ui.label(RichText::new("点击上方任意数据包查看详情").color(Palette::TEXT_DIM));
                    }
                });

            // Right: Hex / ASCII
            cols[1].horizontal(|ui| {
                ui.strong(RichText::new("Hex / ASCII 原始字节").color(Palette::TEXT_MUTED));
                if let Some(ref d) = detail {
                    ui.label(
                        RichText::new(format!("共 {} 字节", d.raw.len()))
                            .small()
                            .color(Palette::TEXT_DIM),
                    );
                }
            });
            cols[1].separator();
            if let Some(ref d) = detail {
                egui::Frame::new().show(&mut cols[1], |ui| {
                    ui.set_max_height((bottom_height - 28.0).max(80.0));
                    show_hex_view(ui, &d.raw, 64 * 1024);
                });
            } else {
                cols[1].label(RichText::new("未选中数据包").color(Palette::TEXT_DIM));
            }
        });
    }

    fn show_stream_view(&mut self, ui: &mut Ui) {
        if self.capture.is_none() {
            self.show_empty_state(ui);
            return;
        }

        ui.horizontal(|ui| {
            ui.label(RichText::new("流 ID：").color(Palette::TEXT_MUTED));
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.stream_id_input)
                    .desired_width(90.0)
                    .font(egui::TextStyle::Monospace),
            );
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui.button("加载流").clicked() || enter)
                && let Ok(id) = self.stream_id_input.trim().parse::<u32>()
            {
                self.open_stream(id);
            }
            ui.separator();
            ui.selectable_value(&mut self.stream_mode, StreamViewMode::Text, "文本视图");
            ui.selectable_value(&mut self.stream_mode, StreamViewMode::Hex, "Hex 视图");

            if let Some(s) = &self.active_stream
                && s.truncated
            {
                ui.label(
                    RichText::new("⚠ 已达单流重组上限，载荷已截断")
                        .small()
                        .color(Palette::WARN),
                );
            }
        });
        ui.separator();

        if let Some(err) = &self.stream_error {
            ui.label(RichText::new(err).color(Palette::ERR));
            return;
        }

        let Some(stream) = self.active_stream.clone() else {
            ui.label(
                RichText::new("输入流 ID，或在「包与会话」/「总览」中点击流链接查看重组内容。")
                    .color(Palette::TEXT_DIM),
            );
            return;
        };

        if stream.segments.is_empty() {
            ui.label(RichText::new("该流没有可显示的应用层载荷。").color(Palette::TEXT_DIM));
            return;
        }

        ScrollArea::vertical()
            .id_salt("stream_follow_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (i, seg) in stream.segments.iter().enumerate() {
                    let (dir, color, bg) = if seg.is_b2a {
                        ("B → A", Color32::from_rgb(96, 214, 152), Color32::from_rgb(20, 36, 30))
                    } else {
                        ("A → B", Palette::ACCENT, Color32::from_rgb(20, 31, 44))
                    };
                    egui::Frame::new()
                        .fill(bg)
                        .stroke(egui::Stroke::new(1.0, Palette::BORDER))
                        .corner_radius(egui::CornerRadius::same(4))
                        .inner_margin(egui::Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "片段 #{i} · {dir} · {} 字节",
                                    seg.data.len()
                                ))
                                .small()
                                .strong()
                                .color(color),
                            );
                            match self.stream_mode {
                                StreamViewMode::Text => {
                                    let text = String::from_utf8_lossy(&seg.data);
                                    let mut s = text.as_ref();
                                    ui.add(
                                        egui::TextEdit::multiline(&mut s)
                                            .font(egui::TextStyle::Monospace)
                                            .desired_width(f32::INFINITY)
                                            .frame(egui::Frame::NONE),
                                    );
                                }
                                StreamViewMode::Hex => {
                                    show_hex_view(ui, &seg.data, 32 * 1024);
                                }
                            }
                        });
                    ui.add_space(4.0);
                }
            });
    }
}

impl eframe::App for FutilewireApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.drain_events(&ctx);
        self.handle_dropped_files(&ctx);
        self.show_top_bar(ui);
        self.show_status_bar(ui);
        self.show_tshark_dialog(&ctx);

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(Palette::BG_PANEL)
                    .inner_margin(egui::Margin::symmetric(10, 8)),
            )
            .show(ui, |ui| match self.active_tab {
                ActiveTab::Overview => self.show_overview(ui),
                ActiveTab::Packets => self.show_packets_view(ui),
                ActiveTab::Stream => self.show_stream_view(ui),
            });
    }
}
