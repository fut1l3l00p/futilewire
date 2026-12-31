use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use egui::{Color32, CornerRadius, Frame, Margin, RichText, ScrollArea, Stroke, Ui, pos2, vec2};
use egui_extras::{Column, TableBuilder};
use futilewire_core::{
    CaptureIndex, NO_STREAM, TimeWindow, TimelineHistogram, TransportProto, format_relative_ts_us,
    proto,
};

use crate::theme::ThemeTokens;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StatsSubTab {
    Endpoints,
    Conversations,
    Ports,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EndpointSort {
    Bytes,
    Packets,
    TxBytes,
    RxBytes,
    Ratio,
    Flows,
    Peers,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ConvSort {
    WireBytes,
    Packets,
    A2b,
    B2a,
    Duration,
    Id,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PortSort {
    Bytes,
    Packets,
    Streams,
    Port,
}

#[derive(Clone)]
pub struct HierarchyRow {
    pub depth: usize,
    pub label: &'static str,
    pub badge_key: &'static str,
    pub filter_expr: &'static str,
    pub packets: u64,
    pub bytes: u64,
    pub pkt_pct: f32,
    pub byte_pct: f32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IpScope {
    Private,
    Loopback,
    TestNet,
    Multicast,
    Public,
}

impl IpScope {
    pub fn label(self) -> &'static str {
        match self {
            IpScope::Private => "内网",
            IpScope::Loopback => "回环",
            IpScope::TestNet => "测试网",
            IpScope::Multicast => "多播/广播",
            IpScope::Public => "公网",
        }
    }
}

#[derive(Clone)]
pub struct EndpointRow {
    pub ip_str: String,
    pub scope: IpScope,
    pub packets: u64,
    pub total_bytes: u64,
    pub byte_pct: f32,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub tx_rx_ratio: f32,
    pub flow_count: u32,
    pub peer_count: u32,
}

#[derive(Clone)]
pub struct ConvRow {
    pub id: u32,
    pub display_ord: u32,
    pub proto_label: String,
    pub app_proto: Option<String>,
    pub src: String,
    pub dst: String,
    pub packets: u32,
    pub wire_bytes: u64,
    pub a2b_payload: u64,
    pub b2a_payload: u64,
    pub byte_pct: f32,
    pub duration_ms: u64,
    pub truncated: bool,
}

#[derive(Clone)]
pub struct PortRow {
    pub port: u16,
    pub transport: &'static str,
    pub guess_service: &'static str,
    pub stream_count: u32,
    pub packets: u64,
    pub bytes: u64,
    pub byte_pct: f32,
}

#[derive(Clone)]
pub struct LengthBucket {
    pub label: &'static str,
    pub packets: u64,
    pub bytes: u64,
    pub pkt_pct: f32,
    pub byte_pct: f32,
}

/// All Overview / Wireshark Statistics aggregates computed once per capture load.
#[derive(Clone, Default)]
pub struct OverviewStats {
    pub total_wire_bytes: u64,
    pub total_packets: u64,
    pub avg_packet_len: f64,
    pub pps: f64,
    pub bps: f64,
    pub unique_ips: usize,
    pub hierarchy: Vec<HierarchyRow>,
    pub endpoints: Vec<EndpointRow>,
    pub conversations: Vec<ConvRow>,
    pub ports: Vec<PortRow>,
    pub length_buckets: Vec<LengthBucket>,
}

#[derive(Clone)]
pub enum OverviewAction {
    ApplyFilter(String),
    FollowStream(u32),
    GoToPackets,
    SetTimeWindow(TimeWindow),
    ClearTimeWindow,
}

/// Interactive brush-selection state shared between Overview and Storyline timelines.
#[derive(Clone, Debug)]
pub struct TimelineBrushState {
    pub dragging: bool,
    pub anchor_x_frac: f32,
    pub current_x_frac: f32,
    pub by_bytes: bool,
}

impl Default for TimelineBrushState {
    fn default() -> Self {
        Self {
            dragging: false,
            anchor_x_frac: 0.0,
            current_x_frac: 0.0,
            by_bytes: true,
        }
    }
}

/// Action emitted by [`paint_interactive_timeline`] or [`show_time_window_banner`].
#[derive(Clone, Copy, Debug)]
pub enum TimelineWidgetAction {
    SetWindow(TimeWindow),
    ClearWindow,
}

/// Shared status banner shown whenever a timeline brush window is active.
pub fn show_time_window_banner(
    ui: &mut Ui,
    t: &ThemeTokens,
    active_window: Option<TimeWindow>,
    base_ts_us: i64,
) -> Option<TimelineWidgetAction> {
    let tw = active_window?;
    let mut act = None;
    Frame::new()
        .fill(t.ok_bg)
        .stroke(Stroke::new(1.0, t.primary))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!(
                        "当前时间窗：{} – {}（跨度 {:.3}s）",
                        format_relative_ts_us(tw.start_ts_us, base_ts_us),
                        format_relative_ts_us(tw.end_ts_us, base_ts_us),
                        tw.span_us() as f64 / 1_000_000.0
                    ))
                    .size(11.3)
                    .strong()
                    .color(t.primary),
                );
                if ui.small_button("重置时间窗").clicked() {
                    act = Some(TimelineWidgetAction::ClearWindow);
                }
            });
        });
    act
}

/// Pure-offline interactive timeline histogram with packet/byte bars, red alert
/// overlay bars, hover tooltip, and mouse drag-to-brush time-window selection.
#[allow(clippy::too_many_arguments)]
pub fn paint_interactive_timeline(
    ui: &mut Ui,
    t: &ThemeTokens,
    id: egui::Id,
    hist: &TimelineHistogram,
    base_ts_us: i64,
    active_window: Option<TimeWindow>,
    brush: &mut TimelineBrushState,
    height: f32,
) -> Option<TimelineWidgetAction> {
    let mut action = None;
    let chart_w = ui.available_width().max(180.0);
    let chart_h = height.max(64.0);
    let (chart_rect, resp) =
        ui.allocate_exact_size(vec2(chart_w, chart_h), egui::Sense::click_and_drag());
    let painter = ui.painter_at(chart_rect);

    painter.rect_filled(chart_rect, CornerRadius::same(6), t.bg_elevated);
    painter.rect_stroke(
        chart_rect,
        CornerRadius::same(6),
        Stroke::new(1.0, t.border),
        egui::StrokeKind::Inside,
    );

    if hist.is_empty() {
        painter.text(
            chart_rect.center(),
            egui::Align2::CENTER_CENTER,
            "暂无带时间戳的数据包",
            egui::FontId::proportional(11.5),
            t.text_muted,
        );
        return None;
    }

    let bin_count = hist.buckets.len();
    let step = chart_w / bin_count as f32;
    let gap_x = 1.0f32.min(step * 0.25);
    let bar_w = (step - gap_x).max(1.0);
    let max_val = if brush.by_bytes {
        hist.max_total_bytes.max(1) as f32
    } else {
        hist.max_packet_count.max(1) as f32
    };
    let max_alert = hist.max_alert_count.max(1) as f32;
    let usable_h = (chart_h - 10.0).max(20.0);

    // Highlight active window and dim regions outside it.
    if let Some(tw) = active_window {
        let (x0, x1) = if hist.max_ts_us == hist.min_ts_us || hist.buckets.len() == 1 {
            (chart_rect.left(), chart_rect.right())
        } else {
            let span = ((hist.max_ts_us as i128) - (hist.min_ts_us as i128)).max(1) as f64;
            let f0 = (((tw.start_ts_us as i128 - hist.min_ts_us as i128) as f64) / span)
                .clamp(0.0, 1.0) as f32;
            let f1 = (((tw.end_ts_us as i128 - hist.min_ts_us as i128) as f64) / span)
                .clamp(0.0, 1.0) as f32;
            let x0 = chart_rect.left() + f0 * chart_w;
            let x1 = (chart_rect.left() + f1 * chart_w).max(x0 + 2.0);
            (x0, x1)
        };
        let dim = Color32::from_black_alpha(64);
        if x0 > chart_rect.left() {
            painter.rect_filled(
                egui::Rect::from_min_max(chart_rect.min, pos2(x0, chart_rect.bottom())),
                0.0,
                dim,
            );
        }
        if x1 < chart_rect.right() {
            painter.rect_filled(
                egui::Rect::from_min_max(pos2(x1, chart_rect.top()), chart_rect.max),
                0.0,
                dim,
            );
        }
        painter.rect_filled(
            egui::Rect::from_min_max(pos2(x0, chart_rect.top()), pos2(x1, chart_rect.bottom())),
            0.0,
            t.primary.linear_multiply(0.14),
        );
        painter.line_segment(
            [pos2(x0, chart_rect.top()), pos2(x0, chart_rect.bottom())],
            Stroke::new(1.5, t.primary),
        );
        painter.line_segment(
            [pos2(x1, chart_rect.top()), pos2(x1, chart_rect.bottom())],
            Stroke::new(1.5, t.primary),
        );
    }

    let hover_pos = resp.hover_pos();
    let mut hovered_bucket = None;
    for (i, bucket) in hist.buckets.iter().enumerate() {
        let val = if brush.by_bytes {
            bucket.total_bytes as f32
        } else {
            bucket.packet_count as f32
        };
        let x0 = chart_rect.left() + i as f32 * step + gap_x * 0.5;
        let hit_rect = egui::Rect::from_min_max(
            pos2(x0, chart_rect.top()),
            pos2(x0 + bar_w, chart_rect.bottom()),
        );
        let is_hover = hover_pos.is_some_and(|p| hit_rect.contains(p));
        if is_hover {
            hovered_bucket = Some(bucket);
            painter.rect_filled(hit_rect, 0.0, t.bg_selected.linear_multiply(0.45));
        }
        if val > 0.0 {
            let bh = ((val / max_val).clamp(0.0, 1.0) * usable_h).max(2.0);
            let rect = egui::Rect::from_min_max(
                pos2(x0, chart_rect.bottom() - bh - 2.0),
                pos2(x0 + bar_w, chart_rect.bottom() - 2.0),
            );
            painter.rect_filled(
                rect,
                CornerRadius::same(1),
                if is_hover {
                    t.ok
                } else {
                    t.primary.linear_multiply(0.82)
                },
            );
        }
        if bucket.alert_count > 0 {
            let ah = ((bucket.alert_count as f32 / max_alert).clamp(0.0, 1.0) * (usable_h * 0.65))
                .max(4.0);
            let aw = (bar_w * 0.65).max(2.0);
            let ax = x0 + (bar_w - aw) * 0.5;
            let alert_rect = egui::Rect::from_min_max(
                pos2(ax, chart_rect.bottom() - ah - 2.0),
                pos2(ax + aw, chart_rect.bottom() - 2.0),
            );
            let col = if bucket.high_alert_count > 0 {
                t.err
            } else {
                t.warn
            };
            painter.rect_filled(alert_rect, CornerRadius::same(1), col.linear_multiply(0.9));
        }
    }

    // Track drag-to-brush state keyed to avoid cross-widget interference.
    let active_drag_id = id.with("brush_active");
    let mut this_dragging = ui
        .ctx()
        .data(|d| d.get_temp::<bool>(active_drag_id).unwrap_or(false));
    if this_dragging && !resp.dragged() && !resp.drag_started() && !resp.drag_stopped() {
        brush.dragging = false;
        this_dragging = false;
        ui.ctx().data_mut(|d| d.insert_temp(active_drag_id, false));
    }

    if resp.drag_started()
        && let Some(p) = resp.interact_pointer_pos()
    {
        let frac = ((p.x - chart_rect.left()) / chart_w).clamp(0.0, 1.0);
        brush.dragging = true;
        brush.anchor_x_frac = frac;
        brush.current_x_frac = frac;
        ui.ctx().data_mut(|d| d.insert_temp(active_drag_id, true));
    }
    if resp.dragged()
        && this_dragging
        && let Some(p) = resp.interact_pointer_pos()
    {
        brush.current_x_frac = ((p.x - chart_rect.left()) / chart_w).clamp(0.0, 1.0);
    }
    if this_dragging {
        let lo = brush.anchor_x_frac.min(brush.current_x_frac);
        let hi = brush.anchor_x_frac.max(brush.current_x_frac);
        let x0 = chart_rect.left() + lo * chart_w;
        let x1 = chart_rect.left() + hi * chart_w;
        painter.rect_filled(
            egui::Rect::from_min_max(pos2(x0, chart_rect.top()), pos2(x1, chart_rect.bottom())),
            0.0,
            t.primary.linear_multiply(0.25),
        );
        painter.rect_stroke(
            egui::Rect::from_min_max(pos2(x0, chart_rect.top()), pos2(x1, chart_rect.bottom())),
            0.0,
            Stroke::new(1.5, t.primary),
            egui::StrokeKind::Inside,
        );
    }
    if resp.drag_stopped() && this_dragging {
        brush.dragging = false;
        ui.ctx().data_mut(|d| d.insert_temp(active_drag_id, false));
        let px_span = (brush.current_x_frac - brush.anchor_x_frac).abs() * chart_w;
        if px_span >= 4.0
            && let Some(tw) = hist.window_from_fracs(brush.anchor_x_frac, brush.current_x_frac)
        {
            action = Some(TimelineWidgetAction::SetWindow(tw));
        }
    } else if resp.clicked()
        && let Some(bucket) = hovered_bucket
        && (bucket.packet_count > 0 || bucket.alert_count > 0)
    {
        action = Some(TimelineWidgetAction::SetWindow(TimeWindow::normalized(
            bucket.start_ts_us,
            bucket.end_ts_us,
        )));
    }

    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::Crosshair);
    }
    if let Some(bucket) = hovered_bucket {
        resp.on_hover_text(format!(
            "{} – {}（拖拽框选时间窗，单击选单桶）\n{} 包  |  {}\n告警：{} 条（高危 {} 条）",
            format_relative_ts_us(bucket.start_ts_us, base_ts_us),
            format_relative_ts_us(bucket.end_ts_us, base_ts_us),
            bucket.packet_count,
            fmt_bytes(bucket.total_bytes),
            bucket.alert_count,
            bucket.high_alert_count
        ));
    }

    ui.horizontal(|ui| {
        ui.label(
            RichText::new(format_relative_ts_us(hist.min_ts_us, base_ts_us))
                .size(10.2)
                .color(t.text_muted),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                RichText::new(format!(
                    "{}  |  峰值 {}  |  告警共 {} 条",
                    format_relative_ts_us(hist.max_ts_us, base_ts_us),
                    if brush.by_bytes {
                        fmt_bytes(hist.max_total_bytes)
                    } else {
                        format!("{} 包", hist.max_packet_count)
                    },
                    hist.total_alerts
                ))
                .size(10.2)
                .color(t.text_muted),
            );
        });
    });

    action
}

#[derive(Default)]
struct EndpointAcc {
    tx_pkts: u64,
    tx_bytes: u64,
    rx_pkts: u64,
    rx_bytes: u64,
    flows: u32,
    peers: HashSet<IpAddr>,
}

fn endpoint_index(
    ip_to_idx: &mut HashMap<IpAddr, usize>,
    ep_ips: &mut Vec<IpAddr>,
    ep_accs: &mut Vec<EndpointAcc>,
    ip: IpAddr,
) -> usize {
    if let Some(&idx) = ip_to_idx.get(&ip) {
        return idx;
    }
    let idx = ep_accs.len();
    ip_to_idx.insert(ip, idx);
    ep_ips.push(ip);
    ep_accs.push(EndpointAcc::default());
    idx
}

impl OverviewStats {
    pub fn compute(index: &CaptureIndex) -> Self {
        let total_packets = index.packets.len() as u64;
        let mut total_wire_bytes = 0u64;

        // Hierarchy counters: (packets, wire_bytes)
        let mut eth_c = (0u64, 0u64);
        let mut usb_c = (0u64, 0u64);
        let mut wifi_c = (0u64, 0u64);
        let mut bt_c = (0u64, 0u64);
        let mut ipv4_c = (0u64, 0u64);
        let mut ipv6_c = (0u64, 0u64);
        let mut arp_c = (0u64, 0u64);
        let mut tcp_c = (0u64, 0u64);
        let mut udp_c = (0u64, 0u64);
        let mut icmp_c = (0u64, 0u64);
        let mut http_c = (0u64, 0u64);
        let mut tls_c = (0u64, 0u64);
        let mut dns_c = (0u64, 0u64);
        let mut ftp_c = (0u64, 0u64);
        let mut smtp_c = (0u64, 0u64);

        let mut len_counts = [(0u64, 0u64); 7];
        const LEN_LABELS: [&str; 7] = [
            "0–63 B",
            "64–127 B",
            "128–255 B",
            "256–511 B",
            "512–1023 B",
            "1024–1514 B",
            "1515+ B",
        ];

        // Stream wire byte accumulator & per-endpoint accumulator. Endpoints are
        // registered once and addressed by dense index so the per-packet hot loop
        // avoids repeated default-hash lookups.
        let mut stream_wire_bytes: Vec<u64> = vec![0; index.streams.len()];
        let mut stream_id_to_pos: HashMap<u32, usize> = HashMap::with_capacity(index.streams.len());
        let mut ip_to_idx: HashMap<IpAddr, usize> =
            HashMap::with_capacity(index.streams.len().saturating_mul(2).min(1_048_576));
        let mut ep_ips: Vec<IpAddr> = Vec::new();
        let mut ep_accs: Vec<EndpointAcc> = Vec::new();
        let mut stream_ep_idx: Vec<(usize, usize)> = Vec::with_capacity(index.streams.len());
        for (pos, s) in index.streams.iter().enumerate() {
            stream_id_to_pos.insert(s.id, pos);
            let src_idx = endpoint_index(&mut ip_to_idx, &mut ep_ips, &mut ep_accs, s.src_ip);
            let dst_idx = endpoint_index(&mut ip_to_idx, &mut ep_ips, &mut ep_accs, s.dst_ip);
            stream_ep_idx.push((src_idx, dst_idx));
        }

        for (idx, rec) in index.packets.iter().enumerate() {
            let b = rec.origlen as u64;
            total_wire_bytes += b;

            let f = rec.proto_flags;
            if matches!(rec.link_type, 189 | 220 | 249) {
                usb_c.0 += 1;
                usb_c.1 += b;
            } else if f & proto::WIRELESS_80211 != 0
                || futilewire_core::linktype::is_wireless_80211(rec.link_type)
            {
                wifi_c.0 += 1;
                wifi_c.1 += b;
            } else if f & proto::BLUETOOTH != 0
                || futilewire_core::linktype::is_bluetooth(rec.link_type)
            {
                bt_c.0 += 1;
                bt_c.1 += b;
            } else {
                eth_c.0 += 1;
                eth_c.1 += b;
            }

            if f & proto::IPV4 != 0 {
                ipv4_c.0 += 1;
                ipv4_c.1 += b;
            }
            if f & proto::IPV6 != 0 {
                ipv6_c.0 += 1;
                ipv6_c.1 += b;
            }
            if f & proto::ARP != 0 {
                arp_c.0 += 1;
                arp_c.1 += b;
            }
            if f & proto::TCP != 0 {
                tcp_c.0 += 1;
                tcp_c.1 += b;
            }
            if f & proto::UDP != 0 {
                udp_c.0 += 1;
                udp_c.1 += b;
            }
            if f & proto::ICMP != 0 {
                icmp_c.0 += 1;
                icmp_c.1 += b;
            }
            if f & proto::HTTP != 0 {
                http_c.0 += 1;
                http_c.1 += b;
            }
            if f & proto::TLS != 0 {
                tls_c.0 += 1;
                tls_c.1 += b;
            }
            if f & proto::DNS != 0 {
                dns_c.0 += 1;
                dns_c.1 += b;
            }
            if f & proto::FTP != 0 {
                ftp_c.0 += 1;
                ftp_c.1 += b;
            }
            if f & proto::SMTP != 0 {
                smtp_c.0 += 1;
                smtp_c.1 += b;
            }

            let bucket = match rec.origlen {
                0..=63 => 0,
                64..=127 => 1,
                128..=255 => 2,
                256..=511 => 3,
                512..=1023 => 4,
                1024..=1514 => 5,
                _ => 6,
            };
            len_counts[bucket].0 += 1;
            len_counts[bucket].1 += b;

            if rec.stream_id != NO_STREAM
                && let Some(&pos) = stream_id_to_pos.get(&rec.stream_id)
            {
                stream_wire_bytes[pos] += b;
                let is_b2a = index.packet_is_b2a_fast(idx);
                let (a_idx, b_idx) = stream_ep_idx[pos];
                let (src_idx, dst_idx) = if is_b2a {
                    (b_idx, a_idx)
                } else {
                    (a_idx, b_idx)
                };
                if src_idx == dst_idx {
                    // Self-loop (src == dst): count the packet once instead of as both tx and rx.
                    let acc = &mut ep_accs[src_idx];
                    acc.tx_pkts += 1;
                    acc.tx_bytes += b;
                } else {
                    let src_acc = &mut ep_accs[src_idx];
                    src_acc.tx_pkts += 1;
                    src_acc.tx_bytes += b;

                    let dst_acc = &mut ep_accs[dst_idx];
                    dst_acc.rx_pkts += 1;
                    dst_acc.rx_bytes += b;
                }
            } else if let Some(&(src, dst)) = index.non_stream_endpoints.get(&(idx as u32)) {
                let src_idx = endpoint_index(&mut ip_to_idx, &mut ep_ips, &mut ep_accs, src);
                let dst_idx = endpoint_index(&mut ip_to_idx, &mut ep_ips, &mut ep_accs, dst);
                if src_idx == dst_idx {
                    let acc = &mut ep_accs[src_idx];
                    acc.tx_pkts += 1;
                    acc.tx_bytes += b;
                    acc.peers.insert(dst);
                } else {
                    let src_acc = &mut ep_accs[src_idx];
                    src_acc.tx_pkts += 1;
                    src_acc.tx_bytes += b;
                    src_acc.peers.insert(dst);

                    let dst_acc = &mut ep_accs[dst_idx];
                    dst_acc.rx_pkts += 1;
                    dst_acc.rx_bytes += b;
                    dst_acc.peers.insert(src);
                }
            }
        }

        // Aggregate per-endpoint flow and peer counts once per stream instead of
        // inserting into HashSets for every packet (millions of packets scale).
        for (s, &(src_idx, dst_idx)) in index.streams.iter().zip(stream_ep_idx.iter()) {
            if src_idx == dst_idx {
                let acc = &mut ep_accs[src_idx];
                acc.flows = acc.flows.saturating_add(1);
                acc.peers.insert(s.dst_ip);
            } else {
                let src_acc = &mut ep_accs[src_idx];
                src_acc.flows = src_acc.flows.saturating_add(1);
                src_acc.peers.insert(s.dst_ip);

                let dst_acc = &mut ep_accs[dst_idx];
                dst_acc.flows = dst_acc.flows.saturating_add(1);
                dst_acc.peers.insert(s.src_ip);
            }
        }

        let tot_p = total_packets.max(1) as f32;
        let tot_b = total_wire_bytes.max(1) as f32;

        let mut hierarchy = Vec::with_capacity(16);
        let push_h = |vec: &mut Vec<HierarchyRow>,
                      depth: usize,
                      label: &'static str,
                      badge_key: &'static str,
                      filter_expr: &'static str,
                      c: (u64, u64)| {
            if c.0 > 0 {
                vec.push(HierarchyRow {
                    depth,
                    label,
                    badge_key,
                    filter_expr,
                    packets: c.0,
                    bytes: c.1,
                    pkt_pct: c.0 as f32 / tot_p * 100.0,
                    byte_pct: c.1 as f32 / tot_b * 100.0,
                });
            }
        };

        push_h(
            &mut hierarchy,
            0,
            "Frame",
            "Frame",
            "",
            (total_packets, total_wire_bytes),
        );
        push_h(&mut hierarchy, 1, "Ethernet / IP 链路", "TCP", "", eth_c);
        push_h(&mut hierarchy, 1, "USB 捕获", "USB", "", usb_c);
        push_h(&mut hierarchy, 1, "IEEE 802.11", "802.11", "", wifi_c);
        push_h(&mut hierarchy, 1, "Bluetooth HCI", "Bluetooth", "", bt_c);
        push_h(&mut hierarchy, 2, "IPv4", "IPv4", "ip", ipv4_c);
        push_h(&mut hierarchy, 2, "IPv6", "IPv6", "ipv6", ipv6_c);
        push_h(&mut hierarchy, 2, "ARP", "ARP", "arp", arp_c);
        push_h(&mut hierarchy, 3, "TCP", "TCP", "tcp", tcp_c);
        push_h(&mut hierarchy, 4, "HTTP", "HTTP", "http", http_c);
        push_h(&mut hierarchy, 4, "TLS", "TLS", "tls", tls_c);
        push_h(&mut hierarchy, 4, "FTP", "FTP", "ftp", ftp_c);
        push_h(&mut hierarchy, 4, "SMTP", "SMTP", "smtp", smtp_c);
        push_h(&mut hierarchy, 3, "UDP", "UDP", "udp", udp_c);
        push_h(&mut hierarchy, 4, "DNS", "DNS", "dns", dns_c);
        push_h(&mut hierarchy, 3, "ICMP", "ICMP", "icmp", icmp_c);

        // Endpoints table
        let mut endpoints: Vec<EndpointRow> = ep_ips
            .into_iter()
            .zip(ep_accs)
            .map(|(ip, acc)| {
                let packets = acc.tx_pkts + acc.rx_pkts;
                let total_bytes = acc.tx_bytes + acc.rx_bytes;
                let ratio = if acc.rx_bytes > 0 {
                    acc.tx_bytes as f32 / acc.rx_bytes as f32
                } else if acc.tx_bytes > 0 {
                    f32::INFINITY
                } else {
                    0.0
                };
                EndpointRow {
                    ip_str: ip.to_string(),
                    scope: classify_ip_scope(ip),
                    packets,
                    total_bytes,
                    byte_pct: total_bytes as f32 / tot_b * 100.0,
                    tx_packets: acc.tx_pkts,
                    tx_bytes: acc.tx_bytes,
                    rx_packets: acc.rx_pkts,
                    rx_bytes: acc.rx_bytes,
                    tx_rx_ratio: ratio,
                    flow_count: acc.flows,
                    peer_count: acc.peers.len() as u32,
                }
            })
            .collect();
        endpoints.sort_by_key(|e| std::cmp::Reverse(e.total_bytes));

        // Conversations table + Top Ports accumulator
        let mut port_map: HashMap<(&'static str, u16), (u32, u64, u64)> = HashMap::new();
        let mut conversations = Vec::with_capacity(index.streams.len());

        for (pos, s) in index.streams.iter().enumerate() {
            let wire_bytes = stream_wire_bytes[pos];
            let first_ts = index
                .packets
                .get(s.first_pkt as usize)
                .map(|p| p.ts_rel_us)
                .unwrap_or(0);
            let last_ts = index
                .packets
                .get(s.last_pkt as usize)
                .map(|p| p.ts_rel_us)
                .unwrap_or(first_ts);
            let duration_ms = (last_ts.saturating_sub(first_ts).max(0) as u64) / 1000;

            let trans_str = match s.proto {
                TransportProto::Tcp => "TCP",
                TransportProto::Udp => "UDP",
                TransportProto::Icmp => "ICMP",
                TransportProto::Other(_) => "Other",
            };
            let proto_label = s.app_proto.clone().unwrap_or_else(|| trans_str.to_string());
            let src = CaptureIndex::format_endpoint(s.src_ip, s.src_port);
            let dst = CaptureIndex::format_endpoint(s.dst_ip, s.dst_port);

            conversations.push(ConvRow {
                id: s.id,
                display_ord: s.proto_stream_ord,
                proto_label,
                app_proto: s.app_proto.clone(),
                src,
                dst,
                packets: s.packet_count,
                wire_bytes,
                a2b_payload: s.bytes_a2b,
                b2a_payload: s.bytes_b2a,
                byte_pct: wire_bytes as f32 / tot_b * 100.0,
                duration_ms,
                truncated: s.truncated,
            });

            if matches!(s.proto, TransportProto::Tcp | TransportProto::Udp) {
                // Pick the service port (lower port heuristic matches Wireshark analyst habits)
                let svc_port = if s.dst_port > 0 && (s.src_port == 0 || s.dst_port <= s.src_port) {
                    s.dst_port
                } else {
                    s.src_port
                };
                if svc_port > 0 {
                    let entry = port_map.entry((trans_str, svc_port)).or_insert((0, 0, 0));
                    entry.0 += 1;
                    entry.1 += s.packet_count as u64;
                    entry.2 += wire_bytes;
                }
            }
        }
        conversations.sort_by_key(|c| std::cmp::Reverse(c.wire_bytes));

        let mut ports: Vec<PortRow> = port_map
            .into_iter()
            .map(
                |((transport, port), (stream_count, packets, bytes))| PortRow {
                    port,
                    transport,
                    guess_service: well_known_service(port),
                    stream_count,
                    packets,
                    bytes,
                    byte_pct: bytes as f32 / tot_b * 100.0,
                },
            )
            .collect();
        ports.sort_by_key(|p| std::cmp::Reverse(p.bytes));

        let length_buckets: Vec<LengthBucket> = len_counts
            .iter()
            .enumerate()
            .map(|(i, &(packets, bytes))| LengthBucket {
                label: LEN_LABELS[i],
                packets,
                bytes,
                pkt_pct: packets as f32 / tot_p * 100.0,
                byte_pct: bytes as f32 / tot_b * 100.0,
            })
            .collect();

        let dur_s = index.stats.duration_ms as f64 / 1000.0;

        Self {
            total_wire_bytes,
            total_packets,
            avg_packet_len: if total_packets > 0 {
                total_wire_bytes as f64 / total_packets as f64
            } else {
                0.0
            },
            pps: if dur_s > 0.0 {
                total_packets as f64 / dur_s
            } else {
                0.0
            },
            bps: if dur_s > 0.0 {
                total_wire_bytes as f64 * 8.0 / dur_s
            } else {
                0.0
            },
            unique_ips: endpoints.len(),
            hierarchy,
            endpoints,
            conversations,
            ports,
            length_buckets,
        }
    }
}

fn classify_ipv4_scope(v4: std::net::Ipv4Addr) -> IpScope {
    let o = v4.octets();
    if v4.is_loopback() {
        IpScope::Loopback
    } else if v4.is_multicast() || v4.is_broadcast() || o[0] >= 240 {
        IpScope::Multicast
    } else if (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
    {
        IpScope::TestNet
    } else if v4.is_private()
        || v4.is_link_local()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 0x40)
    {
        IpScope::Private
    } else {
        IpScope::Public
    }
}

fn classify_ip_scope(ip: IpAddr) -> IpScope {
    match ip {
        IpAddr::V4(v4) => classify_ipv4_scope(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return classify_ipv4_scope(v4);
            }
            let seg = v6.segments();
            if v6.is_loopback() {
                IpScope::Loopback
            } else if v6.is_multicast() {
                IpScope::Multicast
            } else if seg[0] == 0x2001 && seg[1] == 0x0db8 {
                IpScope::TestNet
            } else if v6.is_unique_local() || v6.is_unicast_link_local() {
                IpScope::Private
            } else {
                IpScope::Public
            }
        }
    }
}

fn well_known_service(port: u16) -> &'static str {
    match port {
        20 | 21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 | 465 | 587 => "SMTP",
        53 => "DNS",
        67 | 68 => "DHCP",
        80 | 8080 | 8000 => "HTTP",
        110 => "POP3",
        123 => "NTP",
        143 => "IMAP",
        161 | 162 => "SNMP",
        389 => "LDAP",
        443 | 8443 => "HTTPS/TLS",
        445 => "SMB",
        1433 => "MSSQL",
        3306 => "MySQL",
        3389 => "RDP",
        5432 => "PostgreSQL",
        6379 => "Redis",
        _ => "—",
    }
}

struct FilterSortKey<Sort> {
    ptr: usize,
    len: usize,
    search: String,
    sort: Sort,
    desc: bool,
}

struct FilterSortCache<Sort: Copy + Eq> {
    hay_key: Option<(usize, usize)>,
    hay: Vec<String>,
    key: Option<FilterSortKey<Sort>>,
    indices: Vec<usize>,
}

impl<Sort: Copy + Eq> Default for FilterSortCache<Sort> {
    fn default() -> Self {
        Self {
            hay_key: None,
            hay: Vec::new(),
            key: None,
            indices: Vec::new(),
        }
    }
}

impl<Sort: Copy + Eq> FilterSortCache<Sort> {
    fn reset(&mut self) {
        self.hay_key = None;
        self.hay.clear();
        self.key = None;
        self.indices.clear();
    }

    #[allow(clippy::too_many_arguments)]
    fn rows(
        &mut self,
        ptr: usize,
        len: usize,
        search: &str,
        sort: Sort,
        desc: bool,
        build_hay: impl FnOnce() -> Vec<String>,
        mut compare: impl FnMut(usize, usize, Sort) -> std::cmp::Ordering,
    ) -> &[usize] {
        if self.hay_key != Some((ptr, len)) {
            self.hay = build_hay();
            self.hay_key = Some((ptr, len));
            self.key = None;
        }
        let stale = match &self.key {
            Some(key) => {
                key.ptr != ptr
                    || key.len != len
                    || key.search != search
                    || key.sort != sort
                    || key.desc != desc
            }
            None => true,
        };
        if stale {
            let needle = search.trim().to_ascii_lowercase();
            let mut indices: Vec<usize> = if needle.is_empty() {
                (0..len).collect()
            } else {
                self.hay
                    .iter()
                    .enumerate()
                    .filter(|(idx, hay)| *idx < len && hay.contains(&needle))
                    .map(|(idx, _)| idx)
                    .collect()
            };
            indices.sort_by(|&a, &b| {
                let ord = compare(a, b, sort);
                if desc { ord.reverse() } else { ord }
            });
            self.indices = indices;
            self.key = Some(FilterSortKey {
                ptr,
                len,
                search: search.to_string(),
                sort,
                desc,
            });
        }
        &self.indices
    }
}

pub struct OverviewUiState {
    pub stats_tab: StatsSubTab,
    pub search: String,
    pub ep_sort: EndpointSort,
    pub ep_desc: bool,
    pub conv_sort: ConvSort,
    pub conv_desc: bool,
    pub port_sort: PortSort,
    pub port_desc: bool,
    ep_cache: FilterSortCache<EndpointSort>,
    conv_cache: FilterSortCache<ConvSort>,
    port_cache: FilterSortCache<PortSort>,
}

impl Default for OverviewUiState {
    fn default() -> Self {
        Self {
            stats_tab: StatsSubTab::Endpoints,
            search: String::new(),
            ep_sort: EndpointSort::Bytes,
            ep_desc: true,
            conv_sort: ConvSort::WireBytes,
            conv_desc: true,
            port_sort: PortSort::Bytes,
            port_desc: true,
            ep_cache: FilterSortCache::default(),
            conv_cache: FilterSortCache::default(),
            port_cache: FilterSortCache::default(),
        }
    }
}

impl OverviewUiState {
    pub fn reset_caches(&mut self) {
        self.ep_cache.reset();
        self.conv_cache.reset();
        self.port_cache.reset();
    }
}

fn fmt_bytes(bytes: u64) -> String {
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

fn fmt_bps(bps: f64) -> String {
    if bps >= 1_000_000_000.0 {
        format!("{:.2} Gbps", bps / 1_000_000_000.0)
    } else if bps >= 1_000_000.0 {
        format!("{:.2} Mbps", bps / 1_000_000.0)
    } else if bps >= 1_000.0 {
        format!("{:.1} kbps", bps / 1_000.0)
    } else {
        format!("{:.0} bps", bps)
    }
}

fn card_frame(t: &ThemeTokens) -> Frame {
    Frame::new()
        .fill(t.bg_panel)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(8))
        .shadow(t.shadow_card)
        .inner_margin(Margin::symmetric(14, 11))
}

fn kpi_card(
    ui: &mut Ui,
    t: &ThemeTokens,
    title: &str,
    value: String,
    subtitle: String,
    accent: Color32,
) {
    let avail = ui.available_width();
    card_frame(t).show(ui, |ui| {
        ui.set_min_width((avail - 30.0).max(110.0));
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(RichText::new(title).size(11.5).color(t.text_secondary));
            ui.label(RichText::new(value).size(22.0).strong().color(accent));
            ui.label(RichText::new(subtitle).size(11.0).color(t.text_muted));
        });
    });
}

fn sort_header_btn<T: Copy + Eq>(
    ui: &mut Ui,
    t: &ThemeTokens,
    label: &str,
    key: T,
    cur: &mut T,
    desc: &mut bool,
) {
    let active = *cur == key;
    let text = if active {
        if *desc {
            format!("{label} ▼")
        } else {
            format!("{label} ▲")
        }
    } else {
        label.to_string()
    };
    let resp = ui.add(
        egui::Label::new(RichText::new(text).size(11.5).strong().color(if active {
            t.primary
        } else {
            t.text_secondary
        }))
        .sense(egui::Sense::click()),
    );
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if resp.clicked() {
        if active {
            *desc = !*desc;
        } else {
            *cur = key;
            *desc = true;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn show_overview_dashboard(
    ui: &mut Ui,
    t: &ThemeTokens,
    cap: &CaptureIndex,
    stats: &OverviewStats,
    histogram: &TimelineHistogram,
    active_window: Option<TimeWindow>,
    brush: &mut TimelineBrushState,
    state: &mut OverviewUiState,
) -> Option<OverviewAction> {
    let mut action = None;

    ScrollArea::vertical()
        .id_salt("overview_dashboard_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let full_w = ui.available_width().max(640.0);

            // Row 1: 5 balanced vertically-stacked KPI cards filling 100% width via columns
            ui.columns(5, |cols| {
                kpi_card(
                    &mut cols[0],
                    t,
                    "抓包体积",
                    fmt_bytes(cap.stats.file_size),
                    format!("格式 {:?} · 均包长 {:.0} B", cap.format, stats.avg_packet_len),
                    t.text_primary,
                );
                kpi_card(
                    &mut cols[1],
                    t,
                    "数据包与速率",
                    format!("{}", stats.total_packets),
                    if cap.stats.duration_ms > 0 {
                        format!("{:.1} 包/s · {}", stats.pps, fmt_bps(stats.bps))
                    } else {
                        "单时刻抓包（速率 —）".to_string()
                    },
                    t.primary,
                );
                kpi_card(
                    &mut cols[2],
                    t,
                    "会话与端点",
                    format!("{} 流", cap.streams.len()),
                    format!("{} 个 IP · {} 端口", stats.unique_ips, stats.ports.len()),
                    t.ok,
                );
                kpi_card(
                    &mut cols[3],
                    t,
                    "持续时长",
                    if cap.stats.duration_ms > 0 {
                        format!("{:.2} s", cap.stats.duration_ms as f64 / 1000.0)
                    } else {
                        "—".to_string()
                    },
                    if cap.stats.no_ts_count > 0 {
                        format!(
                            "总字节 {} · 无时间戳 {}",
                            fmt_bytes(stats.total_wire_bytes),
                            cap.stats.no_ts_count
                        )
                    } else {
                        format!("线速总字节 {}", fmt_bytes(stats.total_wire_bytes))
                    },
                    t.text_primary,
                );
                let anom = cap.stats.malformed_count
                    + cap.stats.truncated_count
                    + cap.stats.fragment_drops
                    + cap.stats.frag_cache_dropped;
                let anom_sub = if cap.stats.frag_cache_dropped > 0
                    || cap.stats.non_stream_endpoints_dropped > 0
                {
                    format!(
                        "畸 {} · 截 {} · 缓丢 {} · 端溢 {} · DSB {}",
                        cap.stats.malformed_count,
                        cap.stats.truncated_count,
                        cap.stats.frag_cache_dropped,
                        cap.stats.non_stream_endpoints_dropped,
                        cap.stats.dsb_count
                    )
                } else {
                    format!(
                        "畸 {} · 截 {} · DSB {}",
                        cap.stats.malformed_count, cap.stats.truncated_count, cap.stats.dsb_count
                    )
                };
                kpi_card(
                    &mut cols[4],
                    t,
                    "异常与密钥",
                    format!("{anom}"),
                    anom_sub,
                    if anom > 0 { t.warn } else { t.text_secondary },
                );
            });

            if cap.stats.tls_dsb_count > 0 || cap.stats.pcapng_dsb_count > 0 {
                ui.add_space(8.0);
                Frame::new()
                    .fill(t.ok_bg)
                    .stroke(Stroke::new(1.0, t.ok))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 7))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(format!(
                                "检测到 PCAPNG 解密密钥块：DSB 总计 {} 个（TLSK {} 个）（请在左侧「TLS / JA3」视图查看指纹并按需调用 tshark 解密回灌）",
                                cap.stats.pcapng_dsb_count, cap.stats.tls_dsb_count
                            ))
                            .color(t.text_primary)
                            .size(12.0),
                        );
                    });
            }

            if cap.stats.has_wireless || cap.stats.has_bluetooth {
                ui.add_space(8.0);
                Frame::new()
                    .fill(t.ok_bg)
                    .stroke(Stroke::new(1.0, t.ok))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 7))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(format!(
                                "检测到无线链路层特征：802.11 = {}，Bluetooth = {}（请在左侧「无线专项」视图查看详情）",
                                if cap.stats.has_wireless { "有" } else { "无" },
                                if cap.stats.has_bluetooth { "有" } else { "无" }
                            ))
                            .color(t.text_primary)
                            .size(12.0),
                        );
                    });
            }

            ui.add_space(10.0);

            // Row 2: Left = Protocol Hierarchy (Packets % + Bytes %), Right = Timeline + Packet Lengths
            let row2_gap = 10.0;
            let left_w = (full_w - row2_gap) * 0.52;
            let right_w = full_w - row2_gap - left_w;
            let row2_h = 294.0;

            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = row2_gap;

                // Left: Wireshark-style Protocol Hierarchy (locked Grid columns)
                card_frame(t).show(ui, |ui| {
                    ui.allocate_ui_with_layout(
                        vec2((left_w - 28.0).max(260.0), row2_h),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("协议分级统计（包数 & 字节双维）")
                                        .size(13.5)
                                        .strong()
                                        .color(t.text_primary),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    ui.label(
                                        RichText::new("点击协议跳转过滤")
                                            .size(11.0)
                                            .color(t.text_muted),
                                    );
                                });
                            });
                            ui.separator();

                            ScrollArea::vertical()
                                .id_salt("hierarchy_scroll")
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    egui::Grid::new("proto_hierarchy_grid")
                                        .striped(true)
                                        .num_columns(6)
                                        .spacing([12.0, 4.0])
                                        .show(ui, |ui| {
                                            for h in ["协议层", "包数", "包占比", "字节", "字节占比", "包(上) / 字节(下)"] {
                                                ui.label(
                                                    RichText::new(h)
                                                        .size(11.0)
                                                        .strong()
                                                        .color(t.text_muted),
                                                );
                                            }
                                            ui.end_row();

                                            for row in &stats.hierarchy {
                                                let fg = t.proto_badge_fg(row.badge_key);
                                                let clickable = !row.filter_expr.is_empty();

                                                ui.horizontal(|ui| {
                                                    ui.spacing_mut().item_spacing.x = 3.0;
                                                    if row.depth > 0 {
                                                        ui.add_space(row.depth as f32 * 11.0);
                                                        ui.label(
                                                            RichText::new("└")
                                                                .size(10.5)
                                                                .color(t.border_strong),
                                                        );
                                                    }
                                                    let lbl = ui.add(
                                                        egui::Label::new(
                                                            RichText::new(row.label)
                                                                .size(11.6)
                                                                .strong()
                                                                .color(fg),
                                                        )
                                                        .sense(if clickable {
                                                            egui::Sense::click()
                                                        } else {
                                                            egui::Sense::hover()
                                                        }),
                                                    );
                                                    if clickable && lbl.hovered() {
                                                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                                    }
                                                    if clickable && lbl.clicked() {
                                                        action = Some(OverviewAction::ApplyFilter(
                                                            row.filter_expr.to_string(),
                                                        ));
                                                    }
                                                });

                                                ui.label(
                                                    RichText::new(format!("{}", row.packets))
                                                        .monospace()
                                                        .size(11.0)
                                                        .color(t.text_primary),
                                                );
                                                ui.label(
                                                    RichText::new(format!("{:>5.1}%", row.pkt_pct))
                                                        .monospace()
                                                        .size(11.0)
                                                        .color(t.text_secondary),
                                                );
                                                ui.label(
                                                    RichText::new(fmt_bytes(row.bytes))
                                                        .monospace()
                                                        .size(11.0)
                                                        .color(t.text_primary),
                                                );
                                                ui.label(
                                                    RichText::new(format!("{:>5.1}%", row.byte_pct))
                                                        .monospace()
                                                        .size(11.0)
                                                        .color(t.text_primary),
                                                );

                                                let bar_w = 108.0;
                                                let (br, _) = ui.allocate_exact_size(
                                                    vec2(bar_w, 12.0),
                                                    egui::Sense::hover(),
                                                );
                                                let p_bg = egui::Rect::from_min_size(br.min, vec2(bar_w, 4.5));
                                                let b_bg = egui::Rect::from_min_size(
                                                    pos2(br.min.x, br.min.y + 7.0),
                                                    vec2(bar_w, 4.5),
                                                );
                                                ui.painter().rect_filled(p_bg, CornerRadius::same(2), t.bg_elevated);
                                                ui.painter().rect_filled(b_bg, CornerRadius::same(2), t.bg_elevated);

                                                let pw = (bar_w * (row.pkt_pct / 100.0).clamp(0.0, 1.0)).max(2.0);
                                                let bw = (bar_w * (row.byte_pct / 100.0).clamp(0.0, 1.0)).max(2.0);
                                                ui.painter().rect_filled(
                                                    egui::Rect::from_min_size(p_bg.min, vec2(pw, 4.5)),
                                                    CornerRadius::same(2),
                                                    fg,
                                                );
                                                ui.painter().rect_filled(
                                                    egui::Rect::from_min_size(b_bg.min, vec2(bw, 4.5)),
                                                    CornerRadius::same(2),
                                                    t.primary,
                                                );
                                                ui.end_row();
                                            }
                                        });
                                });
                        },
                    );
                });

                // Right column: I/O Timeline Sparkline + Packet Length Distribution
                card_frame(t).show(ui, |ui| {
                    ui.allocate_ui_with_layout(
                        vec2((right_w - 28.0).max(240.0), row2_h),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            // Timeline header
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("流量与告警时间轴（拖拽框选时间窗）")
                                        .size(13.2)
                                        .strong()
                                        .color(t.text_primary),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    ui.selectable_value(&mut brush.by_bytes, false, "包数");
                                    ui.selectable_value(&mut brush.by_bytes, true, "字节");
                                });
                            });
                            if let Some(tw_act) = show_time_window_banner(
                                ui,
                                t,
                                active_window,
                                cap.base_ts_us,
                            ) {
                                action = Some(match tw_act {
                                    TimelineWidgetAction::SetWindow(w) => {
                                        OverviewAction::SetTimeWindow(w)
                                    }
                                    TimelineWidgetAction::ClearWindow => {
                                        OverviewAction::ClearTimeWindow
                                    }
                                });
                            }
                            ui.add_space(3.0);

                            if let Some(tw_act) = paint_interactive_timeline(
                                ui,
                                t,
                                egui::Id::unique("overview_timeline_brush"),
                                histogram,
                                cap.base_ts_us,
                                active_window,
                                brush,
                                88.0,
                            ) {
                                action = Some(match tw_act {
                                    TimelineWidgetAction::SetWindow(w) => {
                                        OverviewAction::SetTimeWindow(w)
                                    }
                                    TimelineWidgetAction::ClearWindow => {
                                        OverviewAction::ClearTimeWindow
                                    }
                                });
                            }

                            ui.add_space(6.0);
                            ui.separator();
                            ui.add_space(2.0);
                            ui.label(
                                RichText::new("包长分布（Packet Lengths）")
                                    .size(13.0)
                                    .strong()
                                    .color(t.text_primary),
                            );
                            ui.add_space(3.0);

                            egui::Grid::new("pkt_lengths_grid")
                                .num_columns(3)
                                .spacing([10.0, 4.0])
                                .show(ui, |ui| {
                                    for b in &stats.length_buckets {
                                        ui.label(
                                            RichText::new(b.label)
                                                .monospace()
                                                .size(10.8)
                                                .color(t.text_secondary),
                                        );
                                        let bw = 180.0;
                                        let (br, _) = ui.allocate_exact_size(vec2(bw, 9.0), egui::Sense::hover());
                                        ui.painter().rect_filled(br, CornerRadius::same(4), t.bg_elevated);
                                        if b.packets > 0 {
                                            let fw = (bw * (b.pkt_pct / 100.0).clamp(0.0, 1.0)).max(2.0);
                                            ui.painter().rect_filled(
                                                egui::Rect::from_min_size(br.min, vec2(fw, 9.0)),
                                                CornerRadius::same(4),
                                                t.ok,
                                            );
                                        }
                                        ui.label(
                                            RichText::new(format!(
                                                "{:>5} ({:>4.1}%) · {:>8} ({:>3.0}%)",
                                                b.packets,
                                                b.pkt_pct,
                                                fmt_bytes(b.bytes),
                                                b.byte_pct
                                            ))
                                            .monospace()
                                            .size(10.2)
                                            .color(t.text_secondary),
                                        );
                                        ui.end_row();
                                    }
                                });
                        },
                    );
                });
            });

            ui.add_space(10.0);

            // Row 3: Wireshark Statistics Tabs — Endpoints / Conversations / Top Ports
            card_frame(t).show(ui, |ui| {
                ui.allocate_ui_with_layout(
                    vec2((full_w - 28.0).max(560.0), 0.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.horizontal(|ui| {
                            ui.selectable_value(
                                &mut state.stats_tab,
                                StatsSubTab::Endpoints,
                                format!("端点 Endpoints ({})", stats.endpoints.len()),
                            );
                            ui.selectable_value(
                                &mut state.stats_tab,
                                StatsSubTab::Conversations,
                                format!("会话 Conversations ({})", stats.conversations.len()),
                            );
                            ui.selectable_value(
                                &mut state.stats_tab,
                                StatsSubTab::Ports,
                                format!("端口分布 Ports ({})", stats.ports.len()),
                            );

                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.small_button("进入包列表").clicked() {
                                    action = Some(OverviewAction::GoToPackets);
                                }
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.search)
                                        .hint_text("筛选 IP / 端口 / 协议...")
                                        .desired_width(180.0),
                                );
                            });
                        });
                        ui.separator();

                        let table_h = 260.0;
                        ui.allocate_ui(vec2(ui.available_width(), table_h), |ui| match state.stats_tab {
                            StatsSubTab::Endpoints => {
                                let ep_sort = state.ep_sort;
                                let ep_desc = state.ep_desc;
                                let ep_ptr = stats.endpoints.as_ptr() as usize;
                                let ep_len = stats.endpoints.len();
                                let rows = state.ep_cache.rows(
                                    ep_ptr,
                                    ep_len,
                                    &state.search,
                                    ep_sort,
                                    ep_desc,
                                    || {
                                        stats
                                            .endpoints
                                            .iter()
                                            .map(|e| {
                                                format!("{}\n{}", e.ip_str, e.scope.label())
                                                    .to_ascii_lowercase()
                                            })
                                            .collect()
                                    },
                                    |ia, ib, sort| {
                                        let a = &stats.endpoints[ia];
                                        let b = &stats.endpoints[ib];
                                        match sort {
                                            EndpointSort::Bytes => a.total_bytes.cmp(&b.total_bytes),
                                            EndpointSort::Packets => a.packets.cmp(&b.packets),
                                            EndpointSort::TxBytes => a.tx_bytes.cmp(&b.tx_bytes),
                                            EndpointSort::RxBytes => a.rx_bytes.cmp(&b.rx_bytes),
                                            EndpointSort::Ratio => a
                                                .tx_rx_ratio
                                                .partial_cmp(&b.tx_rx_ratio)
                                                .unwrap_or(std::cmp::Ordering::Equal),
                                            EndpointSort::Flows => a.flow_count.cmp(&b.flow_count),
                                            EndpointSort::Peers => a.peer_count.cmp(&b.peer_count),
                                        }
                                    },
                                );

                                TableBuilder::new(ui)
                                    .id_salt("ep_virt_table")
                                    .striped(true)
                                    .resizable(true)
                                    .column(Column::initial(145.0).at_least(100.0))
                                    .column(Column::initial(74.0).at_least(54.0))
                                    .column(Column::initial(72.0).at_least(52.0))
                                    .column(Column::initial(92.0).at_least(68.0))
                                    .column(Column::initial(66.0).at_least(50.0))
                                    .column(Column::initial(145.0).at_least(100.0))
                                    .column(Column::initial(145.0).at_least(100.0))
                                    .column(Column::initial(78.0).at_least(60.0))
                                    .column(Column::initial(58.0).at_least(44.0))
                                    .column(Column::remainder().at_least(54.0))
                                    .header(24.0, |mut header| {
                                        header.col(|ui| { ui.label(RichText::new("IP 地址").size(11.5).strong().color(t.text_muted)); });
                                        header.col(|ui| { ui.label(RichText::new("范围").size(11.5).strong().color(t.text_muted)); });
                                        header.col(|ui| { sort_header_btn(ui, t, "包数", EndpointSort::Packets, &mut state.ep_sort, &mut state.ep_desc); });
                                        header.col(|ui| { sort_header_btn(ui, t, "总字节", EndpointSort::Bytes, &mut state.ep_sort, &mut state.ep_desc); });
                                        header.col(|ui| { ui.label(RichText::new("占比").size(11.5).strong().color(t.text_muted)); });
                                        header.col(|ui| { sort_header_btn(ui, t, "Tx 发送", EndpointSort::TxBytes, &mut state.ep_sort, &mut state.ep_desc); });
                                        header.col(|ui| { sort_header_btn(ui, t, "Rx 接收", EndpointSort::RxBytes, &mut state.ep_sort, &mut state.ep_desc); });
                                        header.col(|ui| { sort_header_btn(ui, t, "Tx/Rx 比", EndpointSort::Ratio, &mut state.ep_sort, &mut state.ep_desc); });
                                        header.col(|ui| { sort_header_btn(ui, t, "流数", EndpointSort::Flows, &mut state.ep_sort, &mut state.ep_desc); });
                                        header.col(|ui| { sort_header_btn(ui, t, "对端数", EndpointSort::Peers, &mut state.ep_sort, &mut state.ep_desc); });
                                    })
                                    .body(|body| {
                                        body.rows(22.0, rows.len(), |mut row| {
                                            let e = &stats.endpoints[rows[row.index()]];
                                            row.col(|ui| {
                                                if ui
                                                    .link(RichText::new(&e.ip_str).monospace().size(11.5).color(t.primary))
                                                    .on_hover_text("点击在包列表中过滤该 IP")
                                                    .clicked()
                                                {
                                                    let field = if e.ip_str.contains(':') {
                                                        "ipv6.addr"
                                                    } else {
                                                        "ip.addr"
                                                    };
                                                    action = Some(OverviewAction::ApplyFilter(format!(
                                                        "{field} == {}",
                                                        e.ip_str
                                                    )));
                                                }
                                            });
                                            row.col(|ui| {
                                                let tc = match e.scope {
                                                    IpScope::Private | IpScope::Loopback => t.text_secondary,
                                                    IpScope::TestNet => t.primary,
                                                    IpScope::Multicast => t.ok,
                                                    IpScope::Public => t.warn,
                                                };
                                                ui.label(RichText::new(e.scope.label()).size(11.0).color(tc));
                                            });
                                            row.col(|ui| { ui.label(RichText::new(e.packets.to_string()).monospace().size(11.3)); });
                                            row.col(|ui| { ui.label(RichText::new(fmt_bytes(e.total_bytes)).monospace().size(11.3)); });
                                            row.col(|ui| { ui.label(RichText::new(format!("{:.1}%", e.byte_pct)).monospace().size(11.3).color(t.text_secondary)); });
                                            row.col(|ui| { ui.label(RichText::new(format!("{} ({})", fmt_bytes(e.tx_bytes), e.tx_packets)).monospace().size(11.0)); });
                                            row.col(|ui| { ui.label(RichText::new(format!("{} ({})", fmt_bytes(e.rx_bytes), e.rx_packets)).monospace().size(11.0)); });
                                            row.col(|ui| {
                                                let ratio_str = if e.tx_rx_ratio.is_infinite() {
                                                    "∞".to_string()
                                                } else {
                                                    format!("{:.2}x", e.tx_rx_ratio)
                                                };
                                                let rc = if e.tx_rx_ratio > 3.0 && e.tx_bytes > 4096 {
                                                    t.err
                                                } else if e.tx_rx_ratio > 1.5 && e.tx_bytes > 4096 {
                                                    t.warn
                                                } else {
                                                    t.text_secondary
                                                };
                                                ui.label(RichText::new(ratio_str).monospace().size(11.3).strong().color(rc));
                                            });
                                            row.col(|ui| { ui.label(RichText::new(e.flow_count.to_string()).monospace().size(11.3)); });
                                            row.col(|ui| { ui.label(RichText::new(e.peer_count.to_string()).monospace().size(11.3)); });
                                        });
                                    });
                            }
                            StatsSubTab::Conversations => {
                                let conv_sort = state.conv_sort;
                                let conv_desc = state.conv_desc;
                                let conv_ptr = stats.conversations.as_ptr() as usize;
                                let conv_len = stats.conversations.len();
                                let rows = state.conv_cache.rows(
                                    conv_ptr,
                                    conv_len,
                                    &state.search,
                                    conv_sort,
                                    conv_desc,
                                    || {
                                        stats
                                            .conversations
                                            .iter()
                                            .map(|c| {
                                                format!(
                                                    "{}\n{}\n{}",
                                                    c.src, c.dst, c.proto_label
                                                )
                                                .to_ascii_lowercase()
                                            })
                                            .collect()
                                    },
                                    |ia, ib, sort| {
                                        let a = &stats.conversations[ia];
                                        let b = &stats.conversations[ib];
                                        match sort {
                                            ConvSort::WireBytes => a.wire_bytes.cmp(&b.wire_bytes),
                                            ConvSort::Packets => a.packets.cmp(&b.packets),
                                            ConvSort::A2b => a.a2b_payload.cmp(&b.a2b_payload),
                                            ConvSort::B2a => a.b2a_payload.cmp(&b.b2a_payload),
                                            ConvSort::Duration => a.duration_ms.cmp(&b.duration_ms),
                                            ConvSort::Id => a.id.cmp(&b.id),
                                        }
                                    },
                                );

                                TableBuilder::new(ui)
                                    .id_salt("conv_virt_table")
                                    .striped(true)
                                    .resizable(true)
                                    .column(Column::initial(64.0).at_least(48.0))
                                    .column(Column::initial(66.0).at_least(48.0))
                                    .column(Column::initial(172.0).at_least(110.0))
                                    .column(Column::initial(172.0).at_least(110.0))
                                    .column(Column::initial(64.0).at_least(48.0))
                                    .column(Column::initial(92.0).at_least(68.0))
                                    .column(Column::initial(58.0).at_least(44.0))
                                    .column(Column::initial(88.0).at_least(64.0))
                                    .column(Column::initial(88.0).at_least(64.0))
                                    .column(Column::remainder().at_least(60.0))
                                    .header(24.0, |mut header| {
                                        header.col(|ui| { sort_header_btn(ui, t, "流 ID", ConvSort::Id, &mut state.conv_sort, &mut state.conv_desc); });
                                        header.col(|ui| { ui.label(RichText::new("协议").size(11.5).strong().color(t.text_muted)); });
                                        header.col(|ui| { ui.label(RichText::new("端点 A").size(11.5).strong().color(t.text_muted)); });
                                        header.col(|ui| { ui.label(RichText::new("端点 B").size(11.5).strong().color(t.text_muted)); });
                                        header.col(|ui| { sort_header_btn(ui, t, "包数", ConvSort::Packets, &mut state.conv_sort, &mut state.conv_desc); });
                                        header.col(|ui| { sort_header_btn(ui, t, "总字节", ConvSort::WireBytes, &mut state.conv_sort, &mut state.conv_desc); });
                                        header.col(|ui| { ui.label(RichText::new("占比").size(11.5).strong().color(t.text_muted)); });
                                        header.col(|ui| { sort_header_btn(ui, t, "A→B 载荷", ConvSort::A2b, &mut state.conv_sort, &mut state.conv_desc); });
                                        header.col(|ui| { sort_header_btn(ui, t, "B→A 载荷", ConvSort::B2a, &mut state.conv_sort, &mut state.conv_desc); });
                                        header.col(|ui| { sort_header_btn(ui, t, "持续", ConvSort::Duration, &mut state.conv_sort, &mut state.conv_desc); });
                                    })
                                    .body(|body| {
                                        body.rows(22.0, rows.len(), |mut row| {
                                            let c = &stats.conversations[rows[row.index()]];
                                            row.col(|ui| {
                                                if ui
                                                    .link(RichText::new(format!("#{}", c.display_ord)).monospace().color(t.primary))
                                                    .on_hover_text("点击追踪该会话流（按协议内序号，与 tcp/udp.stream 一致）")
                                                    .clicked()
                                                {
                                                    action = Some(OverviewAction::FollowStream(c.id));
                                                }
                                            });
                                            row.col(|ui| {
                                                let badge_key = c.app_proto.as_deref().unwrap_or(&c.proto_label);
                                                ui.label(
                                                    RichText::new(&c.proto_label)
                                                        .size(11.2)
                                                        .strong()
                                                        .color(t.proto_badge_fg(badge_key)),
                                                );
                                            });
                                            row.col(|ui| { ui.add(egui::Label::new(RichText::new(&c.src).monospace().size(11.3)).truncate()); });
                                            row.col(|ui| { ui.add(egui::Label::new(RichText::new(&c.dst).monospace().size(11.3)).truncate()); });
                                            row.col(|ui| { ui.label(RichText::new(c.packets.to_string()).monospace().size(11.3)); });
                                            row.col(|ui| { ui.label(RichText::new(fmt_bytes(c.wire_bytes)).monospace().size(11.3)); });
                                            row.col(|ui| { ui.label(RichText::new(format!("{:.1}%", c.byte_pct)).monospace().size(11.2).color(t.text_secondary)); });
                                            row.col(|ui| { ui.label(RichText::new(fmt_bytes(c.a2b_payload)).monospace().size(11.0)); });
                                            row.col(|ui| { ui.label(RichText::new(fmt_bytes(c.b2a_payload)).monospace().size(11.0)); });
                                            row.col(|ui| {
                                                let dur_s = if c.truncated {
                                                    format!("{:.2}s*", c.duration_ms as f64 / 1000.0)
                                                } else {
                                                    format!("{:.2}s", c.duration_ms as f64 / 1000.0)
                                                };
                                                ui.label(RichText::new(dur_s).monospace().size(11.2).color(t.text_secondary));
                                            });
                                        });
                                    });
                            }
                            StatsSubTab::Ports => {
                                let port_sort = state.port_sort;
                                let port_desc = state.port_desc;
                                let port_ptr = stats.ports.as_ptr() as usize;
                                let port_len = stats.ports.len();
                                let rows = state.port_cache.rows(
                                    port_ptr,
                                    port_len,
                                    &state.search,
                                    port_sort,
                                    port_desc,
                                    || {
                                        stats
                                            .ports
                                            .iter()
                                            .map(|p| {
                                                format!(
                                                    "{}\n{}\n{}",
                                                    p.port, p.guess_service, p.transport
                                                )
                                                .to_ascii_lowercase()
                                            })
                                            .collect()
                                    },
                                    |ia, ib, sort| {
                                        let a = &stats.ports[ia];
                                        let b = &stats.ports[ib];
                                        match sort {
                                            PortSort::Bytes => a.bytes.cmp(&b.bytes),
                                            PortSort::Packets => a.packets.cmp(&b.packets),
                                            PortSort::Streams => a.stream_count.cmp(&b.stream_count),
                                            PortSort::Port => a.port.cmp(&b.port),
                                        }
                                    },
                                );

                                TableBuilder::new(ui)
                                    .id_salt("port_virt_table")
                                    .striped(true)
                                    .resizable(true)
                                    .column(Column::initial(80.0).at_least(56.0))
                                    .column(Column::initial(80.0).at_least(56.0))
                                    .column(Column::initial(120.0).at_least(80.0))
                                    .column(Column::initial(80.0).at_least(56.0))
                                    .column(Column::initial(90.0).at_least(60.0))
                                    .column(Column::initial(110.0).at_least(76.0))
                                    .column(Column::remainder().at_least(76.0))
                                    .header(24.0, |mut header| {
                                        header.col(|ui| { sort_header_btn(ui, t, "端口", PortSort::Port, &mut state.port_sort, &mut state.port_desc); });
                                        header.col(|ui| { ui.label(RichText::new("传输层").size(11.5).strong().color(t.text_muted)); });
                                        header.col(|ui| { ui.label(RichText::new("常见服务").size(11.5).strong().color(t.text_muted)); });
                                        header.col(|ui| { sort_header_btn(ui, t, "流数", PortSort::Streams, &mut state.port_sort, &mut state.port_desc); });
                                        header.col(|ui| { sort_header_btn(ui, t, "包数", PortSort::Packets, &mut state.port_sort, &mut state.port_desc); });
                                        header.col(|ui| { sort_header_btn(ui, t, "总字节", PortSort::Bytes, &mut state.port_sort, &mut state.port_desc); });
                                        header.col(|ui| { ui.label(RichText::new("字节占比").size(11.5).strong().color(t.text_muted)); });
                                    })
                                    .body(|body| {
                                        body.rows(22.0, rows.len(), |mut row| {
                                            let p = &stats.ports[rows[row.index()]];
                                            let expr = if p.transport == "UDP" {
                                                format!("udp.port == {}", p.port)
                                            } else {
                                                format!("tcp.port == {}", p.port)
                                            };
                                            row.col(|ui| {
                                                if ui
                                                    .link(RichText::new(p.port.to_string()).monospace().color(t.primary))
                                                    .on_hover_text(format!("点击过滤 {expr}"))
                                                    .clicked()
                                                {
                                                    action = Some(OverviewAction::ApplyFilter(expr));
                                                }
                                            });
                                            row.col(|ui| { ui.label(RichText::new(p.transport).monospace().size(11.3).color(t.proto_badge_fg(p.transport))); });
                                            row.col(|ui| { ui.label(RichText::new(p.guess_service).size(11.3).color(t.text_secondary)); });
                                            row.col(|ui| { ui.label(RichText::new(p.stream_count.to_string()).monospace().size(11.3)); });
                                            row.col(|ui| { ui.label(RichText::new(p.packets.to_string()).monospace().size(11.3)); });
                                            row.col(|ui| { ui.label(RichText::new(fmt_bytes(p.bytes)).monospace().size(11.3)); });
                                            row.col(|ui| { ui.label(RichText::new(format!("{:.1}%", p.byte_pct)).monospace().size(11.2).color(t.text_secondary)); });
                                        });
                                    });
                            }
                        });
                    },
                );
            });
        });

    action
}
