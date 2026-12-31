//! Interactive offline egui canvas for the bounded correlation graph.

use std::collections::{HashMap, HashSet};

use egui::{
    Align2, Color32, CornerRadius, CursorIcon, FontId, Frame, Margin, Pos2, Rect, RichText, Sense,
    Stroke, Ui, pos2, vec2,
};
use futilewire_core::{
    CaptureIndex, CorrelationGraph, GraphNode, GraphNodeKind, MAX_GRAPH_EDGES, MAX_GRAPH_NODES,
    Severity,
};

use crate::theme::ThemeTokens;

/// Action emitted by the correlation graph canvas to jump into other views.
pub enum GraphAction {
    ApplyFilter(String),
    FollowStream(u32),
    JumpPacket(u32),
}

#[derive(Default)]
struct GraphCache {
    graph_key: Option<(usize, usize, usize, usize)>,
    valid_keys: HashSet<String>,
    node_texts: Vec<(u32, String, String)>,
    filter_key: Option<GraphFilterKey>,
    visible_ids: HashSet<u32>,
    matching_ids: HashSet<u32>,
}

#[derive(Clone, PartialEq, Eq)]
struct GraphFilterKey {
    graph_key: (usize, usize, usize, usize),
    show_host: bool,
    show_domain: bool,
    show_ja3: bool,
    show_artifact: bool,
    alerts_only: bool,
    search: String,
}

/// Interactive pan/zoom/filter/drag state for the correlation graph.
pub struct GraphUiState {
    pub show_host: bool,
    pub show_domain: bool,
    pub show_ja3: bool,
    pub show_artifact: bool,
    pub alerts_only: bool,
    pub search: String,
    pub pan: egui::Vec2,
    pub zoom: f32,
    pub selected_node: Option<String>,
    pub dragging_node: Option<String>,
    pub node_overrides: HashMap<String, (f32, f32)>,
    graph_cache: GraphCache,
}

impl Default for GraphUiState {
    fn default() -> Self {
        Self {
            show_host: true,
            show_domain: true,
            show_ja3: true,
            show_artifact: true,
            alerts_only: false,
            search: String::new(),
            pan: egui::Vec2::ZERO,
            zoom: 1.0,
            selected_node: None,
            dragging_node: None,
            node_overrides: HashMap::new(),
            graph_cache: GraphCache::default(),
        }
    }
}

impl GraphUiState {
    pub fn reset_view(&mut self) {
        self.pan = egui::Vec2::ZERO;
        self.zoom = 1.0;
    }

    pub fn reset_for_new_capture(&mut self) {
        self.reset_view();
        self.selected_node = None;
        self.dragging_node = None;
        self.node_overrides.clear();
        self.search.clear();
        self.graph_cache = GraphCache::default();
    }
}

fn node_base_color(t: &ThemeTokens, node: &GraphNode) -> Color32 {
    if node.alert_count > 0 || matches!(node.risk_level, Severity::High | Severity::Critical) {
        return t.err;
    }
    match node.kind {
        GraphNodeKind::Host => t.primary,
        GraphNodeKind::Domain => t.ok,
        GraphNodeKind::Ja3 => t.warn,
        GraphNodeKind::Artifact => Color32::from_rgb(168, 85, 247),
    }
}

fn node_radius(node: &GraphNode) -> f32 {
    let base = match node.kind {
        GraphNodeKind::Host => 9.5,
        GraphNodeKind::Domain => 7.5,
        GraphNodeKind::Ja3 => 7.0,
        GraphNodeKind::Artifact => 8.0,
    };
    let alert_bonus = (node.alert_count.min(6) as f32) * 0.9;
    let byte_bonus = ((node.traffic_bytes as f32 + 1.0).log10() - 2.0).clamp(0.0, 4.0);
    base + alert_bonus + byte_bonus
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

fn to_screen(nx: f32, ny: f32, rect: Rect, pan: egui::Vec2, zoom: f32) -> Pos2 {
    let center = rect.center();
    let dx = (nx - 0.5) * rect.width() * zoom;
    let dy = (ny - 0.5) * rect.height() * zoom;
    pos2(center.x + dx + pan.x, center.y + dy + pan.y)
}

fn from_screen(pos: Pos2, rect: Rect, pan: egui::Vec2, zoom: f32) -> (f32, f32) {
    let center = rect.center();
    let w = (rect.width() * zoom).max(1.0);
    let h = (rect.height() * zoom).max(1.0);
    let nx = 0.5 + (pos.x - center.x - pan.x) / w;
    let ny = 0.5 + (pos.y - center.y - pan.y) / h;
    (nx, ny)
}

/// Liang-Barsky segment vs axis-aligned rectangle intersection test.
fn segment_intersects_rect(p1: Pos2, p2: Pos2, rect: Rect) -> bool {
    let dx = p2.x - p1.x;
    let dy = p2.y - p1.y;
    let mut t0 = 0.0f32;
    let mut t1 = 1.0f32;
    for (p, q) in [
        (-dx, p1.x - rect.min.x),
        (dx, rect.max.x - p1.x),
        (-dy, p1.y - rect.min.y),
        (dy, rect.max.y - p1.y),
    ] {
        if p == 0.0 {
            if q < 0.0 {
                return false;
            }
        } else {
            let r = q / p;
            if p < 0.0 {
                if r > t1 {
                    return false;
                }
                if r > t0 {
                    t0 = r;
                }
            } else {
                if r < t0 {
                    return false;
                }
                if r < t1 {
                    t1 = r;
                }
            }
        }
    }
    t0 <= t1
}

/// Render the interactive bounded correlation graph panel.
pub fn show_graph_view(
    ui: &mut Ui,
    t: &ThemeTokens,
    cap: &CaptureIndex,
    graph: &CorrelationGraph,
    state: &mut GraphUiState,
) -> Option<GraphAction> {
    let mut action = None;

    // Prune stale node keys after graph rebuilds so selections/overrides never alias new nodes.
    let graph_key = (
        graph.nodes.as_ptr() as usize,
        graph.nodes.len(),
        graph.edges.as_ptr() as usize,
        graph.edges.len(),
    );
    if state.graph_cache.graph_key != Some(graph_key) {
        state.graph_cache.graph_key = Some(graph_key);
        state.graph_cache.valid_keys = graph.nodes.iter().map(|n| n.key.clone()).collect();
        state.graph_cache.node_texts = graph
            .nodes
            .iter()
            .map(|n| {
                (
                    n.id,
                    n.label.to_ascii_lowercase(),
                    n.key.to_ascii_lowercase(),
                )
            })
            .collect();
        state.graph_cache.filter_key = None;
    }
    {
        let valid_keys = &state.graph_cache.valid_keys;
        state
            .node_overrides
            .retain(|k, _| valid_keys.contains(k.as_str()));
        if state
            .selected_node
            .as_deref()
            .is_some_and(|k| !valid_keys.contains(k))
        {
            state.selected_node = None;
        }
        if state
            .dragging_node
            .as_deref()
            .is_some_and(|k| !valid_keys.contains(k))
        {
            state.dragging_node = None;
        }
    }

    // Toolbar card
    Frame::new()
        .fill(t.bg_panel)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut state.show_host, "主机");
                ui.checkbox(&mut state.show_domain, "域名");
                ui.checkbox(&mut state.show_ja3, "JA3");
                ui.checkbox(&mut state.show_artifact, "工件");
                ui.checkbox(&mut state.alerts_only, "仅看告警相关");
                ui.separator();
                ui.add(
                    egui::TextEdit::singleline(&mut state.search)
                        .desired_width(160.0)
                        .hint_text("搜索高亮 IP/域名/JA3"),
                );
                ui.separator();
                if ui.small_button("放大 +").clicked() {
                    state.zoom = (state.zoom * 1.2).clamp(0.4, 4.5);
                }
                if ui.small_button("缩小 -").clicked() {
                    state.zoom = (state.zoom / 1.2).clamp(0.4, 4.5);
                }
                if ui.small_button("重置视图").clicked() {
                    state.reset_view();
                    state.node_overrides.clear();
                }
                ui.label(
                    RichText::new(format!(
                        "节点 {} / 边 {} ({:.0}%)",
                        graph.nodes.len(),
                        graph.edges.len(),
                        state.zoom * 100.0
                    ))
                    .size(11.0)
                    .color(t.text_muted),
                );
            });
        });

    if graph.nodes_truncated || graph.edges_truncated {
        ui.add_space(4.0);
        Frame::new()
            .fill(t.warn_bg)
            .stroke(Stroke::new(1.0, t.warn))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(10, 5))
            .show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "关联图已按风险与流量权重 Top-K 裁剪（上限 {MAX_GRAPH_NODES} 节点 / {MAX_GRAPH_EDGES} 边）：节点 {} -> {}，边 {} -> {}",
                        graph.total_nodes_seen,
                        graph.nodes.len(),
                        graph.total_edges_seen,
                        graph.edges.len()
                    ))
                    .size(11.2)
                    .color(t.warn),
                );
            });
    }

    ui.add_space(6.0);

    // Filter visible nodes (cached; rebuilt only when graph/filter/search changes)
    let raw_query = state.search.trim();
    let filter_hit = state.graph_cache.filter_key.as_ref().is_some_and(|k| {
        k.graph_key == graph_key
            && k.show_host == state.show_host
            && k.show_domain == state.show_domain
            && k.show_ja3 == state.show_ja3
            && k.show_artifact == state.show_artifact
            && k.alerts_only == state.alerts_only
            && k.search.as_str() == raw_query
    });
    if !filter_hit {
        let show_host = state.show_host;
        let show_domain = state.show_domain;
        let show_ja3 = state.show_ja3;
        let show_artifact = state.show_artifact;
        let alerts_only = state.alerts_only;
        let query_lower = raw_query.to_ascii_lowercase();

        let mut alert_related: HashSet<u32> = HashSet::new();
        if alerts_only {
            for n in &graph.nodes {
                if n.alert_count > 0 || matches!(n.risk_level, Severity::High | Severity::Critical)
                {
                    alert_related.insert(n.id);
                }
            }
            for e in &graph.edges {
                if e.has_alert {
                    alert_related.insert(e.from);
                    alert_related.insert(e.to);
                }
            }
        }
        let mut visible_ids: HashSet<u32> = HashSet::new();
        for n in &graph.nodes {
            let kind_visible = match n.kind {
                GraphNodeKind::Host => show_host,
                GraphNodeKind::Domain => show_domain,
                GraphNodeKind::Ja3 => show_ja3,
                GraphNodeKind::Artifact => show_artifact,
            };
            if !kind_visible {
                continue;
            }
            if alerts_only && !alert_related.contains(&n.id) {
                continue;
            }
            visible_ids.insert(n.id);
        }

        let mut matching_ids: HashSet<u32> = HashSet::new();
        if !query_lower.is_empty() {
            for (id, label_lower, key_lower) in &state.graph_cache.node_texts {
                if visible_ids.contains(id)
                    && (label_lower.contains(&query_lower) || key_lower.contains(&query_lower))
                {
                    matching_ids.insert(*id);
                }
            }
        }

        state.graph_cache.visible_ids = visible_ids;
        state.graph_cache.matching_ids = matching_ids;
        state.graph_cache.filter_key = Some(GraphFilterKey {
            graph_key,
            show_host,
            show_domain,
            show_ja3,
            show_artifact,
            alerts_only,
            search: raw_query.to_string(),
        });
    }
    let visible_ids = &state.graph_cache.visible_ids;
    let matching_ids = &state.graph_cache.matching_ids;
    let has_query = !state.search.trim().is_empty();

    // Reserve space for bottom selected-node detail bar (only for visible selections)
    let selected_visible = state.selected_node.as_deref().is_some_and(|k| {
        graph
            .nodes
            .iter()
            .any(|n| n.key == k && visible_ids.contains(&n.id))
    });
    let detail_bar_h = if selected_visible { 64.0 } else { 26.0 };
    let canvas_h = (ui.available_height() - detail_bar_h - 8.0).clamp(280.0, 760.0);
    let canvas_w = ui.available_width().max(320.0);

    let (canvas_rect, resp) =
        ui.allocate_exact_size(vec2(canvas_w, canvas_h), Sense::click_and_drag());
    let painter = ui.painter_at(canvas_rect);
    painter.rect_filled(canvas_rect, CornerRadius::same(8), t.bg_elevated);
    painter.rect_stroke(
        canvas_rect,
        CornerRadius::same(8),
        Stroke::new(1.0, t.border),
        egui::StrokeKind::Inside,
    );

    if graph.nodes.is_empty() || visible_ids.is_empty() {
        painter.text(
            canvas_rect.center(),
            Align2::CENTER_CENTER,
            if graph.nodes.is_empty() {
                "暂无关联实体数据（打开抓包并完成扫描后自动生成）"
            } else {
                "当前筛选条件下无可见节点"
            },
            FontId::proportional(13.0),
            t.text_muted,
        );
    } else {
        // Handle scroll-wheel zoom centered on pointer before projecting nodes
        if resp.hovered() {
            let scroll_y = ui.input(|i| i.smooth_scroll_delta.y);
            if scroll_y.abs() > 0.5 {
                let factor = (1.0 + scroll_y * 0.0025).clamp(0.82, 1.22);
                let old_zoom = state.zoom;
                let new_zoom = (old_zoom * factor).clamp(0.4, 4.5);
                if let Some(p) = resp.hover_pos() {
                    let center = canvas_rect.center();
                    let rel = p - center - state.pan;
                    state.pan -= rel * (new_zoom / old_zoom - 1.0);
                }
                state.zoom = new_zoom;
            }
        }

        // Resolve drag-start hit target and apply background pan before projecting
        // nodes so zoom/pan updates render in the same frame (no one-frame lag).
        if resp.drag_started()
            && let Some(origin) = resp.interact_pointer_pos()
        {
            let hit = graph
                .nodes
                .iter()
                .filter(|n| visible_ids.contains(&n.id))
                .find_map(|n| {
                    let (nx, ny) = state
                        .node_overrides
                        .get(&n.key)
                        .copied()
                        .unwrap_or((n.x, n.y));
                    let sp = to_screen(nx, ny, canvas_rect, state.pan, state.zoom);
                    (sp.distance(origin) <= node_radius(n) + 6.0).then_some(n.key.clone())
                });
            if let Some(nkey) = hit {
                state.dragging_node = Some(nkey.clone());
                state.selected_node = Some(nkey);
            } else {
                state.dragging_node = None;
            }
        }
        if resp.dragged() && state.dragging_node.is_none() {
            state.pan += resp.drag_delta();
        }

        // Compute current screen positions (using the updated pan/zoom)
        let mut screen_pos: HashMap<u32, Pos2> = HashMap::with_capacity(visible_ids.len());
        for n in &graph.nodes {
            if !visible_ids.contains(&n.id) {
                continue;
            }
            let (nx, ny) = state
                .node_overrides
                .get(&n.key)
                .copied()
                .unwrap_or((n.x, n.y));
            screen_pos.insert(n.id, to_screen(nx, ny, canvas_rect, state.pan, state.zoom));
        }

        // Determine hovered node (if not dragging)
        let dragging_id = state
            .dragging_node
            .as_deref()
            .and_then(|k| graph.nodes.iter().find(|n| n.key == k).map(|n| n.id));
        let pointer = resp.hover_pos();
        let hovered_node = if dragging_id.is_none() {
            pointer.and_then(|p| {
                let mut best: Option<(u32, f32)> = None;
                for n in &graph.nodes {
                    if let Some(&sp) = screen_pos.get(&n.id) {
                        let d = sp.distance(p);
                        let hit_r = node_radius(n) + 5.0;
                        if d <= hit_r && best.is_none_or(|(_, bd)| d < bd) {
                            best = Some((n.id, d));
                        }
                    }
                }
                best.map(|(id, _)| id)
            })
        } else {
            dragging_id
        };

        // Drag a node (background pan was already applied above)
        if resp.dragged()
            && let Some(nkey) = state.dragging_node.clone()
            && let Some(p) = resp.interact_pointer_pos()
        {
            let (nx, ny) = from_screen(p, canvas_rect, state.pan, state.zoom);
            state
                .node_overrides
                .insert(nkey.clone(), (nx.clamp(-0.5, 1.5), ny.clamp(-0.5, 1.5)));
            if let Some(node) = graph.nodes.iter().find(|n| n.key == nkey) {
                screen_pos.insert(node.id, p);
            }
        }
        if resp.drag_stopped() {
            state.dragging_node = None;
        }

        if resp.clicked() {
            state.selected_node = hovered_node
                .and_then(|nid| graph.nodes.iter().find(|n| n.id == nid))
                .map(|n| n.key.clone());
        }
        if resp.double_clicked()
            && let Some(nid) = hovered_node
            && let Some(node) = graph.nodes.iter().find(|n| n.id == nid)
        {
            if node.kind != GraphNodeKind::Host && !node.filter_expr.is_empty() {
                action = Some(GraphAction::ApplyFilter(node.filter_expr.clone()));
            } else if let Some(sid) = node.sample_stream_id {
                action = Some(GraphAction::FollowStream(sid));
            } else if !node.filter_expr.is_empty() {
                action = Some(GraphAction::ApplyFilter(node.filter_expr.clone()));
            } else if let Some(fno) = node.sample_frame_no {
                action = Some(GraphAction::JumpPacket(fno.saturating_sub(1)));
            }
        }

        if hovered_node.is_some() {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        } else if resp.dragged() {
            ui.ctx().set_cursor_icon(CursorIcon::Grabbing);
        }

        // Compute neighbor highlight set (hidden selections must not dim the graph)
        let selected_id = state.selected_node.as_deref().and_then(|k| {
            graph
                .nodes
                .iter()
                .find(|n| n.key == k && visible_ids.contains(&n.id))
                .map(|n| n.id)
        });
        let focus_id = hovered_node.or(selected_id);
        let mut focus_neighbors: HashSet<u32> = HashSet::new();
        if let Some(fid) = focus_id {
            focus_neighbors.insert(fid);
            for e in &graph.edges {
                if !visible_ids.contains(&e.from) || !visible_ids.contains(&e.to) {
                    continue;
                }
                if e.from == fid {
                    focus_neighbors.insert(e.to);
                } else if e.to == fid {
                    focus_neighbors.insert(e.from);
                }
            }
        }

        // Cull primitives outside the viewport (with a small margin) before drawing.
        let cull_rect = canvas_rect.expand(40.0);

        // Draw edges
        for e in &graph.edges {
            let (Some(&p1), Some(&p2)) = (screen_pos.get(&e.from), screen_pos.get(&e.to)) else {
                continue;
            };
            if !segment_intersects_rect(p1, p2, cull_rect) {
                continue;
            }
            let connected_to_focus = focus_id.is_some_and(|fid| e.from == fid || e.to == fid);
            let query_connected =
                has_query && (matching_ids.contains(&e.from) || matching_ids.contains(&e.to));
            let dimmed = (focus_id.is_some() && !connected_to_focus && !query_connected)
                || (has_query && !query_connected);

            let base_c = if e.has_alert { t.err } else { t.border_strong };
            let alpha = if connected_to_focus {
                0.95
            } else if dimmed {
                0.15
            } else if e.has_alert {
                0.78
            } else {
                0.48
            };
            let width = if connected_to_focus {
                2.4
            } else if e.has_alert {
                1.6
            } else {
                1.1
            };
            painter.line_segment([p1, p2], Stroke::new(width, base_c.linear_multiply(alpha)));

            if connected_to_focus {
                let mid = pos2((p1.x + p2.x) * 0.5, (p1.y + p2.y) * 0.5);
                painter.text(
                    mid,
                    Align2::CENTER_CENTER,
                    &e.relation,
                    FontId::proportional(9.5),
                    if e.has_alert { t.err } else { t.text_primary },
                );
            }
        }

        // Draw nodes
        for n in &graph.nodes {
            let Some(&sp) = screen_pos.get(&n.id) else {
                continue;
            };
            if !cull_rect.contains(sp) {
                continue;
            }
            let r = node_radius(n);
            let is_focus = focus_id == Some(n.id);
            let is_neighbor = focus_neighbors.contains(&n.id);
            let is_match = matching_ids.contains(&n.id);
            let dimmed =
                (focus_id.is_some() && !is_neighbor && !is_match) || (has_query && !is_match);

            let base = node_base_color(t, n);
            let fill = if dimmed {
                base.linear_multiply(0.24)
            } else {
                base
            };
            let stroke_c = if is_focus || is_match {
                t.text_primary
            } else {
                t.bg_panel
            };
            let stroke_w = if is_focus || is_match { 2.2 } else { 1.2 };

            painter.circle_filled(sp, r, fill);
            painter.circle_stroke(sp, r, Stroke::new(stroke_w, stroke_c));

            // Draw labels for focused/neighbor/matched/alerted/zoomed-in nodes to reduce clutter
            let show_label = is_focus
                || is_neighbor
                || is_match
                || n.alert_count > 0
                || visible_ids.len() <= 45
                || state.zoom >= 1.45;
            if show_label {
                let lc = if dimmed {
                    t.text_muted.linear_multiply(0.45)
                } else {
                    t.text_primary
                };
                painter.text(
                    pos2(sp.x, sp.y + r + 8.0),
                    Align2::CENTER_TOP,
                    &n.label,
                    FontId::proportional(if is_focus { 11.0 } else { 9.8 }),
                    lc,
                );
            }
        }

        // Hover tooltip
        if let Some(hid) = hovered_node
            && let Some(n) = graph.nodes.iter().find(|n| n.id == hid)
        {
            resp.on_hover_text(format!(
                "[{}] {}\n风险：{} | 告警：{}\n流量：{} | 包数：{}\n双击跳转（过滤/追踪流）",
                n.kind.label(),
                n.label,
                n.risk_level.label(),
                n.alert_count,
                fmt_bytes(n.traffic_bytes),
                n.packet_count
            ));
        }

        // Mini legend in top-left corner
        let legend_items = [
            ("主机", t.primary),
            ("域名", t.ok),
            ("JA3", t.warn),
            ("工件", Color32::from_rgb(168, 85, 247)),
            ("告警", t.err),
        ];
        let mut lx = canvas_rect.left() + 10.0;
        let ly = canvas_rect.top() + 12.0;
        for (lbl, col) in legend_items {
            painter.circle_filled(pos2(lx, ly), 4.0, col);
            painter.text(
                pos2(lx + 7.0, ly),
                Align2::LEFT_CENTER,
                lbl,
                FontId::proportional(10.2),
                t.text_secondary,
            );
            lx += 48.0;
        }
    }

    ui.add_space(6.0);

    // Selected node action bar (hidden selections cannot be operated)
    if let Some(sel_key) = state.selected_node.as_deref()
        && let Some(node) = graph
            .nodes
            .iter()
            .find(|n| n.key == sel_key && visible_ids.contains(&n.id))
    {
        Frame::new()
            .fill(t.bg_panel)
            .stroke(Stroke::new(1.0, t.border))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(12, 6))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!("[{}] {}", node.kind.label(), node.label))
                            .strong()
                            .size(12.0)
                            .color(node_base_color(t, node)),
                    );
                    ui.label(
                        RichText::new(format!(
                            "风险 {} · 告警 {} · {} · {} 包",
                            node.risk_level.label(),
                            node.alert_count,
                            fmt_bytes(node.traffic_bytes),
                            node.packet_count
                        ))
                        .size(11.0)
                        .color(t.text_secondary),
                    );
                    if !node.filter_expr.is_empty() && ui.small_button("应用过滤").clicked() {
                        action = Some(GraphAction::ApplyFilter(node.filter_expr.clone()));
                    }
                    if let Some(stream_id) = node.sample_stream_id {
                        let stream_ord = cap.proto_stream_ord_for(stream_id).unwrap_or(stream_id);
                        if ui.small_button(format!("追踪流 #{stream_ord}")).clicked() {
                            action = Some(GraphAction::FollowStream(stream_id));
                        }
                    }
                    if let Some(frame_no) = node.sample_frame_no
                        && ui.small_button(format!("跳至包 #{frame_no}")).clicked()
                    {
                        action = Some(GraphAction::JumpPacket(frame_no.saturating_sub(1)));
                    }
                });
            });
    } else {
        ui.label(
            RichText::new(
                "提示：拖拽背景平移，滚轮缩放，拖拽节点微调布局，悬停高亮邻边，双击节点跳转。",
            )
            .size(11.0)
            .color(t.text_muted),
        );
    }

    action
}
