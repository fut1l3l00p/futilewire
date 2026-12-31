use super::*;

impl FutilewireApp {
    pub(super) fn show_close_confirm_dialog(&mut self, ctx: &egui::Context) {
        if !self.show_close_confirm {
            return;
        }
        let q_count = self.session_quarantine_files.len();
        let is_busy = self.has_active_background_tasks();
        let has_cap = self.capture.is_some();
        let t = self.tokens;
        let mut action: Option<u8> = None;
        egui::Modal::new(egui::Id::unique("futilewire_close_confirm")).show(ctx, |ui| {
                ui.set_min_width(360.0);
                ui.label(
                    RichText::new("确认退出")
                        .strong()
                        .size(14.0)
                        .color(t.text_primary),
                );
                ui.separator();
                if is_busy {
                    ui.label(
                        RichText::new("当前仍有后台扫描、解密或导出任务正在运行。")
                            .color(t.warn),
                    );
                }
                if has_cap {
                    ui.label(RichText::new("已打开抓包会话与分析结果。").color(t.text_primary));
                }
                if q_count > 0 {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!(
                            "本次会话在系统临时隔离区写入了 {q_count} 个只读文件（不会触碰用户导出目录）："
                        ))
                        .color(t.text_secondary),
                    );
                    ui.label(
                        RichText::new(default_quarantine_dir().display().to_string())
                            .monospace()
                            .size(10.8)
                            .color(t.text_muted),
                    );
                }
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if q_count > 0 {
                        if ui.button("清理本次隔离文件并退出").clicked() {
                            action = Some(1);
                        }
                        if ui.button("保留隔离文件并退出").clicked() {
                            action = Some(2);
                        }
                        if ui.button("取消").clicked() {
                            action = Some(3);
                        }
                    } else {
                        if ui.button("确认退出").clicked() {
                            action = Some(2);
                        }
                        if ui.button("取消").clicked() {
                            action = Some(3);
                        }
                    }
                });
            });
        match action {
            Some(1) => {
                let qdir = default_quarantine_dir();
                let _ = cleanup_session_quarantine_files(&self.session_quarantine_files, &qdir);
                self.session_quarantine_files.clear();
                self.show_close_confirm = false;
                self.allow_close = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Some(2) => {
                self.show_close_confirm = false;
                self.allow_close = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Some(3) => {
                self.show_close_confirm = false;
            }
            _ => {}
        }
    }

    pub(super) fn set_theme(&mut self, ctx: &egui::Context, next: AppTheme) {
        if self.theme != next {
            self.theme = next;
            self.tokens = apply_theme(ctx, next);
            self.prefs.set_theme_kind(next);
            self.save_prefs();
        }
    }

    pub(super) fn format_bytes(bytes: u64) -> String {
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

    pub(super) fn card_frame(t: &ThemeTokens) -> Frame {
        Frame::new()
            .fill(t.bg_panel)
            .stroke(Stroke::new(1.0, t.border))
            .corner_radius(CornerRadius::same(8))
            .shadow(t.shadow_card)
            .inner_margin(Margin::symmetric(14, 12))
    }

    pub(super) fn nav_item(
        ui: &mut Ui,
        t: &ThemeTokens,
        icon: IconKind,
        label: &str,
        badge: Option<&str>,
        active: bool,
        enabled: bool,
    ) -> bool {
        let desired = vec2(ui.available_width(), 34.0);
        let (rect, resp) = ui.allocate_exact_size(
            desired,
            if enabled {
                egui::Sense::click()
            } else {
                egui::Sense::hover()
            },
        );

        let painter = ui.painter();
        let bg = if active {
            t.bg_active_nav
        } else if enabled && resp.hovered() {
            t.bg_hover
        } else {
            Color32::TRANSPARENT
        };
        if bg != Color32::TRANSPARENT {
            painter.rect_filled(rect, CornerRadius::same(6), bg);
        }
        if active {
            let strip = egui::Rect::from_min_size(
                egui::pos2(rect.left(), rect.top() + 7.0),
                vec2(3.0, rect.height() - 14.0),
            );
            painter.rect_filled(strip, CornerRadius::same(2), t.primary);
        }

        let fg = if !enabled {
            t.text_muted
        } else if active {
            t.primary
        } else {
            t.text_secondary
        };

        let icon_rect = egui::Rect::from_center_size(
            egui::pos2(rect.left() + 20.0, rect.center().y),
            vec2(18.0, 18.0),
        );
        paint_icon(painter, icon_rect, icon, fg);

        let text_pos = egui::pos2(rect.left() + 36.0, rect.center().y);
        let font_id = egui::FontId::proportional(13.0);
        painter.text(text_pos, egui::Align2::LEFT_CENTER, label, font_id, fg);

        if let Some(b) = badge {
            let b_rect = egui::Rect::from_min_size(
                egui::pos2(rect.right() - 40.0, rect.center().y - 9.0),
                vec2(32.0, 18.0),
            );
            painter.rect_filled(b_rect, CornerRadius::same(4), t.bg_elevated);
            painter.text(
                b_rect.center(),
                egui::Align2::CENTER_CENTER,
                b,
                egui::FontId::proportional(10.0),
                t.text_muted,
            );
        }

        if enabled && resp.hovered() {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        enabled && resp.clicked()
    }

    pub(super) fn sidebar_contents(&mut self, ui: &mut Ui) {
        let t = self.tokens;

        // Brand header (LovelyMem style) + pin/auto-hide toggle
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(30.0, 30.0), egui::Sense::hover());
            paint_brand_mark(ui.painter(), rect, t.primary, t.primary_text);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.label(
                    RichText::new("futilewire")
                        .size(15.0)
                        .strong()
                        .color(t.text_primary),
                );
                ui.label(RichText::new("离线流量取证").size(10.5).color(t.text_muted));
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let pin_label = if self.sidebar_pinned {
                    "已固定"
                } else {
                    "固定"
                };
                let pin_btn = egui::Button::new(RichText::new(pin_label).size(10.5).color(
                    if self.sidebar_pinned {
                        t.primary
                    } else {
                        t.text_secondary
                    },
                ))
                .fill(if self.sidebar_pinned {
                    t.bg_active_nav
                } else {
                    t.bg_elevated
                })
                .stroke(Stroke::new(
                    1.0,
                    if self.sidebar_pinned {
                        t.primary
                    } else {
                        t.border
                    },
                ))
                .corner_radius(CornerRadius::same(4))
                .min_size(vec2(42.0, 22.0));
                if ui
                    .add(pin_btn)
                    .on_hover_text("固定常驻或取消固定改为鼠标靠左自动唤起")
                    .clicked()
                {
                    self.sidebar_pinned = !self.sidebar_pinned;
                    self.prefs.sidebar_pinned = self.sidebar_pinned;
                    self.save_prefs();
                }
            });
        });

        ui.add_space(16.0);
        ui.label(RichText::new("分析工作台").size(11.0).color(t.text_muted));
        ui.add_space(4.0);

        if Self::nav_item(
            ui,
            &t,
            IconKind::Overview,
            "总览与统计",
            None,
            self.active_tab == ActiveTab::Overview,
            true,
        ) {
            self.active_tab = ActiveTab::Overview;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }
        if Self::nav_item(
            ui,
            &t,
            IconKind::Packets,
            "包与会话",
            None,
            self.active_tab == ActiveTab::Packets,
            true,
        ) {
            self.active_tab = ActiveTab::Packets;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }
        if Self::nav_item(
            ui,
            &t,
            IconKind::Stream,
            "流追踪",
            None,
            self.active_tab == ActiveTab::Stream,
            true,
        ) {
            self.active_tab = ActiveTab::Stream;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }

        let file_badge = if !self.artifacts.is_empty() {
            Some(format!("{}", self.artifacts.len()))
        } else {
            None
        };
        if Self::nav_item(
            ui,
            &t,
            IconKind::Files,
            "文件与线索",
            file_badge.as_deref(),
            self.active_tab == ActiveTab::Workbench,
            true,
        ) {
            self.active_tab = ActiveTab::Workbench;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }

        if Self::nav_item(
            ui,
            &t,
            IconKind::Decode,
            "解码工作台",
            None,
            self.active_tab == ActiveTab::Decode,
            true,
        ) {
            self.active_tab = ActiveTab::Decode;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }

        let alert_total = self.web_findings.len()
            + self.webshell_findings.len()
            + self.tunnel_findings.len()
            + self.sql_blinds.len()
            + self.dns_coverts.len()
            + self.icmp_coverts.len();
        let alert_badge = if alert_total > 0 {
            Some(format!("{alert_total}"))
        } else {
            None
        };
        if Self::nav_item(
            ui,
            &t,
            IconKind::Search,
            "检测与专项",
            alert_badge.as_deref(),
            self.active_tab == ActiveTab::Analysis,
            true,
        ) {
            self.active_tab = ActiveTab::Analysis;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }

        let intel_badge = if !self.intel_report.beacons.is_empty() {
            Some(format!("{}", self.intel_report.beacons.len()))
        } else {
            None
        };
        if Self::nav_item(
            ui,
            &t,
            IconKind::Endpoints,
            "端点与心跳",
            intel_badge.as_deref(),
            self.active_tab == ActiveTab::Intel,
            true,
        ) {
            self.active_tab = ActiveTab::Intel;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }
        let sl_badge = self
            .storyline_report
            .as_ref()
            .filter(|s| !s.events.is_empty())
            .map(|s| format!("{}", s.events.len()));
        if Self::nav_item(
            ui,
            &t,
            IconKind::Timeline,
            "攻击线",
            sl_badge.as_deref(),
            self.active_tab == ActiveTab::Storyline,
            true,
        ) {
            self.active_tab = ActiveTab::Storyline;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }
        let tls_badge = if self.tls_summary.tls_packets > 0 || self.tls_summary.tls_dsb_count > 0 {
            Some(format!(
                "{}",
                self.tls_summary.ja3_top.len() + self.tls_summary.ja3s_top.len()
            ))
        } else {
            None
        };
        if Self::nav_item(
            ui,
            &t,
            IconKind::Search,
            "TLS / JA3",
            tls_badge.as_deref(),
            self.active_tab == ActiveTab::Tls,
            true,
        ) {
            self.active_tab = ActiveTab::Tls;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }
        let lateral_total = self
            .auth_lateral_report
            .groups
            .iter()
            .filter(|g| g.is_bruteforce || g.compromised_suspected)
            .count()
            + self.auth_lateral_report.lateral_hints.len()
            + self.lan_anomaly_report.arp_spoof_count
            + usize::from(self.lan_anomaly_report.rogue_dhcp_suspected)
            + self.lan_anomaly_report.icmp_redirects.len();
        let lateral_badge = (lateral_total > 0).then(|| format!("{lateral_total}"));
        if Self::nav_item(
            ui,
            &t,
            IconKind::Endpoints,
            "认证 / 内网",
            lateral_badge.as_deref(),
            self.active_tab == ActiveTab::Lateral,
            true,
        ) {
            self.active_tab = ActiveTab::Lateral;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }
        let wireless_total = self.wifi_report.aps.len()
            + self.wifi_report.hc22000_entries.len()
            + self.bt_report.devices.len()
            + self.bt_report.obex_files.len();
        let wireless_badge = if wireless_total > 0 {
            Some(format!("{wireless_total}"))
        } else {
            None
        };
        if Self::nav_item(
            ui,
            &t,
            IconKind::Wireless,
            "无线专项",
            wireless_badge.as_deref(),
            self.active_tab == ActiveTab::Wireless,
            true,
        ) {
            self.active_tab = ActiveTab::Wireless;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }
        let ics_iov_total = self.ics_report.total_anomalies + self.iov_report.total_anomalies;
        let ics_iov_badge = (ics_iov_total > 0).then(|| format!("{ics_iov_total}"));
        if Self::nav_item(
            ui,
            &t,
            IconKind::Industrial,
            "工控/车联",
            ics_iov_badge.as_deref(),
            self.active_tab == ActiveTab::IcsIov,
            true,
        ) {
            self.active_tab = ActiveTab::IcsIov;
            if !self.sidebar_pinned {
                self.sidebar_hover_open = false;
            }
        }

        // Bottom area: theme switcher + engine pill
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
            ui.add_space(2.0);
            let (dot_color, engine_label) = match self.tshark.status() {
                TsharkStatus::Available(info) => (
                    t.ok,
                    format!(
                        "tshark v{}.{}.{}",
                        info.version.major, info.version.minor, info.version.patch
                    ),
                ),
                TsharkStatus::NotFound => (t.text_muted, "纯 Rust 引擎".to_string()),
                TsharkStatus::TooOld { .. } => (t.warn, "tshark 版本过旧".to_string()),
                TsharkStatus::Error(_) => (t.err, "tshark 异常".to_string()),
            };

            let engine_btn = Frame::new()
                .fill(t.bg_elevated)
                .stroke(Stroke::new(1.0, t.border))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let (dot_r, _) =
                            ui.allocate_exact_size(vec2(8.0, 8.0), egui::Sense::hover());
                        ui.painter().circle_filled(dot_r.center(), 3.6, dot_color);
                        ui.label(
                            RichText::new(engine_label)
                                .size(11.5)
                                .color(t.text_secondary),
                        );
                    });
                });
            if engine_btn
                .response
                .interact(egui::Sense::click())
                .on_hover_text("点击查看 tshark 动态字段映射")
                .clicked()
            {
                self.show_tshark_window = !self.show_tshark_window;
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                let mut next_theme = None;
                for candidate in AppTheme::ALL {
                    let active = self.theme == candidate;
                    let btn = egui::Button::new(RichText::new(candidate.label()).size(11.5).color(
                        if active {
                            t.primary_text
                        } else {
                            t.text_secondary
                        },
                    ))
                    .fill(if active { t.primary } else { t.bg_elevated })
                    .stroke(Stroke::new(1.0, if active { t.primary } else { t.border }))
                    .corner_radius(CornerRadius::same(5))
                    .min_size(vec2(54.0, 26.0));
                    if ui.add(btn).clicked() {
                        next_theme = Some(candidate);
                    }
                }
                if let Some(kind) = next_theme {
                    self.set_theme(ui.ctx(), kind);
                }
            });
            ui.label(RichText::new("界面主题").size(11.0).color(t.text_muted));
        });
    }

    pub(super) fn show_pinned_sidebar(&mut self, ui: &mut Ui) {
        let t = self.tokens;
        egui::Panel::left("lovely_sidebar")
            .resizable(false)
            .exact_size(204.0)
            .frame(
                Frame::new()
                    .fill(t.bg_sidebar)
                    .stroke(Stroke::new(1.0, t.border))
                    .inner_margin(Margin::symmetric(12, 14)),
            )
            .show(ui, |ui| {
                self.sidebar_contents(ui);
            });
    }

    pub(super) fn show_autohide_sidebar(&mut self, ctx: &egui::Context) {
        let t = self.tokens;
        let pointer = ctx.pointer_hover_pos();
        let screen = ctx.content_rect();
        const DRAWER_W: f32 = 208.0;

        // Open when pointer approaches left edge; keep open while pointer stays inside drawer.
        if let Some(p) = pointer {
            if p.x <= 18.0 && p.y >= screen.top() && p.y <= screen.bottom() {
                self.sidebar_hover_open = true;
            } else if p.x > DRAWER_W + 18.0 {
                self.sidebar_hover_open = false;
            }
        }

        // Smooth easing animation (~160ms, drives high-FPS slide without reflowing main workspace).
        let open_t = ctx.animate_bool_with_time(
            egui::Id::unique("autohide_sidebar_anim"),
            self.sidebar_hover_open,
            0.16,
        );

        // Subtle left-edge hover trigger rail when collapsed.
        if open_t < 0.99 {
            egui::Area::new(egui::Id::unique("sidebar_edge_rail"))
                .order(egui::Order::Foreground)
                .fixed_pos(egui::pos2(0.0, screen.top()))
                .interactable(false)
                .show(ctx, |ui| {
                    let rail_rect = egui::Rect::from_min_size(
                        egui::pos2(0.0, screen.top()),
                        vec2(10.0, screen.height()),
                    );
                    let hovered = pointer.is_some_and(|p| p.x <= 22.0);
                    if hovered {
                        ui.painter().rect_filled(
                            egui::Rect::from_min_size(
                                egui::pos2(0.0, screen.top()),
                                vec2(3.0, screen.height()),
                            ),
                            0.0,
                            Color32::from_rgba_unmultiplied(
                                t.primary.r(),
                                t.primary.g(),
                                t.primary.b(),
                                140,
                            ),
                        );
                    }
                    // Centered subtle pill handle
                    let pill = egui::Rect::from_center_size(
                        egui::pos2(4.0, rail_rect.center().y),
                        vec2(4.0, 56.0),
                    );
                    ui.painter().rect_filled(
                        pill,
                        CornerRadius::same(2),
                        if hovered { t.primary } else { t.border_strong },
                    );
                });
        }

        // Floating drawer overlay (slides from -DRAWER_W to 0)
        if open_t > 0.01 {
            // Subtle backdrop scrim
            let scrim_alpha = (open_t * 38.0) as u8;
            if scrim_alpha > 0 {
                egui::Area::new(egui::Id::unique("sidebar_scrim"))
                    .order(egui::Order::Middle)
                    .fixed_pos(screen.min)
                    .interactable(false)
                    .show(ctx, |ui| {
                        ui.painter().rect_filled(
                            screen,
                            0.0,
                            Color32::from_black_alpha(scrim_alpha),
                        );
                    });
            }

            let slide_x = -DRAWER_W * (1.0 - open_t);
            let drawer_h = screen.height();
            egui::Area::new(egui::Id::unique("sidebar_drawer"))
                .order(egui::Order::Foreground)
                .fixed_pos(egui::pos2(slide_x, screen.top()))
                .show(ctx, |ui| {
                    Frame::new()
                        .fill(t.bg_sidebar)
                        .stroke(Stroke::new(1.0, t.border_strong))
                        .shadow(egui::Shadow {
                            offset: [4, 0],
                            blur: 18,
                            spread: 0,
                            color: Color32::from_black_alpha(48),
                        })
                        .inner_margin(Margin::symmetric(12, 14))
                        .show(ui, |ui| {
                            ui.allocate_ui_with_layout(
                                vec2(DRAWER_W - 24.0, (drawer_h - 28.0).max(200.0)),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    self.sidebar_contents(ui);
                                },
                            );
                        });
                });
        }
    }

    pub(super) fn show_header_bar(&mut self, ui: &mut Ui) {
        let t = self.tokens;
        egui::Panel::top("header_bar")
            .frame(
                Frame::new()
                    .fill(t.bg_panel)
                    .stroke(Stroke::new(1.0, t.border))
                    .inner_margin(Margin::symmetric(14, 9)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let open_btn = egui::Button::new(
                        RichText::new("打开抓包")
                            .strong()
                            .size(12.5)
                            .color(t.primary_text),
                    )
                    .fill(t.primary)
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::same(6))
                    .min_size(vec2(84.0, 28.0));
                    if ui.add(open_btn).clicked() {
                        self.pick_and_open();
                    }

                    if let Some(cap) = self.capture.clone() {
                        if ui
                            .add(
                                egui::Button::new(RichText::new("重新索引").size(12.5))
                                    .min_size(vec2(72.0, 28.0)),
                            )
                            .clicked()
                        {
                            let reindex_path = cap.path.clone();
                            let is_decrypted = self
                                .origin_capture_path
                                .as_ref()
                                .is_some_and(|orig| orig != &reindex_path);
                            self.open_capture_inner(reindex_path, is_decrypted);
                        }
                        ui.separator();
                        let fname = cap
                            .path
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_else(|| cap.path.display().to_string());
                        ui.label(
                            RichText::new(fname)
                                .strong()
                                .size(13.5)
                                .color(t.text_primary),
                        )
                        .on_hover_text(cap.path.display().to_string());

                        Frame::new()
                            .fill(t.bg_elevated)
                            .stroke(Stroke::new(1.0, t.border))
                            .corner_radius(CornerRadius::same(4))
                            .inner_margin(Margin::symmetric(6, 2))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(format!("{:?}", cap.format))
                                        .size(11.0)
                                        .color(t.text_secondary),
                                );
                            });

                        ui.label(
                            RichText::new(format!(
                                "{}  |  {} 包  |  {} 条流",
                                Self::format_bytes(cap.stats.file_size),
                                cap.stats.packet_count,
                                cap.streams.len()
                            ))
                            .size(12.0)
                            .color(t.text_muted),
                        );
                    } else {
                        ui.label(
                            RichText::new("将 .pcap / .pcapng / btsnoop 拖入窗口即可开始只读分析")
                                .size(12.5)
                                .color(t.text_muted),
                        );
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        // Quick theme dots on right so users can flip theme even without opening sidebar
                        let mut next_theme = None;
                        for candidate in AppTheme::ALL.into_iter().rev() {
                            let active = self.theme == candidate;
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(candidate.label()).size(11.0).color(
                                            if active {
                                                t.primary_text
                                            } else {
                                                t.text_secondary
                                            },
                                        ),
                                    )
                                    .fill(if active { t.primary } else { t.bg_elevated })
                                    .stroke(Stroke::new(
                                        1.0,
                                        if active { t.primary } else { t.border },
                                    ))
                                    .corner_radius(CornerRadius::same(5))
                                    .min_size(vec2(42.0, 24.0)),
                                )
                                .clicked()
                            {
                                next_theme = Some(candidate);
                            }
                        }
                        if let Some(kind) = next_theme {
                            self.set_theme(ui.ctx(), kind);
                        }
                    });
                });

                if let Some(err) = self.error_banner.clone() {
                    ui.add_space(6.0);
                    Frame::new()
                        .fill(t.err_bg)
                        .stroke(Stroke::new(1.0, t.err))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(err).color(t.err).size(12.5));
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("关闭").clicked() {
                                            self.error_banner = None;
                                        }
                                    },
                                );
                            });
                        });
                }

                if let Some(path) = &self.loading_path {
                    ui.add_space(6.0);
                    let frac = if self.load_progress.total_bytes > 0 {
                        (self.load_progress.bytes_read as f32
                            / self.load_progress.total_bytes as f32)
                            .clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    let bar = egui::ProgressBar::new(frac).fill(t.primary).text(format!(
                        "正在索引 {}：已扫描 {} 包（{} / {}）",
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

    pub(super) fn show_status_bar(&mut self, ui: &mut Ui) {
        let t = self.tokens;
        egui::Panel::bottom("status_bar")
            .frame(
                Frame::new()
                    .fill(t.bg_panel)
                    .stroke(Stroke::new(1.0, t.border))
                    .inner_margin(Margin::symmetric(14, 4)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if let Some(cap) = &self.capture {
                        ui.label(
                            RichText::new(format!(
                                "索引结构 {} B/包  |  稀疏元数据 {} 条  |  畸形 {}  截断 {}  分片丢弃 {}  DSB {}",
                                std::mem::size_of::<futilewire_core::PacketRecord>(),
                                cap.meta.len(),
                                cap.stats.malformed_count,
                                cap.stats.truncated_count,
                                cap.stats.fragment_drops,
                                cap.stats.dsb_count
                            ))
                            .size(11.0)
                            .color(t.text_muted),
                        );
                    } else {
                        ui.label(
                            RichText::new("只读证据保护已启用 · 未打开抓包文件")
                                .size(11.0)
                                .color(t.text_muted),
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (dot_color, engine_label) = match self.tshark.status() {
                            TsharkStatus::Available(info) => (
                                t.ok,
                                format!(
                                    "tshark v{}.{}.{}",
                                    info.version.major, info.version.minor, info.version.patch
                                ),
                            ),
                            TsharkStatus::NotFound => (t.text_muted, "纯 Rust".to_string()),
                            TsharkStatus::TooOld { .. } => (t.warn, "tshark 过旧".to_string()),
                            TsharkStatus::Error(_) => (t.err, "tshark 异常".to_string()),
                        };
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(engine_label).size(11.0).color(t.text_secondary),
                                )
                                .frame(false),
                            )
                            .on_hover_text("点击查看 tshark 动态字段映射")
                            .clicked()
                        {
                            self.show_tshark_window = !self.show_tshark_window;
                        }
                        let (dot_r, _) =
                            ui.allocate_exact_size(vec2(8.0, 8.0), egui::Sense::hover());
                        ui.painter().circle_filled(dot_r.center(), 3.2, dot_color);
                        ui.separator();
                        let font_state = match (&self.loaded_fonts.ui, &self.loaded_fonts.mono) {
                            (Some(_), Some(_)) => "系统字体就绪",
                            (Some(_), None) => "中文字体就绪",
                            _ => "默认字体",
                        };
                        ui.label(
                            RichText::new(format!("{font_state}  |  v{}", env!("CARGO_PKG_VERSION")))
                                .size(11.0)
                                .color(t.text_muted),
                        );
                    });
                });
            });
    }

    pub(super) fn show_tshark_dialog(&mut self, ctx: &egui::Context) {
        if !self.show_tshark_window {
            return;
        }
        let t = self.tokens;
        let mut open = self.show_tshark_window;
        egui::Window::new("tshark 增强引擎诊断")
            .open(&mut open)
            .resizable(true)
            .default_width(560.0)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(self.tshark.summary_line())
                        .strong()
                        .color(t.text_primary),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("自定义路径")
                            .size(12.0)
                            .color(t.text_secondary),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.tshark_path_input)
                            .hint_text("留空则自动探测 PATH / 默认目录")
                            .desired_width(290.0)
                            .font(egui::TextStyle::Monospace),
                    );
                    if ui.button("浏览...").clicked()
                        && let Some(p) = rfd::FileDialog::new().pick_file()
                    {
                        self.tshark_path_input = p.display().to_string();
                    }
                    if ui
                        .add_enabled(!self.tshark_detecting, egui::Button::new("应用并探测"))
                        .clicked()
                    {
                        let trimmed = self.tshark_path_input.trim();
                        self.prefs.tshark_path = if trimmed.is_empty() {
                            None
                        } else {
                            Some(PathBuf::from(trimmed))
                        };
                        self.save_prefs();
                        self.redetect_tshark();
                    }
                    if ui
                        .add_enabled(!self.tshark_detecting, egui::Button::new("重置"))
                        .clicked()
                    {
                        self.tshark_path_input.clear();
                        self.prefs.tshark_path = None;
                        self.prefs.tshark_timeout_secs = 30;
                        self.save_prefs();
                        self.redetect_tshark();
                    }
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("超时（秒，1–600）")
                            .size(12.0)
                            .color(t.text_secondary),
                    );
                    let resp = ui.add(
                        egui::DragValue::new(&mut self.prefs.tshark_timeout_secs)
                            .range(1..=600)
                            .speed(1.0),
                    );
                    if resp.drag_stopped() || resp.lost_focus() {
                        self.tshark = self
                            .tshark
                            .clone()
                            .with_timeout_secs(Some(self.prefs.tshark_timeout_secs));
                        self.save_prefs();
                    }
                });
                ui.separator();
                ui.label(
                    RichText::new("通过 `-G fields` 动态验证的跨版本字段映射：")
                        .size(12.0)
                        .color(t.text_secondary),
                );
                ui.add_space(4.0);
                ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                    egui::Grid::new("tshark_fields_grid")
                        .striped(true)
                        .num_columns(2)
                        .spacing([18.0, 5.0])
                        .show(ui, |ui| {
                            for (key, val) in self.tshark.resolved_mappings() {
                                ui.label(RichText::new(key).monospace().color(t.primary));
                                match val {
                                    Some(field) => {
                                        ui.label(RichText::new(field).monospace().color(t.ok));
                                    }
                                    None => {
                                        ui.label(
                                            RichText::new("当前版本未提供")
                                                .small()
                                                .color(t.text_muted),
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

    pub(super) fn show_external_launch_modal(&mut self, ctx: &egui::Context) {
        let Some(prepared) = self.pending_external_launch.clone() else {
            return;
        };
        let t = self.tokens;
        let mut cancel = false;
        let mut confirm = false;
        egui::Modal::new(egui::Id::unique("futilewire_external_launch_confirm")).show(ctx, |ui| {
            ui.set_min_width(420.0);
            ui.label(
                RichText::new("确认唤起外部工具（接口 C）")
                    .strong()
                    .size(14.0)
                    .color(t.text_primary),
            );
            ui.separator();
            ui.label(
                RichText::new(format!(
                    "即将直接启动外部程序（不使用 Shell）：{}",
                    futilewire_core::sanitize_terminal_inline(&prepared.name)
                ))
                .strong()
                .color(t.warn),
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new("可执行文件完整路径：")
                    .size(11.0)
                    .color(t.text_muted),
            );
            ui.label(
                RichText::new(prepared.exe_path.display().to_string())
                    .monospace()
                    .size(11.0)
                    .color(t.text_primary),
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new("独立参数数组 (argv)：")
                    .size(11.0)
                    .color(t.text_muted),
            );
            if prepared.argv.is_empty() {
                ui.label(
                    RichText::new("（无参数）")
                        .size(11.0)
                        .color(t.text_secondary),
                );
            } else {
                for (i, a) in prepared.argv.iter().enumerate() {
                    ui.label(
                        RichText::new(format!("  [{i}] {a}"))
                            .monospace()
                            .size(11.0)
                            .color(t.text_primary),
                    );
                }
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui
                    .add(
                        egui::Button::new(RichText::new("确认启动").color(t.primary_text))
                            .fill(t.primary),
                    )
                    .clicked()
                {
                    confirm = true;
                }
                if ui.button("取消").clicked() {
                    cancel = true;
                }
            });
        });
        if cancel {
            self.pending_external_launch = None;
        } else if confirm {
            self.pending_external_launch = None;
            if let Err(e) = futilewire_core::revalidate_external_tool_exe(&prepared.exe_path) {
                self.workbench_ui.status_msg =
                    Some((format!("安全拒绝：外部工具校验失败：{e}"), true));
                return;
            }
            match std::process::Command::new(&prepared.exe_path)
                .args(&prepared.argv)
                .spawn()
            {
                Ok(_) => {
                    self.workbench_ui.status_msg =
                        Some((format!("已启动外部工具：{}", prepared.name), false));
                }
                Err(e) => {
                    self.workbench_ui.status_msg = Some((format!("启动外部工具失败：{e}"), true));
                }
            }
        }
    }

    pub(super) fn show_empty_state(&mut self, ui: &mut Ui) {
        let t = self.tokens;
        ui.vertical_centered(|ui| {
            let top_pad = (ui.available_height() * 0.16).max(36.0);
            ui.add_space(top_pad);

            Frame::new()
                .fill(t.bg_panel)
                .stroke(Stroke::new(1.0, t.border))
                .corner_radius(CornerRadius::same(14))
                .shadow(t.shadow_card)
                .inner_margin(Margin::symmetric(44, 38))
                .show(ui, |ui| {
                    ui.set_max_width(480.0);
                    ui.vertical_centered(|ui| {
                        let (mark_rect, _) =
                            ui.allocate_exact_size(vec2(56.0, 56.0), egui::Sense::hover());
                        paint_brand_mark(ui.painter(), mark_rect, t.primary, t.primary_text);
                        ui.add_space(16.0);
                        ui.label(
                            RichText::new("打开离线抓包文件")
                                .size(22.0)
                                .strong()
                                .color(t.text_primary),
                        );
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(
                                "支持 PCAP、PCAPNG（含 DSB 密钥块）与 Android btsnoop 日志。\n原始文件全程只读打开，大文件采用流式偏移索引保持低内存。",
                            )
                            .size(13.0)
                            .color(t.text_secondary),
                        );
                        ui.add_space(22.0);
                        let cta = egui::Button::new(
                            RichText::new("选择抓包文件")
                                .size(14.0)
                                .strong()
                                .color(t.primary_text),
                        )
                        .fill(t.primary)
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(8))
                        .min_size(vec2(168.0, 38.0));
                        if ui.add(cta).clicked() {
                            self.pick_and_open();
                        }
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new("也可直接拖拽文件到本窗口任意区域")
                                .size(12.0)
                                .color(t.text_muted),
                        );
                    });
                });
        });
    }

    pub(super) fn show_overview(&mut self, ui: &mut Ui) {
        let Some(cap) = self.capture.clone() else {
            self.show_empty_state(ui);
            return;
        };
        let t = self.tokens;

        if let Some(act) = show_overview_dashboard(
            ui,
            &t,
            &cap,
            &self.overview_stats,
            &self.timeline_histogram,
            self.time_window,
            &mut self.timeline_brush,
            &mut self.overview_ui,
        ) {
            match act {
                OverviewAction::ApplyFilter(expr) => {
                    self.filter_input = expr;
                    self.apply_filter();
                    self.active_tab = ActiveTab::Packets;
                }
                OverviewAction::FollowStream(id) => {
                    self.open_stream(id);
                }
                OverviewAction::GoToPackets => {
                    self.active_tab = ActiveTab::Packets;
                }
                OverviewAction::SetTimeWindow(tw) => self.set_time_window(Some(tw)),
                OverviewAction::ClearTimeWindow => self.set_time_window(None),
            }
        }
    }

    pub(super) fn show_filter_bar(&mut self, ui: &mut Ui) {
        let t = self.tokens;

        // Wireshark-style semantic filter tint
        let (bar_bg, bar_border) = if self.filter_error.is_some() {
            (t.err_bg, t.err)
        } else if self.filter_running || self.filter_engine == FilterEngine::TsharkFallback {
            (t.warn_bg, t.warn)
        } else if self.filter_engine == FilterEngine::RustCore {
            (t.ok_bg, t.ok)
        } else {
            (t.bg_input, t.border_strong)
        };

        Frame::new()
            .fill(t.bg_panel)
            .stroke(Stroke::new(1.0, t.border))
            .corner_radius(CornerRadius::same(8))
            .shadow(t.shadow_card)
            .inner_margin(Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let right_controls_w = 240.0;
                    let input_w = (ui.available_width() - right_controls_w).max(180.0);
                    Frame::new()
                        .fill(bar_bg)
                        .stroke(Stroke::new(1.2, bar_border))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(8, 3))
                        .show(ui, |ui| {
                            ui.set_width(input_w);
                            ui.horizontal(|ui| {
                                let (icon_r, _) =
                                    ui.allocate_exact_size(vec2(15.0, 15.0), egui::Sense::hover());
                                paint_icon(ui.painter(), icon_r, IconKind::Search, t.text_muted);

                                let resp = ui.add(
                                    egui::TextEdit::singleline(&mut self.filter_input)
                                        .hint_text("Wireshark 显示过滤（Ctrl+F 聚焦），如 http || frame.time_relative >= 10")
                                        .desired_width((input_w - 26.0).max(120.0))
                                        .font(egui::TextStyle::Monospace)
                                        .frame(Frame::NONE),
                                );
                                if self.focus_filter_next {
                                    resp.request_focus();
                                    self.focus_filter_next = false;
                                }
                                let enter =
                                    resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                if enter {
                                    self.apply_filter();
                                }
                            });
                        });

                    if ui
                        .add(
                            egui::Button::new(RichText::new("应用").color(t.primary_text).size(12.5))
                                .fill(t.primary)
                                .stroke(Stroke::NONE)
                                .min_size(vec2(52.0, 26.0)),
                        )
                        .clicked()
                    {
                        self.apply_filter();
                    }
                    if ui
                        .add(egui::Button::new(RichText::new("清空").size(12.5)).min_size(vec2(48.0, 26.0)))
                        .clicked()
                    {
                        self.filter_input.clear();
                        self.apply_filter();
                    }

                    if self.filter_running {
                        ui.spinner();
                        ui.label(RichText::new("tshark").small().color(t.warn));
                    } else {
                        let (tag, fg) = match self.filter_engine {
                            FilterEngine::None => ("全部", t.text_secondary),
                            FilterEngine::RustCore => ("Rust", t.ok),
                            FilterEngine::TsharkFallback => ("tshark", t.warn),
                        };
                        ui.label(
                            RichText::new(format!("{} 包 ({tag})", self.visible_packets.len()))
                                .size(11.5)
                                .strong()
                                .color(fg),
                        );
                    }
                });

                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 5.0;
                    ui.label(RichText::new("快捷过滤：").size(11.5).color(t.text_muted));
                    for preset in ["http", "dns", "tls", "tcp", "udp", "icmp", "ftp", "smtp"] {
                        let active = self.applied_filter == preset;
                        let chip = egui::Button::new(
                            RichText::new(preset)
                                .size(11.5)
                                .color(if active { t.primary } else { t.text_secondary }),
                        )
                        .fill(if active { t.bg_active_nav } else { t.bg_elevated })
                        .stroke(Stroke::new(1.0, if active { t.primary } else { t.border }))
                        .corner_radius(CornerRadius::same(4))
                        .min_size(vec2(0.0, 20.0));
                        if ui.add(chip).clicked() {
                            self.filter_input = preset.to_string();
                            self.apply_filter();
                        }
                    }
                    if let Some(ref cap) = self.capture
                        && let Some(tw_act) =
                            show_time_window_banner(ui, &t, self.time_window, cap.base_ts_us)
                    {
                        match tw_act {
                            TimelineWidgetAction::SetWindow(tw) => self.set_time_window(Some(tw)),
                            TimelineWidgetAction::ClearWindow => self.set_time_window(None),
                        }
                    }
                    if let Some(err) = &self.filter_error {
                        ui.label(RichText::new(err).size(11.5).color(t.err));
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let busy = self.subpcap_exporting;
                        if ui
                            .add_enabled(!busy, egui::Button::new("导出子 PCAP").small())
                            .on_hover_text("将当前筛选命中的包流式导出为新文件（剔除 PCAPNG DSB 密钥块）")
                            .clicked()
                        {
                            self.spawn_subpcap_export();
                        }
                        if busy {
                            ui.spinner();
                        }
                        if let Some((ref msg, is_err)) = self.subpcap_status {
                            ui.label(
                                RichText::new(msg)
                                    .size(11.0)
                                    .color(if is_err { t.err } else { t.ok }),
                            );
                        }
                    });
                });
            });
    }

    pub(super) fn show_packets_view(&mut self, ui: &mut Ui) {
        let Some(cap) = self.capture.clone() else {
            self.show_empty_state(ui);
            return;
        };
        let t = self.tokens;

        self.show_filter_bar(ui);
        ui.add_space(8.0);

        let avail_h = ui.available_height();
        let splitter_h = 8.0;
        let list_h = ((avail_h - splitter_h) * self.packet_split_ratio)
            .clamp(140.0, (avail_h - 160.0).max(140.0));

        let mut clicked_pkt = None;
        let mut follow_stream_id = None;
        let mut ctx_filter_expr: Option<String> = None;
        let mut ctx_bookmark: Option<Bookmark> = None;
        let mut ctx_copy_text: Option<String> = None;
        let mut ctx_copy_hex_pkt: Option<u32> = None;
        let scroll_row = if self.scroll_to_selected {
            self.selected_frame_idx
                .and_then(|idx| self.visible_packets.index_of(idx))
        } else {
            None
        };
        self.scroll_to_selected = false;

        // Top pane: Wireshark-style packet table inside a crisp LovelyMem card
        Frame::new()
            .fill(t.bg_panel)
            .stroke(Stroke::new(1.0, t.border))
            .corner_radius(CornerRadius::same(8))
            .shadow(t.shadow_card)
            .inner_margin(Margin::symmetric(0, 2))
            .show(ui, |ui| {
                ui.set_height(list_h);
                // Eliminate inter-column gaps so Wireshark protocol row tinting is seamless.
                ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
                let row_count = self.visible_packets.len();

                let table = TableBuilder::new(ui)
                    .striped(false)
                    .resizable(true)
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .column(Column::initial(58.0).at_least(44.0))
                    .column(Column::initial(88.0).at_least(68.0))
                    .column(Column::initial(156.0).at_least(96.0))
                    .column(Column::initial(156.0).at_least(96.0))
                    .column(Column::initial(74.0).at_least(58.0))
                    .column(Column::initial(58.0).at_least(44.0))
                    .column(Column::initial(46.0).at_least(36.0))
                    .column(Column::remainder().at_least(160.0));
                let table = if let Some(row) = scroll_row {
                    table.scroll_to_row(row, Some(egui::Align::Center))
                } else {
                    table
                };
                table
                    .header(26.0, |mut header| {
                        for h in [
                            "编号",
                            "相对时间(s)",
                            "源地址",
                            "目的地址",
                            "协议",
                            "长度",
                            "流",
                            "摘要",
                        ] {
                            header.col(|ui| {
                                let r = ui.max_rect();
                                ui.painter().rect_filled(r, 0.0, t.bg_elevated);
                                ui.painter().line_segment(
                                    [
                                        egui::pos2(r.left(), r.bottom()),
                                        egui::pos2(r.right(), r.bottom()),
                                    ],
                                    Stroke::new(1.0, t.border),
                                );
                                ui.add_space(7.0);
                                ui.label(
                                    RichText::new(h).size(11.5).strong().color(t.text_secondary),
                                );
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(24.0, row_count, |mut row| {
                            let Some(pkt_idx) = self.visible_packets.get(row.index()) else {
                                return;
                            };
                            let Some(rec) = cap.packets.get(pkt_idx as usize) else {
                                return;
                            };
                            let proto_label = cap.packet_protocol_label(pkt_idx as usize);
                            let is_selected = self.selected_frame_idx == Some(pkt_idx);
                            let (src, dst) = cap.packet_endpoints_fast(pkt_idx as usize);
                            let summary = cap.packet_summary(pkt_idx as usize);

                            let row_bg = if is_selected {
                                Some(t.bg_selected)
                            } else {
                                t.proto_row_tint(proto_label)
                            };

                            let mut row_clicked = false;
                            let mut row_dbl_clicked = false;

                            let paint_bg = |ui: &mut Ui, first_col: bool| {
                                let r = ui.max_rect();
                                if let Some(bg) = row_bg {
                                    ui.painter().rect_filled(r, 0.0, bg);
                                }
                                ui.painter().line_segment(
                                    [
                                        egui::pos2(r.left(), r.bottom()),
                                        egui::pos2(r.right(), r.bottom()),
                                    ],
                                    Stroke::new(0.5, t.border),
                                );
                                if first_col && is_selected {
                                    let strip =
                                        egui::Rect::from_min_size(r.min, vec2(3.0, r.height()));
                                    ui.painter().rect_filled(strip, 0.0, t.primary);
                                }
                            };

                            row.col(|ui| {
                                paint_bg(ui, true);
                                ui.add_space(8.0);
                                let resp = ui.add(
                                    egui::Label::new(
                                        RichText::new((pkt_idx + 1).to_string())
                                            .monospace()
                                            .size(11.8)
                                            .color(t.text_secondary),
                                    )
                                    .truncate()
                                    .sense(egui::Sense::click()),
                                );
                                row_clicked |= resp.clicked();
                                row_dbl_clicked |= resp.double_clicked();
                            });

                            row.col(|ui| {
                                paint_bg(ui, false);
                                ui.add_space(6.0);
                                let ts_text = if cap.packet_has_timestamp(pkt_idx as usize) {
                                    format!("{:.6}", rec.ts_rel_us as f64 / 1_000_000.0)
                                } else {
                                    "—".to_string()
                                };
                                let resp = ui.add(
                                    egui::Label::new(
                                        RichText::new(ts_text).monospace().size(11.8).color(
                                            if cap.packet_has_timestamp(pkt_idx as usize) {
                                                t.text_primary
                                            } else {
                                                t.text_muted
                                            },
                                        ),
                                    )
                                    .truncate()
                                    .sense(egui::Sense::click()),
                                );
                                row_clicked |= resp.clicked();
                                row_dbl_clicked |= resp.double_clicked();
                            });

                            row.col(|ui| {
                                paint_bg(ui, false);
                                ui.add_space(6.0);
                                let resp = ui.add(
                                    egui::Label::new(
                                        RichText::new(&src)
                                            .monospace()
                                            .size(11.8)
                                            .color(t.text_primary),
                                    )
                                    .truncate()
                                    .sense(egui::Sense::click()),
                                );
                                row_clicked |= resp.clicked();
                                row_dbl_clicked |= resp.double_clicked();
                            });

                            row.col(|ui| {
                                paint_bg(ui, false);
                                ui.add_space(6.0);
                                let resp = ui.add(
                                    egui::Label::new(
                                        RichText::new(&dst)
                                            .monospace()
                                            .size(11.8)
                                            .color(t.text_primary),
                                    )
                                    .truncate()
                                    .sense(egui::Sense::click()),
                                );
                                row_clicked |= resp.clicked();
                                row_dbl_clicked |= resp.double_clicked();
                            });

                            row.col(|ui| {
                                paint_bg(ui, false);
                                ui.add_space(6.0);
                                let fg = t.proto_badge_fg(proto_label);
                                let bg = t.proto_badge_bg(proto_label);
                                let badge_resp = Frame::new()
                                    .fill(bg)
                                    .corner_radius(CornerRadius::same(4))
                                    .inner_margin(Margin::symmetric(6, 1))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(proto_label)
                                                .size(11.0)
                                                .strong()
                                                .color(fg),
                                        );
                                    })
                                    .response
                                    .interact(egui::Sense::click());
                                row_clicked |= badge_resp.clicked();
                                row_dbl_clicked |= badge_resp.double_clicked();
                            });

                            row.col(|ui| {
                                paint_bg(ui, false);
                                ui.add_space(6.0);
                                let resp = ui.add(
                                    egui::Label::new(
                                        RichText::new(rec.origlen.to_string())
                                            .monospace()
                                            .size(11.8)
                                            .color(t.text_secondary),
                                    )
                                    .truncate()
                                    .sense(egui::Sense::click()),
                                );
                                row_clicked |= resp.clicked();
                                row_dbl_clicked |= resp.double_clicked();
                            });

                            row.col(|ui| {
                                paint_bg(ui, false);
                                ui.add_space(6.0);
                                let st = if rec.stream_id == NO_STREAM {
                                    "—".to_string()
                                } else {
                                    cap.proto_stream_ord_for(rec.stream_id)
                                        .unwrap_or(rec.stream_id)
                                        .to_string()
                                };
                                let resp = ui.add(
                                    egui::Label::new(
                                        RichText::new(st).monospace().size(11.8).color(
                                            if rec.stream_id == NO_STREAM {
                                                t.text_muted
                                            } else {
                                                t.primary
                                            },
                                        ),
                                    )
                                    .truncate()
                                    .sense(egui::Sense::click()),
                                );
                                row_clicked |= resp.clicked();
                                row_dbl_clicked |= resp.double_clicked();
                            });

                            row.col(|ui| {
                                paint_bg(ui, false);
                                ui.add_space(6.0);
                                let resp = ui.add(
                                    egui::Label::new(
                                        RichText::new(summary.clone())
                                            .size(12.0)
                                            .color(t.text_primary),
                                    )
                                    .truncate()
                                    .sense(egui::Sense::click()),
                                );
                                row_clicked |= resp.clicked();
                                row_dbl_clicked |= resp.double_clicked();
                                let sid_val = rec.stream_id;
                                resp.context_menu(|ui| {
                                    let (src_ip_only, src_is_v6) = split_endpoint_ip(&src);
                                    let (dst_ip_only, dst_is_v6) = split_endpoint_ip(&dst);
                                    let src_ip_owned = src_ip_only.to_string();
                                    let dst_ip_owned = dst_ip_only.to_string();
                                    if sid_val != NO_STREAM
                                        && ui.button(format!("追踪流 #{sid_val}")).clicked()
                                    {
                                        follow_stream_id = Some(sid_val);
                                        ui.close();
                                    }
                                    if sid_val != NO_STREAM {
                                        let is_udp =
                                            rec.proto_flags & futilewire_core::proto::UDP != 0;
                                        let ord =
                                            cap.proto_stream_ord_for(sid_val).unwrap_or(sid_val);
                                        let field =
                                            if is_udp { "udp.stream" } else { "tcp.stream" };
                                        let expr = format!("{field} == {ord}");
                                        if ui.button(format!("过滤此会话流 ({expr})")).clicked()
                                        {
                                            ctx_filter_expr = Some(expr);
                                            ui.close();
                                        }
                                    }
                                    if !src_ip_owned.is_empty()
                                        && (src_is_v6 || src_ip_owned.contains('.'))
                                    {
                                        let field = if src_is_v6 { "ipv6.src" } else { "ip.src" };
                                        let label = if src_is_v6 {
                                            "过滤源 IPv6"
                                        } else {
                                            "过滤源 IP"
                                        };
                                        if ui.button(format!("{label} ({src_ip_owned})")).clicked()
                                        {
                                            ctx_filter_expr =
                                                Some(format!("{field} == {src_ip_owned}"));
                                            ui.close();
                                        }
                                    }
                                    if !dst_ip_owned.is_empty()
                                        && (dst_is_v6 || dst_ip_owned.contains('.'))
                                    {
                                        let field = if dst_is_v6 { "ipv6.dst" } else { "ip.dst" };
                                        let label = if dst_is_v6 {
                                            "过滤目的 IPv6"
                                        } else {
                                            "过滤目的 IP"
                                        };
                                        if ui.button(format!("{label} ({dst_ip_owned})")).clicked()
                                        {
                                            ctx_filter_expr =
                                                Some(format!("{field} == {dst_ip_owned}"));
                                            ui.close();
                                        }
                                    }
                                    ui.separator();
                                    if ui.button("添加到书签").clicked() {
                                        ctx_bookmark = Some(Bookmark {
                                            frame_idx: Some(pkt_idx),
                                            stream_id: if sid_val == NO_STREAM {
                                                None
                                            } else {
                                                Some(sid_val)
                                            },
                                            label: summary.clone(),
                                            note: String::new(),
                                        });
                                        ui.close();
                                    }
                                    if ui.button("复制摘要").clicked() {
                                        ctx_copy_text = Some(summary.clone());
                                        ui.close();
                                    }
                                    if ui.button("复制原始 Hex").clicked() {
                                        ctx_copy_hex_pkt = Some(pkt_idx);
                                        ui.close();
                                    }
                                });
                            });

                            if row_clicked {
                                clicked_pkt = Some(pkt_idx);
                            }
                            if row_dbl_clicked && rec.stream_id != NO_STREAM {
                                follow_stream_id = Some(rec.stream_id);
                            }
                        });
                    });
            });

        if let Some(pkt_idx) = clicked_pkt {
            self.select_packet(pkt_idx);
        }
        if let Some(expr) = ctx_filter_expr {
            self.filter_input = expr;
            self.apply_filter();
        }
        if let Some(bm) = ctx_bookmark {
            self.workbench_ui.bookmarks.push(bm);
            self.workbench_ui.status_msg =
                Some(("已添加书签到「文件与线索 → 书签与批注」".to_string(), false));
        }
        if let Some(txt) = ctx_copy_text {
            ui.ctx().copy_text(txt);
        }
        if let Some(pkt_idx) = ctx_copy_hex_pkt
            && let Ok(raw) = cap.read_packet_bytes(pkt_idx as usize)
        {
            ui.ctx().copy_text(bytes_to_hex_fast(&raw));
        }
        if let Some(sid) = follow_stream_id {
            self.open_stream(sid);
            return;
        }

        // Draggable horizontal splitter (Wireshark classic feel)
        let (h_rect, h_resp) =
            ui.allocate_exact_size(vec2(ui.available_width(), splitter_h), egui::Sense::drag());
        if h_resp.hovered() || h_resp.dragged() {
            ui.ctx().set_cursor_icon(CursorIcon::ResizeVertical);
        }
        if h_resp.dragged() && avail_h > 240.0 {
            let delta = h_resp.drag_delta().y / (avail_h - splitter_h);
            self.packet_split_ratio = (self.packet_split_ratio + delta).clamp(0.25, 0.8);
        }
        if h_resp.drag_stopped() {
            self.prefs.packet_split_ratio = self.packet_split_ratio;
            self.save_prefs();
        }
        let grip_color = if h_resp.hovered() || h_resp.dragged() {
            t.primary
        } else {
            t.border_strong
        };
        ui.painter().rect_filled(
            egui::Rect::from_center_size(h_rect.center(), vec2(44.0, 3.0)),
            CornerRadius::same(2),
            grip_color,
        );

        // Bottom resizable split: Left = Protocol Layer Tree, Right = Hex / ASCII Bytes
        let detail = self.selected_detail.clone();
        let bottom_h = ui.available_height().max(120.0);
        let total_w = ui.available_width();
        let v_splitter_w = 10.0;
        let left_w = ((total_w - v_splitter_w) * self.detail_split_ratio)
            .clamp(220.0, (total_w - 280.0).max(220.0));
        let right_w = (total_w - left_w - v_splitter_w).max(200.0);

        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;

            // Bottom-left: Protocol tree card (explicit vertical layout inside horizontal_top!)
            Frame::new()
                .fill(t.bg_panel)
                .stroke(Stroke::new(1.0, t.border))
                .corner_radius(CornerRadius::same(8))
                .shadow(t.shadow_card)
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.allocate_ui_with_layout(
                        vec2((left_w - 26.0).max(160.0), (bottom_h - 18.0).max(80.0)),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("协议层详情")
                                        .strong()
                                        .size(12.5)
                                        .color(t.text_primary),
                                );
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
                                                egui::Button::new(
                                                    RichText::new("tshark -V").small(),
                                                ),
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
                            ui.separator();

                            ScrollArea::both()
                                .id_salt("packet_tree_scroll")
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    if let Some(err) = &self.detail_error {
                                        ui.label(RichText::new(err).color(t.err));
                                    } else if let Some(ref d) = detail {
                                        for layer in &d.layers {
                                            egui::CollapsingHeader::new(
                                                RichText::new(&layer.name)
                                                    .strong()
                                                    .size(12.5)
                                                    .color(t.primary),
                                            )
                                            .default_open(true)
                                            .show(
                                                ui,
                                                |ui| {
                                                    for (k, v) in &layer.fields {
                                                        ui.horizontal(|ui| {
                                                            ui.label(
                                                                RichText::new(format!("{k}:"))
                                                                    .monospace()
                                                                    .size(11.6)
                                                                    .color(t.text_secondary),
                                                            );
                                                            ui.label(
                                                                RichText::new(v)
                                                                    .monospace()
                                                                    .size(11.6)
                                                                    .color(t.text_primary),
                                                            );
                                                        });
                                                    }
                                                },
                                            );
                                        }

                                        if let Some(tree) = &self.tshark_tree_text {
                                            ui.add_space(6.0);
                                            egui::CollapsingHeader::new(
                                                RichText::new("tshark -V 完整协议树")
                                                    .strong()
                                                    .color(t.ok),
                                            )
                                            .default_open(true)
                                            .show(
                                                ui,
                                                |ui| {
                                                    let mut s = tree.as_str();
                                                    ui.add(
                                                        egui::TextEdit::multiline(&mut s)
                                                            .font(egui::TextStyle::Monospace)
                                                            .desired_width(f32::INFINITY)
                                                            .frame(Frame::NONE),
                                                    );
                                                },
                                            );
                                        }
                                    } else {
                                        ui.label(
                                            RichText::new("点击上方任意数据包查看分层解析")
                                                .color(t.text_muted),
                                        );
                                    }
                                });
                        },
                    );
                });

            // Vertical draggable splitter
            let (v_rect, v_resp) =
                ui.allocate_exact_size(vec2(v_splitter_w, bottom_h), egui::Sense::drag());
            if v_resp.hovered() || v_resp.dragged() {
                ui.ctx().set_cursor_icon(CursorIcon::ResizeHorizontal);
            }
            if v_resp.dragged() && total_w > 480.0 {
                let delta = v_resp.drag_delta().x / (total_w - v_splitter_w);
                self.detail_split_ratio = (self.detail_split_ratio + delta).clamp(0.25, 0.72);
            }
            if v_resp.drag_stopped() {
                self.prefs.detail_split_ratio = self.detail_split_ratio;
                self.save_prefs();
            }
            let v_grip = if v_resp.hovered() || v_resp.dragged() {
                t.primary
            } else {
                t.border_strong
            };
            ui.painter().rect_filled(
                egui::Rect::from_center_size(v_rect.center(), vec2(3.0, 38.0)),
                CornerRadius::same(2),
                v_grip,
            );

            // Bottom-right: Hex / ASCII card (explicit vertical layout!)
            Frame::new()
                .fill(t.bg_panel)
                .stroke(Stroke::new(1.0, t.border))
                .corner_radius(CornerRadius::same(8))
                .shadow(t.shadow_card)
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.allocate_ui_with_layout(
                        vec2((right_w - 26.0).max(160.0), (bottom_h - 18.0).max(80.0)),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("原始字节（Hex / ASCII）")
                                        .strong()
                                        .size(12.5)
                                        .color(t.text_primary),
                                );
                                if let Some(ref d) = detail {
                                    ui.label(
                                        RichText::new(format!("{} 字节", d.raw.len()))
                                            .size(11.5)
                                            .color(t.text_muted),
                                    );
                                }
                            });
                            ui.separator();

                            if let Some(ref d) = detail {
                                show_hex_view(ui, &d.raw, 64 * 1024, &t, "pkt_hex_scroll");
                            } else {
                                ui.label(RichText::new("未选中数据包").color(t.text_muted));
                            }
                        },
                    );
                });
        });
    }

    pub(super) fn show_stream_view(&mut self, ui: &mut Ui) {
        if self.capture.is_none() {
            self.show_empty_state(ui);
            return;
        }
        let t = self.tokens;

        Frame::new()
            .fill(t.bg_panel)
            .stroke(Stroke::new(1.0, t.border))
            .corner_radius(CornerRadius::same(8))
            .shadow(t.shadow_card)
            .inner_margin(Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("流 ID").color(t.text_secondary));
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.stream_id_input)
                            .desired_width(84.0)
                            .font(egui::TextStyle::Monospace),
                    );
                    let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if (ui
                        .add(
                            egui::Button::new(
                                RichText::new("加载流").color(t.primary_text).size(12.5),
                            )
                            .fill(t.primary)
                            .stroke(Stroke::NONE)
                            .min_size(vec2(64.0, 26.0)),
                        )
                        .clicked()
                        || enter)
                        && let Ok(input_num) = self.stream_id_input.trim().parse::<u32>()
                    {
                        let target_id = if let Some(cap) = self.capture.as_ref() {
                            if let Some(active) = self.active_stream.as_ref()
                                && let Some(cur_s) = cap.streams.get(active.stream_id as usize)
                                && let Some(resolved) =
                                    cap.stream_id_for_proto_ord(cur_s.proto, input_num)
                            {
                                resolved
                            } else {
                                cap.stream_id_for_proto_ord(
                                    futilewire_core::TransportProto::Tcp,
                                    input_num,
                                )
                                .or_else(|| {
                                    cap.stream_id_for_proto_ord(
                                        futilewire_core::TransportProto::Udp,
                                        input_num,
                                    )
                                })
                                .unwrap_or(input_num)
                            }
                        } else {
                            input_num
                        };
                        self.open_stream(target_id);
                    }
                    ui.separator();
                    ui.selectable_value(&mut self.stream_mode, StreamViewMode::Text, "文本视图");
                    ui.selectable_value(&mut self.stream_mode, StreamViewMode::Hex, "Hex 视图");
                    if self.active_stream.is_some()
                        && ui.small_button("送入解码台").clicked()
                        && let Some(first_text) = self.cached_stream_texts.first()
                    {
                        self.decode_ui.input_text = first_text.clone();
                        self.active_tab = ActiveTab::Decode;
                    }

                    if let Some(s) = &self.active_stream
                        && s.truncated
                    {
                        ui.label(
                            RichText::new("已达单流重组上限，载荷已截断")
                                .size(12.0)
                                .color(t.warn),
                        );
                    }
                });
            });

        ui.add_space(8.0);

        if self.stream_loading {
            Self::card_frame(&t).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new("正在后台重组流载荷...").color(t.text_secondary));
                });
            });
            return;
        }

        if let Some(err) = &self.stream_error {
            ui.label(RichText::new(err).color(t.err));
            return;
        }

        let Some(stream) = self.active_stream.clone() else {
            Self::card_frame(&t).show(ui, |ui| {
                ui.label(
                    RichText::new(
                        "输入流 ID 加载内容，或在「总览与线索」「包与会话」中双击任意会话行直接跳转。",
                    )
                    .color(t.text_secondary),
                );
            });
            return;
        };

        if stream.segments.is_empty() {
            Self::card_frame(&t).show(ui, |ui| {
                ui.label(RichText::new("该流没有可显示的应用层载荷。").color(t.text_muted));
            });
            return;
        }

        let total_segments = stream.segments.len();
        let page_count = total_segments.div_ceil(STREAM_PAGE_SIZE).max(1);
        if self.stream_page >= page_count {
            self.stream_page = page_count - 1;
        }
        if page_count > 1 {
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(self.stream_page > 0, egui::Button::new("上一页"))
                    .clicked()
                {
                    self.stream_page = self.stream_page.saturating_sub(1);
                }
                let start_display = self.stream_page * STREAM_PAGE_SIZE + 1;
                let end_display = (start_display + STREAM_PAGE_SIZE - 1).min(total_segments);
                ui.label(
                    RichText::new(format!(
                        "片段 {}-{} / {}（第 {}/{} 页）",
                        start_display,
                        end_display,
                        total_segments,
                        self.stream_page + 1,
                        page_count
                    ))
                    .size(11.5)
                    .color(t.text_secondary),
                );
                if ui
                    .add_enabled(
                        self.stream_page + 1 < page_count,
                        egui::Button::new("下一页"),
                    )
                    .clicked()
                {
                    self.stream_page += 1;
                }
            });
            ui.add_space(6.0);
        }
        let page_start = self.stream_page * STREAM_PAGE_SIZE;
        let page_end = (page_start + STREAM_PAGE_SIZE).min(total_segments);

        ScrollArea::vertical()
            .id_salt("stream_follow_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (i, seg) in stream
                    .segments
                    .iter()
                    .enumerate()
                    .take(page_end)
                    .skip(page_start)
                {
                    let (dir, fg, bg) = if seg.is_b2a {
                        ("B → A（响应）", t.stream_b_fg, t.stream_b_bg)
                    } else {
                        ("A → B（请求）", t.stream_a_fg, t.stream_a_bg)
                    };
                    Frame::new()
                        .fill(bg)
                        .stroke(Stroke::new(1.0, t.border))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "片段 #{}  |  {}  |  {} 字节",
                                    i,
                                    dir,
                                    seg.data.len()
                                ))
                                .size(11.5)
                                .strong()
                                .color(fg),
                            );
                            ui.add_space(4.0);
                            match self.stream_mode {
                                StreamViewMode::Text => {
                                    let text = self
                                        .cached_stream_texts
                                        .get(i)
                                        .map(String::as_str)
                                        .unwrap_or("");
                                    let mut s = text;
                                    ui.add(
                                        egui::TextEdit::multiline(&mut s)
                                            .font(egui::TextStyle::Monospace)
                                            .text_color(t.text_primary)
                                            .desired_width(f32::INFINITY)
                                            .frame(Frame::NONE),
                                    );
                                }
                                StreamViewMode::Hex => {
                                    show_hex_view(
                                        ui,
                                        &seg.data,
                                        32 * 1024,
                                        &t,
                                        &format!("stream_hex_{i}"),
                                    );
                                }
                            }
                        });
                    ui.add_space(6.0);
                }
            });
    }

    pub(super) fn show_workbench_view(&mut self, ui: &mut Ui) {
        let Some(cap) = self.capture.clone() else {
            self.show_empty_state(ui);
            return;
        };
        let t = self.tokens;
        let scanning =
            self.workbench_scanning_gen == Some(self.active_capture_gen) || self.clues_searching;
        let prev_preserve = self.workbench_ui.export_preserve_name;
        let evidence_path: &Path = self
            .origin_capture_path
            .as_deref()
            .unwrap_or(cap.path.as_path());
        let act = show_workbench(
            ui,
            &t,
            &cap,
            evidence_path,
            self.artifacts.as_slice(),
            self.http_paths.as_slice(),
            self.http_txns.as_slice(),
            self.web_findings.as_slice(),
            self.webshell_findings.as_slice(),
            &mut self.prefs.noise_whitelist,
            &mut self.prefs.external_tools,
            self.ioc_report.as_deref(),
            self.last_handoff_dir.as_deref(),
            &mut self.intel_ui.evidence_redact,
            self.clues.as_slice(),
            scanning,
            &mut self.workbench_ui,
        );
        if self.workbench_ui.export_preserve_name != prev_preserve {
            self.prefs.export_preserve_name = self.workbench_ui.export_preserve_name;
            self.save_prefs();
        }
        if let Some(a) = act {
            match a {
                WorkbenchAction::FollowStream(sid) => self.open_stream(sid),
                WorkbenchAction::JumpPacket(pkt_idx) => {
                    self.active_tab = ActiveTab::Packets;
                    self.select_packet(pkt_idx);
                }
                WorkbenchAction::ApplyFilter(expr) => {
                    self.filter_input = expr;
                    self.apply_filter();
                    self.active_tab = ActiveTab::Packets;
                }
                WorkbenchAction::RunRegexSearch(pat) => self.spawn_regex_search(pat),
                WorkbenchAction::LoadDefaultClues => self.spawn_default_clues(),
                WorkbenchAction::RescanArtifacts => self.spawn_workbench_scan(),
                WorkbenchAction::CancelScan => {
                    self.cancel_scan_tasks();
                    self.workbench_ui.status_msg =
                        Some(("已取消当前扫描/检索任务".to_string(), false));
                }
                WorkbenchAction::CarvePolyglotChildren { children } => {
                    let artifacts = Arc::make_mut(&mut self.artifacts);
                    let mut existing_shas: std::collections::HashSet<String> =
                        artifacts.iter().map(|a| a.sha256.clone()).collect();
                    let mut next_id = artifacts.iter().map(|a| a.id).max().map_or(0, |m| m + 1);
                    for mut child in children {
                        if artifacts.len() >= futilewire_core::MAX_EXTRACTED_ARTIFACTS {
                            break;
                        }
                        if existing_shas.insert(child.sha256.clone()) {
                            child.id = next_id;
                            next_id += 1;
                            artifacts.push(child);
                        }
                    }
                }
                WorkbenchAction::QuarantinedFile(p) => {
                    self.record_quarantined_file(p);
                }
                WorkbenchAction::QuarantineCleaned => {
                    prune_missing_quarantine_files(&mut self.session_quarantine_files);
                }
                WorkbenchAction::DecodeImagePreview {
                    artifact_idx,
                    artifact_id,
                    sha256,
                } => {
                    let key = (artifact_id, sha256);
                    if let Some(art) = self.artifacts.get(artifact_idx)
                        && art.id == artifact_id
                        && art.sha256 == key.1
                    {
                        self.preview_gen = self.preview_gen.wrapping_add(1);
                        let preview_gen = self.preview_gen;
                        let capture_gen = self.active_capture_gen;
                        if art.data.len() > futilewire_core::MAX_PREVIEW_IMAGE_BYTES {
                            self.workbench_ui.apply_decoded_image(
                                ui.ctx(),
                                key,
                                DecodedImagePayload {
                                    color_image: None,
                                    meta_line: String::new(),
                                    error: Some(format!(
                                        "超过图片预览体积上限 {} B",
                                        futilewire_core::MAX_PREVIEW_IMAGE_BYTES
                                    )),
                                },
                            );
                        } else if let Some(meta) =
                            futilewire_core::inspect_image_metadata(&art.data)
                            && !meta.within_limits
                        {
                            self.workbench_ui.apply_decoded_image(
                                ui.ctx(),
                                key,
                                DecodedImagePayload {
                                    color_image: None,
                                    meta_line: format!(
                                        "{} · {}×{} px",
                                        meta.format, meta.width, meta.height
                                    ),
                                    error: meta.reject_reason,
                                },
                            );
                        } else {
                            let data = art.data.clone();
                            let tx = self.tx.clone();
                            let ctx = ui.ctx().clone();
                            thread::spawn(move || {
                                let result =
                                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                        decode_bounded_image(&data)
                                    }))
                                    .unwrap_or_else(|_| {
                                        DecodedImagePayload {
                                            color_image: None,
                                            meta_line: String::new(),
                                            error: Some("图片后台解码发生内部异常".to_string()),
                                        }
                                    });
                                let _ = tx.send(WorkerEvent::ImagePreviewDecoded {
                                    capture_gen,
                                    preview_gen,
                                    key,
                                    result,
                                });
                                ctx.request_repaint();
                            });
                        }
                    }
                }
                #[cfg(feature = "yara")]
                WorkbenchAction::PickYaraRules => {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("YARA 规则", &["yar", "yara"])
                        .pick_file()
                    {
                        self.workbench_ui.yara_rule_path = Some(path);
                    }
                }
                #[cfg(feature = "yara")]
                WorkbenchAction::ClearYaraRules => {
                    self.workbench_ui.yara_rule_path = None;
                }
                #[cfg(feature = "yara")]
                WorkbenchAction::RunYaraScan { custom_rules_path } => {
                    self.spawn_yara_scan(custom_rules_path);
                }
                #[cfg(feature = "yara")]
                WorkbenchAction::CancelYaraScan => {
                    if let Some(flag) = self.yara_cancel.take() {
                        flag.store(true, Ordering::Relaxed);
                    }
                    self.yara_gen = self.yara_gen.wrapping_add(1);
                    self.workbench_ui.yara_scanning = false;
                    self.workbench_ui.yara_status = Some(("已取消 YARA 扫描".to_string(), false));
                }
                WorkbenchAction::NoiseWhitelistChanged => {
                    self.save_prefs();
                    self.workbench_ui.status_msg = Some((
                        format!(
                            "已更新并保存降噪白名单（共 {} 条规则）",
                            self.prefs.noise_whitelist.rule_count()
                        ),
                        false,
                    ));
                }
                WorkbenchAction::ImportNoiseRules => {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("降噪规则 JSON", &["json"])
                        .add_filter("所有文件", &["*"])
                        .pick_file()
                    {
                        match load_noise_whitelist_file(&path) {
                            Ok(cfg) => {
                                let cnt = cfg.rule_count();
                                self.prefs.noise_whitelist = cfg;
                                self.workbench_ui.noise_inputs_synced = false;
                                self.save_prefs();
                                self.workbench_ui.status_msg = Some((
                                    format!("已安全导入降噪白名单（共 {cnt} 条规则）"),
                                    false,
                                ));
                            }
                            Err(e) => {
                                self.workbench_ui.status_msg =
                                    Some((format!("导入降噪白名单失败：{e}"), true));
                            }
                        }
                    }
                }
                WorkbenchAction::ImportIocRules => self.import_ioc_rules_dialog(),
                WorkbenchAction::ClearIocRules => self.clear_ioc_rules(),
                WorkbenchAction::ExportHandoffBundle => self.spawn_handoff_bundle_export(cap),
                WorkbenchAction::ExternalToolsChanged => {
                    self.prefs.external_tools =
                        futilewire_core::normalize_external_tools(&self.prefs.external_tools);
                    self.save_prefs();
                    self.workbench_ui.status_msg =
                        Some(("已保存外部工具配置（接口 C）".to_string(), false));
                }
                WorkbenchAction::RequestLaunchExternalTool {
                    tool_idx,
                    target_file,
                } => {
                    if let Some(tool) = self.prefs.external_tools.get(tool_idx) {
                        match futilewire_core::prepare_external_tool_launch(
                            tool,
                            self.last_handoff_dir.as_deref(),
                            target_file.as_deref(),
                        ) {
                            Ok(prepared) => {
                                self.pending_external_launch = Some(prepared);
                            }
                            Err(e) => {
                                self.workbench_ui.status_msg =
                                    Some((format!("无法准备外部工具启动：{e}"), true));
                            }
                        }
                    }
                }
            }
        }
    }
}
