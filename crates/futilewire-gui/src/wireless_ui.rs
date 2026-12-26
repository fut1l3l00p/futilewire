use egui::{Color32, CornerRadius, Frame, Margin, RichText, ScrollArea, Stroke, Ui, vec2};
use egui_extras::{Column, TableBuilder};
use futilewire_core::{BtReport, Hc22000Kind, WifiEncryption, WifiReport, render_hc22000};
use futilewire_tshark::{TsharkBridge, TsharkStatus};

use crate::theme::ThemeTokens;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WirelessSubTab {
    Wifi,
    Bluetooth,
}

pub enum WirelessAction {
    JumpPacket(u32),
    ApplyFilter(String),
    Rescan,
    ExportHc22000(String),
    DecryptWifiAndOpen { wpa_pwds: Vec<String> },
    EnrichBluetoothTshark,
    SendToDecode(String),
    QuarantineObex(usize),
    ExportObex(usize),
}

pub struct WirelessUiState {
    pub sub_tab: WirelessSubTab,
    pub wifi_search: String,
    pub bt_search: String,
    pub wpa_pwd_input: String,
    pub selected_att_idx: Option<usize>,
    pub selected_rfcomm_idx: Option<usize>,
    pub selected_obex_idx: Option<usize>,
    pub status_msg: Option<(String, bool)>,
    pub decrypting: bool,
    pub enriching_bt: bool,
}

impl Default for WirelessUiState {
    fn default() -> Self {
        Self {
            sub_tab: WirelessSubTab::Wifi,
            wifi_search: String::new(),
            bt_search: String::new(),
            wpa_pwd_input: String::new(),
            selected_att_idx: None,
            selected_rfcomm_idx: None,
            selected_obex_idx: None,
            status_msg: None,
            decrypting: false,
            enriching_bt: false,
        }
    }
}

impl WirelessUiState {
    pub fn reset_for_new_capture(&mut self, has_wifi: bool, has_bt: bool) {
        self.wpa_pwd_input.clear();
        self.selected_att_idx = None;
        self.selected_rfcomm_idx = None;
        self.selected_obex_idx = None;
        self.status_msg = None;
        self.decrypting = false;
        self.enriching_bt = false;
        if has_bt && !has_wifi {
            self.sub_tab = WirelessSubTab::Bluetooth;
        } else {
            self.sub_tab = WirelessSubTab::Wifi;
        }
    }
}

fn card_frame(t: &ThemeTokens) -> Frame {
    Frame::new()
        .fill(t.bg_panel)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(12))
}

fn enc_label(enc: &WifiEncryption) -> &'static str {
    match enc {
        WifiEncryption::Open => "Open",
        WifiEncryption::Wep => "WEP",
        WifiEncryption::Wpa => "WPA",
        WifiEncryption::Wpa2 => "WPA2",
        WifiEncryption::Wpa3 => "WPA3",
        WifiEncryption::Wpa2Wpa3 => "WPA2/WPA3",
        WifiEncryption::Unknown => "未知",
    }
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

fn fmt_bytes(bytes: usize) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn show_wireless_view(
    ui: &mut Ui,
    t: &ThemeTokens,
    wifi: &WifiReport,
    bt: &BtReport,
    tshark: &TsharkBridge,
    scanning: bool,
    state: &mut WirelessUiState,
) -> Option<WirelessAction> {
    let mut action = None;
    let tshark_ok = matches!(tshark.status(), TsharkStatus::Available(_));

    // Top summary bar & sub-tabs
    card_frame(t).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("无线专项")
                    .size(16.0)
                    .strong()
                    .color(t.text_primary),
            );
            ui.separator();
            ui.selectable_value(
                &mut state.sub_tab,
                WirelessSubTab::Wifi,
                format!("WiFi 802.11 ({})", wifi.total_wifi_packets),
            );
            ui.selectable_value(
                &mut state.sub_tab,
                WirelessSubTab::Bluetooth,
                format!("蓝牙 / BLE ({})", bt.total_bt_packets),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(!scanning, egui::Button::new("重新扫描"))
                    .clicked()
                {
                    action = Some(WirelessAction::Rescan);
                }
                if scanning {
                    ui.spinner();
                    ui.label(RichText::new("扫描中...").size(12.0).color(t.text_muted));
                }
                let badge = if tshark_ok {
                    ("tshark 增强就绪", t.ok)
                } else {
                    ("纯 Rust 模式", t.text_muted)
                };
                ui.label(RichText::new(badge.0).size(11.5).color(badge.1));
            });
        });

        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            stat_pill(ui, t, "WiFi AP", wifi.aps.len().to_string(), t.primary);
            stat_pill(
                ui,
                t,
                "WiFi 客户端",
                wifi.clients.len().to_string(),
                t.text_primary,
            );
            stat_pill(
                ui,
                t,
                "伪 AP 预警",
                wifi.rogue_aps.len().to_string(),
                if wifi.rogue_aps.is_empty() {
                    t.text_muted
                } else {
                    t.err
                },
            );
            stat_pill(
                ui,
                t,
                "Deauth/Disassoc",
                wifi.total_deauth_frames.to_string(),
                if wifi.total_deauth_frames == 0 {
                    t.text_muted
                } else {
                    t.warn
                },
            );
            stat_pill(
                ui,
                t,
                "hc22000 行",
                wifi.hc22000_entries.len().to_string(),
                if wifi.hc22000_entries.is_empty() {
                    t.text_muted
                } else {
                    t.ok
                },
            );
            stat_pill(ui, t, "蓝牙设备", bt.devices.len().to_string(), t.primary);
            stat_pill(
                ui,
                t,
                "ATT Handle",
                bt.att_handles.len().to_string(),
                t.text_primary,
            );
            stat_pill(
                ui,
                t,
                "OBEX 文件",
                bt.obex_files.len().to_string(),
                if bt.obex_files.is_empty() {
                    t.text_muted
                } else {
                    t.ok
                },
            );
        });

        if let Some((msg, is_err)) = &state.status_msg {
            ui.add_space(6.0);
            let color = if *is_err { t.err } else { t.ok };
            ui.label(RichText::new(msg).size(12.0).color(color));
        }
    });

    ui.add_space(8.0);

    match state.sub_tab {
        WirelessSubTab::Wifi => {
            if let Some(a) = show_wifi_subtab(ui, t, wifi, tshark_ok, state) {
                action = Some(a);
            }
        }
        WirelessSubTab::Bluetooth => {
            if let Some(a) = show_bt_subtab(ui, t, bt, tshark_ok, scanning, state) {
                action = Some(a);
            }
        }
    }

    action
}

fn show_wifi_subtab(
    ui: &mut Ui,
    t: &ThemeTokens,
    wifi: &WifiReport,
    tshark_ok: bool,
    state: &mut WirelessUiState,
) -> Option<WirelessAction> {
    let mut action = None;

    ScrollArea::vertical()
        .id_salt("wireless_wifi_scroll")
        .show(ui, |ui| {
            if wifi.total_wifi_packets == 0 {
                card_frame(t).show(ui, |ui| {
                    ui.label(
                        RichText::new(
                            "当前抓包未检测到 IEEE 802.11 / Radiotap 帧（link_type 105 / 127）。",
                        )
                        .color(t.text_muted),
                    );
                });
                return;
            }

            // Toolbar: search + wpa-pwd decrypt + hc22000 export
            card_frame(t).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("wpa-pwd 解密回灌:").size(12.5).strong());
                    ui.add(
                        egui::TextEdit::singleline(&mut state.wpa_pwd_input)
                            .password(true)
                            .hint_text("pass 或 pass:ssid（多组用分号 ; 分隔）")
                            .desired_width(260.0),
                    );
                    let btn = ui.add_enabled(
                        tshark_ok && !state.decrypting && !state.wpa_pwd_input.trim().is_empty(),
                        egui::Button::new(if state.decrypting {
                            "解密中..."
                        } else {
                            "解密并重新打开"
                        }),
                    );
                    if btn.clicked() {
                        let pwds: Vec<String> = state
                            .wpa_pwd_input
                            .split(';')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                        state.wpa_pwd_input.clear();
                        if !pwds.is_empty() {
                            action = Some(WirelessAction::DecryptWifiAndOpen { wpa_pwds: pwds });
                        } else {
                            state.status_msg =
                                Some(("请输入有效的非空 wpa-pwd 密钥".to_string(), true));
                        }
                    }
                    if !tshark_ok {
                        ui.label(
                            RichText::new("（需本机 tshark）")
                                .size(11.5)
                                .color(t.text_muted),
                        );
                    }
                    ui.separator();
                    if ui
                        .add_enabled(
                            !wifi.hc22000_entries.is_empty(),
                            egui::Button::new("导出 .hc22000"),
                        )
                        .clicked()
                    {
                        action = Some(WirelessAction::ExportHc22000(render_hc22000(wifi)));
                    }
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!(
                    "管理帧 {} · 控制帧 {} · 数据帧 {} · EAPOL {} · 加密数据 {} · 已剥离FCS {}",
                    wifi.mgmt_packets,
                    wifi.ctrl_packets,
                    wifi.data_packets,
                    wifi.eapol_packets,
                    wifi.protected_data_packets,
                    wifi.fcs_stripped_packets
                ))
                .size(11.5)
                .color(t.text_muted));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut state.wifi_search)
                                .hint_text("过滤 SSID / BSSID / MAC")
                                .desired_width(180.0),
                        );
                    });
                });
                if wifi.aps_truncated
                    || wifi.clients_truncated
                    || wifi.deauth_truncated
                    || wifi.hc22000_truncated
                {
                    let mut parts = Vec::new();
                    if wifi.aps_truncated {
                        parts.push("AP");
                    }
                    if wifi.clients_truncated {
                        parts.push("客户端");
                    }
                    if wifi.deauth_truncated {
                        parts.push("Deauth");
                    }
                    if wifi.hc22000_truncated {
                        parts.push("hc22000");
                    }
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!("⚠ 已达上限截断：{}", parts.join("、")))
                            .size(11.5)
                            .color(t.warn),
                    );
                }
            });

            ui.add_space(8.0);

            // Rogue AP alerts
            if !wifi.rogue_aps.is_empty() {
                card_frame(t).show(ui, |ui| {
                    ui.label(
                        RichText::new("同名多 BSSID（伪 AP）预警")
                            .size(13.5)
                            .strong()
                            .color(t.err),
                    );
                    if wifi.rogue_aps.len() > 50 {
                        ui.label(
                            RichText::new(format!("仅显示前 50 / 共 {} 组", wifi.rogue_aps.len()))
                                .size(11.5)
                                .color(t.warn),
                        );
                    }
                    ui.add_space(4.0);
                    for alert in wifi.rogue_aps.iter().take(50) {
                        let sev_color = if alert.mixed_encryption {
                            t.err
                        } else {
                            t.warn
                        };
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!("[{}]", alert.severity.to_ascii_uppercase()))
                                    .strong()
                                    .color(sev_color),
                            );
                            ui.label(
                                RichText::new(futilewire_core::sanitize_terminal_inline(
                                    &alert.ssid,
                                ))
                                .strong(),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "({} 个 BSSID: {})",
                                    alert.bssids.len(),
                                    alert.bssids.join(", ")
                                ))
                                .size(12.0)
                                .color(t.text_secondary),
                            );
                            if alert.mixed_encryption {
                                ui.label(RichText::new("混合加密风险").size(11.5).color(t.err));
                            }
                        });
                    }
                });
                ui.add_space(8.0);
            }

            let needle = state.wifi_search.trim().to_ascii_lowercase();

            // AP table
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!("接入点（AP）清单（{}）", wifi.aps.len()))
                        .size(13.5)
                        .strong(),
                );
                ui.add_space(4.0);
                let rows: Vec<_> = wifi
                    .aps
                    .iter()
                    .filter(|ap| {
                        needle.is_empty()
                            || ap.bssid.to_ascii_lowercase().contains(&needle)
                            || ap.ssid.to_ascii_lowercase().contains(&needle)
                    })
                    .collect();
                TableBuilder::new(ui)
                    .id_salt("wifi_aps_table")
                    .striped(true)
                    .resizable(true)
                    .max_scroll_height(220.0)
                    .column(Column::initial(135.0).resizable(true))
                    .column(Column::initial(170.0).resizable(true))
                    .column(Column::initial(60.0))
                    .column(Column::initial(85.0))
                    .column(Column::initial(65.0))
                    .column(Column::initial(70.0))
                    .column(Column::initial(65.0))
                    .column(Column::initial(65.0))
                    .column(Column::remainder())
                    .header(22.0, |mut h| {
                        for title in [
                            "BSSID",
                            "SSID",
                            "信道",
                            "加密",
                            "RSSI",
                            "Beacon",
                            "客户端",
                            "Deauth",
                            "操作",
                        ] {
                            h.col(|ui| {
                                ui.strong(RichText::new(title).size(12.0));
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(22.0, rows.len(), |mut row| {
                            let ap = rows[row.index()];
                            row.col(|ui| {
                                ui.monospace(&ap.bssid);
                            });
                            row.col(|ui| {
                                let display = if ap.ssid.is_empty() {
                                    "<隐藏>".to_string()
                                } else if ap.hidden {
                                    format!("{} [隐藏反推]", ap.ssid)
                                } else {
                                    ap.ssid.clone()
                                };
                                ui.label(RichText::new(display).color(if ap.hidden {
                                    t.warn
                                } else {
                                    t.text_primary
                                }));
                            });
                            row.col(|ui| {
                                ui.label(
                                    ap.channel
                                        .map(|c| c.to_string())
                                        .unwrap_or_else(|| "-".to_string()),
                                );
                            });
                            row.col(|ui| {
                                ui.label(enc_label(&ap.encryption));
                            });
                            row.col(|ui| {
                                ui.label(
                                    ap.rssi_last
                                        .map(|r| format!("{r} dBm"))
                                        .unwrap_or_else(|| "-".to_string()),
                                );
                            });
                            row.col(|ui| {
                                ui.label(ap.beacon_count.to_string());
                            });
                            row.col(|ui| {
                                ui.label(ap.client_count.to_string());
                            });
                            row.col(|ui| {
                                let total_d = ap.deauth_count + ap.disassoc_count;
                                ui.label(
                                    RichText::new(total_d.to_string()).color(if total_d > 0 {
                                        t.warn
                                    } else {
                                        t.text_muted
                                    }),
                                );
                            });
                            row.col(|ui| {
                                if ui.small_button("跳首包").clicked() {
                                    action = Some(WirelessAction::JumpPacket(
                                        ap.first_packet.saturating_sub(1),
                                    ));
                                }
                            });
                        });
                    });
            });

            ui.add_space(8.0);

            // .hc22000 entries
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "Hashcat 22000 哈希（PMKID / EAPOL）（{}）",
                        wifi.hc22000_entries.len()
                    ))
                    .size(13.5)
                    .strong(),
                );
                ui.add_space(4.0);
                if wifi.hc22000_entries.is_empty() {
                    ui.label(
                        RichText::new("未提取到有效 PMKID 或 EAPOL M1–M2 / M2–M3 握手。")
                            .size(12.0)
                            .color(t.text_muted),
                    );
                } else {
                    for entry in wifi.hc22000_entries.iter().take(100) {
                        let kind_label = match entry.kind {
                            Hc22000Kind::Pmkid => "PMKID (01)",
                            Hc22000Kind::EapolHandshake => "EAPOL (02)",
                        };
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(kind_label).strong().color(t.ok));
                            ui.label(format!(
                                "SSID={}  AP={}  STA={}",
                                futilewire_core::sanitize_terminal_inline(&entry.ssid),
                                entry.bssid,
                                entry.sta_mac
                            ));
                            if let Some(mp) = entry.message_pair {
                                ui.label(
                                    RichText::new(format!("msgpair=0x{mp:02x}"))
                                        .size(11.5)
                                        .color(t.text_muted),
                                );
                            }
                            if let Some(&first_pkt) = entry.packet_numbers.first()
                                && ui.small_button(format!("包 #{first_pkt}")).clicked()
                            {
                                action =
                                    Some(WirelessAction::JumpPacket(first_pkt.saturating_sub(1)));
                            }
                        });
                        let mut preview = entry.line.clone();
                        ui.add(
                            egui::TextEdit::singleline(&mut preview)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY),
                        );
                        ui.add_space(4.0);
                    }
                    if wifi.hc22000_entries.len() > 100 {
                        ui.label(
                            RichText::new(format!(
                                "（界面仅预览前 100 条，共 {} 条；点击「导出 .hc22000」获取全部）",
                                wifi.hc22000_entries.len()
                            ))
                            .size(11.5)
                            .color(t.text_muted),
                        );
                    }
                }
            });

            ui.add_space(8.0);

            // Clients
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!("客户端（STA）清单（{}）", wifi.clients.len()))
                        .size(13.5)
                        .strong(),
                );
                ui.add_space(4.0);
                let matching_clients = wifi
                    .clients
                    .iter()
                    .filter(|c| {
                        needle.is_empty()
                            || c.mac.to_ascii_lowercase().contains(&needle)
                            || c.associated_bssids
                                .iter()
                                .any(|b| b.to_ascii_lowercase().contains(&needle))
                            || c.probed_ssids
                                .iter()
                                .any(|s| s.to_ascii_lowercase().contains(&needle))
                    })
                    .count();
                let rows: Vec<_> = wifi
                    .clients
                    .iter()
                    .filter(|c| {
                        needle.is_empty()
                            || c.mac.to_ascii_lowercase().contains(&needle)
                            || c.associated_bssids
                                .iter()
                                .any(|b| b.to_ascii_lowercase().contains(&needle))
                            || c.probed_ssids
                                .iter()
                                .any(|s| s.to_ascii_lowercase().contains(&needle))
                    })
                    .take(200)
                    .collect();
                if matching_clients > 200 {
                    ui.label(
                        RichText::new(format!("（仅显示前 200 / 共 {matching_clients} 条）"))
                            .size(11.5)
                            .color(t.text_muted),
                    );
                }
                TableBuilder::new(ui)
                    .id_salt("wifi_clients_table")
                    .striped(true)
                    .resizable(true)
                    .max_scroll_height(180.0)
                    .column(Column::initial(135.0))
                    .column(Column::initial(200.0).resizable(true))
                    .column(Column::initial(180.0).resizable(true))
                    .column(Column::initial(70.0))
                    .column(Column::initial(65.0))
                    .column(Column::remainder())
                    .header(22.0, |mut h| {
                        for title in [
                            "STA MAC",
                            "关联 BSSID",
                            "探测 SSID",
                            "包数",
                            "Deauth",
                            "操作",
                        ] {
                            h.col(|ui| {
                                ui.strong(RichText::new(title).size(12.0));
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(22.0, rows.len(), |mut row| {
                            let c = rows[row.index()];
                            row.col(|ui| {
                                ui.monospace(&c.mac);
                            });
                            row.col(|ui| {
                                ui.label(c.associated_bssids.join(", "));
                            });
                            row.col(|ui| {
                                ui.label(c.probed_ssids.join(", "));
                            });
                            row.col(|ui| {
                                ui.label(c.packet_count.to_string());
                            });
                            row.col(|ui| {
                                ui.label(RichText::new(c.deauth_count.to_string()).color(
                                    if c.deauth_count > 0 {
                                        t.warn
                                    } else {
                                        t.text_muted
                                    },
                                ));
                            });
                            row.col(|ui| {
                                if ui.small_button("跳首包").clicked() {
                                    action = Some(WirelessAction::JumpPacket(
                                        c.first_packet.saturating_sub(1),
                                    ));
                                }
                            });
                        });
                    });
            });

            // Deauth table
            if !wifi.deauth_events.is_empty() {
                ui.add_space(8.0);
                card_frame(t).show(ui, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "Deauth / Disassoc 统计（{} 组）",
                            wifi.deauth_events.len()
                        ))
                        .size(13.5)
                        .strong()
                        .color(t.warn),
                    );
                    ui.add_space(4.0);
                    TableBuilder::new(ui)
                        .id_salt("wifi_deauth_table")
                        .striped(true)
                        .max_scroll_height(180.0)
                        .column(Column::initial(70.0))
                        .column(Column::initial(135.0))
                        .column(Column::initial(135.0))
                        .column(Column::initial(135.0))
                        .column(Column::initial(65.0))
                        .column(Column::initial(65.0))
                        .column(Column::remainder())
                        .header(22.0, |mut h| {
                            for title in [
                                "类型",
                                "BSSID",
                                "源 MAC",
                                "目标 MAC",
                                "原因码",
                                "次数",
                                "操作",
                            ] {
                                h.col(|ui| {
                                    ui.strong(RichText::new(title).size(12.0));
                                });
                            }
                        })
                        .body(|body| {
                            let shown = wifi.deauth_events.len().min(200);
                            body.rows(22.0, shown, |mut row| {
                                let ev = &wifi.deauth_events[row.index()];
                                row.col(|ui| {
                                    ui.label(if ev.is_disassoc { "Disassoc" } else { "Deauth" });
                                });
                                row.col(|ui| {
                                    ui.monospace(&ev.bssid);
                                });
                                row.col(|ui| {
                                    ui.monospace(&ev.src_mac);
                                });
                                row.col(|ui| {
                                    ui.monospace(RichText::new(&ev.dst_mac).color(
                                        if ev.is_broadcast {
                                            t.err
                                        } else {
                                            t.text_primary
                                        },
                                    ));
                                });
                                row.col(|ui| {
                                    ui.label(ev.reason_code.to_string());
                                });
                                row.col(|ui| {
                                    ui.label(ev.count.to_string());
                                });
                                row.col(|ui| {
                                    if ui.small_button("跳首包").clicked() {
                                        action = Some(WirelessAction::JumpPacket(
                                            ev.first_packet.saturating_sub(1),
                                        ));
                                    }
                                });
                            });
                        });
                });
            }

            ui.add_space(6.0);
            if ui.button("在包列表中过滤无线帧 (wlan)").clicked() {
                action = Some(WirelessAction::ApplyFilter("wlan".to_string()));
            }
        });

    action
}

fn show_bt_subtab(
    ui: &mut Ui,
    t: &ThemeTokens,
    bt: &BtReport,
    tshark_ok: bool,
    scanning: bool,
    state: &mut WirelessUiState,
) -> Option<WirelessAction> {
    let mut action = None;

    ScrollArea::vertical().id_salt("wireless_bt_scroll").show(ui, |ui| {
        if bt.total_bt_packets == 0 {
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new("当前抓包未检测到蓝牙 HCI / btsnoop 帧（link_type 187 / 201 / 251 / 254）。")
                        .color(t.text_muted),
                );
            });
            return;
        }

        card_frame(t).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(format!(
                    "HCI Cmd {} · Event {} · ACL {} · SCO {} · L2CAP {} · ATT {} · RFCOMM {} · OBEX {} · HID {}",
                    bt.hci_cmd_packets,
                    bt.hci_event_packets,
                    bt.hci_acl_packets,
                    bt.hci_sco_packets,
                    bt.l2cap_packets,
                    bt.att_packets,
                    bt.rfcomm_packets,
                    bt.obex_packets,
                    bt.hid_packets
                ))
                .size(11.5)
                .color(t.text_muted));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(
                            tshark_ok && !scanning && !state.enriching_bt,
                            egui::Button::new(if state.enriching_bt {
                                "统计中..."
                            } else {
                                "tshark 交叉计数"
                            }),
                        )
                        .clicked()
                    {
                        action = Some(WirelessAction::EnrichBluetoothTshark);
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut state.bt_search)
                            .hint_text("过滤设备 / Handle / 文件名")
                            .desired_width(180.0),
                    );
                });
            });
            if bt.tshark_enriched {
                ui.label(
                    RichText::new("✓ 已完成本机 tshark 蓝牙交叉计数（见下方说明）。")
                        .size(11.5)
                        .color(t.ok),
                );
            }
            let mut bt_truncs: Vec<&str> = Vec::new();
            if bt.devices_truncated {
                bt_truncs.push("设备");
            }
            if bt.adv_truncated {
                bt_truncs.push("广播");
            }
            if bt.att_truncated {
                bt_truncs.push("ATT句柄");
            }
            if bt.rfcomm_truncated {
                bt_truncs.push("RFCOMM");
            }
            if bt.obex_truncated {
                bt_truncs.push("OBEX");
            }
            if bt.hid_truncated {
                bt_truncs.push("HID");
            }
            if !bt_truncs.is_empty() {
                ui.label(
                    RichText::new(format!("⚠ 蓝牙结果已达上限截断：{}", bt_truncs.join("、")))
                        .size(11.5)
                        .color(t.warn),
                );
            }
            if bt.cancelled {
                ui.label(
                    RichText::new("⚠ 蓝牙分析已取消，当前结果可能不完整。")
                        .size(11.5)
                        .color(t.warn),
                );
            }
            if bt.read_errors > 0 {
                ui.label(
                    RichText::new(format!("⚠ 蓝牙读包失败 {} 次。", bt.read_errors))
                        .size(11.5)
                        .color(t.err),
                );
            }
            for note in &bt.notes {
                ui.label(
                    RichText::new(format!("• {}", futilewire_core::sanitize_terminal_inline(note)))
                        .size(11.5)
                        .color(t.text_secondary),
                );
            }
        });

        ui.add_space(8.0);
        let needle = state.bt_search.trim().to_ascii_lowercase();

        // OBEX extracted files
        if !bt.obex_files.is_empty() {
            card_frame(t).show(ui, |ui| {
                ui.label(RichText::new(format!("OBEX 提取文件（{}）", bt.obex_files.len())).size(13.5).strong().color(t.ok));
                ui.add_space(4.0);
                for (idx, f) in bt.obex_files.iter().enumerate() {
                    if !needle.is_empty()
                        && !f.artifact.filename.to_ascii_lowercase().contains(&needle)
                        && !f.artifact.sha256.to_ascii_lowercase().contains(&needle)
                    {
                        continue;
                    }
                    let selected = state.selected_obex_idx == Some(idx);
                    Frame::new()
                        .fill(if selected { t.bg_selected } else { t.bg_elevated })
                        .stroke(Stroke::new(1.0, t.border))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::same(8))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                if ui.selectable_label(selected, RichText::new(&f.artifact.filename).strong()).clicked() {
                                    state.selected_obex_idx = Some(idx);
                                }
                                ui.label(fmt_bytes(f.artifact.size));
                                ui.label(RichText::new(&f.artifact.detected_mime).size(11.5).color(t.text_muted));
                                ui.label(RichText::new(format!("源={}", f.source_proto)).size(11.5).color(t.text_muted));
                                ui.monospace(RichText::new(&f.artifact.sha256[..f.artifact.sha256.len().min(12)]).size(11.5));
                                if ui.small_button("跳首包").clicked() {
                                    action = Some(WirelessAction::JumpPacket(f.packet_number.saturating_sub(1)));
                                }
                                if ui.small_button("隔离落盘").clicked() {
                                    action = Some(WirelessAction::QuarantineObex(idx));
                                }
                                if ui.small_button("导出").clicked() {
                                    action = Some(WirelessAction::ExportObex(idx));
                                }
                            });
                        });
                    ui.add_space(4.0);
                }
            });
            ui.add_space(8.0);
        }

        // BLE ATT/GATT Handles
        card_frame(t).show(ui, |ui| {
            ui.label(RichText::new(format!("BLE ATT / GATT Handle 分组汇总（{}）", bt.att_handles.len())).size(13.5).strong());
            ui.add_space(4.0);
            if bt.att_handles.is_empty() {
                ui.label(RichText::new("未解析到 ATT 读写或通知记录。").size(12.0).color(t.text_muted));
            } else {
                TableBuilder::new(ui)
                    .id_salt("bt_att_table")
                    .striped(true)
                    .resizable(true)
                    .max_scroll_height(220.0)
                    .column(Column::initial(72.0))
                    .column(Column::initial(130.0))
                    .column(Column::initial(65.0))
                    .column(Column::initial(60.0))
                    .column(Column::initial(70.0))
                    .column(Column::initial(75.0))
                    .column(Column::initial(180.0).resizable(true))
                    .column(Column::remainder())
                    .header(22.0, |mut h| {
                        for title in ["Handle", "对端地址", "读/写", "通知/指示", "字节数", "首包", "预览", "操作"] {
                            h.col(|ui| { ui.strong(RichText::new(title).size(12.0)); });
                        }
                    })
                    .body(|body| {
                        let filtered: Vec<(usize, &_)> = bt
                            .att_handles
                            .iter()
                            .enumerate()
                            .filter(|(_, h)| {
                                needle.is_empty()
                                    || format!("0x{:04x}", h.att_handle).contains(&needle)
                                    || h.peer_addr.as_deref().unwrap_or("").to_ascii_lowercase().contains(&needle)
                                    || h.ascii_preview.to_ascii_lowercase().contains(&needle)
                            })
                            .take(200)
                            .collect();
                        body.rows(22.0, filtered.len(), |mut row| {
                            let (orig_idx, h) = filtered[row.index()];
                            row.col(|ui| {
                                if ui.selectable_label(state.selected_att_idx == Some(orig_idx), format!("0x{:04x}", h.att_handle)).clicked() {
                                    state.selected_att_idx = Some(orig_idx);
                                }
                            });
                            row.col(|ui| { ui.monospace(h.peer_addr.as_deref().unwrap_or("-")); });
                            row.col(|ui| { ui.label(format!("{}/{}", h.read_count, h.write_count)); });
                            row.col(|ui| { ui.label(format!("{}/{}", h.notify_count, h.indicate_count)); });
                            row.col(|ui| { ui.label(h.total_bytes.to_string()); });
                            row.col(|ui| { ui.label(format!("#{}", h.first_packet)); });
                            let preview = if h.ascii_preview.is_empty() {
                                h.sample_hex.clone()
                            } else {
                                futilewire_core::sanitize_terminal_inline(&h.ascii_preview)
                            };
                            row.col(|ui| { ui.monospace(&preview); });
                            row.col(|ui| {
                                ui.horizontal(|ui| {
                                    if ui.small_button("跳包").clicked() {
                                        action = Some(WirelessAction::JumpPacket(h.first_packet.saturating_sub(1)));
                                    }
                                    if ui.small_button("解码").clicked() {
                                        let payload = if h.ascii_preview.is_empty() { h.sample_hex.clone() } else { h.ascii_preview.clone() };
                                        action = Some(WirelessAction::SendToDecode(payload));
                                    }
                                });
                            });
                        });
                    });
                if let Some(sel) = state.selected_att_idx.and_then(|i| bt.att_handles.get(i)) {
                    ui.add_space(6.0);
                    ui.label(RichText::new(format!("选中 Handle 0x{:04x}（conn=0x{:04x}）Hex / ASCII 预览{}", sel.att_handle, sel.conn_handle, if sel.concat_truncated { " [已截断]" } else { "" })).size(12.0).strong());
                    let mut hex_line = sel.sample_hex.clone();
                    ui.add(egui::TextEdit::singleline(&mut hex_line).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY));
                    let mut ascii_line = sel.ascii_preview.clone();
                    ui.add(egui::TextEdit::multiline(&mut ascii_line).desired_rows(2).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY));
                }
            }
        });

        ui.add_space(8.0);

        // RFCOMM channels
        if !bt.rfcomm_channels.is_empty() {
            card_frame(t).show(ui, |ui| {
                ui.label(RichText::new(format!("RFCOMM / SPP 串口流（{}）", bt.rfcomm_channels.len())).size(13.5).strong());
                ui.add_space(4.0);
                for (idx, ch) in bt.rfcomm_channels.iter().enumerate() {
                    let selected = state.selected_rfcomm_idx == Some(idx);
                    ui.horizontal_wrapped(|ui| {
                        if ui.selectable_label(selected, format!("conn=0x{:04x} DLCI={}", ch.conn_handle, ch.dlci)).clicked() {
                            state.selected_rfcomm_idx = Some(idx);
                        }
                        ui.label(format!("TX {}B / RX {}B · {} 帧", ch.direction_tx_bytes, ch.direction_rx_bytes, ch.frame_count));
                        if ui.small_button("跳首包").clicked() {
                            action = Some(WirelessAction::JumpPacket(ch.first_packet.saturating_sub(1)));
                        }
                        if ui.small_button("送入解码台").clicked() {
                            let p = if ch.ascii_preview.is_empty() { ch.sample_hex.clone() } else { ch.ascii_preview.clone() };
                            action = Some(WirelessAction::SendToDecode(p));
                        }
                    });
                    if selected {
                        let mut preview = ch.ascii_preview.clone();
                        ui.add(egui::TextEdit::multiline(&mut preview).desired_rows(3).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY));
                    }
                }
            });
            ui.add_space(8.0);
        }

        // Devices & Advertising summary
        card_frame(t).show(ui, |ui| {
            ui.label(RichText::new(format!("发现的蓝牙设备（{}）· 广播记录 {} 条", bt.devices.len(), bt.adv_reports.len())).size(13.5).strong());
            ui.add_space(4.0);
            let total_matching_devs = bt
                .devices
                .iter()
                .filter(|d| {
                    needle.is_empty()
                        || d.address.to_ascii_lowercase().contains(&needle)
                        || d.name.as_deref().unwrap_or("").to_ascii_lowercase().contains(&needle)
                })
                .count();
            let rows: Vec<_> = bt
                .devices
                .iter()
                .filter(|d| {
                    needle.is_empty()
                        || d.address.to_ascii_lowercase().contains(&needle)
                        || d.name.as_deref().unwrap_or("").to_ascii_lowercase().contains(&needle)
                })
                .take(200)
                .collect();
            if total_matching_devs > 200 {
                ui.label(
                    RichText::new(format!("（仅显示前 200 / 共 {total_matching_devs} 条）"))
                        .size(11.5)
                        .color(t.text_muted),
                );
            }
            TableBuilder::new(ui)
                .id_salt("bt_devices_table")
                .striped(true)
                .resizable(true)
                .max_scroll_height(200.0)
                .column(Column::initial(135.0))
                .column(Column::initial(160.0).resizable(true))
                .column(Column::initial(60.0))
                .column(Column::initial(70.0))
                .column(Column::initial(60.0))
                .column(Column::initial(180.0).resizable(true))
                .column(Column::remainder())
                .header(22.0, |mut h| {
                    for title in ["地址", "设备名", "类型", "RSSI", "广播", "UUID / 厂商", "操作"] {
                        h.col(|ui| { ui.strong(RichText::new(title).size(12.0)); });
                    }
                })
                .body(|body| {
                    body.rows(22.0, rows.len(), |mut row| {
                        let d = rows[row.index()];
                        row.col(|ui| { ui.monospace(&d.address); });
                        row.col(|ui| {
                            let safe_name = d
                                .name
                                .as_deref()
                                .map(futilewire_core::sanitize_terminal_inline)
                                .unwrap_or_else(|| "-".to_string());
                            ui.label(safe_name);
                        });
                        row.col(|ui| { ui.label(if d.is_ble { "BLE" } else { "Classic" }); });
                        row.col(|ui| { ui.label(d.rssi_last.map(|r| format!("{r} dBm")).unwrap_or_else(|| "-".to_string())); });
                        row.col(|ui| { ui.label(d.adv_count.to_string()); });
                        row.col(|ui| {
                            let mut parts = Vec::new();
                            if !d.service_uuids.is_empty() {
                                parts.push(d.service_uuids.join(","));
                            }
                            if !d.manufacturer_ids.is_empty() {
                                parts.push(format!("mfr:{}", d.manufacturer_ids.join(",")));
                            }
                            ui.label(parts.join(" "));
                        });
                        row.col(|ui| {
                            if ui.small_button("跳首包").clicked() {
                                action = Some(WirelessAction::JumpPacket(d.first_packet.saturating_sub(1)));
                            }
                        });
                    });
                });
        });

        // HID reports
        if !bt.hid_reports.is_empty() {
            ui.add_space(8.0);
            card_frame(t).show(ui, |ui| {
                ui.label(RichText::new(format!("蓝牙 HID 报告（{}）", bt.hid_reports.len())).size(13.5).strong());
                if bt.hid_reports.len() > 50 {
                    ui.label(
                        RichText::new(format!("（仅显示前 50 / 共 {} 条）", bt.hid_reports.len()))
                            .size(11.5)
                            .color(t.text_muted),
                    );
                }
                ui.add_space(4.0);
                for r in bt.hid_reports.iter().take(50) {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(format!("#{} [{}] conn=0x{:04x} ({}B):", r.packet_number, r.source, r.conn_handle, r.len));
                        ui.monospace(&r.data_hex);
                        if ui.small_button("跳包").clicked() {
                            action = Some(WirelessAction::JumpPacket(r.packet_number.saturating_sub(1)));
                        }
                    });
                }
            });
        }

        ui.add_space(6.0);
        ui.allocate_ui(vec2(ui.available_width(), 28.0), |ui| {
            if ui.button("在包列表中过滤蓝牙帧 (bthci)").clicked() {
                action = Some(WirelessAction::ApplyFilter("bthci".to_string()));
            }
        });
    });

    action
}
