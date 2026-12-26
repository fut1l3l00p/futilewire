use std::path::PathBuf;

use egui::{Color32, CornerRadius, Frame, Margin, RichText, ScrollArea, Stroke, Ui};
use egui_extras::{Column, TableBuilder};
use futilewire_core::{
    Ja3AlertContext, NoiseDecision, NoiseWhitelistConfig, TlsCountEntry, TlsSummary,
    sanitize_terminal_inline, sanitize_terminal_text,
};
use futilewire_tshark::{TlsDecryptReport, TsharkBridge, TsharkStatus};

use crate::theme::ThemeTokens;

pub enum TlsAction {
    ApplyFilter(String),
    Rescan,
    PickKeylogFile,
    DecryptWithTshark { keylog_path: Option<PathBuf> },
}

pub struct TlsUiState {
    pub keylog_path: String,
    pub search: String,
    pub hide_whitelisted_ja3: bool,
    pub decrypting: bool,
    pub status_msg: Option<(String, bool)>,
    pub decrypt_report: Option<TlsDecryptReport>,
}

impl Default for TlsUiState {
    fn default() -> Self {
        Self {
            keylog_path: String::new(),
            search: String::new(),
            hide_whitelisted_ja3: true,
            decrypting: false,
            status_msg: None,
            decrypt_report: None,
        }
    }
}

impl TlsUiState {
    pub fn reset_for_new_capture(&mut self) {
        self.keylog_path.clear();
        self.search.clear();
        self.decrypting = false;
        self.status_msg = None;
        self.decrypt_report = None;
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

fn matches_query(entry: &TlsCountEntry, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    entry.value.to_ascii_lowercase().contains(needle)
        || entry
            .sample_sni
            .as_deref()
            .is_some_and(|s| s.to_ascii_lowercase().contains(needle))
        || entry
            .sample_raw
            .as_deref()
            .is_some_and(|s| s.to_ascii_lowercase().contains(needle))
}

#[allow(clippy::too_many_arguments)]
pub fn show_tls_view(
    ui: &mut Ui,
    t: &ThemeTokens,
    summary: &TlsSummary,
    noise_whitelist: &NoiseWhitelistConfig,
    ja3_alerts: &Ja3AlertContext,
    tshark: &TsharkBridge,
    scanning: bool,
    state: &mut TlsUiState,
) -> Option<TlsAction> {
    let mut action = None;
    let tshark_ok = matches!(tshark.status(), TsharkStatus::Available(_));
    let needle = state.search.trim().to_ascii_lowercase();

    ScrollArea::vertical()
        .id_salt("tls_view_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            card_frame(t).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("TLS / JA3 指纹与解密回灌")
                            .size(16.0)
                            .strong()
                            .color(t.text_primary),
                    );
                    ui.separator();
                    let badge = if tshark_ok {
                        ("tshark 解密就绪", t.ok)
                    } else {
                        ("纯 Rust 指纹模式（无 tshark）", t.text_muted)
                    };
                    ui.label(RichText::new(badge.0).size(11.5).color(badge.1));
                    if summary.tls_dsb_count > 0 {
                        ui.separator();
                        ui.label(
                            RichText::new(format!("PCAPNG TLS DSB ×{}", summary.tls_dsb_count))
                                .size(11.5)
                                .strong()
                                .color(t.ok),
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(!scanning, egui::Button::new("重新扫描"))
                            .clicked()
                        {
                            action = Some(TlsAction::Rescan);
                        }
                        if scanning || state.decrypting {
                            ui.spinner();
                        }
                    });
                });

                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    stat_pill(ui, t, "TLS 包", summary.tls_packets.to_string(), t.primary);
                    stat_pill(
                        ui,
                        t,
                        "ClientHello",
                        summary.client_hello_count.to_string(),
                        t.text_primary,
                    );
                    stat_pill(
                        ui,
                        t,
                        "ServerHello",
                        summary.server_hello_count.to_string(),
                        t.text_primary,
                    );
                    stat_pill(ui, t, "唯一 JA3", summary.ja3_top.len().to_string(), t.ok);
                    stat_pill(ui, t, "唯一 JA3S", summary.ja3s_top.len().to_string(), t.ok);
                    stat_pill(
                        ui,
                        t,
                        "DSB (TLSK/总)",
                        format!("{}/{}", summary.tls_dsb_count, summary.pcapng_dsb_count),
                        if summary.tls_dsb_count > 0 {
                            t.ok
                        } else {
                            t.text_muted
                        },
                    );
                });

                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Key Log 路径：")
                            .size(12.0)
                            .color(t.text_secondary),
                    );
                    ui.add_enabled(
                        !state.decrypting,
                        egui::TextEdit::singleline(&mut state.keylog_path)
                            .desired_width(360.0)
                            .hint_text(
                                "可选 NSS Key Log（禁止位于抓包目录树内；留空则仅使用 DSB）",
                            ),
                    );
                    if ui
                        .add_enabled(!state.decrypting, egui::Button::new("选择文件…"))
                        .clicked()
                    {
                        action = Some(TlsAction::PickKeylogFile);
                    }
                    let can_decrypt = !state.decrypting
                        && !scanning
                        && (!state.keylog_path.trim().is_empty() || summary.tls_dsb_count > 0);
                    if ui
                        .add_enabled(can_decrypt, egui::Button::new("tshark 解密回灌"))
                        .clicked()
                    {
                        let kp = {
                            let trimmed = state.keylog_path.trim();
                            if trimmed.is_empty() {
                                None
                            } else {
                                Some(PathBuf::from(trimmed))
                            }
                        };
                        action = Some(TlsAction::DecryptWithTshark { keylog_path: kp });
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut state.search)
                            .desired_width(180.0)
                            .hint_text("搜索 JA3/JA3S/SNI…"),
                    );
                    if !noise_whitelist.ja3.is_empty()
                        || !noise_whitelist.domains.is_empty()
                        || !noise_whitelist.cidrs.is_empty()
                    {
                        ui.checkbox(&mut state.hide_whitelisted_ja3, "隐藏白名单 JA3");
                    }
                });

                if summary.truncated {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("提示：TLS 指纹统计达到上限，部分低频条目已截断。")
                            .size(11.5)
                            .color(t.warn),
                    );
                }
                for note in &summary.notes {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!("说明：{}", sanitize_terminal_inline(note)))
                            .size(11.5)
                            .color(t.text_muted),
                    );
                }
                if let Some((msg, is_err)) = &state.status_msg {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(sanitize_terminal_inline(msg))
                            .size(12.0)
                            .color(if *is_err { t.err } else { t.ok }),
                    );
                }
            });

            ui.add_space(8.0);

            // JA3 table with noise whitelist evaluation
            let mut ja3_suppressed = 0usize;
            let mut ja3_exempt = 0usize;
            let mut ja3_rows: Vec<(&TlsCountEntry, NoiseDecision)> = summary
                .ja3_top
                .iter()
                .filter_map(|r| {
                    if !matches_query(r, &needle) {
                        return None;
                    }
                    let decision = ja3_alerts.evaluate_tls_entry(noise_whitelist, r);
                    match decision {
                        NoiseDecision::Suppress { .. } => {
                            ja3_suppressed += 1;
                            if state.hide_whitelisted_ja3 {
                                return None;
                            }
                        }
                        NoiseDecision::Exempt { .. } => {
                            ja3_exempt += 1;
                        }
                        NoiseDecision::Keep => {}
                    }
                    Some((r, decision))
                })
                .collect();
            ja3_rows.sort_by_key(|(_, d)| !d.is_exempt());
            ja3_rows.truncate(200);
            card_frame(t).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "JA3 指纹榜（显示 {}/{}）",
                            ja3_rows.len(),
                            summary.ja3_top.len()
                        ))
                        .size(13.5)
                        .strong()
                        .color(t.text_primary),
                    );
                    if ja3_suppressed > 0 || ja3_exempt > 0 {
                        ui.separator();
                        ui.label(
                            RichText::new(format!(
                                "白名单命中：折叠 {ja3_suppressed} | 安全豁免 {ja3_exempt}"
                            ))
                            .size(11.0)
                            .color(if ja3_exempt > 0 {
                                t.err
                            } else {
                                t.text_muted
                            }),
                        );
                    }
                });
                ui.add_space(4.0);
                if ja3_rows.is_empty() {
                    ui.label(RichText::new("暂无 JA3 记录。").color(t.text_muted));
                } else {
                    TableBuilder::new(ui)
                        .id_salt("tls_ja3_table")
                        .striped(true)
                        .column(Column::initial(260.0).resizable(true))
                        .column(Column::initial(64.0))
                        .column(Column::initial(68.0))
                        .column(Column::initial(180.0).resizable(true))
                        .column(Column::remainder().at_least(140.0))
                        .header(20.0, |mut h| {
                            h.col(|ui| {
                                ui.strong("JA3 MD5");
                            });
                            h.col(|ui| {
                                ui.strong("次数");
                            });
                            h.col(|ui| {
                                ui.strong("首帧");
                            });
                            h.col(|ui| {
                                ui.strong("示例 SNI");
                            });
                            h.col(|ui| {
                                ui.strong("原始字段串");
                            });
                        })
                        .body(|mut body| {
                            for (row, decision) in ja3_rows {
                                body.row(20.0, |mut r| {
                                    r.col(|ui| {
                                        ui.horizontal(|ui| {
                                            if ui
                                                .link(
                                                    RichText::new(&row.value)
                                                        .monospace()
                                                        .size(11.5),
                                                )
                                                .clicked()
                                            {
                                                action = Some(TlsAction::ApplyFilter(format!(
                                                    "tls.ja3 == \"{}\"",
                                                    row.value
                                                )));
                                            }
                                            match decision {
                                                NoiseDecision::Suppress { ref matched_rule } => {
                                                    ui.label(
                                                        RichText::new("[白名单]")
                                                            .size(10.0)
                                                            .color(t.text_muted),
                                                    )
                                                    .on_hover_text(format!("命中 {matched_rule}"));
                                                }
                                                NoiseDecision::Exempt {
                                                    ref matched_rule,
                                                    ref reason,
                                                } => {
                                                    ui.label(
                                                        RichText::new("[豁免!]")
                                                            .size(10.0)
                                                            .strong()
                                                            .color(t.err),
                                                    )
                                                    .on_hover_text(format!(
                                                        "命中 {matched_rule}，因 {reason} 豁免"
                                                    ));
                                                }
                                                NoiseDecision::Keep => {}
                                            }
                                        });
                                    });
                                    r.col(|ui| {
                                        ui.label(row.count.to_string());
                                    });
                                    r.col(|ui| {
                                        ui.label(format!("#{}", row.first_frame));
                                    });
                                    r.col(|ui| {
                                        let s = row
                                            .sample_sni
                                            .as_deref()
                                            .map(sanitize_terminal_inline)
                                            .unwrap_or_else(|| "—".to_string());
                                        ui.label(s);
                                    });
                                    r.col(|ui| {
                                        let raw = row
                                            .sample_raw
                                            .as_deref()
                                            .map(sanitize_terminal_inline)
                                            .unwrap_or_default();
                                        ui.label(
                                            RichText::new(raw)
                                                .monospace()
                                                .size(11.0)
                                                .color(t.text_muted),
                                        );
                                    });
                                });
                            }
                        });
                }
            });

            ui.add_space(8.0);

            // JA3S table
            let ja3s_rows: Vec<&TlsCountEntry> = summary
                .ja3s_top
                .iter()
                .filter(|r| matches_query(r, &needle))
                .take(200)
                .collect();
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "JA3S 指纹榜（显示 {}/{}）",
                        ja3s_rows.len(),
                        summary.ja3s_top.len()
                    ))
                    .size(13.5)
                    .strong()
                    .color(t.text_primary),
                );
                ui.add_space(4.0);
                if ja3s_rows.is_empty() {
                    ui.label(RichText::new("暂无 JA3S 记录。").color(t.text_muted));
                } else {
                    TableBuilder::new(ui)
                        .id_salt("tls_ja3s_table")
                        .striped(true)
                        .column(Column::initial(260.0).resizable(true))
                        .column(Column::initial(64.0))
                        .column(Column::initial(68.0))
                        .column(Column::remainder().at_least(180.0))
                        .header(20.0, |mut h| {
                            h.col(|ui| {
                                ui.strong("JA3S MD5");
                            });
                            h.col(|ui| {
                                ui.strong("次数");
                            });
                            h.col(|ui| {
                                ui.strong("首帧");
                            });
                            h.col(|ui| {
                                ui.strong("原始字段串");
                            });
                        })
                        .body(|mut body| {
                            for row in ja3s_rows {
                                body.row(20.0, |mut r| {
                                    r.col(|ui| {
                                        if ui
                                            .link(RichText::new(&row.value).monospace().size(11.5))
                                            .clicked()
                                        {
                                            action = Some(TlsAction::ApplyFilter(format!(
                                                "tls.ja3s == \"{}\"",
                                                row.value
                                            )));
                                        }
                                    });
                                    r.col(|ui| {
                                        ui.label(row.count.to_string());
                                    });
                                    r.col(|ui| {
                                        ui.label(format!("#{}", row.first_frame));
                                    });
                                    r.col(|ui| {
                                        let raw = row
                                            .sample_raw
                                            .as_deref()
                                            .map(sanitize_terminal_inline)
                                            .unwrap_or_default();
                                        ui.label(
                                            RichText::new(raw)
                                                .monospace()
                                                .size(11.0)
                                                .color(t.text_muted),
                                        );
                                    });
                                });
                            }
                        });
                }
            });

            // Decrypted HTTP/1.x & HTTP/2 results
            if let Some(ref rep) = state.decrypt_report {
                ui.add_space(8.0);
                card_frame(t).show(ui, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "tshark 解密回灌结果（HTTP 行 {}，TLS 元数据 {}，keylog={}，DSB={}）",
                            rep.decrypted_http_rows.len(),
                            rep.tls_metadata.len(),
                            rep.used_keylog,
                            rep.detected_dsb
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
                    if rep.http_truncated || rep.metadata_truncated || rep.preview_truncated {
                        ui.label(
                            RichText::new("提示：解密输出已达到条数或字节上限，已截断显示。")
                                .size(11.5)
                                .color(t.warn),
                        );
                    }
                    if !rep.decrypted_http_rows.is_empty() {
                        ui.add_space(4.0);
                        TableBuilder::new(ui)
                            .id_salt("tls_decrypted_http_table")
                            .striped(true)
                            .column(Column::initial(54.0))
                            .column(Column::initial(52.0))
                            .column(Column::initial(64.0))
                            .column(Column::initial(160.0).resizable(true))
                            .column(Column::remainder().at_least(180.0))
                            .column(Column::initial(56.0))
                            .header(20.0, |mut h| {
                                h.col(|ui| {
                                    ui.strong("帧号");
                                });
                                h.col(|ui| {
                                    ui.strong("协议");
                                });
                                h.col(|ui| {
                                    ui.strong("方法");
                                });
                                h.col(|ui| {
                                    ui.strong("Host");
                                });
                                h.col(|ui| {
                                    ui.strong("URI");
                                });
                                h.col(|ui| {
                                    ui.strong("状态");
                                });
                            })
                            .body(|mut body| {
                                for row in &rep.decrypted_http_rows {
                                    body.row(20.0, |mut r| {
                                        r.col(|ui| {
                                            ui.label(format!("#{}", row.frame_number));
                                        });
                                        r.col(|ui| {
                                            ui.label(sanitize_terminal_inline(&row.proto));
                                        });
                                        r.col(|ui| {
                                            ui.label(sanitize_terminal_inline(&row.method));
                                        });
                                        r.col(|ui| {
                                            ui.label(sanitize_terminal_inline(&row.host));
                                        });
                                        r.col(|ui| {
                                            ui.label(sanitize_terminal_inline(&row.uri));
                                        });
                                        r.col(|ui| {
                                            ui.label(sanitize_terminal_inline(&row.status));
                                        });
                                    });
                                }
                            });
                    }
                    if let Some(ref preview) = rep.stream_preview {
                        ui.add_space(6.0);
                        ui.label(RichText::new("流明文预览").size(12.0).strong());
                        ui.label(
                            RichText::new(sanitize_terminal_text(preview, true))
                                .monospace()
                                .size(11.0),
                        );
                    }
                });
            }
        });

    action
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_ui_resets_keylog_and_decrypt_results_on_new_capture() {
        let mut state = TlsUiState {
            keylog_path: "some_keylog.txt".to_string(),
            search: "abcd".to_string(),
            hide_whitelisted_ja3: true,
            decrypting: true,
            status_msg: Some(("ok".to_string(), false)),
            decrypt_report: Some(TlsDecryptReport {
                tshark_available: true,
                used_keylog: true,
                ..TlsDecryptReport::default()
            }),
        };
        state.reset_for_new_capture();
        assert!(state.keylog_path.is_empty());
        assert!(state.search.is_empty());
        assert!(!state.decrypting);
        assert!(state.status_msg.is_none());
        assert!(state.decrypt_report.is_none());
    }
}
