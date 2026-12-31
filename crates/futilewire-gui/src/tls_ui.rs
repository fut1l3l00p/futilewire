use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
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

struct Ja3ViewRow {
    row_idx: usize,
    decision: NoiseDecision,
    value: String,
    sni: String,
    raw: String,
}

struct Ja3sViewRow {
    row_idx: usize,
    value: String,
    raw: String,
}

struct TlsHttpRowView {
    frame_number: u32,
    proto: String,
    method: String,
    host: String,
    uri: String,
    status: String,
}

struct TlsMetadataRowView {
    frame_number: u32,
    record_version: String,
    sni: String,
    alpn: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct DecryptCacheKey {
    http_ptr: usize,
    http_len: usize,
    meta_ptr: usize,
    meta_len: usize,
    warnings_ptr: usize,
    warnings_len: usize,
    preview_ptr: usize,
    preview_len: usize,
}

pub struct TlsUiState {
    pub keylog_path: String,
    pub search: String,
    pub hide_whitelisted_ja3: bool,
    pub decrypting: bool,
    pub status_msg: Option<(String, bool)>,
    pub decrypt_report: Option<TlsDecryptReport>,
    ja3_base_gen: u64,
    ja3_base_key: Option<(usize, usize, u64, u64)>,
    ja3_base_rows: Vec<(usize, NoiseDecision)>,
    ja3_view_key: Option<(u64, String, bool)>,
    ja3_view_rows: Vec<Ja3ViewRow>,
    ja3_view_suppressed: usize,
    ja3_view_exempt: usize,
    ja3s_key: Option<(usize, usize, String)>,
    ja3s_rows: Vec<Ja3sViewRow>,
    decrypt_cache_key: Option<DecryptCacheKey>,
    decrypt_http_rows: Vec<TlsHttpRowView>,
    decrypt_meta_rows: Vec<TlsMetadataRowView>,
    decrypt_warnings: Vec<String>,
    decrypt_preview: Option<String>,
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
            ja3_base_gen: 0,
            ja3_base_key: None,
            ja3_base_rows: Vec::new(),
            ja3_view_key: None,
            ja3_view_rows: Vec::new(),
            ja3_view_suppressed: 0,
            ja3_view_exempt: 0,
            ja3s_key: None,
            ja3s_rows: Vec::new(),
            decrypt_cache_key: None,
            decrypt_http_rows: Vec::new(),
            decrypt_meta_rows: Vec::new(),
            decrypt_warnings: Vec::new(),
            decrypt_preview: None,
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
        self.invalidate_ja3_cache();
    }

    fn invalidate_ja3_cache(&mut self) {
        self.ja3_base_key = None;
        self.ja3_base_rows.clear();
        self.ja3_view_key = None;
        self.ja3_view_rows.clear();
        self.ja3_view_suppressed = 0;
        self.ja3_view_exempt = 0;
        self.ja3s_key = None;
        self.ja3s_rows.clear();
        self.decrypt_cache_key = None;
        self.decrypt_http_rows.clear();
        self.decrypt_meta_rows.clear();
        self.decrypt_warnings.clear();
        self.decrypt_preview = None;
    }
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let hay = haystack.as_bytes();
    let needle = needle.as_bytes();
    if needle.len() > hay.len() {
        return false;
    }
    hay.windows(needle.len()).any(|window| {
        window
            .iter()
            .zip(needle)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

fn noise_whitelist_fingerprint(cfg: &NoiseWhitelistConfig) -> u64 {
    let mut h = DefaultHasher::new();
    cfg.domains.hash(&mut h);
    cfg.cidrs.hash(&mut h);
    cfg.url_prefixes.hash(&mut h);
    cfg.ja3.hash(&mut h);
    h.finish()
}

fn ja3_alerts_fingerprint(ctx: &Ja3AlertContext) -> u64 {
    if ctx.stream_alerts.is_empty() && ctx.ip_alerts.is_empty() && ctx.sni_alerts.is_empty() {
        return 0;
    }
    let mut acc = 0u64;
    for (k, v) in &ctx.stream_alerts {
        let mut h = DefaultHasher::new();
        0u8.hash(&mut h);
        k.hash(&mut h);
        v.hash(&mut h);
        acc = acc.wrapping_add(h.finish());
    }
    for (k, v) in &ctx.ip_alerts {
        let mut h = DefaultHasher::new();
        1u8.hash(&mut h);
        k.hash(&mut h);
        v.hash(&mut h);
        acc = acc.wrapping_add(h.finish());
    }
    for (k, v) in &ctx.sni_alerts {
        let mut h = DefaultHasher::new();
        2u8.hash(&mut h);
        k.hash(&mut h);
        v.hash(&mut h);
        acc = acc.wrapping_add(h.finish());
    }
    acc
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
    contains_ascii_case_insensitive(&entry.value, needle)
        || entry
            .sample_sni
            .as_deref()
            .is_some_and(|s| contains_ascii_case_insensitive(s, needle))
        || entry
            .sample_raw
            .as_deref()
            .is_some_and(|s| contains_ascii_case_insensitive(s, needle))
}

fn sanitize_decision(decision: &NoiseDecision) -> NoiseDecision {
    match decision {
        NoiseDecision::Keep => NoiseDecision::Keep,
        NoiseDecision::Suppress { matched_rule } => NoiseDecision::Suppress {
            matched_rule: sanitize_terminal_inline(matched_rule),
        },
        NoiseDecision::Exempt {
            matched_rule,
            reason,
        } => NoiseDecision::Exempt {
            matched_rule: sanitize_terminal_inline(matched_rule),
            reason: sanitize_terminal_inline(reason),
        },
    }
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

    // Refresh cached JA3 whitelist evaluation only when the input rows, whitelist,
    // or alert context actually change. Search/hide changes only re-filter this cache.
    let base_key = (
        summary.ja3_top.as_ptr() as usize,
        summary.ja3_top.len(),
        noise_whitelist_fingerprint(noise_whitelist),
        ja3_alerts_fingerprint(ja3_alerts),
    );
    if state.ja3_base_key.as_ref() != Some(&base_key) {
        let mut rows = Vec::with_capacity(summary.ja3_top.len());
        for (idx, r) in summary.ja3_top.iter().enumerate() {
            rows.push((idx, ja3_alerts.evaluate_tls_entry(noise_whitelist, r)));
        }
        rows.sort_by_key(|(_, d)| !d.is_exempt());
        state.ja3_base_rows = rows;
        state.ja3_base_key = Some(base_key);
        state.ja3_base_gen = state.ja3_base_gen.wrapping_add(1);
    }

    let search_trimmed = state.search.trim();
    let view_hit =
        state
            .ja3_view_key
            .as_ref()
            .is_some_and(|(cached_gen, cached_search, cached_hide)| {
                *cached_gen == state.ja3_base_gen
                    && cached_search.as_str() == search_trimmed
                    && *cached_hide == state.hide_whitelisted_ja3
            });
    if !view_hit {
        let mut suppressed = 0usize;
        let mut exempt = 0usize;
        let mut rows: Vec<Ja3ViewRow> = Vec::new();
        for (row_idx, decision) in &state.ja3_base_rows {
            let entry = &summary.ja3_top[*row_idx];
            if !matches_query(entry, search_trimmed) {
                continue;
            }
            match decision {
                NoiseDecision::Suppress { .. } => {
                    suppressed += 1;
                    if state.hide_whitelisted_ja3 {
                        continue;
                    }
                }
                NoiseDecision::Exempt { .. } => {
                    exempt += 1;
                }
                NoiseDecision::Keep => {}
            }
            if rows.len() >= 200 {
                continue;
            }
            rows.push(Ja3ViewRow {
                row_idx: *row_idx,
                decision: sanitize_decision(decision),
                value: sanitize_terminal_inline(&entry.value),
                sni: entry
                    .sample_sni
                    .as_deref()
                    .map(sanitize_terminal_inline)
                    .unwrap_or_else(|| "—".to_string()),
                raw: entry
                    .sample_raw
                    .as_deref()
                    .map(sanitize_terminal_inline)
                    .unwrap_or_default(),
            });
        }
        state.ja3_view_rows = rows;
        state.ja3_view_suppressed = suppressed;
        state.ja3_view_exempt = exempt;
        state.ja3_view_key = Some((
            state.ja3_base_gen,
            search_trimmed.to_string(),
            state.hide_whitelisted_ja3,
        ));
    }

    let ja3s_key = (
        summary.ja3s_top.as_ptr() as usize,
        summary.ja3s_top.len(),
        search_trimmed,
    );
    let ja3s_hit =
        state
            .ja3s_key
            .as_ref()
            .is_some_and(|(cached_ptr, cached_len, cached_search)| {
                *cached_ptr == ja3s_key.0
                    && *cached_len == ja3s_key.1
                    && cached_search.as_str() == ja3s_key.2
            });
    if !ja3s_hit {
        let mut rows: Vec<Ja3sViewRow> = Vec::new();
        for (idx, entry) in summary.ja3s_top.iter().enumerate() {
            if !matches_query(entry, search_trimmed) {
                continue;
            }
            if rows.len() >= 200 {
                break;
            }
            rows.push(Ja3sViewRow {
                row_idx: idx,
                value: sanitize_terminal_inline(&entry.value),
                raw: entry
                    .sample_raw
                    .as_deref()
                    .map(sanitize_terminal_inline)
                    .unwrap_or_default(),
            });
        }
        state.ja3s_key = Some((ja3s_key.0, ja3s_key.1, search_trimmed.to_string()));
        state.ja3s_rows = rows;
    }

    // Cache sanitized decrypt report table text; report contents are frozen once stored.
    if let Some(rep) = state.decrypt_report.as_ref() {
        let key = DecryptCacheKey {
            http_ptr: rep.decrypted_http_rows.as_ptr() as usize,
            http_len: rep.decrypted_http_rows.len(),
            meta_ptr: rep.tls_metadata.as_ptr() as usize,
            meta_len: rep.tls_metadata.len(),
            warnings_ptr: rep.warnings.as_ptr() as usize,
            warnings_len: rep.warnings.len(),
            preview_ptr: rep
                .stream_preview
                .as_ref()
                .map_or(0, |s| s.as_ptr() as usize),
            preview_len: rep.stream_preview.as_ref().map_or(0, |s| s.len()),
        };
        if state.decrypt_cache_key != Some(key) {
            let http_rows = rep
                .decrypted_http_rows
                .iter()
                .map(|row| TlsHttpRowView {
                    frame_number: row.frame_number,
                    proto: sanitize_terminal_inline(&row.proto),
                    method: sanitize_terminal_inline(&row.method),
                    host: sanitize_terminal_inline(&row.host),
                    uri: sanitize_terminal_inline(&row.uri),
                    status: sanitize_terminal_inline(&row.status),
                })
                .collect();
            let meta_rows = rep
                .tls_metadata
                .iter()
                .map(|row| TlsMetadataRowView {
                    frame_number: row.frame_number,
                    record_version: sanitize_terminal_inline(&row.record_version),
                    sni: sanitize_terminal_inline(&row.sni),
                    alpn: sanitize_terminal_inline(&row.alpn),
                })
                .collect();
            let warnings = rep
                .warnings
                .iter()
                .map(|w| sanitize_terminal_inline(w))
                .collect();
            let preview = rep
                .stream_preview
                .as_ref()
                .map(|p| sanitize_terminal_text(p, true));
            state.decrypt_http_rows = http_rows;
            state.decrypt_meta_rows = meta_rows;
            state.decrypt_warnings = warnings;
            state.decrypt_preview = preview;
            state.decrypt_cache_key = Some(key);
        }
    }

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

            let ja3_rows = &state.ja3_view_rows;
            let ja3_suppressed = state.ja3_view_suppressed;
            let ja3_exempt = state.ja3_view_exempt;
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
                            for row_view in ja3_rows {
                                let row = &summary.ja3_top[row_view.row_idx];
                                body.row(20.0, |mut r| {
                                    r.col(|ui| {
                                        ui.horizontal(|ui| {
                                            if ui
                                                .link(
                                                    RichText::new(&row_view.value)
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
                                            match &row_view.decision {
                                                NoiseDecision::Suppress { matched_rule } => {
                                                    ui.label(
                                                        RichText::new("[白名单]")
                                                            .size(10.0)
                                                            .color(t.text_muted),
                                                    )
                                                    .on_hover_ui(|ui| {
                                                        ui.label(format!("命中 {matched_rule}"));
                                                    });
                                                }
                                                NoiseDecision::Exempt {
                                                    matched_rule,
                                                    reason,
                                                } => {
                                                    ui.label(
                                                        RichText::new("[豁免!]")
                                                            .size(10.0)
                                                            .strong()
                                                            .color(t.err),
                                                    )
                                                    .on_hover_ui(|ui| {
                                                        ui.label(format!(
                                                            "命中 {matched_rule}，因 {reason} 豁免"
                                                        ));
                                                    });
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
                                        ui.label(&row_view.sni);
                                    });
                                    r.col(|ui| {
                                        ui.label(
                                            RichText::new(&row_view.raw)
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

            // JA3S table (cached filtered + sanitized rows)
            let ja3s_rows = &state.ja3s_rows;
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
                            for row_view in ja3s_rows {
                                let row = &summary.ja3s_top[row_view.row_idx];
                                body.row(20.0, |mut r| {
                                    r.col(|ui| {
                                        if ui
                                            .link(
                                                RichText::new(&row_view.value)
                                                    .monospace()
                                                    .size(11.5),
                                            )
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
                                        ui.label(
                                            RichText::new(&row_view.raw)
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
                let http_rows = &state.decrypt_http_rows;
                let meta_rows = &state.decrypt_meta_rows;
                let warnings = &state.decrypt_warnings;
                let preview = state.decrypt_preview.as_deref();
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
                    for w in warnings {
                        ui.label(RichText::new(format!("警告：{w}")).size(11.5).color(t.warn));
                    }
                    if rep.http_truncated || rep.metadata_truncated || rep.preview_truncated {
                        ui.label(
                            RichText::new("提示：解密输出已达到条数或字节上限，已截断显示。")
                                .size(11.5)
                                .color(t.warn),
                        );
                    }
                    if !http_rows.is_empty() {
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
                                for row in http_rows {
                                    body.row(20.0, |mut r| {
                                        r.col(|ui| {
                                            ui.label(format!("#{}", row.frame_number));
                                        });
                                        r.col(|ui| {
                                            ui.label(&row.proto);
                                        });
                                        r.col(|ui| {
                                            ui.label(&row.method);
                                        });
                                        r.col(|ui| {
                                            ui.label(&row.host);
                                        });
                                        r.col(|ui| {
                                            ui.label(&row.uri);
                                        });
                                        r.col(|ui| {
                                            ui.label(&row.status);
                                        });
                                    });
                                }
                            });
                    }
                    if !meta_rows.is_empty() {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(format!("TLS 握手元数据明细（{}）", meta_rows.len()))
                                .size(12.0)
                                .strong()
                                .color(t.text_primary),
                        );
                        ScrollArea::vertical()
                            .id_salt("tls_metadata_scroll")
                            .max_height(180.0)
                            .show(ui, |ui| {
                                TableBuilder::new(ui)
                                    .id_salt("tls_metadata_table")
                                    .striped(true)
                                    .column(Column::initial(54.0))
                                    .column(Column::initial(100.0).resizable(true))
                                    .column(Column::initial(220.0).resizable(true))
                                    .column(Column::remainder().at_least(100.0))
                                    .header(20.0, |mut h| {
                                        h.col(|ui| {
                                            ui.strong("帧号");
                                        });
                                        h.col(|ui| {
                                            ui.strong("记录版本");
                                        });
                                        h.col(|ui| {
                                            ui.strong("SNI");
                                        });
                                        h.col(|ui| {
                                            ui.strong("ALPN");
                                        });
                                    })
                                    .body(|mut body| {
                                        for row in meta_rows {
                                            body.row(20.0, |mut r| {
                                                r.col(|ui| {
                                                    ui.label(format!("#{}", row.frame_number));
                                                });
                                                r.col(|ui| {
                                                    ui.label(&row.record_version);
                                                });
                                                r.col(|ui| {
                                                    ui.label(&row.sni);
                                                });
                                                r.col(|ui| {
                                                    ui.label(&row.alpn);
                                                });
                                            });
                                        }
                                    });
                            });
                    }
                    if let Some(preview) = preview {
                        ui.add_space(6.0);
                        ui.label(RichText::new("流明文预览").size(12.0).strong());
                        ui.label(RichText::new(preview).monospace().size(11.0));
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
            ..Default::default()
        };
        state.reset_for_new_capture();
        assert!(state.keylog_path.is_empty());
        assert!(state.search.is_empty());
        assert!(!state.decrypting);
        assert!(state.status_msg.is_none());
        assert!(state.decrypt_report.is_none());
    }
}
