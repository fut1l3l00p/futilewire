use std::sync::OnceLock;

use egui::{CornerRadius, Frame, Margin, RichText, ScrollArea, Stroke, Ui};
use egui_extras::{Column, TableBuilder};
use futilewire_core::{
    DecodeLimits, DecodeOp, DecodeResult, StreamPayload, builtin_decode_presets,
};

use crate::hex::show_hex_view;
use crate::theme::ThemeTokens;

fn cached_decode_presets() -> &'static [(&'static str, Vec<DecodeOp>)] {
    static PRESETS: OnceLock<Vec<(&'static str, Vec<DecodeOp>)>> = OnceLock::new();
    PRESETS.get_or_init(builtin_decode_presets)
}

pub const MAX_DECODE_PREVIEW_BYTES: usize = 64 * 1024;
/// Absolute upper bound on chained decode steps (matches the core max_depth cap).
pub const MAX_DECODE_CHAIN_STEPS: usize = 32;

pub enum DecodeAction {
    RunSingle {
        input: Vec<u8>,
        ops: Vec<DecodeOp>,
        auto: bool,
        limits: DecodeLimits,
    },
    RunStream {
        ops: Vec<DecodeOp>,
        auto: bool,
        limits: DecodeLimits,
    },
    Cancel,
}

pub struct StreamDecodePreview {
    pub is_b2a: bool,
    pub steps: usize,
    pub byte_len: usize,
    pub preview: String,
    pub stopped_reason: Option<String>,
}

pub struct DecodeUiState {
    pub input_text: String,
    pub chain: Vec<DecodeOp>,
    pub xor_byte_hex: String,
    pub xor_key_text: String,
    pub auto_mode: bool,
    pub show_hex_output: bool,
    pub max_depth: usize,
    pub max_expansion_ratio: usize,
    pub max_step_mb: usize,
    pub running: bool,
    pub last_result: Option<DecodeResult>,
    /// Cached capped UTF-8 preview (<= 64 KB) to avoid cloning megabytes per frame.
    pub last_output_preview: String,
    pub stream_previews: Vec<StreamDecodePreview>,
    pub status_msg: Option<(String, bool)>,
}

impl Default for DecodeUiState {
    fn default() -> Self {
        let def = DecodeLimits::default();
        Self {
            input_text: String::new(),
            chain: Vec::new(),
            xor_byte_hex: "0x42".to_string(),
            xor_key_text: "key".to_string(),
            auto_mode: true,
            show_hex_output: false,
            max_depth: def.max_depth,
            max_expansion_ratio: def.max_expansion_ratio,
            max_step_mb: (def.max_step_bytes / (1024 * 1024)).max(1),
            running: false,
            last_result: None,
            last_output_preview: String::new(),
            stream_previews: Vec::new(),
            status_msg: None,
        }
    }
}

impl DecodeUiState {
    pub fn current_limits(&self) -> DecodeLimits {
        DecodeLimits {
            max_depth: self.max_depth.clamp(1, 32),
            max_expansion_ratio: self.max_expansion_ratio.clamp(1, 10_000),
            max_step_bytes: self.max_step_mb.clamp(1, 64) * 1024 * 1024,
        }
    }

    pub fn set_single_result(&mut self, mut res: DecodeResult, label: &str) {
        self.running = false;
        self.stream_previews.clear();
        self.last_output_preview = capped_preview(&res.final_text, MAX_DECODE_PREVIEW_BYTES, true);
        // Drop duplicate UTF-8 buffer to avoid retaining 2x output bytes in GUI memory.
        res.final_text.clear();
        res.final_text.shrink_to_fit();
        self.status_msg = Some((format!("{label}：{} 步", res.steps.len()), false));
        self.last_result = Some(res);
    }

    pub fn set_stream_results(&mut self, stream_id: u32, results: Vec<(bool, DecodeResult)>) {
        self.running = false;
        self.last_result = None;
        self.last_output_preview.clear();
        self.stream_previews = results
            .into_iter()
            .map(|(is_b2a, res)| StreamDecodePreview {
                is_b2a,
                steps: res.steps.len(),
                byte_len: res.final_bytes.len(),
                preview: capped_preview(&res.final_text, 2048, false),
                stopped_reason: res.stopped_reason,
            })
            .collect();
        self.status_msg = Some((
            format!(
                "已批量解码流 #{stream_id}（共 {} 段）",
                self.stream_previews.len()
            ),
            false,
        ));
    }
}

fn capped_preview(s: &str, max_bytes: usize, copy_full_available: bool) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let suffix = if copy_full_available {
        format!(
            "预览已截断至 {} KB，点击「复制」可获取完整 {} 字节",
            max_bytes / 1024,
            s.len()
        )
    } else {
        format!(
            "预览已截断至 {} KB，完整 {} 字节未保留（仅展示预览）",
            max_bytes / 1024,
            s.len()
        )
    };
    format!("{}\n\n...（{suffix}）", &s[..end])
}

fn card_frame(t: &ThemeTokens) -> Frame {
    Frame::new()
        .fill(t.bg_panel)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(8))
        .shadow(t.shadow_card)
        .inner_margin(Margin::symmetric(12, 10))
}

fn trigger_run(state: &DecodeUiState) -> DecodeAction {
    let limits = state.current_limits();
    let raw = state.input_text.as_bytes();
    let capped_len = raw.len().min(limits.max_step_bytes);
    let input = raw[..capped_len].to_vec();
    let ops: Vec<DecodeOp> = state
        .chain
        .iter()
        .take(MAX_DECODE_CHAIN_STEPS)
        .cloned()
        .collect();
    let auto = state.auto_mode || ops.is_empty();
    DecodeAction::RunSingle {
        input,
        ops,
        auto,
        limits,
    }
}

fn push_chain_step(state: &mut DecodeUiState, op: DecodeOp) {
    if state.chain.len() >= MAX_DECODE_CHAIN_STEPS {
        state.status_msg = Some((
            format!(
                "解码步骤链已达上限 {MAX_DECODE_CHAIN_STEPS} 步（核心 max_depth 上限），无法继续添加"
            ),
            true,
        ));
        return;
    }
    state.chain.push(op);
    state.auto_mode = false;
}

pub fn show_decode_view(
    ui: &mut Ui,
    t: &ThemeTokens,
    state: &mut DecodeUiState,
    active_stream: Option<&StreamPayload>,
) -> Option<DecodeAction> {
    let mut action = None;

    // Top toolbar
    card_frame(t).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("多层解码工作台")
                    .strong()
                    .size(14.5)
                    .color(t.text_primary),
            );
            ui.separator();
            ui.selectable_value(&mut state.auto_mode, true, "自动递归解码");
            ui.selectable_value(&mut state.auto_mode, false, "手动解码链");
            ui.separator();
            if ui
                .add_enabled(
                    !state.running,
                    egui::Button::new(RichText::new("执行解码").color(t.primary_text).size(12.0))
                        .fill(t.primary)
                        .stroke(Stroke::NONE),
                )
                .clicked()
            {
                action = Some(trigger_run(state));
            }
            if ui
                .add_enabled(
                    active_stream.is_some() && !state.running,
                    egui::Button::new(RichText::new("批量套用当前流").size(12.0)),
                )
                .on_hover_text(
                    "在后台将当前解码链（或自动递归）套用到「流追踪」会话（最多 64 段，总输出预算 8 MB；每段预览仅展示前 2 KB）",
                )
                .clicked()
            {
                let effective_auto = state.auto_mode || state.chain.is_empty();
                action = Some(DecodeAction::RunStream {
                    ops: if effective_auto {
                        Vec::new()
                    } else {
                        state
                            .chain
                            .iter()
                            .take(MAX_DECODE_CHAIN_STEPS)
                            .cloned()
                            .collect()
                    },
                    auto: effective_auto,
                    limits: state.current_limits(),
                });
            }
            if state.running {
                ui.spinner();
                if ui.small_button("取消").clicked() {
                    action = Some(DecodeAction::Cancel);
                }
            }
            if ui.small_button("清空").clicked() {
                state.input_text.clear();
                state.last_result = None;
                state.last_output_preview.clear();
                state.stream_previews.clear();
                state.status_msg = None;
            }
            if let Some((msg, is_err)) = &state.status_msg {
                ui.label(
                    RichText::new(msg)
                        .size(11.5)
                        .color(if *is_err { t.err } else { t.ok }),
                );
            }
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("安全限额:").size(11.0).color(t.text_muted));
            ui.add(
                egui::DragValue::new(&mut state.max_depth)
                    .range(1..=32)
                    .prefix("深度 "),
            );
            ui.add(
                egui::DragValue::new(&mut state.max_expansion_ratio)
                    .range(1..=10_000)
                    .prefix("膨胀 ")
                    .suffix("x"),
            );
            ui.add(
                egui::DragValue::new(&mut state.max_step_mb)
                    .range(1..=64)
                    .prefix("单步 ")
                    .suffix(" MB"),
            );
        });
    });

    ui.add_space(8.0);

    ui.columns(2, |cols| {
        // Left: presets + step chain builder
        card_frame(t).show(&mut cols[0], |ui| {
            ui.label(
                RichText::new("常用预设")
                    .strong()
                    .size(12.5)
                    .color(t.text_primary),
            );
            ui.horizontal_wrapped(|ui| {
                for (name, ops) in cached_decode_presets() {
                    if ui.small_button(*name).clicked() {
                        state.chain = ops.iter().take(MAX_DECODE_CHAIN_STEPS).cloned().collect();
                        state.auto_mode = false;
                        if !state.input_text.is_empty() && !state.running {
                            action = Some(trigger_run(state));
                        }
                    }
                }
            });

            ui.add_space(8.0);
            ui.separator();
            ui.add_space(6.0);
            ui.label(
                RichText::new("添加解码步骤")
                    .strong()
                    .size(12.5)
                    .color(t.text_primary),
            );
            ui.horizontal_wrapped(|ui| {
                for op in [
                    DecodeOp::UrlDecode,
                    DecodeOp::HtmlEntityDecode,
                    DecodeOp::UnicodeUnescape,
                    DecodeOp::Base64Decode,
                    DecodeOp::Base32Decode,
                    DecodeOp::HexDecode,
                    DecodeOp::GzipDecompress,
                    DecodeOp::DeflateDecompress,
                    DecodeOp::BrotliDecompress,
                    DecodeOp::ZstdDecompress,
                    DecodeOp::Rot13,
                    DecodeOp::Reverse,
                    DecodeOp::GbkToUtf8,
                    DecodeOp::StripSqlComments,
                    DecodeOp::NormalizeWhitespace,
                ] {
                    if ui.small_button(op.label()).clicked() {
                        push_chain_step(state, op);
                    }
                }
            });

            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("XOR 字节:").size(11.5).color(t.text_secondary));
                ui.add(
                    egui::TextEdit::singleline(&mut state.xor_byte_hex)
                        .desired_width(64.0)
                        .font(egui::TextStyle::Monospace),
                );
                if ui.small_button("+ 单字节 XOR").clicked() {
                    let s = state.xor_byte_hex.trim();
                    let parsed = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
                    {
                        u8::from_str_radix(h, 16)
                    } else {
                        s.parse::<u8>()
                    };
                    match parsed {
                        Ok(key) => {
                            push_chain_step(state, DecodeOp::XorByte { key });
                        }
                        Err(_) => {
                            state.status_msg = Some(("XOR 字节格式无效（例：0x42）".to_string(), true));
                        }
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.label(RichText::new("XOR 密钥:").size(11.5).color(t.text_secondary));
                ui.add(
                    egui::TextEdit::singleline(&mut state.xor_key_text)
                        .desired_width(96.0)
                        .font(egui::TextStyle::Monospace),
                );
                if ui.small_button("+ 重复密钥 XOR").clicked() && !state.xor_key_text.is_empty()
                {
                    let key = state.xor_key_text.as_bytes().to_vec();
                    push_chain_step(state, DecodeOp::XorRepeating { key });
                }
            });

            ui.add_space(8.0);
            ui.separator();
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "当前步骤链 ({}/{})",
                        state.chain.len(),
                        MAX_DECODE_CHAIN_STEPS
                    ))
                    .strong()
                    .size(12.5)
                    .color(t.text_primary),
                );
                if !state.chain.is_empty() && ui.small_button("清空链").clicked() {
                    state.chain.clear();
                }
            });
            if state.chain.is_empty() {
                ui.label(
                    RichText::new("空（将自动使用递归解码：深度<=8，膨胀<=100x，单步<=16MB）")
                        .size(11.2)
                        .color(t.text_muted),
                );
            } else {
                let mut remove_idx = None;
                let mut swap_up = None;
                let mut swap_down = None;
                let len = state.chain.len();
                for (i, op) in state.chain.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("{}. {}", i + 1, op.label()))
                                .monospace()
                                .size(11.5),
                        );
                        if i > 0 && ui.small_button("↑").clicked() {
                            swap_up = Some(i);
                        }
                        if i + 1 < len && ui.small_button("↓").clicked() {
                            swap_down = Some(i);
                        }
                        if ui.small_button("×").clicked() {
                            remove_idx = Some(i);
                        }
                    });
                }
                if let Some(i) = swap_up {
                    state.chain.swap(i, i - 1);
                } else if let Some(i) = swap_down {
                    state.chain.swap(i, i + 1);
                } else if let Some(i) = remove_idx {
                    state.chain.remove(i);
                }
            }
        });

        // Right: input & output
        card_frame(t).show(&mut cols[1], |ui| {
            ui.label(
                RichText::new("输入载荷")
                    .strong()
                    .size(12.5)
                    .color(t.text_primary),
            );
            ScrollArea::vertical()
                .id_salt("decode_input_scroll")
                .max_height(130.0)
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut state.input_text)
                            .desired_width(f32::INFINITY)
                            .desired_rows(5)
                            .font(egui::TextStyle::Monospace)
                            .hint_text("粘贴 URL/Base64/Hex/HTML 实体/Unicode/SQL 混淆载荷，或从「流追踪」一键送入..."),
                    );
                });
            let input_len = state.input_text.len();
            let step_cap = state.current_limits().max_step_bytes;
            if input_len > step_cap {
                ui.label(
                    RichText::new(format!(
                        "输入 {} 字节超过单步上限 {} MB，执行时将仅截取前 {} MB",
                        input_len,
                        state.max_step_mb.clamp(1, 64),
                        state.max_step_mb.clamp(1, 64)
                    ))
                    .size(11.0)
                    .color(t.warn),
                );
            } else {
                ui.label(
                    RichText::new(format!(
                        "输入 {} 字节 · 单步上限 {} MB",
                        input_len,
                        state.max_step_mb.clamp(1, 64)
                    ))
                    .size(10.8)
                    .color(t.text_muted),
                );
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("最终输出")
                        .strong()
                        .size(12.5)
                        .color(t.text_primary),
                );
                ui.selectable_value(&mut state.show_hex_output, false, "文本");
                ui.selectable_value(&mut state.show_hex_output, true, "Hex");
                if let Some(res) = &state.last_result
                    && ui.small_button("复制").clicked()
                {
                    ui.ctx()
                        .copy_text(String::from_utf8_lossy(&res.final_bytes).into_owned());
                }
            });

            if let Some(res) = &state.last_result {
                if let Some(reason) = &res.stopped_reason {
                    ui.label(RichText::new(format!("提示：{reason}")).size(11.0).color(t.warn));
                }
                if state.show_hex_output {
                    show_hex_view(ui, &res.final_bytes, 64 * 1024, t, "decode_out_hex");
                } else {
                    ScrollArea::vertical()
                        .id_salt("decode_out_scroll")
                        .max_height(180.0)
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(&state.last_output_preview)
                                    .monospace()
                                    .size(11.0),
                            );
                        });
                }
            } else {
                ui.label(RichText::new("尚未执行解码。").size(11.5).color(t.text_muted));
            }
        });
    });

    // Bottom: step trace or batch stream decode output
    if !state.stream_previews.is_empty() {
        ui.add_space(8.0);
        card_frame(t).show(ui, |ui| {
            ui.label(
                RichText::new(format!(
                    "整条流批量解码结果 ({} 段)",
                    state.stream_previews.len()
                ))
                .strong()
                .size(12.5)
                .color(t.text_primary),
            );
            ScrollArea::vertical()
                .id_salt("decode_stream_scroll")
                .max_height(260.0)
                .show(ui, |ui| {
                    for (i, seg) in state.stream_previews.iter().enumerate() {
                        let (dir_lbl, color) = if seg.is_b2a {
                            ("服务端 → 客户端", t.stream_b_fg)
                        } else {
                            ("客户端 → 服务端", t.stream_a_fg)
                        };
                        ui.label(
                            RichText::new(format!(
                                "段 #{} · {dir_lbl}（{} 步，{} B）",
                                i + 1,
                                seg.steps,
                                seg.byte_len
                            ))
                            .strong()
                            .size(11.3)
                            .color(color),
                        );
                        if let Some(reason) = &seg.stopped_reason {
                            ui.label(RichText::new(reason).size(10.8).color(t.warn));
                        }
                        if !seg.preview.is_empty() {
                            ui.label(RichText::new(&seg.preview).monospace().size(11.0));
                        }
                        ui.separator();
                    }
                });
        });
    } else if let Some(res) = &state.last_result
        && !res.steps.is_empty()
    {
        ui.add_space(8.0);
        card_frame(t).show(ui, |ui| {
            ui.label(
                RichText::new("解码步骤追踪")
                    .strong()
                    .size(12.5)
                    .color(t.text_primary),
            );
            TableBuilder::new(ui)
                .id_salt("decode_steps_table")
                .striped(true)
                .resizable(true)
                .column(Column::initial(42.0).at_least(36.0))
                .column(Column::initial(150.0).at_least(100.0))
                .column(Column::initial(85.0).at_least(65.0))
                .column(Column::remainder().at_least(180.0))
                .header(22.0, |mut h| {
                    for name in ["步", "操作", "长度变化", "结果预览"] {
                        h.col(|ui| {
                            ui.label(RichText::new(name).size(11.2).strong().color(t.text_muted));
                        });
                    }
                })
                .body(|body| {
                    body.rows(22.0, res.steps.len(), |mut row| {
                        let s = &res.steps[row.index()];
                        row.col(|ui| {
                            ui.label(
                                RichText::new(s.step_index.to_string())
                                    .monospace()
                                    .size(11.0),
                            );
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(&s.op).size(11.2).color(t.primary));
                        });
                        row.col(|ui| {
                            ui.label(
                                RichText::new(format!("{} → {}", s.input_len, s.output_len))
                                    .monospace()
                                    .size(10.8),
                            );
                        });
                        row.col(|ui| {
                            ui.add(
                                egui::Label::new(RichText::new(&s.preview).monospace().size(10.8))
                                    .truncate(),
                            );
                        });
                    });
                });
        });
    }

    action
}
