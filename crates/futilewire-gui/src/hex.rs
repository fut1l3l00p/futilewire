use std::fmt::Write as _;

use crate::theme::ThemeTokens;
use egui::{FontId, RichText, ScrollArea, TextFormat, Ui, text::LayoutJob};

/// Render a Wireshark-style Hex + ASCII dump using row-virtualized `show_rows`
/// so only visible lines are formatted each frame and columns stay locked.
pub fn show_hex_view(ui: &mut Ui, data: &[u8], max_bytes: usize, t: &ThemeTokens, id_salt: &str) {
    if data.is_empty() {
        ui.add_space(10.0);
        ui.label(
            RichText::new("该位置无原始字节载荷")
                .color(t.text_muted)
                .small(),
        );
        return;
    }

    let slice = &data[..data.len().min(max_bytes)];
    let truncated = data.len() > slice.len();

    if slice.is_empty() {
        ui.add_space(10.0);
        ui.label(
            RichText::new(format!(
                "受显示上限限制，未展示原始字节（总计 {} 字节）",
                data.len()
            ))
            .color(t.warn)
            .small(),
        );
        return;
    }

    let font = FontId::monospace(11.8);
    let row_height = ui.fonts_mut(|f| f.row_height(&font));
    let total_rows = slice.len().div_ceil(16);

    let off_fmt = TextFormat {
        font_id: font.clone(),
        color: t.primary,
        ..Default::default()
    };
    let hex_fmt = TextFormat {
        font_id: font.clone(),
        color: t.text_primary,
        ..Default::default()
    };
    let asc_fmt = TextFormat {
        font_id: font,
        color: t.text_secondary,
        ..Default::default()
    };

    let mut off_buf = String::with_capacity(16);
    let mut hex_buf = String::with_capacity(50);
    let mut asc_buf = String::with_capacity(20);

    ScrollArea::both()
        .id_salt(id_salt)
        .auto_shrink([false, false])
        .show_rows(ui, row_height, total_rows, |ui, row_range| {
            let mut job = LayoutJob::default();
            job.wrap.max_width = f32::INFINITY; // Never soft-wrap hex rows.
            let last_row = row_range.end.saturating_sub(1);

            for row_idx in row_range {
                let offset = row_idx * 16;
                let end = (offset + 16).min(slice.len());
                let chunk = &slice[offset..end];

                off_buf.clear();
                let _ = write!(off_buf, "{offset:08x}  ");
                job.append(&off_buf, 0.0, off_fmt.clone());

                hex_buf.clear();
                for i in 0..16 {
                    if i == 8 {
                        hex_buf.push(' ');
                    }
                    if let Some(b) = chunk.get(i) {
                        let _ = write!(hex_buf, "{b:02x} ");
                    } else {
                        hex_buf.push_str("   ");
                    }
                }
                hex_buf.push(' ');
                job.append(&hex_buf, 0.0, hex_fmt.clone());

                asc_buf.clear();
                asc_buf.push('|');
                for b in chunk {
                    let ch = if b.is_ascii_graphic() || *b == b' ' {
                        *b as char
                    } else {
                        '.'
                    };
                    asc_buf.push(ch);
                }
                for _ in chunk.len()..16 {
                    asc_buf.push(' ');
                }
                asc_buf.push('|');
                job.append(&asc_buf, 0.0, asc_fmt.clone());
                if row_idx < last_row {
                    job.append("\n", 0.0, asc_fmt.clone());
                }
            }

            ui.add(
                egui::Label::new(job)
                    .selectable(true)
                    .wrap_mode(egui::TextWrapMode::Extend),
            );
        });

    if truncated {
        ui.add_space(4.0);
        ui.label(
            RichText::new(format!(
                "仅展示前 {} 字节（总计 {} 字节）",
                slice.len(),
                data.len()
            ))
            .color(t.warn)
            .small(),
        );
    }
}
