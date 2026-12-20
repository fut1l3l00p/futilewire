use crate::theme::ThemeTokens;
use egui::{FontId, RichText, ScrollArea, TextFormat, Ui, text::LayoutJob};

/// Render a Wireshark-style Hex + ASCII dump using row-virtualized `show_rows`
/// so only visible lines are formatted each frame and columns stay locked.
pub fn show_hex_view(ui: &mut Ui, data: &[u8], max_bytes: usize, t: &ThemeTokens, id_salt: &str) {
    let slice = &data[..data.len().min(max_bytes)];
    let truncated = data.len() > slice.len();

    if slice.is_empty() {
        ui.add_space(10.0);
        ui.label(
            RichText::new("该位置无原始字节载荷")
                .color(t.text_muted)
                .small(),
        );
        return;
    }

    let font = FontId::monospace(11.8);
    let row_height = 16.5;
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

    ScrollArea::both()
        .id_salt(id_salt)
        .auto_shrink([false, false])
        .show_rows(ui, row_height, total_rows, |ui, row_range| {
            let mut job = LayoutJob::default();
            job.wrap.max_width = f32::INFINITY; // Never soft-wrap hex rows.

            for row_idx in row_range {
                let offset = row_idx * 16;
                let end = (offset + 16).min(slice.len());
                let chunk = &slice[offset..end];

                job.append(&format!("{offset:08x}  "), 0.0, off_fmt.clone());

                let mut hex_line = String::with_capacity(50);
                for i in 0..16 {
                    if i == 8 {
                        hex_line.push(' ');
                    }
                    if let Some(b) = chunk.get(i) {
                        use std::fmt::Write;
                        let _ = write!(hex_line, "{b:02x} ");
                    } else {
                        hex_line.push_str("   ");
                    }
                }
                hex_line.push(' ');
                job.append(&hex_line, 0.0, hex_fmt.clone());

                let mut asc_line = String::with_capacity(20);
                asc_line.push('|');
                for b in chunk {
                    let ch = if b.is_ascii_graphic() || *b == b' ' {
                        *b as char
                    } else {
                        '.'
                    };
                    asc_line.push(ch);
                }
                for _ in chunk.len()..16 {
                    asc_line.push(' ');
                }
                asc_line.push_str("|\n");
                job.append(&asc_line, 0.0, asc_fmt.clone());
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
