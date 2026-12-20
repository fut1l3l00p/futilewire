use crate::theme::Palette;
use egui::{RichText, ScrollArea, Ui};

/// Render a Wireshark-style Hex + ASCII inspector for raw packet bytes.
/// Shows up to `max_bytes` (default caller limit keeps huge jumbo payloads responsive).
pub fn show_hex_view(ui: &mut Ui, data: &[u8], max_bytes: usize) {
    let slice = &data[..data.len().min(max_bytes)];
    let truncated = data.len() > slice.len();

    ScrollArea::both()
        .id_salt("hex_inspector_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let mut text = String::with_capacity(slice.len() * 5 + 64);
            for (row_idx, chunk) in slice.chunks(16).enumerate() {
                let offset = row_idx * 16;
                text.push_str(&format!("{offset:08x}  "));

                for i in 0..16 {
                    if i == 8 {
                        text.push(' ');
                    }
                    if let Some(b) = chunk.get(i) {
                        text.push_str(&format!("{b:02x} "));
                    } else {
                        text.push_str("   ");
                    }
                }

                text.push_str(" |");
                for b in chunk {
                    let ch = if b.is_ascii_graphic() || *b == b' ' {
                        *b as char
                    } else {
                        '.'
                    };
                    text.push(ch);
                }
                for _ in chunk.len()..16 {
                    text.push(' ');
                }
                text.push_str("|\n");
            }

            if text.is_empty() {
                ui.label(
                    RichText::new("（无载荷字节）")
                        .color(Palette::TEXT_DIM)
                        .monospace(),
                );
            } else {
                let mut content = text.as_str();
                ui.add(
                    egui::TextEdit::multiline(&mut content)
                        .font(egui::TextStyle::Monospace)
                        .text_color(Palette::TEXT_PRIMARY)
                        .desired_width(f32::INFINITY)
                        .frame(egui::Frame::NONE),
                );
            }

            if truncated {
                ui.label(
                    RichText::new(format!(
                        "仅展示前 {} 字节（共 {} 字节）",
                        slice.len(),
                        data.len()
                    ))
                    .color(Palette::WARN)
                    .small(),
                );
            }
        });
}
