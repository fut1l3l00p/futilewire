use egui::{FontData, FontDefinitions, FontFamily};
use std::path::Path;
use std::sync::Arc;

/// Load a system CJK fallback font so Chinese UI labels and decoded payloads render cleanly.
/// Returns the font path loaded, if any.
pub fn configure_fonts(ctx: &egui::Context) -> Option<String> {
    let mut fonts = FontDefinitions::default();

    let candidates: &[&str] = if cfg!(windows) {
        &[
            r"C:\Windows\Fonts\msyh.ttc",
            r"C:\Windows\Fonts\msyhbd.ttc",
            r"C:\Windows\Fonts\simhei.ttf",
            r"C:\Windows\Fonts\simsun.ttc",
            r"C:\Windows\Fonts\Deng.ttf",
        ]
    } else if cfg!(target_os = "macos") {
        &[
            "/System/Library/Fonts/PingFang.ttc",
            "/System/Library/Fonts/Hiragino Sans GB.ttc",
            "/Library/Fonts/Arial Unicode.ttf",
        ]
    } else {
        &[
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        ]
    };

    let mut loaded = None;
    for path_str in candidates {
        let path = Path::new(path_str);
        if path.is_file()
            && let Ok(bytes) = std::fs::read(path)
        {
            let name = "system_cjk".to_owned();
            fonts
                .font_data
                .insert(name.clone(), Arc::new(FontData::from_owned(bytes)));

            if let Some(family) = fonts.families.get_mut(&FontFamily::Proportional) {
                family.insert(0, name.clone());
            }
            if let Some(family) = fonts.families.get_mut(&FontFamily::Monospace) {
                // Keep default monospace Latin glyphs first; fall back to CJK for wide chars.
                family.push(name);
            }
            loaded = Some((*path_str).to_owned());
            break;
        }
    }

    ctx.set_fonts(fonts);
    loaded
}
