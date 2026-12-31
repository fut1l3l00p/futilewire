use egui::{FontData, FontDefinitions, FontFamily};
use std::path::Path;
use std::sync::Arc;

#[derive(Default)]
pub struct LoadedFonts {
    pub ui: Option<String>,
    pub mono: Option<String>,
}

/// Load crisp system UI/CJK fonts (`Microsoft YaHei UI` / `Segoe UI` fallback)
/// and monospace fonts (`Cascadia Mono` / `Consolas`) with CJK fallback so wide
/// characters, IP tables, and Hex dumps render cleanly.
pub fn configure_fonts(ctx: &egui::Context) -> LoadedFonts {
    let mut fonts = FontDefinitions::default();
    let mut loaded = LoadedFonts::default();

    let cjk_candidates: &[&str] = if cfg!(windows) {
        &[
            r"C:\Windows\Fonts\msyh.ttc",
            r"C:\Windows\Fonts\Deng.ttf",
            r"C:\Windows\Fonts\simhei.ttf",
            r"C:\Windows\Fonts\simsun.ttc",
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
        ]
    };

    let ui_latin_candidates: &[&str] = if cfg!(windows) {
        &[r"C:\Windows\Fonts\segoeui.ttf"]
    } else {
        &[]
    };

    let mono_candidates: &[&str] = if cfg!(windows) {
        &[
            r"C:\Windows\Fonts\CascadiaMono.ttf",
            r"C:\Windows\Fonts\consola.ttf",
            r"C:\Windows\Fonts\lucon.ttf",
        ]
    } else if cfg!(target_os = "macos") {
        &[
            "/System/Library/Fonts/SFNSMono.ttf",
            "/Library/Fonts/Menlo.ttc",
        ]
    } else {
        &[
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        ]
    };

    let mut cjk_key = None;
    for path_str in cjk_candidates {
        if let Some(bytes) = read_font(path_str) {
            let key = "system_cjk".to_owned();
            fonts
                .font_data
                .insert(key.clone(), Arc::new(FontData::from_owned(bytes)));
            cjk_key = Some(key);
            loaded.ui = Some((*path_str).to_owned());
            break;
        }
    }

    let mut latin_key = None;
    for path_str in ui_latin_candidates {
        if let Some(bytes) = read_font(path_str) {
            let key = "system_ui_latin".to_owned();
            fonts
                .font_data
                .insert(key.clone(), Arc::new(FontData::from_owned(bytes)));
            latin_key = Some(key);
            break;
        }
    }

    if let Some(family) = fonts.families.get_mut(&FontFamily::Proportional) {
        // Prefer crisp Segoe UI Latin glyphs + YaHei CJK (or YaHei directly).
        if let Some(cjk) = &cjk_key {
            family.insert(0, cjk.clone());
        }
        if let Some(lat) = &latin_key {
            family.insert(0, lat.clone());
        }
    }

    let mut mono_key = None;
    for path_str in mono_candidates {
        if let Some(bytes) = read_font(path_str) {
            let key = "system_mono".to_owned();
            fonts
                .font_data
                .insert(key.clone(), Arc::new(FontData::from_owned(bytes)));
            mono_key = Some(key);
            loaded.mono = Some((*path_str).to_owned());
            break;
        }
    }

    if let Some(family) = fonts.families.get_mut(&FontFamily::Monospace) {
        if let Some(mono) = &mono_key {
            family.insert(0, mono.clone());
        }
        if let Some(cjk) = &cjk_key {
            family.push(cjk.clone());
        }
    }

    ctx.set_fonts(fonts);
    loaded
}

fn read_font(path_str: &str) -> Option<Vec<u8>> {
    // Cap system font reads at 64 MiB and reject symlinks/reparse points.
    const MAX_FONT_BYTES: usize = 64 * 1024 * 1024;
    let path = Path::new(path_str);
    futilewire_core::fs_safe::read_bounded_regular_file(path, MAX_FONT_BYTES, "系统字体").ok()
}
