#![windows_subsystem = "windows"]

mod analysis_ui;
mod app;
mod decode_ui;
mod fonts;
mod graph_ui;
mod hex;
mod icons;
mod ics_iov_ui;
mod intel_ui;
mod lateral_ui;
mod overview;
mod prefs;
mod theme;
mod tls_ui;
mod wireless_ui;
mod workbench;

use std::path::PathBuf;

fn pick_renderer() -> (eframe::Renderer, bool) {
    if let Ok(val) = std::env::var("FUTILEWIRE_RENDERER") {
        let lower = val.trim().to_ascii_lowercase();
        if lower == "glow" || lower == "gl" || lower == "opengl" {
            return (eframe::Renderer::Glow, true);
        }
        if lower == "wgpu" {
            return (eframe::Renderer::Wgpu, true);
        }
    }
    (eframe::Renderer::Wgpu, false)
}

fn main() -> eframe::Result {
    let initial_file = std::env::args_os().nth(1).map(PathBuf::from);
    let user_prefs = prefs::UserPrefs::load();
    let initial_theme = user_prefs.theme_kind();
    let (renderer, explicit_renderer) = pick_renderer();

    let options = eframe::NativeOptions {
        renderer,
        viewport: egui::ViewportBuilder::default()
            .with_title("futilewire — 离线流量取证与应急分析")
            .with_inner_size([1280.0, 800.0])
            .with_min_inner_size([920.0, 580.0])
            .with_drag_and_drop(true),
        ..Default::default()
    };

    let res = eframe::run_native(
        "futilewire",
        options,
        Box::new(move |cc| {
            let tokens = theme::apply_theme(&cc.egui_ctx, initial_theme);
            let loaded_fonts = fonts::configure_fonts(&cc.egui_ctx);
            Ok(Box::new(app::FutilewireApp::new(
                initial_file,
                loaded_fonts,
                tokens,
                user_prefs,
            )))
        }),
    );

    // If default Wgpu initialization fails (e.g. VM/RDP without DX12/Vulkan),
    // re-launch once in Glow/OpenGL mode so Winit gets a clean EventLoop.
    if let Err(ref err) = res
        && !explicit_renderer
        && renderer == eframe::Renderer::Wgpu
        && matches!(err, eframe::Error::Wgpu(_))
        && let Ok(exe) = std::env::current_exe()
    {
        let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
        if std::process::Command::new(exe)
            .args(args)
            .env("FUTILEWIRE_RENDERER", "glow")
            .spawn()
            .is_ok()
        {
            return Ok(());
        }
    }

    res
}
