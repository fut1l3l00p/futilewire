#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod fonts;
mod hex;
mod theme;

use std::path::PathBuf;

fn main() -> eframe::Result {
    let initial_file = std::env::args().nth(1).map(PathBuf::from);

    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Wgpu,
        viewport: egui::ViewportBuilder::default()
            .with_title("futilewire — 离线流量取证与应急分析工作台")
            .with_inner_size([1360.0, 860.0])
            .with_min_inner_size([960.0, 620.0])
            .with_drag_and_drop(true),
        ..Default::default()
    };

    eframe::run_native(
        "futilewire",
        options,
        Box::new(move |cc| {
            theme::apply_theme(&cc.egui_ctx);
            let loaded_font = fonts::configure_fonts(&cc.egui_ctx);
            Ok(Box::new(app::FutilewireApp::new(initial_file, loaded_font)))
        }),
    )
}
