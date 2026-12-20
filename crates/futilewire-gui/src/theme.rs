use egui::{Color32, CornerRadius, Stroke, Style, Visuals};

pub struct Palette;

impl Palette {
    pub const BG_BASE: Color32 = Color32::from_rgb(15, 19, 25);
    pub const BG_PANEL: Color32 = Color32::from_rgb(21, 26, 34);
    pub const BG_ELEVATED: Color32 = Color32::from_rgb(28, 35, 46);
    pub const BG_HOVER: Color32 = Color32::from_rgb(36, 45, 58);
    pub const BG_SELECTED: Color32 = Color32::from_rgb(30, 62, 92);
    pub const BORDER: Color32 = Color32::from_rgb(43, 52, 66);

    pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(228, 234, 242);
    pub const TEXT_MUTED: Color32 = Color32::from_rgb(142, 156, 176);
    pub const TEXT_DIM: Color32 = Color32::from_rgb(98, 111, 130);

    pub const ACCENT: Color32 = Color32::from_rgb(76, 166, 255);
    pub const OK: Color32 = Color32::from_rgb(68, 199, 133);
    pub const WARN: Color32 = Color32::from_rgb(240, 179, 66);
    pub const ERR: Color32 = Color32::from_rgb(238, 92, 92);

    // Subtle row tinting inspired by Wireshark protocol coloring (low-saturation for dark UI)
    pub fn proto_row_tint(proto: &str) -> Option<Color32> {
        match proto {
            "HTTP" => Some(Color32::from_rgb(22, 42, 34)),
            "TLS" => Some(Color32::from_rgb(30, 34, 52)),
            "DNS" => Some(Color32::from_rgb(20, 39, 48)),
            "ICMP" => Some(Color32::from_rgb(46, 32, 44)),
            "FTP" | "SMTP" => Some(Color32::from_rgb(44, 38, 22)),
            "ARP" => Some(Color32::from_rgb(40, 36, 26)),
            "802.11" | "BT" | "Bluetooth" => Some(Color32::from_rgb(24, 41, 46)),
            _ => None,
        }
    }

    pub fn proto_badge_color(proto: &str) -> Color32 {
        match proto {
            "HTTP" => Color32::from_rgb(76, 209, 140),
            "TLS" => Color32::from_rgb(154, 140, 255),
            "DNS" => Color32::from_rgb(82, 196, 232),
            "TCP" => Color32::from_rgb(112, 166, 235),
            "UDP" => Color32::from_rgb(104, 194, 194),
            "ICMP" => Color32::from_rgb(232, 134, 180),
            "FTP" | "SMTP" => Color32::from_rgb(238, 182, 82),
            "ARP" => Color32::from_rgb(204, 184, 118),
            "802.11" | "BT" | "Bluetooth" => Color32::from_rgb(98, 214, 214),
            _ => Self::TEXT_MUTED,
        }
    }
}

pub fn apply_theme(ctx: &egui::Context) {
    let mut visuals = Visuals::dark();
    visuals.panel_fill = Palette::BG_PANEL;
    visuals.window_fill = Palette::BG_PANEL;
    visuals.extreme_bg_color = Palette::BG_BASE;
    visuals.faint_bg_color = Palette::BG_ELEVATED;
    visuals.selection.bg_fill = Palette::BG_SELECTED;
    visuals.selection.stroke = Stroke::new(1.0, Palette::ACCENT);

    visuals.widgets.noninteractive.bg_fill = Palette::BG_PANEL;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, Palette::BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, Palette::TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(4);

    visuals.widgets.inactive.bg_fill = Palette::BG_ELEVATED;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, Palette::BORDER);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, Palette::TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(4);

    visuals.widgets.hovered.bg_fill = Palette::BG_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, Palette::ACCENT);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, Palette::TEXT_PRIMARY);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(4);

    visuals.widgets.active.bg_fill = Palette::BG_SELECTED;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, Palette::ACCENT);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.widgets.active.corner_radius = CornerRadius::same(4);

    let mut style = Style {
        visuals,
        ..Default::default()
    };
    style.spacing.item_spacing = egui::vec2(6.0, 4.0);
    style.spacing.button_padding = egui::vec2(8.0, 4.0);
    style.spacing.indent = 16.0;
    ctx.set_theme(egui::Theme::Dark);
    ctx.set_style_of(egui::Theme::Dark, style);
}
