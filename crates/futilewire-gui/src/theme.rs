use egui::{Color32, CornerRadius, FontId, Shadow, Stroke, Style, TextStyle, Visuals};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppTheme {
    Light,
    Dark,
    Sakura,
}

impl AppTheme {
    pub const ALL: [AppTheme; 3] = [AppTheme::Light, AppTheme::Dark, AppTheme::Sakura];

    pub fn label(self) -> &'static str {
        match self {
            AppTheme::Light => "浅色",
            AppTheme::Dark => "深色",
            AppTheme::Sakura => "樱花",
        }
    }
}

/// Complete LovelyMem-inspired semantic token table with Wireshark protocol colors.
#[derive(Clone, Copy)]
pub struct ThemeTokens {
    pub kind: AppTheme,
    pub is_dark: bool,

    pub bg_app: Color32,
    pub bg_sidebar: Color32,
    pub bg_panel: Color32,
    pub bg_elevated: Color32,
    pub bg_hover: Color32,
    pub bg_selected: Color32,
    pub bg_active_nav: Color32,
    pub bg_input: Color32,

    pub border: Color32,
    pub border_strong: Color32,

    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,

    pub primary: Color32,
    pub primary_text: Color32,
    pub ok: Color32,
    pub ok_bg: Color32,
    pub warn: Color32,
    pub warn_bg: Color32,
    pub err: Color32,
    pub err_bg: Color32,

    pub shadow_card: Shadow,
    pub stream_a_fg: Color32,
    pub stream_a_bg: Color32,
    pub stream_b_fg: Color32,
    pub stream_b_bg: Color32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProtoClass {
    Http = 0,
    Tls,
    Dns,
    Tcp,
    Udp,
    Icmp,
    Mail,
    Arp,
    Wireless,
    Malformed,
    Other,
}

const PROTO_CLASS_COUNT: usize = 11;

impl ProtoClass {
    fn from_label(proto: &str) -> Self {
        match proto {
            "HTTP" => Self::Http,
            "TLS" => Self::Tls,
            "DNS" => Self::Dns,
            "TCP" => Self::Tcp,
            "UDP" => Self::Udp,
            "ICMP" => Self::Icmp,
            "FTP" | "SMTP" => Self::Mail,
            "ARP" => Self::Arp,
            "USB" | "802.11" | "BT" | "Bluetooth" => Self::Wireless,
            "Malformed" => Self::Malformed,
            _ => Self::Other,
        }
    }
}

#[derive(Clone, Copy)]
struct ProtoColors {
    row_tint: Option<Color32>,
    badge_fg: Color32,
    badge_bg: Color32,
}

const LIGHT_PROTO_ROW_TINT: [Option<Color32>; PROTO_CLASS_COUNT] = [
    Some(Color32::from_rgb(231, 248, 238)),
    Some(Color32::from_rgb(241, 238, 255)),
    Some(Color32::from_rgb(230, 244, 254)),
    Some(Color32::from_rgb(244, 248, 253)),
    Some(Color32::from_rgb(234, 250, 248)),
    Some(Color32::from_rgb(253, 238, 246)),
    Some(Color32::from_rgb(254, 246, 226)),
    Some(Color32::from_rgb(250, 244, 226)),
    Some(Color32::from_rgb(232, 250, 252)),
    Some(Color32::from_rgb(254, 230, 230)),
    None,
];

const DARK_PROTO_ROW_TINT: [Option<Color32>; PROTO_CLASS_COUNT] = [
    Some(Color32::from_rgb(22, 46, 42)),
    Some(Color32::from_rgb(38, 34, 62)),
    Some(Color32::from_rgb(22, 42, 58)),
    Some(Color32::from_rgb(28, 36, 48)),
    Some(Color32::from_rgb(24, 42, 44)),
    Some(Color32::from_rgb(52, 32, 48)),
    Some(Color32::from_rgb(48, 40, 24)),
    Some(Color32::from_rgb(44, 40, 28)),
    Some(Color32::from_rgb(22, 46, 52)),
    Some(Color32::from_rgb(64, 26, 30)),
    None,
];

const SAKURA_PROTO_ROW_TINT: [Option<Color32>; PROTO_CLASS_COUNT] = [
    Some(Color32::from_rgb(234, 248, 240)),
    Some(Color32::from_rgb(245, 236, 252)),
    Some(Color32::from_rgb(234, 244, 252)),
    Some(Color32::from_rgb(244, 242, 250)),
    Some(Color32::from_rgb(238, 250, 248)),
    Some(Color32::from_rgb(252, 228, 238)),
    Some(Color32::from_rgb(254, 244, 226)),
    Some(Color32::from_rgb(252, 244, 230)),
    Some(Color32::from_rgb(236, 248, 252)),
    Some(Color32::from_rgb(255, 224, 230)),
    None,
];

const LIGHT_PROTO_BADGE_FG: [Option<Color32>; PROTO_CLASS_COUNT] = [
    Some(Color32::from_rgb(21, 128, 61)),
    Some(Color32::from_rgb(109, 40, 217)),
    Some(Color32::from_rgb(3, 105, 161)),
    Some(Color32::from_rgb(29, 78, 216)),
    Some(Color32::from_rgb(15, 118, 110)),
    Some(Color32::from_rgb(190, 24, 93)),
    Some(Color32::from_rgb(180, 83, 9)),
    Some(Color32::from_rgb(146, 64, 14)),
    Some(Color32::from_rgb(14, 116, 144)),
    None,
    None,
];

const DARK_PROTO_BADGE_FG: [Option<Color32>; PROTO_CLASS_COUNT] = [
    Some(Color32::from_rgb(74, 222, 128)),
    Some(Color32::from_rgb(167, 139, 250)),
    Some(Color32::from_rgb(56, 189, 248)),
    Some(Color32::from_rgb(125, 177, 255)),
    Some(Color32::from_rgb(45, 212, 191)),
    Some(Color32::from_rgb(244, 114, 182)),
    Some(Color32::from_rgb(251, 191, 36)),
    Some(Color32::from_rgb(218, 194, 120)),
    Some(Color32::from_rgb(34, 211, 238)),
    None,
    None,
];

impl ThemeTokens {
    pub fn for_theme(kind: AppTheme) -> Self {
        match kind {
            AppTheme::Light => Self {
                kind,
                is_dark: false,
                bg_app: Color32::from_rgb(245, 247, 250),
                bg_sidebar: Color32::from_rgb(255, 255, 255),
                bg_panel: Color32::from_rgb(255, 255, 255),
                bg_elevated: Color32::from_rgb(244, 246, 250),
                bg_hover: Color32::from_rgb(237, 242, 248),
                bg_selected: Color32::from_rgb(219, 234, 254),
                bg_active_nav: Color32::from_rgb(235, 244, 255),
                bg_input: Color32::from_rgb(255, 255, 255),
                border: Color32::from_rgb(226, 232, 240),
                border_strong: Color32::from_rgb(203, 213, 225),
                text_primary: Color32::from_rgb(30, 41, 59),
                text_secondary: Color32::from_rgb(55, 68, 88),
                text_muted: Color32::from_rgb(100, 116, 139),
                primary: Color32::from_rgb(59, 130, 246),
                primary_text: Color32::WHITE,
                ok: Color32::from_rgb(22, 163, 74),
                ok_bg: Color32::from_rgb(230, 248, 236),
                warn: Color32::from_rgb(217, 119, 6),
                warn_bg: Color32::from_rgb(254, 245, 226),
                err: Color32::from_rgb(220, 38, 38),
                err_bg: Color32::from_rgb(254, 234, 234),
                shadow_card: Shadow {
                    offset: [0, 1],
                    blur: 6,
                    spread: 0,
                    color: Color32::from_black_alpha(12),
                },
                stream_a_fg: Color32::from_rgb(29, 78, 216),
                stream_a_bg: Color32::from_rgb(239, 246, 255),
                stream_b_fg: Color32::from_rgb(21, 128, 61),
                stream_b_bg: Color32::from_rgb(236, 253, 245),
            },
            AppTheme::Dark => Self {
                kind,
                is_dark: true,
                bg_app: Color32::from_rgb(15, 23, 42),
                bg_sidebar: Color32::from_rgb(20, 29, 49),
                bg_panel: Color32::from_rgb(26, 36, 56),
                bg_elevated: Color32::from_rgb(35, 48, 72),
                bg_hover: Color32::from_rgb(45, 60, 88),
                bg_selected: Color32::from_rgb(49, 62, 115),
                bg_active_nav: Color32::from_rgb(41, 47, 88),
                bg_input: Color32::from_rgb(18, 26, 44),
                border: Color32::from_rgb(48, 61, 86),
                border_strong: Color32::from_rgb(71, 85, 105),
                text_primary: Color32::from_rgb(241, 245, 249),
                text_secondary: Color32::from_rgb(203, 213, 225),
                text_muted: Color32::from_rgb(130, 146, 170),
                primary: Color32::from_rgb(99, 102, 241),
                primary_text: Color32::WHITE,
                ok: Color32::from_rgb(16, 185, 129),
                ok_bg: Color32::from_rgb(18, 48, 42),
                warn: Color32::from_rgb(245, 158, 11),
                warn_bg: Color32::from_rgb(56, 40, 18),
                err: Color32::from_rgb(248, 113, 113),
                err_bg: Color32::from_rgb(64, 24, 30),
                shadow_card: Shadow {
                    offset: [0, 2],
                    blur: 8,
                    spread: 0,
                    color: Color32::from_black_alpha(45),
                },
                stream_a_fg: Color32::from_rgb(129, 175, 255),
                stream_a_bg: Color32::from_rgb(24, 38, 66),
                stream_b_fg: Color32::from_rgb(74, 222, 128),
                stream_b_bg: Color32::from_rgb(20, 46, 40),
            },
            AppTheme::Sakura => Self {
                kind,
                is_dark: false,
                bg_app: Color32::from_rgb(253, 242, 244),
                bg_sidebar: Color32::from_rgb(255, 247, 248),
                bg_panel: Color32::from_rgb(255, 252, 253),
                bg_elevated: Color32::from_rgb(252, 232, 238),
                bg_hover: Color32::from_rgb(250, 218, 228),
                bg_selected: Color32::from_rgb(252, 206, 223),
                bg_active_nav: Color32::from_rgb(252, 224, 234),
                bg_input: Color32::from_rgb(255, 255, 255),
                border: Color32::from_rgb(243, 198, 212),
                border_strong: Color32::from_rgb(232, 162, 185),
                text_primary: Color32::from_rgb(74, 32, 48),
                text_secondary: Color32::from_rgb(108, 52, 72),
                text_muted: Color32::from_rgb(146, 86, 106),
                primary: Color32::from_rgb(232, 69, 124),
                primary_text: Color32::WHITE,
                ok: Color32::from_rgb(46, 155, 95),
                ok_bg: Color32::from_rgb(232, 248, 238),
                warn: Color32::from_rgb(217, 119, 6),
                warn_bg: Color32::from_rgb(255, 244, 224),
                err: Color32::from_rgb(225, 29, 72),
                err_bg: Color32::from_rgb(255, 228, 234),
                shadow_card: Shadow {
                    offset: [0, 1],
                    blur: 6,
                    spread: 0,
                    color: Color32::from_rgba_unmultiplied(180, 72, 112, 20),
                },
                stream_a_fg: Color32::from_rgb(190, 24, 93),
                stream_a_bg: Color32::from_rgb(254, 235, 242),
                stream_b_fg: Color32::from_rgb(21, 128, 61),
                stream_b_bg: Color32::from_rgb(236, 250, 242),
            },
        }
    }

    fn proto_row_tint_table(&self) -> &'static [Option<Color32>; PROTO_CLASS_COUNT] {
        match self.kind {
            AppTheme::Light => &LIGHT_PROTO_ROW_TINT,
            AppTheme::Dark => &DARK_PROTO_ROW_TINT,
            AppTheme::Sakura => &SAKURA_PROTO_ROW_TINT,
        }
    }

    fn proto_badge_fg_for(&self, class: ProtoClass) -> Color32 {
        let table = if self.is_dark {
            &DARK_PROTO_BADGE_FG
        } else {
            &LIGHT_PROTO_BADGE_FG
        };
        table[class as usize].unwrap_or(match class {
            ProtoClass::Malformed => self.err,
            _ => self.text_secondary,
        })
    }

    fn proto_colors(&self, proto: &str) -> ProtoColors {
        let class = ProtoClass::from_label(proto);
        let row_tint = self.proto_row_tint_table()[class as usize];
        let badge_fg = self.proto_badge_fg_for(class);
        let alpha = if self.is_dark { 36 } else { 26 };
        ProtoColors {
            row_tint,
            badge_fg,
            badge_bg: Color32::from_rgba_unmultiplied(
                badge_fg.r(),
                badge_fg.g(),
                badge_fg.b(),
                alpha,
            ),
        }
    }

    /// Classic Wireshark-style protocol row tinting adapted for each theme.
    pub fn proto_row_tint(&self, proto: &str) -> Option<Color32> {
        self.proto_colors(proto).row_tint
    }

    /// High-contrast badge text color for a protocol label.
    pub fn proto_badge_fg(&self, proto: &str) -> Color32 {
        self.proto_colors(proto).badge_fg
    }

    pub fn proto_badge_bg(&self, proto: &str) -> Color32 {
        self.proto_colors(proto).badge_bg
    }
}

pub fn apply_theme(ctx: &egui::Context, kind: AppTheme) -> ThemeTokens {
    let t = ThemeTokens::for_theme(kind);
    let mut visuals = if t.is_dark {
        Visuals::dark()
    } else {
        Visuals::light()
    };

    visuals.panel_fill = t.bg_app;
    visuals.window_fill = t.bg_panel;
    visuals.extreme_bg_color = t.bg_input;
    visuals.faint_bg_color = t.bg_elevated;
    visuals.window_stroke = Stroke::new(1.0, t.border);
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.window_shadow = t.shadow_card;
    visuals.popup_shadow = t.shadow_card;

    visuals.selection.bg_fill = t.bg_selected;
    visuals.selection.stroke = Stroke::new(1.0, t.primary);

    visuals.widgets.noninteractive.bg_fill = t.bg_panel;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, t.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, t.text_primary);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);

    visuals.widgets.inactive.bg_fill = t.bg_panel;
    visuals.widgets.inactive.weak_bg_fill = t.bg_elevated;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, t.border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, t.text_primary);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);

    visuals.widgets.hovered.bg_fill = t.bg_hover;
    visuals.widgets.hovered.weak_bg_fill = t.bg_hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, t.primary);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, t.text_primary);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);

    visuals.widgets.active.bg_fill = t.bg_active_nav;
    visuals.widgets.active.weak_bg_fill = t.bg_active_nav;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, t.primary);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, t.primary);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);

    let mut style = Style {
        visuals,
        ..Default::default()
    };
    style.spacing.item_spacing = egui::vec2(8.0, 5.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.indent = 16.0;
    style.spacing.scroll.bar_width = 7.0;
    style.spacing.scroll.handle_min_length = 28.0;

    style
        .text_styles
        .insert(TextStyle::Heading, FontId::proportional(17.0));
    style
        .text_styles
        .insert(TextStyle::Body, FontId::proportional(13.0));
    style
        .text_styles
        .insert(TextStyle::Button, FontId::proportional(13.0));
    style
        .text_styles
        .insert(TextStyle::Small, FontId::proportional(11.5));
    style
        .text_styles
        .insert(TextStyle::Monospace, FontId::monospace(12.2));

    let egui_theme = if t.is_dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    };
    ctx.set_theme(egui_theme);
    ctx.set_style_of(egui_theme, style);
    t
}
