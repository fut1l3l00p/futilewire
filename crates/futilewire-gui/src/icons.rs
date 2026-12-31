use egui::{Color32, Painter, Pos2, Rect, Stroke, Vec2, pos2};

#[derive(Clone, Copy)]
pub enum IconKind {
    Overview,
    Packets,
    Stream,
    Decode,
    Files,
    Endpoints,
    Timeline,
    Wireless,
    Industrial,
    Search,
}

/// Draw crisp minimal geometric vector icons without relying on Unicode emoji fonts.
pub fn paint_icon(painter: &Painter, rect: Rect, kind: IconKind, color: Color32) {
    let c = rect.center();
    let r = rect.width().min(rect.height()) * 0.36;
    let stroke = Stroke::new(1.5, color);

    match kind {
        IconKind::Overview => {
            let s = r * 0.85;
            let gap = s * 0.22;
            let w = s - gap * 0.5;
            let rects = [
                Rect::from_min_size(pos2(c.x - s, c.y - s), Vec2::splat(w)),
                Rect::from_min_size(pos2(c.x + gap * 0.5, c.y - s), Vec2::splat(w)),
                Rect::from_min_size(pos2(c.x - s, c.y + gap * 0.5), Vec2::splat(w)),
                Rect::from_min_size(pos2(c.x + gap * 0.5, c.y + gap * 0.5), Vec2::splat(w)),
            ];
            for box_r in rects {
                painter.rect_stroke(box_r, 1.5, stroke, egui::StrokeKind::Middle);
            }
        }
        IconKind::Packets => {
            for dy in [-0.62, 0.0, 0.62] {
                let y = c.y + dy * r;
                painter.line_segment([pos2(c.x - r, y), pos2(c.x + r, y)], stroke);
            }
        }
        IconKind::Stream => {
            let y1 = c.y - r * 0.42;
            let y2 = c.y + r * 0.42;
            painter.line_segment([pos2(c.x - r, y1), pos2(c.x + r, y1)], stroke);
            painter.line_segment(
                [pos2(c.x + r * 0.45, y1 - r * 0.38), pos2(c.x + r, y1)],
                stroke,
            );
            painter.line_segment(
                [pos2(c.x + r * 0.45, y1 + r * 0.38), pos2(c.x + r, y1)],
                stroke,
            );
            painter.line_segment([pos2(c.x + r, y2), pos2(c.x - r, y2)], stroke);
            painter.line_segment(
                [pos2(c.x - r * 0.45, y2 - r * 0.38), pos2(c.x - r, y2)],
                stroke,
            );
            painter.line_segment(
                [pos2(c.x - r * 0.45, y2 + r * 0.38), pos2(c.x - r, y2)],
                stroke,
            );
        }
        IconKind::Decode => {
            painter.line_segment(
                [pos2(c.x - r * 0.35, c.y - r * 0.6), pos2(c.x - r, c.y)],
                stroke,
            );
            painter.line_segment(
                [pos2(c.x - r, c.y), pos2(c.x - r * 0.35, c.y + r * 0.6)],
                stroke,
            );
            painter.line_segment(
                [pos2(c.x + r * 0.35, c.y - r * 0.6), pos2(c.x + r, c.y)],
                stroke,
            );
            painter.line_segment(
                [pos2(c.x + r, c.y), pos2(c.x + r * 0.35, c.y + r * 0.6)],
                stroke,
            );
            painter.line_segment(
                [
                    pos2(c.x + r * 0.15, c.y - r * 0.75),
                    pos2(c.x - r * 0.15, c.y + r * 0.75),
                ],
                stroke,
            );
        }
        IconKind::Files => {
            let box_r = Rect::from_center_size(c, Vec2::new(r * 1.6, r * 1.9));
            painter.rect_stroke(box_r, 1.5, stroke, egui::StrokeKind::Middle);
            painter.line_segment(
                [
                    pos2(c.x - r * 0.45, c.y - r * 0.25),
                    pos2(c.x + r * 0.45, c.y - r * 0.25),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    pos2(c.x - r * 0.45, c.y + r * 0.25),
                    pos2(c.x + r * 0.45, c.y + r * 0.25),
                ],
                stroke,
            );
        }
        IconKind::Endpoints => {
            let pts: [Pos2; 5] = [
                pos2(c.x - r, c.y + r * 0.15),
                pos2(c.x - r * 0.45, c.y + r * 0.15),
                pos2(c.x - r * 0.15, c.y - r * 0.8),
                pos2(c.x + r * 0.25, c.y + r * 0.7),
                pos2(c.x + r, c.y + r * 0.15),
            ];
            for w in pts.windows(2) {
                painter.line_segment([w[0], w[1]], stroke);
            }
        }
        IconKind::Timeline => {
            painter.line_segment([pos2(c.x - r, c.y), pos2(c.x + r, c.y)], stroke);
            for dx in [-0.7, 0.0, 0.7] {
                painter.circle_filled(pos2(c.x + dx * r, c.y), r * 0.26, color);
            }
        }
        IconKind::Wireless => {
            let center = pos2(c.x, c.y + r * 0.55);
            painter.circle_filled(center, r * 0.22, color);
            for scale in [0.55, 0.95] {
                let rad = r * scale;
                let mut pts = [pos2(0.0, 0.0); 11];
                for (i, pt) in pts.iter_mut().enumerate() {
                    let a = -std::f32::consts::FRAC_PI_4 * 3.0
                        + (std::f32::consts::FRAC_PI_2 * i as f32 / 10.0);
                    *pt = pos2(center.x + a.cos() * rad, center.y + a.sin() * rad);
                }
                for w in pts.windows(2) {
                    painter.line_segment([w[0], w[1]], stroke);
                }
            }
        }
        IconKind::Industrial => {
            let pts: [Pos2; 8] = [
                pos2(c.x - r, c.y + r * 0.35),
                pos2(c.x - r * 0.55, c.y + r * 0.35),
                pos2(c.x - r * 0.55, c.y - r * 0.55),
                pos2(c.x - r * 0.05, c.y - r * 0.55),
                pos2(c.x - r * 0.05, c.y + r * 0.35),
                pos2(c.x + r * 0.4, c.y + r * 0.35),
                pos2(c.x + r * 0.4, c.y - r * 0.75),
                pos2(c.x + r, c.y - r * 0.75),
            ];
            for w in pts.windows(2) {
                painter.line_segment([w[0], w[1]], stroke);
            }
        }
        IconKind::Search => {
            let center = pos2(c.x - r * 0.18, c.y - r * 0.18);
            painter.circle_stroke(center, r * 0.62, stroke);
            painter.line_segment(
                [
                    pos2(center.x + r * 0.44, center.y + r * 0.44),
                    pos2(c.x + r * 0.95, c.y + r * 0.95),
                ],
                stroke,
            );
        }
    }
}

/// Draw the compact rounded brand mark for futilewire (signal wave inside a rounded square).
pub fn paint_brand_mark(painter: &Painter, rect: Rect, bg: Color32, fg: Color32) {
    painter.rect_filled(rect, 7.0, bg);
    let c = rect.center();
    let r = rect.width().min(rect.height()) * 0.32;
    let stroke = Stroke::new(1.8, fg);
    let pts = [
        pos2(c.x - r * 1.1, c.y + r * 0.05),
        pos2(c.x - r * 0.52, c.y + r * 0.05),
        pos2(c.x - r * 0.2, c.y - r * 0.8),
        pos2(c.x + r * 0.22, c.y + r * 0.8),
        pos2(c.x + r * 0.58, c.y + r * 0.05),
        pos2(c.x + r * 1.1, c.y + r * 0.05),
    ];
    for w in pts.windows(2) {
        painter.line_segment([w[0], w[1]], stroke);
    }
}
