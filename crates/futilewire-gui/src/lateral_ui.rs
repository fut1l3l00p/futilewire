use std::cell::RefCell;

use egui::{Color32, CornerRadius, Frame, Margin, RichText, ScrollArea, Stroke, Ui};
use egui_extras::{Column, TableBuilder};
use futilewire_core::{AuthLateralReport, LanAnomalyReport, sanitize_terminal_inline};
use futilewire_tshark::{LateralEnrichReport, TsharkBridge, TsharkStatus};

use crate::theme::ThemeTokens;

const MAX_AUTH_EVENT_INDEX: usize = 16_384;
const MAX_AUTH_GROUP_INDEX: usize = 16_384;
const MAX_AUTH_HINT_INDEX: usize = 4_096;
// Per-section LAN index caps sum to MAX_LAN_INDEX = 4_096.
const MAX_ARP_INDEX: usize = 1_536;
const MAX_DHCP4_INDEX: usize = 256;
const MAX_ICMP4_INDEX: usize = 1_024;
const MAX_DHCP6_INDEX: usize = 256;
const MAX_ICMP6_INDEX: usize = 1_024;

pub enum LateralAction {
    ApplyFilter(String),
    JumpPacket(u32),
    Rescan,
    EnrichWithTshark,
}

#[derive(Default)]
pub struct LateralUiState {
    pub search: String,
    pub enriching: bool,
    pub status_msg: Option<(String, bool)>,
    pub enrich_report: Option<LateralEnrichReport>,
}

impl LateralUiState {
    pub fn reset_for_new_capture(&mut self) {
        self.search.clear();
        self.enriching = false;
        self.status_msg = None;
        self.enrich_report = None;
        clear_lateral_cache();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LateralBaseKey {
    events_ptr: usize,
    events_len: usize,
    groups_ptr: usize,
    groups_len: usize,
    hints_ptr: usize,
    hints_len: usize,
    total_events: usize,
    total_groups: usize,
    arp_ptr: usize,
    arp_len: usize,
    arp_spoof_count: usize,
    dhcp_ptr: usize,
    dhcp_len: usize,
    rogue_dhcp: bool,
    icmp_ptr: usize,
    icmp_len: usize,
    dhcpv6_ptr: usize,
    dhcpv6_len: usize,
    rogue_dhcpv6: bool,
    icmpv6_ptr: usize,
    icmpv6_len: usize,
}

struct GroupBase {
    report_idx: usize,
    hay: String,
    username: String,
}

struct HintBase {
    report_idx: usize,
    hay: String,
    ports: String,
    targets: String,
}

struct EventBase {
    report_idx: usize,
    hay: String,
    protocol: String,
    auth_scheme: String,
    username: String,
    claims: String,
    src_dst: String,
}

struct ArpLineBase {
    hay: String,
    text: String,
    is_gateway_hint: bool,
}

struct PlainLineBase {
    hay: String,
    text: String,
}

struct LateralBase {
    brute_groups: usize,
    groups: Vec<GroupBase>,
    hints: Vec<HintBase>,
    events: Vec<EventBase>,
    arp: Vec<ArpLineBase>,
    dhcp4: Vec<PlainLineBase>,
    icmp4: Vec<PlainLineBase>,
    dhcpv6: Vec<PlainLineBase>,
    icmpv6: Vec<PlainLineBase>,
}

struct LateralView {
    groups: Vec<usize>,
    hints: Vec<usize>,
    events: Vec<usize>,
    arp: Vec<usize>,
    dhcp4: Vec<usize>,
    icmp4: Vec<usize>,
    dhcpv6: Vec<usize>,
    icmpv6: Vec<usize>,
}

struct LateralCache {
    base_key: Option<LateralBaseKey>,
    base_gen: u64,
    base: LateralBase,
    view_key: Option<(u64, String)>,
    view: LateralView,
}

impl Default for LateralCache {
    fn default() -> Self {
        Self {
            base_key: None,
            base_gen: 0,
            base: LateralBase {
                brute_groups: 0,
                groups: Vec::new(),
                hints: Vec::new(),
                events: Vec::new(),
                arp: Vec::new(),
                dhcp4: Vec::new(),
                icmp4: Vec::new(),
                dhcpv6: Vec::new(),
                icmpv6: Vec::new(),
            },
            view_key: None,
            view: LateralView {
                groups: Vec::new(),
                hints: Vec::new(),
                events: Vec::new(),
                arp: Vec::new(),
                dhcp4: Vec::new(),
                icmp4: Vec::new(),
                dhcpv6: Vec::new(),
                icmpv6: Vec::new(),
            },
        }
    }
}

thread_local! {
    // LateralUiState is constructed by an exhaustive literal outside this file, so the
    // filter index cache lives in a per-thread slot keyed by report snapshot identity and
    // cleared explicitly on capture reset.
    static LATERAL_CACHE: RefCell<Option<LateralCache>> = const { RefCell::new(None) };
}

fn clear_lateral_cache() {
    LATERAL_CACHE.with(|slot| {
        *slot.borrow_mut() = None;
    });
}

fn card_frame(t: &ThemeTokens) -> Frame {
    Frame::new()
        .fill(t.bg_panel)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(12))
}

fn stat_pill(ui: &mut Ui, t: &ThemeTokens, label: &str, value: String, accent: Color32) {
    Frame::new()
        .fill(t.bg_elevated)
        .stroke(Stroke::new(1.0, t.border))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(label).size(11.0).color(t.text_muted));
                ui.label(RichText::new(value).size(15.0).strong().color(accent));
            });
        });
}

fn lower_join(fields: &[&str]) -> String {
    let mut out = String::new();
    for f in fields {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&f.to_ascii_lowercase());
    }
    out
}

fn ip_filter_expr(ip: &str) -> String {
    if ip.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_ipv6()) {
        format!("ipv6.addr == {ip}")
    } else {
        format!("ip.addr == {ip}")
    }
}

fn build_lateral_base(auth: &AuthLateralReport, lan: &LanAnomalyReport) -> LateralBase {
    let brute_groups = auth
        .groups
        .iter()
        .filter(|g| g.is_bruteforce || g.compromised_suspected)
        .count();

    let groups = auth
        .groups
        .iter()
        .enumerate()
        .take(MAX_AUTH_GROUP_INDEX)
        .map(|(report_idx, g)| GroupBase {
            report_idx,
            hay: lower_join(&[&g.src_ip, &g.dst_ip, &g.protocol, &g.username]),
            username: sanitize_terminal_inline(&g.username),
        })
        .collect();

    let hints = auth
        .lateral_hints
        .iter()
        .enumerate()
        .take(MAX_AUTH_HINT_INDEX)
        .map(|(report_idx, h)| {
            let mut hay = h.src_ip.to_ascii_lowercase();
            for target in &h.targets {
                hay.push(' ');
                hay.push_str(&target.to_ascii_lowercase());
            }
            let ports = h
                .ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let targets = h
                .targets
                .iter()
                .take(8)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            HintBase {
                report_idx,
                hay,
                ports,
                targets,
            }
        })
        .collect();

    let events = auth
        .events
        .iter()
        .enumerate()
        .take(MAX_AUTH_EVENT_INDEX)
        .map(|(report_idx, e)| {
            let claims_txt = e
                .jwt_claims
                .as_ref()
                .map(|c| {
                    format!(
                        "alg={} sub={} iss={} exp={}",
                        c.alg.as_deref().unwrap_or("-"),
                        c.sub.as_deref().unwrap_or("-"),
                        c.iss.as_deref().unwrap_or("-"),
                        c.exp
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "-".to_string())
                    )
                })
                .unwrap_or_default();
            EventBase {
                report_idx,
                hay: lower_join(&[
                    &e.protocol,
                    &e.auth_scheme,
                    &e.username,
                    &e.src_ip,
                    &e.dst_ip,
                ]),
                protocol: sanitize_terminal_inline(&e.protocol),
                auth_scheme: sanitize_terminal_inline(&e.auth_scheme),
                username: sanitize_terminal_inline(&e.username),
                claims: sanitize_terminal_inline(&claims_txt),
                src_dst: format!("{} -> {}:{}", e.src_ip, e.dst_ip, e.dst_port),
            }
        })
        .collect();

    let arp = lan
        .arp_anomalies
        .iter()
        .take(MAX_ARP_INDEX)
        .map(|a| {
            let gw = if a.is_gateway_hint { " [网关]" } else { "" };
            let line = format!(
                "#{}–#{} {}{} | MAC=[{}] | 变更={} 无故={}",
                a.first_frame,
                a.last_frame,
                a.ip,
                gw,
                a.macs.join(", "),
                a.mac_changes,
                a.gratuitous_count
            );
            let mut hay = a.ip.to_ascii_lowercase();
            for mac in &a.macs {
                hay.push(' ');
                hay.push_str(&mac.to_ascii_lowercase());
            }
            ArpLineBase {
                hay,
                text: sanitize_terminal_inline(&line),
                is_gateway_hint: a.is_gateway_hint,
            }
        })
        .collect();

    let dhcp4 = lan
        .dhcp_servers
        .iter()
        .take(MAX_DHCP4_INDEX)
        .map(|d| {
            let line = format!(
                "#{} {} ({}) | OFFER={} ACK={} | Router=[{}] DNS=[{}]",
                d.first_frame,
                d.server_ip,
                d.server_mac,
                d.offer_count,
                d.ack_count,
                d.router_ips.join(", "),
                d.dns_ips.join(", ")
            );
            PlainLineBase {
                hay: lower_join(&[&d.server_ip, &d.server_mac]),
                text: sanitize_terminal_inline(&line),
            }
        })
        .collect();

    let icmp4 = lan
        .icmp_redirects
        .iter()
        .take(MAX_ICMP4_INDEX)
        .map(|r| {
            let line = format!(
                "#{} code={} {} -> {} | 网关={} 内层目标={} 次数={}",
                r.first_frame,
                r.code,
                r.src_ip,
                r.dst_ip,
                r.gateway_ip,
                r.inner_dst_ip.as_deref().unwrap_or("—"),
                r.count
            );
            PlainLineBase {
                hay: lower_join(&[&r.src_ip, &r.dst_ip, &r.gateway_ip]),
                text: sanitize_terminal_inline(&line),
            }
        })
        .collect();

    let dhcpv6 = lan
        .dhcpv6_servers
        .iter()
        .take(MAX_DHCP6_INDEX)
        .map(|d| {
            let duid = d.server_duid_hex.as_deref().unwrap_or("—");
            let line = format!(
                "#{} {} ({}) | DUID={} | Advertise={} Reply={}",
                d.first_frame, d.server_ip, d.server_mac, duid, d.advertise_count, d.reply_count
            );
            PlainLineBase {
                hay: lower_join(&[&d.server_ip, &d.server_mac, duid]),
                text: sanitize_terminal_inline(&line),
            }
        })
        .collect();

    let icmpv6 = lan
        .icmpv6_redirects
        .iter()
        .take(MAX_ICMP6_INDEX)
        .map(|r| {
            let line = format!(
                "#{} {} -> {} | target={} redirect_dst={} 次数={}",
                r.first_frame, r.src_ip, r.dst_ip, r.target_ip, r.redirect_dst_ip, r.count
            );
            PlainLineBase {
                hay: lower_join(&[&r.src_ip, &r.dst_ip, &r.target_ip, &r.redirect_dst_ip]),
                text: sanitize_terminal_inline(&line),
            }
        })
        .collect();

    LateralBase {
        brute_groups,
        groups,
        hints,
        events,
        arp,
        dhcp4,
        icmp4,
        dhcpv6,
        icmpv6,
    }
}

fn lateral_base_key(auth: &AuthLateralReport, lan: &LanAnomalyReport) -> LateralBaseKey {
    LateralBaseKey {
        events_ptr: auth.events.as_ptr() as usize,
        events_len: auth.events.len(),
        groups_ptr: auth.groups.as_ptr() as usize,
        groups_len: auth.groups.len(),
        hints_ptr: auth.lateral_hints.as_ptr() as usize,
        hints_len: auth.lateral_hints.len(),
        total_events: auth.total_events,
        total_groups: auth.total_groups,
        arp_ptr: lan.arp_anomalies.as_ptr() as usize,
        arp_len: lan.arp_anomalies.len(),
        arp_spoof_count: lan.arp_spoof_count,
        dhcp_ptr: lan.dhcp_servers.as_ptr() as usize,
        dhcp_len: lan.dhcp_servers.len(),
        rogue_dhcp: lan.rogue_dhcp_suspected,
        icmp_ptr: lan.icmp_redirects.as_ptr() as usize,
        icmp_len: lan.icmp_redirects.len(),
        dhcpv6_ptr: lan.dhcpv6_servers.as_ptr() as usize,
        dhcpv6_len: lan.dhcpv6_servers.len(),
        rogue_dhcpv6: lan.rogue_dhcpv6_suspected,
        icmpv6_ptr: lan.icmpv6_redirects.as_ptr() as usize,
        icmpv6_len: lan.icmpv6_redirects.len(),
    }
}

fn update_lateral_cache(
    cache: &mut LateralCache,
    auth: &AuthLateralReport,
    lan: &LanAnomalyReport,
    search_trimmed: &str,
) {
    let key = lateral_base_key(auth, lan);
    if cache.base_key.as_ref() != Some(&key) {
        cache.base = build_lateral_base(auth, lan);
        cache.base_key = Some(key);
        cache.base_gen = cache.base_gen.wrapping_add(1);
    }

    let view_hit = cache
        .view_key
        .as_ref()
        .is_some_and(|(cached_gen, cached_search)| {
            *cached_gen == cache.base_gen && cached_search.as_str() == search_trimmed
        });
    if view_hit {
        return;
    }

    let needle = search_trimmed.to_ascii_lowercase();
    let base = &cache.base;
    let pick = |hay: &str| needle.is_empty() || hay.contains(&needle);

    let groups = base
        .groups
        .iter()
        .enumerate()
        .filter(|(_, g)| pick(&g.hay))
        .map(|(i, _)| i)
        .take(200)
        .collect();
    let hints = base
        .hints
        .iter()
        .enumerate()
        .filter(|(_, h)| pick(&h.hay))
        .map(|(i, _)| i)
        .take(100)
        .collect();
    let events = base
        .events
        .iter()
        .enumerate()
        .filter(|(_, e)| pick(&e.hay))
        .map(|(i, _)| i)
        .take(200)
        .collect();
    let arp = base
        .arp
        .iter()
        .enumerate()
        .filter(|(_, a)| pick(&a.hay))
        .map(|(i, _)| i)
        .take(100)
        .collect();
    let dhcp4 = base
        .dhcp4
        .iter()
        .enumerate()
        .filter(|(_, d)| pick(&d.hay))
        .map(|(i, _)| i)
        .collect();
    let icmp4 = base
        .icmp4
        .iter()
        .enumerate()
        .filter(|(_, r)| pick(&r.hay))
        .map(|(i, _)| i)
        .take(100)
        .collect();
    let dhcpv6 = base
        .dhcpv6
        .iter()
        .enumerate()
        .filter(|(_, d)| pick(&d.hay))
        .map(|(i, _)| i)
        .collect();
    let icmpv6 = base
        .icmpv6
        .iter()
        .enumerate()
        .filter(|(_, r)| pick(&r.hay))
        .map(|(i, _)| i)
        .take(100)
        .collect();

    cache.view = LateralView {
        groups,
        hints,
        events,
        arp,
        dhcp4,
        icmp4,
        dhcpv6,
        icmpv6,
    };
    cache.view_key = Some((cache.base_gen, search_trimmed.to_string()));
}

pub fn show_lateral_view(
    ui: &mut Ui,
    t: &ThemeTokens,
    auth: &AuthLateralReport,
    lan: &LanAnomalyReport,
    tshark: &TsharkBridge,
    scanning: bool,
    state: &mut LateralUiState,
) -> Option<LateralAction> {
    LATERAL_CACHE.with(|slot| {
        let mut guard = slot.borrow_mut();
        let cache = guard.get_or_insert_with(LateralCache::default);
        show_lateral_view_cached(ui, t, auth, lan, tshark, scanning, state, cache)
    })
}

#[allow(clippy::too_many_arguments)]
fn show_lateral_view_cached(
    ui: &mut Ui,
    t: &ThemeTokens,
    auth: &AuthLateralReport,
    lan: &LanAnomalyReport,
    tshark: &TsharkBridge,
    scanning: bool,
    state: &mut LateralUiState,
    cache: &mut LateralCache,
) -> Option<LateralAction> {
    let mut action = None;
    let tshark_ok = matches!(tshark.status(), TsharkStatus::Available(_));

    update_lateral_cache(cache, auth, lan, state.search.trim());
    let brute_groups = cache.base.brute_groups;

    ScrollArea::vertical()
        .id_salt("lateral_view_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            card_frame(t).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("认证爆破 / 横向移动与 L2–L3 内网异常")
                            .size(16.0)
                            .strong()
                            .color(t.text_primary),
                    );
                    ui.separator();
                    let badge = if tshark_ok {
                        ("tshark 元数据增强就绪", t.ok)
                    } else {
                        ("纯 Rust 模式（无 tshark）", t.text_muted)
                    };
                    ui.label(RichText::new(badge.0).size(11.5).color(badge.1));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(!scanning, egui::Button::new("重新扫描"))
                            .clicked()
                        {
                            action = Some(LateralAction::Rescan);
                        }
                        if ui
                            .add_enabled(
                                !scanning && !state.enriching,
                                egui::Button::new("tshark 增强"),
                            )
                            .on_hover_text(
                                "可选调用本机 tshark 提取 NTLM/Kerberos/SMB2-3/HTTP2-QUIC 元数据（绝不提取哈希或口令）",
                            )
                            .clicked()
                        {
                            action = Some(LateralAction::EnrichWithTshark);
                        }
                        if scanning || state.enriching {
                            ui.spinner();
                        }
                    });
                });

                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    stat_pill(ui, t, "认证事件", auth.total_events.to_string(), t.primary);
                    stat_pill(
                        ui,
                        t,
                        "爆破/疑失陷组",
                        brute_groups.to_string(),
                        if brute_groups > 0 { t.err } else { t.text_primary },
                    );
                    stat_pill(
                        ui,
                        t,
                        "横向线索",
                        auth.lateral_hints.len().to_string(),
                        if !auth.lateral_hints.is_empty() {
                            t.warn
                        } else {
                            t.text_primary
                        },
                    );
                    stat_pill(
                        ui,
                        t,
                        "ARP 异常",
                        lan.arp_spoof_count.to_string(),
                        if lan.arp_spoof_count > 0 {
                            t.err
                        } else {
                            t.text_primary
                        },
                    );
                    stat_pill(
                        ui,
                        t,
                        "DHCP 服务器",
                        lan.dhcp_servers.len().to_string(),
                        if lan.rogue_dhcp_suspected {
                            t.err
                        } else {
                            t.text_primary
                        },
                    );
                    stat_pill(
                        ui,
                        t,
                        "DHCPv6 服务器",
                        lan.dhcpv6_servers.len().to_string(),
                        if lan.rogue_dhcpv6_suspected {
                            t.err
                        } else {
                            t.text_primary
                        },
                    );
                    stat_pill(
                        ui,
                        t,
                        "ICMP 重定向",
                        lan.icmp_redirects.len().to_string(),
                        if !lan.icmp_redirects.is_empty() {
                            t.warn
                        } else {
                            t.text_primary
                        },
                    );
                    stat_pill(
                        ui,
                        t,
                        "ICMPv6 重定向",
                        lan.icmpv6_redirects.len().to_string(),
                        if !lan.icmpv6_redirects.is_empty() {
                            t.warn
                        } else {
                            t.text_primary
                        },
                    );
                });

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("筛选：").size(12.0).color(t.text_secondary));
                    ui.add(
                        egui::TextEdit::singleline(&mut state.search)
                            .desired_width(240.0)
                            .hint_text("搜索 IP/用户名/协议/MAC/域…"),
                    );
                    ui.label(
                        RichText::new("隐私保护：仅展示脱敏用户名与安全 JWT Claims，永不存储密码/Token/哈希")
                            .size(11.0)
                            .color(t.text_muted),
                    );
                });

                for note in auth.notes.iter().chain(lan.notes.iter()) {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!("提示：{}", sanitize_terminal_inline(note)))
                            .size(11.5)
                            .color(t.warn),
                    );
                }
                if let Some((msg, is_err)) = &state.status_msg {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(sanitize_terminal_inline(msg))
                            .size(12.0)
                            .color(if *is_err { t.err } else { t.ok }),
                    );
                }
            });

            ui.add_space(8.0);

            // Apply any search edit from the toolbar before filtering the cached index.
            update_lateral_cache(cache, auth, lan, state.search.trim());
            let base = &cache.base;
            let view = &cache.view;

            // 1) Brute-force / compromised auth groups
            let group_rows = &view.groups;
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "认证聚合与爆破检测（显示 {}/{}）",
                        group_rows.len(),
                        auth.groups.len()
                    ))
                    .size(13.5)
                    .strong()
                    .color(t.text_primary),
                );
                ui.add_space(4.0);
                if group_rows.is_empty() {
                    ui.label(RichText::new("未发现认证聚合记录。").color(t.text_muted));
                } else {
                    TableBuilder::new(ui)
                        .id_salt("lateral_auth_groups")
                        .striped(true)
                        .column(Column::initial(64.0))
                        .column(Column::initial(125.0).resizable(true))
                        .column(Column::initial(150.0).resizable(true))
                        .column(Column::initial(110.0).resizable(true))
                        .column(Column::initial(100.0))
                        .column(Column::initial(84.0))
                        .column(Column::remainder().at_least(70.0))
                        .header(20.0, |mut h| {
                            h.col(|ui| { ui.strong("协议"); });
                            h.col(|ui| { ui.strong("源 IP"); });
                            h.col(|ui| { ui.strong("目标"); });
                            h.col(|ui| { ui.strong("用户名"); });
                            h.col(|ui| { ui.strong("尝试/失败/成功"); });
                            h.col(|ui| { ui.strong("状态"); });
                            h.col(|ui| { ui.strong("首帧"); });
                        })
                        .body(|mut body| {
                            for &cache_idx in group_rows {
                                let gbase = &base.groups[cache_idx];
                                let g = &auth.groups[gbase.report_idx];
                                body.row(20.0, |mut r| {
                                    r.col(|ui| { ui.label(&g.protocol); });
                                    r.col(|ui| {
                                        if ui.link(&g.src_ip).clicked() {
                                            action = Some(LateralAction::ApplyFilter(ip_filter_expr(&g.src_ip)));
                                        }
                                    });
                                    r.col(|ui| {
                                        if ui.link(format!("{}:{}", g.dst_ip, g.dst_port)).clicked() {
                                            action = Some(LateralAction::ApplyFilter(ip_filter_expr(&g.dst_ip)));
                                        }
                                    });
                                    r.col(|ui| {
                                        let u = if g.username.is_empty() {
                                            "—".to_string()
                                        } else {
                                            gbase.username.clone()
                                        };
                                        ui.label(u);
                                    });
                                    r.col(|ui| {
                                        ui.label(format!("{}/{}/{}", g.attempts, g.failures, g.successes));
                                    });
                                    r.col(|ui| {
                                        let (label, col) = if g.compromised_suspected {
                                            ("疑失陷", t.err)
                                        } else if g.is_bruteforce {
                                            ("爆破", t.warn)
                                        } else {
                                            ("正常", t.text_muted)
                                        };
                                        ui.label(RichText::new(label).color(col).strong());
                                    });
                                    r.col(|ui| {
                                        if ui.link(format!("#{}", g.first_frame)).clicked() {
                                            action = Some(LateralAction::JumpPacket(g.first_frame.saturating_sub(1)));
                                        }
                                    });
                                });
                            }
                        });
                }
            });

            ui.add_space(8.0);

            // 2) Lateral movement hints
            let hint_rows = &view.hints;
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "内网横向移动线索（显示 {}/{}）",
                        hint_rows.len(),
                        auth.lateral_hints.len()
                    ))
                    .size(13.5)
                    .strong()
                    .color(t.text_primary),
                );
                ui.add_space(4.0);
                if hint_rows.is_empty() {
                    ui.label(RichText::new("未发现同源跨 ≥3 台内网管理/数据库/SMB 主机访问。").color(t.text_muted));
                } else {
                    TableBuilder::new(ui)
                        .id_salt("lateral_hints_table")
                        .striped(true)
                        .column(Column::initial(130.0).resizable(true))
                        .column(Column::initial(64.0))
                        .column(Column::initial(150.0).resizable(true))
                        .column(Column::remainder().at_least(180.0))
                        .column(Column::initial(72.0))
                        .header(20.0, |mut h| {
                            h.col(|ui| { ui.strong("源 IP"); });
                            h.col(|ui| { ui.strong("目标数"); });
                            h.col(|ui| { ui.strong("涉及端口"); });
                            h.col(|ui| { ui.strong("目标主机"); });
                            h.col(|ui| { ui.strong("首帧"); });
                        })
                        .body(|mut body| {
                            for &cache_idx in hint_rows {
                                let hbase = &base.hints[cache_idx];
                                let h = &auth.lateral_hints[hbase.report_idx];
                                body.row(20.0, |mut r| {
                                    r.col(|ui| {
                                        if ui.link(&h.src_ip).clicked() {
                                            action = Some(LateralAction::ApplyFilter(ip_filter_expr(&h.src_ip)));
                                        }
                                    });
                                    r.col(|ui| { ui.label(h.distinct_target_count.to_string()); });
                                    r.col(|ui| {
                                        ui.label(&hbase.ports);
                                    });
                                    r.col(|ui| {
                                        ui.label(&hbase.targets);
                                    });
                                    r.col(|ui| {
                                        if ui.link(format!("#{}", h.first_frame)).clicked() {
                                            action = Some(LateralAction::JumpPacket(h.first_frame.saturating_sub(1)));
                                        }
                                    });
                                });
                            }
                        });
                }
            });

            ui.add_space(8.0);

            // 3) Auth event stream (capped 200, cached sanitized cells)
            let event_rows = &view.events;
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "认证事件明细（显示 {}/{}，脱敏安全视图）",
                        event_rows.len(),
                        auth.events.len()
                    ))
                    .size(13.5)
                    .strong()
                    .color(t.text_primary),
                );
                ui.add_space(4.0);
                if event_rows.is_empty() {
                    ui.label(RichText::new("暂无认证事件。").color(t.text_muted));
                } else {
                    TableBuilder::new(ui)
                        .id_salt("lateral_auth_events")
                        .striped(true)
                        .column(Column::initial(56.0))
                        .column(Column::initial(62.0))
                        .column(Column::initial(92.0))
                        .column(Column::initial(110.0).resizable(true))
                        .column(Column::initial(54.0))
                        .column(Column::initial(160.0).resizable(true))
                        .column(Column::remainder().at_least(120.0))
                        .header(20.0, |mut h| {
                            h.col(|ui| { ui.strong("帧"); });
                            h.col(|ui| { ui.strong("协议"); });
                            h.col(|ui| { ui.strong("方式"); });
                            h.col(|ui| { ui.strong("用户"); });
                            h.col(|ui| { ui.strong("结果"); });
                            h.col(|ui| { ui.strong("源 -> 目标"); });
                            h.col(|ui| { ui.strong("安全 JWT Claims"); });
                        })
                        .body(|mut body| {
                            for &cache_idx in event_rows {
                                let ebase = &base.events[cache_idx];
                                let e = &auth.events[ebase.report_idx];
                                body.row(20.0, |mut r| {
                                    r.col(|ui| {
                                        if ui.link(format!("#{}", e.frame_number)).clicked() {
                                            action = Some(LateralAction::JumpPacket(e.frame_number.saturating_sub(1)));
                                        }
                                    });
                                    r.col(|ui| { ui.label(&ebase.protocol); });
                                    r.col(|ui| { ui.label(&ebase.auth_scheme); });
                                    r.col(|ui| {
                                        ui.label(if e.username.is_empty() {
                                            "—".to_string()
                                        } else {
                                            ebase.username.clone()
                                        });
                                    });
                                    r.col(|ui| { ui.label(e.outcome.label()); });
                                    r.col(|ui| { ui.label(&ebase.src_dst); });
                                    r.col(|ui| {
                                        ui.label(RichText::new(&ebase.claims).size(11.0).color(t.text_muted));
                                    });
                                });
                            }
                        });
                }
            });

            // 4) Optional tshark enrich report
            if let Some(ref rep) = state.enrich_report {
                ui.add_space(8.0);
                card_frame(t).show(ui, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "tshark 增强元数据（NTLM={} | Kerberos={} | SMB2={} | HTTP2/QUIC={}）",
                            rep.ntlm_rows.len(),
                            rep.kerberos_rows.len(),
                            rep.smb2_rows.len(),
                            rep.http2_quic_rows.len()
                        ))
                        .size(13.5)
                        .strong()
                        .color(t.text_primary),
                    );
                    for w in &rep.warnings {
                        ui.label(
                            RichText::new(format!("警告：{}", sanitize_terminal_inline(w)))
                                .size(11.5)
                                .color(t.warn),
                        );
                    }
                    if !rep.ntlm_rows.is_empty() {
                        ui.add_space(4.0);
                        ui.label(RichText::new("NTLM 认证（仅用户名/域，不含哈希）").strong().size(12.0));
                        for row in rep.ntlm_rows.iter().take(50) {
                            ui.label(
                                RichText::new(format!(
                                    "#{} {} -> {} | {}\\{}",
                                    row.frame_number,
                                    sanitize_terminal_inline(&row.src),
                                    sanitize_terminal_inline(&row.dst),
                                    sanitize_terminal_inline(&row.domain),
                                    sanitize_terminal_inline(&row.username)
                                ))
                                .monospace()
                                .size(11.0),
                            );
                        }
                    }
                    if !rep.kerberos_rows.is_empty() {
                        ui.add_space(4.0);
                        ui.label(RichText::new("Kerberos 元数据").strong().size(12.0));
                        for row in rep.kerberos_rows.iter().take(50) {
                            ui.label(
                                RichText::new(format!(
                                    "#{} {} -> {} | {}@{} err={}",
                                    row.frame_number,
                                    sanitize_terminal_inline(&row.src),
                                    sanitize_terminal_inline(&row.dst),
                                    sanitize_terminal_inline(&row.cname),
                                    sanitize_terminal_inline(&row.realm),
                                    sanitize_terminal_inline(&row.error_code)
                                ))
                                .monospace()
                                .size(11.0),
                            );
                        }
                    }
                    if !rep.smb2_rows.is_empty() {
                        ui.add_space(4.0);
                        ui.label(RichText::new("SMB2/3 元数据").strong().size(12.0));
                        for row in rep.smb2_rows.iter().take(50) {
                            ui.label(
                                RichText::new(format!(
                                    "#{} {} -> {} | cmd={} tree={} file={} status={}",
                                    row.frame_number,
                                    sanitize_terminal_inline(&row.src),
                                    sanitize_terminal_inline(&row.dst),
                                    sanitize_terminal_inline(&row.cmd),
                                    sanitize_terminal_inline(&row.tree),
                                    sanitize_terminal_inline(&row.filename),
                                    sanitize_terminal_inline(&row.nt_status)
                                ))
                                .monospace()
                                .size(11.0),
                            );
                        }
                    }
                    if !rep.http2_quic_rows.is_empty() {
                        ui.add_space(4.0);
                        ui.label(RichText::new("HTTP/2 & QUIC 元数据").strong().size(12.0));
                        for row in rep.http2_quic_rows.iter().take(50) {
                            ui.label(
                                RichText::new(format!(
                                    "[{}] #{} {} -> {} | {} {}{} {}",
                                    sanitize_terminal_inline(&row.proto),
                                    row.frame_number,
                                    sanitize_terminal_inline(&row.src),
                                    sanitize_terminal_inline(&row.dst),
                                    sanitize_terminal_inline(&row.method_or_version),
                                    sanitize_terminal_inline(&row.host_or_sni),
                                    sanitize_terminal_inline(&row.path),
                                    sanitize_terminal_inline(&row.status)
                                ))
                                .monospace()
                                .size(11.0),
                            );
                        }
                    }
                });
            }

            ui.add_space(8.0);

            // 5) L2-L3 LAN anomalies
            card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new("L2–L3 内网异常（ARP 欺骗 / Rogue DHCPv4/DHCPv6 / ICMP Redirect / ICMPv6 Redirect）")
                        .size(13.5)
                        .strong()
                        .color(t.text_primary),
                );
                ui.add_space(4.0);

                ui.label(RichText::new(format!("ARP 异常（{}）", lan.arp_anomalies.len())).strong().size(12.0));
                if lan.arp_anomalies.is_empty() {
                    ui.label(RichText::new("未发现 ARP MAC 翻动或无故 ARP 洪泛。").color(t.text_muted));
                } else {
                    for &cache_idx in &view.arp {
                        let a = &base.arp[cache_idx];
                        ui.label(
                            RichText::new(&a.text)
                                .monospace()
                                .size(11.2)
                                .color(if a.is_gateway_hint { t.err } else { t.warn }),
                        );
                    }
                }

                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!(
                        "DHCPv4 服务器（{}，伪造预警={}）",
                        lan.dhcp_servers.len(),
                        if lan.rogue_dhcp_suspected { "是" } else { "否" }
                    ))
                    .strong()
                    .size(12.0),
                );
                if lan.dhcp_servers.is_empty() {
                    ui.label(RichText::new("未发现 DHCPv4 OFFER/ACK 响应。").color(t.text_muted));
                } else {
                    for &cache_idx in &view.dhcp4 {
                        let d = &base.dhcp4[cache_idx];
                        ui.label(
                            RichText::new(&d.text)
                                .monospace()
                                .size(11.2)
                                .color(if lan.rogue_dhcp_suspected { t.err } else { t.text_primary }),
                        );
                    }
                }

                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!(
                        "ICMP Redirect（{}）",
                        lan.icmp_redirects.len()
                    ))
                    .strong()
                    .size(12.0),
                );
                if lan.icmp_redirects.is_empty() {
                    ui.label(RichText::new("未发现 ICMP Type 5 重定向。").color(t.text_muted));
                } else {
                    for &cache_idx in &view.icmp4 {
                        let r = &base.icmp4[cache_idx];
                        ui.label(
                            RichText::new(&r.text)
                                .monospace()
                                .size(11.2)
                                .color(t.warn),
                        );
                    }
                }

                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!(
                        "DHCPv6 服务器（{}，伪造预警={}）",
                        lan.dhcpv6_servers.len(),
                        if lan.rogue_dhcpv6_suspected { "是" } else { "否" }
                    ))
                    .strong()
                    .size(12.0),
                );
                if lan.dhcpv6_truncated {
                    ui.label(
                        RichText::new("提示：DHCPv6 服务器记录达到上限，已截断显示。")
                            .size(11.0)
                            .color(t.warn),
                    );
                }
                if lan.dhcpv6_servers.is_empty() {
                    ui.label(RichText::new("未发现 DHCPv6 Advertise/Reply 响应。").color(t.text_muted));
                } else {
                    for &cache_idx in &view.dhcpv6 {
                        let d = &base.dhcpv6[cache_idx];
                        ui.label(
                            RichText::new(&d.text)
                                .monospace()
                                .size(11.2)
                                .color(if lan.rogue_dhcpv6_suspected { t.err } else { t.text_primary }),
                        );
                    }
                }

                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!(
                        "ICMPv6 Redirect（{}）",
                        lan.icmpv6_redirects.len()
                    ))
                    .strong()
                    .size(12.0),
                );
                if lan.icmpv6_truncated {
                    ui.label(
                        RichText::new("提示：ICMPv6 重定向记录达到上限，已截断显示。")
                            .size(11.0)
                            .color(t.warn),
                    );
                }
                if lan.icmpv6_redirects.is_empty() {
                    ui.label(RichText::new("未发现 ICMPv6 Type 137 重定向。").color(t.text_muted));
                } else {
                    for &cache_idx in &view.icmpv6 {
                        let r = &base.icmpv6[cache_idx];
                        ui.label(
                            RichText::new(&r.text)
                                .monospace()
                                .size(11.2)
                                .color(t.warn),
                        );
                    }
                }
            });
        });

    action
}
